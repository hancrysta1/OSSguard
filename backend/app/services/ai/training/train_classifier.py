#!/usr/bin/env python3
"""malicious_code_dataset.py로 CodeBERT 분류기(악성/정상)를 파인튜닝한다.

이전엔 분류기 헤더가 학습된 적이 없어서(랜덤 초기화) 매번 다른 확률이 나왔다
(TROUBLESHOOTING.md 2026-11-28). 이 스크립트가 실제로 그 헤더를 학습시킨다.

데이터셋이 수십 개 수준이라 과적합 위험이 크다 — 그래서 train/val을 나눠서 "학습
데이터를 외운 것"과 "본 적 없는 예시에도 맞는지"를 구분해서 보고하고, epoch마다
val F1이 최고였던 시점의 가중치를 저장한다(마지막 epoch가 아니라 — 마지막 epoch는
val 성능이 떨어져 있어도 그냥 저장하면 과적합된 상태를 그대로 쓰게 된다). weight_decay로
약한 정규화도 건다. val 지표가 나쁘면(특히 recall) combined_score에 다시 반영하지
않는 게 맞다.

실행: backend/ 디렉터리에서
    uv run python -m app.services.ai.training.train_classifier
"""

from __future__ import annotations

import copy
import random

import torch
from torch.utils.data import DataLoader, Dataset
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from app.config import settings

from .malicious_code_dataset import build_dataset

SEED = 42
EPOCHS = 12
BATCH_SIZE = 4
LEARNING_RATE = 2e-5
WEIGHT_DECAY = 0.01  # 과적합 완화용 약한 L2 정규화
VAL_FRACTION = 0.25  # 데이터가 적어서 val도 너무 작으면 지표가 불안정해진다


class CodeDataset(Dataset):
    def __init__(self, rows: list[dict], tokenizer):
        self.rows = rows
        self.tokenizer = tokenizer

    def __len__(self) -> int:
        return len(self.rows)

    def __getitem__(self, idx: int) -> dict:
        row = self.rows[idx]
        enc = self.tokenizer(
            row["code"], truncation=True, max_length=512, padding="max_length", return_tensors="pt"
        )
        return {
            "input_ids": enc["input_ids"].squeeze(0),
            "attention_mask": enc["attention_mask"].squeeze(0),
            "labels": torch.tensor(row["label"], dtype=torch.long),
        }


def _stratified_split(rows: list[dict], val_fraction: float, seed: int) -> tuple[list[dict], list[dict]]:
    """클래스별로 따로 섞어서 떼어낸다 — 클래스 비율이 train/val 양쪽에 똑같이 유지되게."""
    rng = random.Random(seed)
    by_label: dict[int, list[dict]] = {0: [], 1: []}
    for row in rows:
        by_label[row["label"]].append(row)

    train, val = [], []
    for label, group in by_label.items():
        group = group[:]
        rng.shuffle(group)
        n_val = max(1, round(len(group) * val_fraction))
        val.extend(group[:n_val])
        train.extend(group[n_val:])
    rng.shuffle(train)
    rng.shuffle(val)
    return train, val


def _evaluate(model, loader, device) -> dict:
    model.eval()
    tp = fp = tn = fn = 0
    with torch.no_grad():
        for batch in loader:
            input_ids = batch["input_ids"].to(device)
            attention_mask = batch["attention_mask"].to(device)
            labels = batch["labels"].to(device)
            logits = model(input_ids=input_ids, attention_mask=attention_mask).logits
            preds = torch.argmax(logits, dim=-1)
            for pred, label in zip(preds.tolist(), labels.tolist()):
                if pred == 1 and label == 1:
                    tp += 1
                elif pred == 1 and label == 0:
                    fp += 1
                elif pred == 0 and label == 0:
                    tn += 1
                else:
                    fn += 1

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    accuracy = (tp + tn) / (tp + fp + tn + fn) if (tp + fp + tn + fn) else 0.0
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "accuracy": accuracy, "precision": precision, "recall": recall, "f1": f1,
    }


def main() -> None:
    torch.manual_seed(SEED)
    random.seed(SEED)

    rows = build_dataset()
    train_rows, val_rows = _stratified_split(rows, VAL_FRACTION, SEED)
    print(f"전체 {len(rows)}개 — train {len(train_rows)}개 / val {len(val_rows)}개")

    tokenizer = AutoTokenizer.from_pretrained(settings.CODEBERT_MODEL)
    model = AutoModelForSequenceClassification.from_pretrained(settings.CODEBERT_MODEL, num_labels=2)

    device = "mps" if torch.backends.mps.is_available() else ("cuda" if torch.cuda.is_available() else "cpu")
    model.to(device)
    print(f"device: {device}")

    train_loader = DataLoader(CodeDataset(train_rows, tokenizer), batch_size=BATCH_SIZE, shuffle=True)
    val_loader = DataLoader(CodeDataset(val_rows, tokenizer), batch_size=BATCH_SIZE)

    optimizer = torch.optim.AdamW(model.parameters(), lr=LEARNING_RATE, weight_decay=WEIGHT_DECAY)

    print("\n=== 학습 전(랜덤 초기화 헤더) val 성능 — 기준선 ===")
    baseline = _evaluate(model, val_loader, device)
    print(baseline)

    best_f1 = -1.0
    best_state = None
    best_epoch = 0

    model.train()
    for epoch in range(1, EPOCHS + 1):
        total_loss = 0.0
        for batch in train_loader:
            optimizer.zero_grad()
            input_ids = batch["input_ids"].to(device)
            attention_mask = batch["attention_mask"].to(device)
            labels = batch["labels"].to(device)
            outputs = model(input_ids=input_ids, attention_mask=attention_mask, labels=labels)
            outputs.loss.backward()
            optimizer.step()
            total_loss += outputs.loss.item()
        avg_loss = total_loss / len(train_loader)
        val_metrics = _evaluate(model, val_loader, device)
        print(f"epoch {epoch}/{EPOCHS}  train_loss={avg_loss:.4f}  val={val_metrics}")

        # val F1이 가장 좋았던 시점의 가중치를 저장 — 마지막 epoch가 아니라. 작은
        # 데이터셋은 뒤로 갈수록 train만 더 외우고 val은 오히려 나빠질 수 있다.
        if val_metrics["f1"] > best_f1:
            best_f1 = val_metrics["f1"]
            best_epoch = epoch
            best_state = copy.deepcopy(model.state_dict())
        model.train()

    print(f"\n=== 최고 val F1 시점: epoch {best_epoch} (f1={best_f1:.4f}) — 이 가중치를 저장함 ===")
    model.load_state_dict(best_state)

    print("=== 저장할 가중치의 val 성능 (학습에 쓰지 않은 데이터) ===")
    final = _evaluate(model, val_loader, device)
    print(final)

    print("\n=== train 성능 (참고용 — 외운 정도를 보여줄 뿐, 실력 지표 아님) ===")
    print(_evaluate(model, train_loader, device))

    out_dir = settings.CODEBERT_FINETUNED_PATH
    model.save_pretrained(out_dir)
    tokenizer.save_pretrained(out_dir)
    print(f"\n저장 완료: {out_dir}")


if __name__ == "__main__":
    main()
