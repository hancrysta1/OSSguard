// 데모용 더미 데이터 — 아직 API 연동 전, UI 모양만 먼저 확인하기 위한 것.
// 실제 연동 시 이 파일을 지우고 services/mypage.ts, services/repos.ts 호출로 교체한다.
import { CalendarMonthDto, ScanSnapshotDto, Verdict } from "../../types/mypage";

export interface DemoRepo {
  id: number;
  full_name: string;
  last_verdict: Verdict;
}

// 아이콘은 임의로 정하지 않고 full_name의 owner로 실제 GitHub 프로필 이미지를 가져와 쓴다
// (components/mypage-tabs/ScanHistory.tsx의 githubAvatarUrl() 참고) — 그래서 여기 full_name도
// 존재하지 않는 "demo-org/*"가 아니라 실제로 있는 레포로 채운다.
export const DEMO_REPOS: DemoRepo[] = [
  { id: 1, full_name: "pallets/flask", last_verdict: "PASS" },
  { id: 2, full_name: "expressjs/express", last_verdict: "BLOCK" },
  { id: 3, full_name: "facebook/react", last_verdict: "REVIEW" },
  { id: 4, full_name: "microsoft/vscode", last_verdict: "PASS" },
  { id: 5, full_name: "vercel/next.js", last_verdict: "PASS" },
];

const VERDICT_CYCLE: Verdict[] = ["PASS", "PASS", "PASS", "REVIEW", "BLOCK"];
const VERDICT_RANK: Record<Verdict, number> = { PASS: 0, REVIEW: 1, BLOCK: 2 };

export function demoCalendarFor(repoId: number, year: number, month: number): CalendarMonthDto {
  const daysInMonth = new Date(year, month, 0).getDate();
  const result: CalendarMonthDto = {};

  for (let day = 1; day <= daysInMonth; day++) {
    if ((repoId * 31 + day * 7) % 5 === 0) continue; // 매일 돌지는 않는다는 느낌
    const verdict = VERDICT_CYCLE[(repoId + day) % VERDICT_CYCLE.length];
    const count = 1 + ((repoId + day) % 2);
    const dateStr = `${year}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}`;
    result[dateStr] = { count, worst_verdict: verdict };
  }
  return result;
}

// "바로 직접 탐색" — 레포를 먼저 고르지 않고 모든 연결된 레포를 합쳐서 바로 보여주는 뷰.
export function demoAggregateCalendarFor(year: number, month: number): CalendarMonthDto {
  const combined: CalendarMonthDto = {};
  for (const repo of DEMO_REPOS) {
    for (const [date, info] of Object.entries(demoCalendarFor(repo.id, year, month))) {
      const prev = combined[date];
      combined[date] = prev
        ? {
            count: prev.count + info.count,
            worst_verdict: VERDICT_RANK[info.worst_verdict] > VERDICT_RANK[prev.worst_verdict] ? info.worst_verdict : prev.worst_verdict,
          }
        : { ...info };
    }
  }
  return combined;
}

export function demoAggregateSnapshotsFor(date: string): ScanSnapshotDto[] {
  return DEMO_REPOS.flatMap((repo) => demoSnapshotsFor(repo.id, date));
}

export function demoSnapshotsFor(repoId: number, date: string): ScanSnapshotDto[] {
  const repo = DEMO_REPOS.find((r) => r.id === repoId);
  if (!repo) return [];

  const [year, month] = date.split("-").map(Number);
  const marker = demoCalendarFor(repoId, year, month)[date];
  if (!marker) return [];

  return Array.from({ length: marker.count }, (_, i) => ({
    id: repoId * 1000 + i,
    repo_id: repoId,
    repo_full_name: repo.full_name,
    ran_at: `${date}T0${9 + i}:12:00`,
    scan_date: date,
    verdict: i === marker.count - 1 ? marker.worst_verdict : "PASS",
    check_name: "license_policy",
    banned_count: marker.worst_verdict === "BLOCK" ? 1 : 0,
    review_count: marker.worst_verdict === "REVIEW" ? 1 : 0,
    commit_sha: "a1b2c3d4e5f6",
    branch: "main",
    ci_run_url: `https://github.com/${repo.full_name}/actions/runs/${1000000 + repoId * 10 + i}`,
    tool_version: "0.1.0",
  }));
}
