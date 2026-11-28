import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import styled from "styled-components";
import { useAnalysisContext } from "../../context/AnalysisContext";
import { getPendingAnalyses, getRecentAlerts } from "../../services/mypage";
import { formatKst } from "../../utils/kst";
import { PendingAnalysisDto, ScanSnapshotDto } from "../../types/mypage";

// CI가 보고할 때마다 트리거되는 전체 분석이 떠 있는 동안, 사용자 본인이 직접 검색을
// 안 해도 알림에 "분석 중"이 뜨게 폴링한다 — 진행률(%)까지는 못 보여준다(그건
// Redis pub/sub으로만 실시간 전달되고 영구 저장이 안 돼서, 그 순간 구독 중이어야만
// 받을 수 있다) — 대신 몇 초째 진행 중인지만 보여준다.
const PENDING_ANALYSES_POLL_MS = 15000;

// "GPL-3.0-only 검토 필요" 식으로 banned/review 건수가 바로 보이게. check_name이
// CI 체크 종류(license_policy/typosquat_guard 등)를 말해주므로 같이 붙인다.
function formatMessage(n: ScanSnapshotDto): string {
  const verb = n.verdict === "BLOCK" ? "조치 필요" : "검토 필요";
  const count = n.banned_count + n.review_count;
  return count > 1 ? `${n.check_name} 등 ${count}건 ${verb}` : `${n.check_name} ${verb}`;
}

const Wrapper = styled.div`
  position: relative;
  margin-left: auto;
`;

const BellButton = styled.button`
  position: relative;
  background: none;
  border: none;
  cursor: pointer;
  line-height: 1;
  padding: 0.3rem;
  color: ${({ theme }) => theme.colors.text};
  display: flex;
`;

const Badge = styled.span`
  position: absolute;
  top: 0;
  right: 0;
  min-width: 14px;
  height: 14px;
  padding: 0 3px;
  border-radius: 9999px;
  background: ${({ theme }) => theme.colors.error};
  color: white;
  font-size: 0.6rem;
  font-weight: 700;
  display: flex;
  align-items: center;
  justify-content: center;
`;

const Panel = styled.div`
  position: absolute;
  top: calc(100% + 0.5rem);
  right: 0;
  width: 280px;
  background: ${({ theme }) => theme.colors.surface};
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 10px;
  box-shadow: ${({ theme }) => theme.shadows.md};
  z-index: 50;
  overflow: hidden;
`;

const PanelHeader = styled.div`
  padding: 0.6rem 0.9rem;
  font-size: 0.8rem;
  font-weight: 600;
  color: ${({ theme }) => theme.colors.textSecondary};
  border-bottom: 1px solid ${({ theme }) => theme.colors.border};
`;

// 요약 카운트 배너 대신, 분류(조치 필요/검토 필요)별로 섹션을 나눠서 보여준다 —
// 어차피 아래 목록에 몇 건인지 다 보이는데 배너에 숫자를 또 보여주는 건 중복이었다.
const SectionLabel = styled.div<{ $critical?: boolean }>`
  padding: 0.4rem 0.9rem;
  font-size: 0.72rem;
  font-weight: 700;
  color: ${({ $critical, theme }) => ($critical ? theme.colors.error : theme.colors.medium)};
  background: ${({ theme }) => theme.colors.surfaceHover};
`;

const Item = styled.div`
  display: flex;
  align-items: flex-start;
  gap: 0.5rem;
  padding: 0.6rem 0.9rem;
  border-bottom: 1px solid ${({ theme }) => theme.colors.border};
  cursor: pointer;
  &:last-child { border-bottom: none; }
  &:hover { background: ${({ theme }) => theme.colors.surfaceHover}; }
`;

const EmptyItem = styled.div`
  padding: 1rem 0.9rem;
  font-size: 0.8rem;
  color: ${({ theme }) => theme.colors.textSecondary};
  text-align: center;
`;

const Dot = styled.span<{ $verdict: "PASS" | "REVIEW" | "BLOCK" }>`
  flex-shrink: 0;
  margin-top: 0.3rem;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: ${({ $verdict, theme }) =>
    $verdict === "BLOCK" ? theme.colors.error : $verdict === "REVIEW" ? theme.colors.medium : theme.colors.success};
`;

const ItemText = styled.div`
  font-size: 0.8rem;
  line-height: 1.4;
`;

const ItemRepo = styled.div`
  font-weight: 600;
`;

const ItemTime = styled.div`
  font-size: 0.7rem;
  color: ${({ theme }) => theme.colors.textSecondary};
  margin-top: 0.1rem;
`;

const ProgressTrack = styled.div`
  margin-top: 0.3rem;
  height: 4px;
  border-radius: 2px;
  background: ${({ theme }) => theme.colors.border};
  overflow: hidden;
`;

const ProgressFill = styled.div<{ $pct: number }>`
  height: 100%;
  width: ${({ $pct }) => $pct}%;
  background: ${({ theme }) => theme.colors.primary};
  transition: width 0.3s;
`;

const InProgressDot = styled.span`
  flex-shrink: 0;
  margin-top: 0.3rem;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: ${({ theme }) => theme.colors.primary};
  animation: pulse 1.2s ease-in-out infinite;
  @keyframes pulse {
    0%, 100% { opacity: 1; }
    50% { opacity: 0.3; }
  }
`;

function elapsedLabel(startedAt: number, now: number): string {
  const seconds = Math.max(0, Math.floor((now - startedAt) / 1000));
  if (seconds < 60) return `${seconds}초 전 시작`;
  return `${Math.floor(seconds / 60)}분 ${seconds % 60}초 전 시작`;
}

export default function NotificationBell() {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const navigate = useNavigate();
  const { state: analysisState } = useAnalysisContext();
  const [now, setNow] = useState(Date.now());
  const [alerts, setAlerts] = useState<ScanSnapshotDto[]>([]);
  const [pendingCi, setPendingCi] = useState<PendingAnalysisDto[]>([]);

  const inProgress = analysisState.status === "loading" && analysisState.startedAt;

  useEffect(() => {
    const onClickOutside = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", onClickOutside);
    return () => document.removeEventListener("mousedown", onClickOutside);
  }, []);

  // 진행 중인 분석이 있을 때만 1초마다 다시 그려서 경과 시간/진행률을 실시간으로 보여준다.
  useEffect(() => {
    if (!inProgress) return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [inProgress]);

  // 로그인/연결된 레포가 없으면 조용히 빈 배열 — getRecentAlerts()가 이미 처리한다.
  useEffect(() => {
    getRecentAlerts().then(setAlerts);
  }, []);

  // CI 연동 레포가 커밋을 보고할 때마다 트리거되는 전체 분석이 떠 있는 동안, 알림에도
  // "분석 중"이 보이게 주기적으로 확인한다 — 끝나면(pending 목록에서 사라지면) 알림
  // 목록도 같이 새로고침해서 결과를 반영한다.
  useEffect(() => {
    let cancelled = false;
    const poll = () => {
      getPendingAnalyses().then((next) => {
        if (cancelled) return;
        setPendingCi((prev) => {
          if (prev.length > 0 && next.length === 0) getRecentAlerts().then(setAlerts);
          return next;
        });
      });
    };
    poll();
    const timer = setInterval(poll, PENDING_ANALYSES_POLL_MS);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, []);

  const goToDetail = () => {
    // 레포+날짜를 특정해 바로 보여주는 상세 라우트가 아직 없어서, 일단 스캔 히스토리
    // 탭으로 보낸다 — 거기서 날짜를 골라 실제 기록을 볼 수 있다.
    navigate("/mypage");
    setOpen(false);
  };

  const goToInProgress = () => {
    navigate(`/analysis?url=${encodeURIComponent(analysisState.targetUrl)}&tab=overview`);
    setOpen(false);
  };

  const goToCiAnalysis = (githubUrl: string) => {
    navigate(`/analysis?url=${encodeURIComponent(githubUrl)}&tab=overview`);
    setOpen(false);
  };

  const totalCount = alerts.length + (inProgress ? 1 : 0) + pendingCi.length;
  const blockItems = alerts.filter((n) => n.verdict === "BLOCK");
  const reviewItems = alerts.filter((n) => n.verdict === "REVIEW");

  return (
    <Wrapper ref={ref}>
      <BellButton onClick={() => setOpen((o) => !o)} aria-label="알림">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M18 8a6 6 0 1 0-12 0c0 3.5-1 5.5-1.5 6.5A1 1 0 0 0 5.4 16h13.2a1 1 0 0 0 .9-1.5C19 13.5 18 11.5 18 8Z" />
          <path d="M9.5 19a2.5 2.5 0 0 0 5 0" />
        </svg>
        {totalCount > 0 && <Badge>{totalCount}</Badge>}
      </BellButton>
      {open && (
        <Panel>
          <PanelHeader>최근 스캔 알림</PanelHeader>
          {totalCount === 0 && <EmptyItem>새 알림이 없습니다</EmptyItem>}
          {inProgress && (
            <Item onClick={goToInProgress}>
              <InProgressDot />
              <ItemText style={{ flex: 1 }}>
                <ItemRepo>{analysisState.targetUrl} 분석 중</ItemRepo>
                <ItemTime>
                  {elapsedLabel(analysisState.startedAt as number, now)} · {analysisState.progress}%
                </ItemTime>
                <ProgressTrack>
                  <ProgressFill $pct={analysisState.progress} />
                </ProgressTrack>
              </ItemText>
            </Item>
          )}
          {pendingCi.map((p) => (
            <Item key={p.task_id} onClick={() => goToCiAnalysis(p.github_url)}>
              <InProgressDot />
              <ItemText>
                <ItemRepo>{p.repo_full_name} AI 분석 중</ItemRepo>
                <ItemTime>CI 연동 — 끝나면 자동으로 사라집니다</ItemTime>
              </ItemText>
            </Item>
          ))}
          {blockItems.length > 0 && (
            <>
              <SectionLabel $critical>조치 필요</SectionLabel>
              {blockItems.map((n) => (
                <Item key={n.id} onClick={goToDetail}>
                  <Dot $verdict={n.verdict} />
                  <ItemText>
                    <ItemRepo>{n.repo_full_name}</ItemRepo>
                    {formatMessage(n)}
                    <ItemTime>{formatKst(n.ran_at)}</ItemTime>
                  </ItemText>
                </Item>
              ))}
            </>
          )}
          {reviewItems.length > 0 && (
            <>
              <SectionLabel>검토 필요</SectionLabel>
              {reviewItems.map((n) => (
                <Item key={n.id} onClick={goToDetail}>
                  <Dot $verdict={n.verdict} />
                  <ItemText>
                    <ItemRepo>{n.repo_full_name}</ItemRepo>
                    {formatMessage(n)}
                    <ItemTime>{formatKst(n.ran_at)}</ItemTime>
                  </ItemText>
                </Item>
              ))}
            </>
          )}
        </Panel>
      )}
    </Wrapper>
  );
}
