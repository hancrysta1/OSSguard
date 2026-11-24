import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import styled from "styled-components";
import { useAnalysisContext } from "../../context/AnalysisContext";

// 데모 데이터 — 마이페이지와 마찬가지로 API 연동 전까지는 더미로 보여준다.
// 실제 연동 시 /mypage/snapshots를 최근 순으로 가져와 교체하면 된다. PASS(이상없음)는
// 알림으로 띄울 만한 일이 아니라서 애초에 목록에 넣지 않는다.
//
// repo는 반드시 "실제로 분석해서 캐시에 들어있는" 레포여야 한다 — AnalysisPage는 캐시를
// 먼저 조회하고 없으면 새로 분석을 시작하는데(hooks/useAnalysis.ts), 존재하지 않는 레포를
// 가리키면 클릭할 때마다 git clone을 새로 시도하다 실패한다. pallets/flask는 이번 세션에
// 이미 분석해서 캐시에 들어있는 레포라 클릭하면 바로 캐시에서 가져와 보여준다.
interface DemoNotification {
  id: number;
  repo: string;
  verdict: "REVIEW" | "BLOCK";
  licenses: string[];
  time: string;
}

const DEMO_NOTIFICATIONS: DemoNotification[] = [
  { id: 1, repo: "pallets/flask", verdict: "BLOCK", licenses: ["AGPL-3.0-only"], time: "10분 전" },
  { id: 2, repo: "pallets/flask", verdict: "REVIEW", licenses: ["GPL-3.0-only", "LGPL-2.1-only"], time: "3시간 전" },
];

// "GPL-3.0-only 검토 필요" (1개) / "GPL-3.0-only 등 2개 검토 필요" (여러 개) — 몇 건인지 바로 보이게
function formatMessage(n: DemoNotification): string {
  const verb = n.verdict === "BLOCK" ? "조치 필요" : "검토 필요";
  const [first] = n.licenses;
  return n.licenses.length > 1 ? `${first} 등 ${n.licenses.length}개 ${verb}` : `${first} ${verb}`;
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

const Dot = styled.span<{ $verdict: "REVIEW" | "BLOCK" }>`
  flex-shrink: 0;
  margin-top: 0.3rem;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: ${({ $verdict, theme }) => ($verdict === "REVIEW" ? theme.colors.medium : theme.colors.error)};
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

  const goToDetail = (repo: string) => {
    // 홈 화면 검색/히스토리에서 쓰는 것과 같은 이동 방식 (HomePage.tsx 참고)
    navigate(`/analysis?url=${encodeURIComponent(`https://github.com/${repo}`)}&tab=vulnerability`);
    setOpen(false);
  };

  const goToInProgress = () => {
    navigate(`/analysis?url=${encodeURIComponent(analysisState.targetUrl)}&tab=overview`);
    setOpen(false);
  };

  const totalCount = DEMO_NOTIFICATIONS.length + (inProgress ? 1 : 0);
  const blockItems = DEMO_NOTIFICATIONS.filter((n) => n.verdict === "BLOCK");
  const reviewItems = DEMO_NOTIFICATIONS.filter((n) => n.verdict === "REVIEW");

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
          {blockItems.length > 0 && (
            <>
              <SectionLabel $critical>조치 필요</SectionLabel>
              {blockItems.map((n) => (
                <Item key={n.id} onClick={() => goToDetail(n.repo)}>
                  <Dot $verdict={n.verdict} />
                  <ItemText>
                    <ItemRepo>{n.repo}</ItemRepo>
                    {formatMessage(n)}
                    <ItemTime>{n.time}</ItemTime>
                  </ItemText>
                </Item>
              ))}
            </>
          )}
          {reviewItems.length > 0 && (
            <>
              <SectionLabel>검토 필요</SectionLabel>
              {reviewItems.map((n) => (
                <Item key={n.id} onClick={() => goToDetail(n.repo)}>
                  <Dot $verdict={n.verdict} />
                  <ItemText>
                    <ItemRepo>{n.repo}</ItemRepo>
                    {formatMessage(n)}
                    <ItemTime>{n.time}</ItemTime>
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
