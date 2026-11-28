import { useEffect, useMemo, useState } from "react";
import styled from "styled-components";
import { CalendarMonthDto, ConnectedRepoDto, ScanSnapshotDetailDto, ScanSnapshotDto, Verdict } from "../../types/mypage";
import MonthCalendar from "../../components/mypage/MonthCalendar";
import { githubAvatarUrl } from "../../utils/github";
import { formatKst, paddedUtcDateRangeForKstMonth, toKstDateKey } from "../../utils/kst";
import GithubLinkSection from "../../components/mypage/GithubLinkSection";
import RemediationPanel from "../../components/mypage/RemediationPanel";
import { GithubLinkDto } from "../../types/auth";
import { getSnapshotDetail, getSnapshots } from "../../services/mypage";
import { listRepos } from "../../services/repos";

const SubTabBar = styled.div`
  display: flex;
  gap: 0.4rem;
  margin-bottom: 1.25rem;
`;

const SubTabBtn = styled.button<{ $active: boolean }>`
  padding: 0.45rem 0.9rem;
  border-radius: 9999px;
  border: 1px solid ${({ $active, theme }) => ($active ? theme.colors.primary : theme.colors.border)};
  background: ${({ $active, theme }) => ($active ? theme.colors.primaryLight : "transparent")};
  color: ${({ $active, theme }) => ($active ? theme.colors.primary : theme.colors.textSecondary)};
  font-size: 0.85rem;
  font-weight: 600;
  cursor: pointer;
`;

const PickerSection = styled.div`
  margin-bottom: 1.5rem;
`;

const PickerLabel = styled.div`
  font-size: 0.85rem;
  color: ${({ theme }) => theme.colors.textSecondary};
  margin-bottom: 0.5rem;
`;

// 카드 3개 높이 정도에서 스크롤 시작 — 레포가 늘어나도 레이아웃이 안 무너지게
const RepoList = styled.div`
  display: flex;
  flex-direction: column;
  gap: 0.6rem;
  max-height: 260px;
  overflow-y: auto;
  padding-right: 0.25rem;
`;

const RepoCard = styled.button<{ $active: boolean }>`
  display: flex;
  align-items: center;
  gap: 0.75rem;
  padding: 0.75rem 1rem;
  border-radius: 14px;
  border: 2px solid ${({ $active, theme }) => ($active ? theme.colors.primary : theme.colors.border)};
  background: ${({ $active, theme }) => ($active ? theme.colors.primaryLight : theme.colors.surface)};
  cursor: pointer;
  text-align: left;
  transition: transform 0.1s, border-color 0.15s;
  &:hover { transform: translateY(-1px); border-color: ${({ theme }) => theme.colors.primary}; }
`;

const RepoIcon = styled.img`
  width: 28px;
  height: 28px;
  border-radius: 50%;
  flex-shrink: 0;
`;

const RepoName = styled.span`
  flex: 1;
  font-weight: 600;
  font-size: 0.92rem;
`;

const VerdictDot = styled.span<{ $verdict: Verdict | null }>`
  width: 10px;
  height: 10px;
  border-radius: 50%;
  background: ${({ $verdict, theme }) =>
    $verdict === "PASS" ? theme.colors.success : $verdict === "REVIEW" ? theme.colors.medium : $verdict === "BLOCK" ? theme.colors.error : theme.colors.border};
`;

const Layout = styled.div`
  display: grid;
  grid-template-columns: 340px 1fr;
  gap: 1.5rem;

  @media (max-width: 768px) {
    grid-template-columns: 1fr;
  }
`;

const CalendarCard = styled.div`
  padding: 1rem;
  background: ${({ theme }) => theme.colors.surface};
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 8px;
`;

const MonthNav = styled.div`
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 0.75rem;
  font-weight: 600;
`;

const NavBtn = styled.button`
  background: none;
  border: none;
  cursor: pointer;
  font-size: 1rem;
  color: ${({ theme }) => theme.colors.text};
`;

const SnapshotCard = styled.div`
  padding: 1rem;
  background: ${({ theme }) => theme.colors.surface};
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 8px;
  margin-bottom: 0.75rem;
  cursor: pointer;
`;

const VerdictBadge = styled.span<{ $verdict: Verdict }>`
  display: inline-block;
  padding: 0.2rem 0.7rem;
  border-radius: 9999px;
  font-size: 0.8rem;
  font-weight: 700;
  color: white;
  background: ${({ $verdict, theme }) =>
    $verdict === "PASS" ? theme.colors.success : $verdict === "REVIEW" ? theme.colors.medium : theme.colors.error};
`;

const Meta = styled.div`
  font-size: 0.8rem;
  color: ${({ theme }) => theme.colors.textSecondary};
  margin-top: 0.4rem;
`;

const DetailBox = styled.pre`
  margin-top: 0.75rem;
  padding: 0.75rem;
  background: ${({ theme }) => theme.colors.surfaceHover};
  border-radius: 6px;
  font-size: 0.8rem;
  overflow-x: auto;
  white-space: pre-wrap;
`;

const SUB_TABS = [
  { key: "explore", label: "바로 직접 탐색" },
  { key: "connected", label: "Repo 연결(CI/CD)" },
] as const;

type SubTab = (typeof SUB_TABS)[number]["key"];

function today() {
  const d = new Date();
  return { year: d.getFullYear(), month: d.getMonth() + 1 };
}

const VERDICT_RANK: Record<Verdict, number> = { PASS: 0, REVIEW: 1, BLOCK: 2 };

// 서버는 ran_at을 UTC로 저장한다 — 날짜별로 묶는 기준(KST)은 여기서만 적용한다
// (utils/kst.ts). 패딩된 범위로 받아온 스냅샷 중 "진짜 이 KST 달"에 속하는 것만 추린다.
function buildKstCalendar(snapshots: ScanSnapshotDto[], year: number, month: number): CalendarMonthDto {
  const prefix = `${year}-${String(month).padStart(2, "0")}`;
  const result: CalendarMonthDto = {};
  for (const snap of snapshots) {
    const key = toKstDateKey(snap.ran_at);
    if (!key.startsWith(prefix)) continue;
    const prev = result[key];
    result[key] = prev
      ? {
          count: prev.count + 1,
          worst_verdict: VERDICT_RANK[snap.verdict] > VERDICT_RANK[prev.worst_verdict] ? snap.verdict : prev.worst_verdict,
        }
      : { count: 1, worst_verdict: snap.verdict };
  }
  return result;
}

export default function ScanHistory() {
  const [subTab, setSubTab] = useState<SubTab>("explore");
  // "Repo 연결(CI/CD)" 탭은 레포를 직접 고르기 전까진 어떤 레포의 달력인지가 없으니
  // null로 시작 — 고르기 전에 1번 레포 달력이 먼저 보이면 "선택했다"는 느낌이 안 산다.
  const [selectedRepoId, setSelectedRepoId] = useState<number | null>(null);
  const [{ year, month }, setYearMonth] = useState(today());
  const [selectedDate, setSelectedDate] = useState<string | null>(null);
  const [openSnapshotId, setOpenSnapshotId] = useState<number | null>(null);
  const [openSnapshotDetail, setOpenSnapshotDetail] = useState<ScanSnapshotDetailDto | null>(null);
  // null = 아직 조회 중. CI/CD 연동(레포 연결)은 GitHub 계정이 연결되어 있어야 들어갈 수 있다.
  const [githubLink, setGithubLink] = useState<GithubLinkDto | null | undefined>(undefined);
  const [repos, setRepos] = useState<ConnectedRepoDto[]>([]);
  const [snapshots, setSnapshots] = useState<ScanSnapshotDto[]>([]);
  const [loadingSnapshots, setLoadingSnapshots] = useState(false);

  const showCalendar = subTab === "explore" || (!!githubLink && selectedRepoId !== null);

  useEffect(() => {
    if (subTab !== "connected" || !githubLink) return;
    listRepos()
      .then(setRepos)
      .catch(() => setRepos([]));
  }, [subTab, githubLink]);

  useEffect(() => {
    if (!showCalendar) {
      setSnapshots([]);
      return;
    }
    const { start, end } = paddedUtcDateRangeForKstMonth(year, month);
    const repoId = subTab === "connected" ? selectedRepoId ?? undefined : undefined;
    setLoadingSnapshots(true);
    getSnapshots({ start, end, repoId })
      .then(setSnapshots)
      .catch(() => setSnapshots([]))
      .finally(() => setLoadingSnapshots(false));
  }, [showCalendar, year, month, subTab, selectedRepoId]);

  const calendar = useMemo(() => buildKstCalendar(snapshots, year, month), [snapshots, year, month]);
  const daySnapshots = useMemo(
    () => (selectedDate ? snapshots.filter((s) => toKstDateKey(s.ran_at) === selectedDate) : null),
    [snapshots, selectedDate]
  );

  const switchSubTab = (t: SubTab) => {
    setSubTab(t);
    setSelectedDate(null);
    setSelectedRepoId(null);
  };

  const selectRepo = (repoId: number) => {
    setSelectedRepoId(repoId);
    setSelectedDate(null);
  };

  const changeMonth = (delta: number) => {
    const d = new Date(year, month - 1 + delta, 1);
    setYearMonth({ year: d.getFullYear(), month: d.getMonth() + 1 });
    setSelectedDate(null);
  };

  const toggleSnapshot = (snap: ScanSnapshotDto) => {
    if (openSnapshotId === snap.id) {
      setOpenSnapshotId(null);
      setOpenSnapshotDetail(null);
      return;
    }
    setOpenSnapshotId(snap.id);
    setOpenSnapshotDetail(null);
    getSnapshotDetail(snap.id)
      .then(setOpenSnapshotDetail)
      .catch(() => setOpenSnapshotDetail(null));
  };

  return (
    <div>
      <SubTabBar>
        {SUB_TABS.map((t) => (
          <SubTabBtn key={t.key} $active={subTab === t.key} onClick={() => switchSubTab(t.key)}>
            {t.label}
          </SubTabBtn>
        ))}
      </SubTabBar>

      {subTab === "connected" && (
        <>
          <GithubLinkSection onChange={setGithubLink} />
          {githubLink && (
            <PickerSection>
              <PickerLabel>연결된 레포 ({repos.length}개) — 하나를 선택하세요</PickerLabel>
              {repos.length === 0 && <p>연결된 레포가 없습니다 — 설정 탭에서 먼저 레포를 연결하세요.</p>}
              <RepoList>
                {repos.map((repo) => (
                  <RepoCard key={repo.id} $active={selectedRepoId === repo.id} onClick={() => selectRepo(repo.id)}>
                    <RepoIcon src={githubAvatarUrl(repo.full_name)} alt="" />
                    <RepoName>{repo.full_name}</RepoName>
                    <VerdictDot $verdict={repo.last_verdict} />
                  </RepoCard>
                ))}
              </RepoList>
              {selectedRepoId === null && repos.length > 0 && <p>레포를 선택하면 달력이 표시됩니다.</p>}
            </PickerSection>
          )}
          {selectedRepoId !== null && <RemediationPanel repoId={selectedRepoId} />}
        </>
      )}

      {showCalendar && (
      <Layout>
        <CalendarCard>
          <MonthNav>
            <NavBtn onClick={() => changeMonth(-1)}>{"‹"}</NavBtn>
            <span>{year}년 {month}월 (KST)</span>
            <NavBtn onClick={() => changeMonth(1)}>{"›"}</NavBtn>
          </MonthNav>
          <MonthCalendar year={year} month={month} markers={calendar} selectedDate={selectedDate} onSelectDate={setSelectedDate} />
        </CalendarCard>

        <div>
          {loadingSnapshots && <p>불러오는 중...</p>}
          {!loadingSnapshots && !selectedDate && <p>날짜를 선택하면 그날의 스캔 기록을 볼 수 있습니다.</p>}
          {!loadingSnapshots && selectedDate && daySnapshots?.length === 0 && <p>{selectedDate}에는 기록이 없습니다.</p>}
          {daySnapshots?.map((snap) => (
            <SnapshotCard key={snap.id} onClick={() => toggleSnapshot(snap)}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <strong>{snap.repo_full_name}</strong>
                <VerdictBadge $verdict={snap.verdict}>{snap.verdict}</VerdictBadge>
              </div>
              <Meta>
                {formatKst(snap.ran_at)} · {snap.check_name}
                {snap.branch && ` · ${snap.branch}`}
                {snap.commit_sha && ` · ${snap.commit_sha.slice(0, 7)}`}
                {" · "}금지 {snap.banned_count}건, 검토 {snap.review_count}건
              </Meta>
              {snap.ci_run_url && (
                <Meta>
                  <a href={snap.ci_run_url} target="_blank" rel="noreferrer" onClick={(e) => e.stopPropagation()}>
                    CI 실행 보기 →
                  </a>
                </Meta>
              )}
              {openSnapshotId === snap.id && (
                <DetailBox>
                  {openSnapshotDetail ? JSON.stringify(openSnapshotDetail.raw_result, null, 2) : "불러오는 중..."}
                </DetailBox>
              )}
            </SnapshotCard>
          ))}
        </div>
      </Layout>
      )}
    </div>
  );
}
