import { useEffect, useMemo, useState } from "react";
import styled from "styled-components";
import toast from "react-hot-toast";
import { CalendarMonthDto, ConnectedRepoDto, ScanSnapshotDetailDto, ScanSnapshotDto, Verdict } from "../../types/mypage";
import MonthCalendar from "../../components/mypage/MonthCalendar";
import { githubAvatarUrl } from "../../utils/github";
import { formatKst, paddedUtcDateRangeForKstMonth, parseAsUtc, toKstDateKey, todayKstDateKey } from "../../utils/kst";
import GithubLinkSection from "../../components/mypage/GithubLinkSection";
import RemediationPanel from "../../components/mypage/RemediationPanel";
import { GithubLinkDto } from "../../types/auth";
import { getSnapshotDetail, getSnapshots } from "../../services/mypage";
import { listRepos } from "../../services/repos";
import { getRerunLoginUrl } from "../../services/githubRepos";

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

const SelectedRepoBar = styled.div`
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 1rem;
`;

const RerunButton = styled.button`
  padding: 0.4rem 0.9rem;
  font-size: 0.8rem;
  font-weight: 600;
  border-radius: 6px;
  border: 1px solid ${({ theme }) => theme.colors.border};
  background: ${({ theme }) => theme.colors.surface};
  cursor: pointer;
  &:hover { border-color: ${({ theme }) => theme.colors.primary}; color: ${({ theme }) => theme.colors.primary}; }
  &:disabled { opacity: 0.5; cursor: not-allowed; }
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

const CheckRow = styled.div`
  padding-top: 0.6rem;
  margin-top: 0.6rem;
  border-top: 1px solid ${({ theme }) => theme.colors.border};
  cursor: pointer;
  &:first-child { padding-top: 0; margin-top: 0; border-top: none; }
`;

const CheckName = styled.span`
  font-weight: 600;
  font-size: 0.85rem;
`;

const CardHeader = styled.div`
  display: flex;
  justify-content: space-between;
  align-items: center;
  cursor: pointer;
`;

const HeaderRight = styled.div`
  display: flex;
  align-items: center;
  gap: 0.5rem;
`;

const MoreButton = styled.a`
  padding: 0.25rem 0.6rem;
  font-size: 0.75rem;
  font-weight: 600;
  border-radius: 6px;
  border: 1px solid ${({ theme }) => theme.colors.border};
  background: ${({ theme }) => theme.colors.surfaceHover};
  color: ${({ theme }) => theme.colors.textSecondary};
  text-decoration: none;
  &:hover { color: ${({ theme }) => theme.colors.text}; }
`;

const Chevron = styled.span<{ $collapsed: boolean }>`
  display: inline-block;
  font-size: 0.7rem;
  color: ${({ theme }) => theme.colors.textSecondary};
  transform: rotate(${({ $collapsed }) => ($collapsed ? "-90deg" : "0deg")});
  transition: transform 0.15s;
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

interface SnapshotGroup {
  key: string;
  repo_full_name: string;
  ran_at: string;
  branch: string | null;
  commit_sha: string | null;
  ci_run_url: string | null;
  worst_verdict: Verdict;
  checks: ScanSnapshotDto[];
}

// license_policy/typosquatting은 같은 워크플로의 서로 다른 스텝이 각자 따로
// 보고하는 거라 항상 두 건으로 나뉜다 — 한 실행 단위로 묶어서 카드 하나로
// 보여준다. commit_sha가 있으면 그걸로 묶고(가장 정확), 없으면(과거 기록 등)
// 같은 레포에서 2분 이내로 돈 스캔을 같은 실행으로 간주한다.
const RUN_GROUPING_WINDOW_MS = 2 * 60 * 1000;

function groupSnapshotsByRun(snaps: ScanSnapshotDto[]): SnapshotGroup[] {
  const sorted = [...snaps].sort((a, b) => parseAsUtc(a.ran_at).getTime() - parseAsUtc(b.ran_at).getTime());
  const groups: SnapshotGroup[] = [];

  for (const snap of sorted) {
    const existing = groups.find((g) => {
      if (g.repo_full_name !== snap.repo_full_name) return false;
      if (snap.commit_sha && g.commit_sha) return snap.commit_sha === g.commit_sha;
      if (snap.commit_sha || g.commit_sha) return false;
      return Math.abs(parseAsUtc(snap.ran_at).getTime() - parseAsUtc(g.ran_at).getTime()) <= RUN_GROUPING_WINDOW_MS;
    });

    if (existing) {
      existing.checks.push(snap);
      if (VERDICT_RANK[snap.verdict] > VERDICT_RANK[existing.worst_verdict]) existing.worst_verdict = snap.verdict;
      existing.ci_run_url = existing.ci_run_url ?? snap.ci_run_url;
    } else {
      groups.push({
        key: `${snap.repo_full_name}:${snap.commit_sha ?? snap.id}`,
        repo_full_name: snap.repo_full_name,
        ran_at: snap.ran_at,
        branch: snap.branch,
        commit_sha: snap.commit_sha,
        ci_run_url: snap.ci_run_url,
        worst_verdict: snap.verdict,
        checks: [snap],
      });
    }
  }

  return groups.sort((a, b) => parseAsUtc(b.ran_at).getTime() - parseAsUtc(a.ran_at).getTime());
}

export default function ScanHistory() {
  const [subTab, setSubTab] = useState<SubTab>("explore");
  // "Repo 연결(CI/CD)" 탭은 레포를 직접 고르기 전까진 어떤 레포의 달력인지가 없으니
  // null로 시작 — 고르기 전에 1번 레포 달력이 먼저 보이면 "선택했다"는 느낌이 안 산다.
  const [selectedRepoId, setSelectedRepoId] = useState<number | null>(null);
  const [{ year, month }, setYearMonth] = useState(today());
  // 캘린더가 뜨면 처음부터 오늘 날짜가 선택돼 있게 — 매번 클릭 안 해도 바로 오늘
  // 스캔 기록이 보인다(월 이동은 예외 — 다른 달로 넘어가면 "오늘"이 그 달에 없다).
  const [selectedDate, setSelectedDate] = useState<string | null>(todayKstDateKey());
  const [openSnapshotId, setOpenSnapshotId] = useState<number | null>(null);
  const [openSnapshotDetail, setOpenSnapshotDetail] = useState<ScanSnapshotDetailDto | null>(null);
  const [collapsedRuns, setCollapsedRuns] = useState<Set<string>>(new Set());
  // null = 아직 조회 중. CI/CD 연동(레포 연결)은 GitHub 계정이 연결되어 있어야 들어갈 수 있다.
  const [githubLink, setGithubLink] = useState<GithubLinkDto | null | undefined>(undefined);
  const [repos, setRepos] = useState<ConnectedRepoDto[]>([]);
  const [snapshots, setSnapshots] = useState<ScanSnapshotDto[]>([]);
  const [loadingSnapshots, setLoadingSnapshots] = useState(false);
  const [rerunning, setRerunning] = useState(false);

  const showCalendar = subTab === "explore" || (!!githubLink && selectedRepoId !== null);

  useEffect(() => {
    // GitHub 동의 화면을 거쳐 재실행을 끝내고 돌아오면 쿼리에 결과가 붙어 있다
    // (handle_rerun_callback, github_repos.py) — 설정 탭이 아니라 여기(캘린더가
    // 있는 메인 마이페이지)로 돌려보낸다.
    const params = new URLSearchParams(window.location.search);
    const rerun = params.get("rerun");
    const repoParam = params.get("repo");
    if (rerun === "success") {
      toast.success(`${repoParam} 워크플로 재실행 요청됨 — GitHub Actions에서 진행 상황을 확인하세요`);
    } else if (rerun === "failed") {
      toast.error(`${repoParam} 재실행 실패 — 공개 레포인지, 실행 기록이 있는지 확인하세요`);
    }
    if (rerun) {
      window.history.replaceState({}, "", window.location.pathname);
    }
  }, []);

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
  const dayRuns = useMemo(() => (daySnapshots ? groupSnapshotsByRun(daySnapshots) : null), [daySnapshots]);

  const switchSubTab = (t: SubTab) => {
    setSubTab(t);
    setSelectedDate(todayKstDateKey());
    setSelectedRepoId(null);
  };

  const selectRepo = (repoId: number) => {
    setSelectedRepoId(repoId);
    setSelectedDate(todayKstDateKey());
  };

  const handleRerun = async (fullName: string) => {
    setRerunning(true);
    try {
      const url = await getRerunLoginUrl(fullName);
      window.location.href = url;
    } catch {
      // 실패 토스트는 axios 인터셉터가 백엔드의 실제 detail(예: "공개 레포에서만
      // 지원합니다")로 이미 띄운다 — 여기서 또 띄우면 중복이라 생략.
      setRerunning(false);
    }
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

  const toggleRunCollapse = (key: string) => {
    setCollapsedRuns((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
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
          {selectedRepoId !== null && (
            <>
              <SelectedRepoBar>
                <PickerLabel style={{ marginBottom: 0 }}>
                  {repos.find((r) => r.id === selectedRepoId)?.full_name}
                </PickerLabel>
                <RerunButton
                  disabled={rerunning}
                  onClick={() => {
                    const repo = repos.find((r) => r.id === selectedRepoId);
                    if (repo) handleRerun(repo.full_name);
                  }}
                >
                  {rerunning ? "요청 중..." : "워크플로 재실행"}
                </RerunButton>
              </SelectedRepoBar>
              <RemediationPanel repoId={selectedRepoId} />
            </>
          )}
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
          {!loadingSnapshots && selectedDate && dayRuns?.length === 0 && <p>{selectedDate}에는 기록이 없습니다.</p>}
          {dayRuns?.map((run) => {
            const collapsed = collapsedRuns.has(run.key);
            const analysisUrl = `/analysis?url=${encodeURIComponent(`https://github.com/${run.repo_full_name}`)}&tab=overview`;
            return (
              <SnapshotCard key={run.key}>
                <CardHeader onClick={() => toggleRunCollapse(run.key)}>
                  <div style={{ display: "flex", alignItems: "center", gap: "0.4rem" }}>
                    <Chevron $collapsed={collapsed}>▾</Chevron>
                    <strong>{run.repo_full_name}</strong>
                  </div>
                  <HeaderRight>
                    <VerdictBadge $verdict={run.worst_verdict}>{run.worst_verdict}</VerdictBadge>
                    <MoreButton href={analysisUrl} onClick={(e) => e.stopPropagation()}>
                      더보기 →
                    </MoreButton>
                  </HeaderRight>
                </CardHeader>
                <Meta>
                  {formatKst(run.ran_at)}
                  {run.branch && ` · ${run.branch}`}
                  {run.commit_sha && ` · ${run.commit_sha.slice(0, 7)}`}
                </Meta>
                {run.ci_run_url && (
                  <Meta>
                    <a href={run.ci_run_url} target="_blank" rel="noreferrer">
                      CI 실행 보기 →
                    </a>
                  </Meta>
                )}
                {!collapsed &&
                  run.checks.map((snap) =>
                    snap.check_name === "ai_analysis" ? (
                      <CheckRow key={snap.id}>
                        <CheckName>AI 전체 분석 (SBOM·악성코드·취약점·AI 요약)</CheckName>
                        <Meta>
                          "직접 검색"과 같은 파이프라인으로 돌아가요 — 위 "더보기"에서 전체 결과를 볼 수 있어요.
                        </Meta>
                      </CheckRow>
                    ) : (
                      <CheckRow key={snap.id} onClick={() => toggleSnapshot(snap)}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                          <CheckName>{snap.check_name}</CheckName>
                          <VerdictBadge $verdict={snap.verdict}>{snap.verdict}</VerdictBadge>
                        </div>
                        <Meta>금지 {snap.banned_count}건, 검토 {snap.review_count}건</Meta>
                        {openSnapshotId === snap.id && (
                          <DetailBox>
                            {openSnapshotDetail ? JSON.stringify(openSnapshotDetail.raw_result, null, 2) : "불러오는 중..."}
                          </DetailBox>
                        )}
                      </CheckRow>
                    )
                  )}
              </SnapshotCard>
            );
          })}
        </div>
      </Layout>
      )}
    </div>
  );
}
