import { useEffect, useState } from "react";
import styled from "styled-components";
import toast from "react-hot-toast";
import { connectRepo, disconnectRepo, listRepos, purgeRepo, rotateToken } from "../../services/repos";
import { ConnectedRepoDto, Verdict } from "../../types/mypage";
import { LoadingSkeleton } from "../../components/common/LoadingSkeleton";
import GithubLinkSection from "../../components/mypage/GithubLinkSection";
import RepoPicker from "../../components/mypage/RepoPicker";
import CiSetupGuide from "../../components/mypage/CiSetupGuide";
import TotpSection from "../../components/mypage/TotpSection";
import { GithubLinkDto } from "../../types/auth";
import { formatKst } from "../../utils/kst";
import { API_BASE_URL } from "../../config/env";

// 설정 페이지 느낌으로 — 레포마다 카드를 따로 두지 않고 하나의 리스트 박스 안에 구분선으로 나눈다
const List = styled.div`
  background: ${({ theme }) => theme.colors.surface};
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 8px;
  overflow: hidden;
`;

const RowItem = styled.div`
  padding: 0.9rem 1.25rem;
  border-bottom: 1px solid ${({ theme }) => theme.colors.border};
  &:last-child { border-bottom: none; }
`;

const Form = styled.form`
  display: flex;
  gap: 0.5rem;
  margin-bottom: 1.5rem;
`;

const Input = styled.input`
  flex: 1;
  padding: 0.6rem 0.8rem;
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 6px;
  background: ${({ theme }) => theme.colors.surface};
  color: ${({ theme }) => theme.colors.text};
`;

const Button = styled.button`
  padding: 0.6rem 1.25rem;
  background: ${({ theme }) => theme.colors.primary};
  color: white;
  border: none;
  border-radius: 6px;
  font-weight: 600;
  cursor: pointer;
  &:hover { opacity: 0.9; }
  &:disabled { opacity: 0.5; cursor: not-allowed; }
`;

const SmallButton = styled(Button)`
  padding: 0.4rem 0.8rem;
  font-size: 0.8rem;
`;

const DangerButton = styled(SmallButton)`
  background: ${({ theme }) => theme.colors.error};
`;

const RepoRow = styled.div`
  display: flex;
  justify-content: space-between;
  align-items: center;
`;

const RepoName = styled.div`
  font-weight: 600;
`;

const Meta = styled.div`
  font-size: 0.8rem;
  color: ${({ theme }) => theme.colors.textSecondary};
  margin-top: 0.25rem;
`;

const Actions = styled.div`
  display: flex;
  gap: 0.5rem;
`;

const VERDICT_LABEL: Record<Verdict, string> = { PASS: "PASS", REVIEW: "REVIEW", BLOCK: "BLOCK" };

const WarnText = styled.span`
  color: ${({ theme }) => theme.colors.error};
  font-weight: 600;
`;

// 만료 7일 전부터 눈에 띄게 — 그 전엔 그냥 날짜만 보여준다
const EXPIRY_WARNING_DAYS = 7;

function expiryNode(expiresAt: string | null) {
  if (!expiresAt) return null;
  const date = new Date(expiresAt);
  const daysLeft = Math.ceil((date.getTime() - Date.now()) / (1000 * 60 * 60 * 24));
  const formatted = date.toLocaleDateString("ko-KR");

  if (daysLeft < 0) return <WarnText> · 토큰 만료됨 ({formatted}) — 재발급하세요</WarnText>;
  if (daysLeft <= EXPIRY_WARNING_DAYS) return <WarnText> · {daysLeft}일 후 토큰 만료 ({formatted})</WarnText>;
  return <> · 토큰 만료: {formatted}</>;
}

export default function ConnectedRepos() {
  const [repos, setRepos] = useState<ConnectedRepoDto[] | null>(null);
  const [fullName, setFullName] = useState("");
  const [submitting, setSubmitting] = useState(false);
  // 토큰만 덜렁 보여주면 "이걸로 뭘 하라는 건지 모르겠다"는 혼란이 생긴다 — 항상
  // CiSetupGuide(시크릿 등록 + 워크플로 YAML 2단계)와 같이 보여준다.
  const [newTokenFor, setNewTokenFor] = useState<{ fullName: string; ciToken: string } | null>(null);
  const [githubLink, setGithubLink] = useState<GithubLinkDto | null | undefined>(undefined);

  const fetchRepos = async () => {
    try {
      const data = await listRepos();
      setRepos(data);
    } catch {
      setRepos([]);
    }
  };

  useEffect(() => {
    fetchRepos();
  }, []);

  const handleConnect = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!fullName.trim()) return;
    setSubmitting(true);
    try {
      const result = await connectRepo(fullName.trim());
      setNewTokenFor({ fullName: result.full_name, ciToken: result.ci_token });
      setFullName("");
      toast.success(`${result.full_name} 연결됨`);
      await fetchRepos();
    } finally {
      setSubmitting(false);
    }
  };

  const handleRotate = async (repo: ConnectedRepoDto) => {
    const result = await rotateToken(repo.id);
    setNewTokenFor({ fullName: repo.full_name, ciToken: result.ci_token });
    toast.success("토큰이 재발급되었습니다");
    await fetchRepos();
  };

  const handleDisconnect = async (repoId: number) => {
    await disconnectRepo(repoId);
    toast.success("연결이 해제되었습니다");
    await fetchRepos();
  };

  // (user_id, full_name) DB 유니크 제약 때문에, 해제된 레코드는 새로 만드는 게 아니라
  // 같은 이름으로 다시 connectRepo를 불러 재활성화한다 — repos.py의 create_connected_repo
  // 참고. "연결 해제됨" 상태에서 벗어날 방법이 없던 버그(2026-11-29)를 고친 것.
  const handleReconnect = async (repo: ConnectedRepoDto) => {
    const result = await connectRepo(repo.full_name);
    setNewTokenFor({ fullName: result.full_name, ciToken: result.ci_token });
    toast.success(`${result.full_name} 재연결됨`);
    await fetchRepos();
  };

  const handlePurge = async (repoId: number) => {
    await purgeRepo(repoId);
    toast.success("목록에서 삭제되었습니다");
    await fetchRepos();
  };

  if (repos === null) return <LoadingSkeleton lines={4} />;

  return (
    <div>
      <TotpSection />
      <GithubLinkSection onChange={setGithubLink} />

      {githubLink && (
        <>
          {newTokenFor && (
            <CiSetupGuide
              fullName={newTokenFor.fullName}
              ciToken={newTokenFor.ciToken}
              reportUrl={`${API_BASE_URL}/ingest/snapshot`}
            />
          )}

          <RepoPicker />

          <Meta style={{ marginBottom: "0.5rem" }}>또는 직접 owner/repo 입력:</Meta>
          <Form onSubmit={handleConnect}>
            <Input
              placeholder="owner/repo"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
            />
            <Button type="submit" disabled={submitting}>
              {submitting ? "연결 중..." : "레포 연결"}
            </Button>
          </Form>

          {repos.length === 0 && <p>아직 연결된 레포가 없습니다.</p>}

          {repos.length > 0 && (
            <List>
              {repos.map((repo) => (
                <RowItem key={repo.id}>
                  <RepoRow>
                    <div>
                      <RepoName>{repo.full_name}</RepoName>
                      <Meta>
                        토큰 {repo.token_prefix}...
                        {repo.revoked_at && " · 연결 해제됨"}
                        {!repo.revoked_at && expiryNode(repo.expires_at)}
                        {repo.last_scan_at && !repo.revoked_at && (
                          <> · 마지막 스캔: {formatKst(repo.last_scan_at)} ({VERDICT_LABEL[repo.last_verdict!]})</>
                        )}
                      </Meta>
                    </div>
                    {!repo.revoked_at ? (
                      <Actions>
                        <SmallButton onClick={() => handleRotate(repo)}>토큰 재발급</SmallButton>
                        <DangerButton onClick={() => handleDisconnect(repo.id)}>연결 해제</DangerButton>
                      </Actions>
                    ) : (
                      <Actions>
                        <SmallButton onClick={() => handleReconnect(repo)}>재연결</SmallButton>
                        <DangerButton onClick={() => handlePurge(repo.id)}>완전히 삭제</DangerButton>
                      </Actions>
                    )}
                  </RepoRow>
                </RowItem>
              ))}
            </List>
          )}
        </>
      )}
    </div>
  );
}
