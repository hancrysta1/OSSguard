import { useEffect, useState } from "react";
import styled from "styled-components";
import toast from "react-hot-toast";
import { connectRepo, disconnectRepo, listRepos, rotateToken } from "../../services/repos";
import { ConnectedRepoDto, Verdict } from "../../types/mypage";
import { LoadingSkeleton } from "../../components/common/LoadingSkeleton";
import GithubLinkSection from "../../components/mypage/GithubLinkSection";
import RepoPicker from "../../components/mypage/RepoPicker";
import TotpSection from "../../components/mypage/TotpSection";
import { GithubLinkDto } from "../../types/auth";
import { formatKst } from "../../utils/kst";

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

const TokenBanner = styled.div`
  padding: 1rem;
  background: ${({ theme }) => theme.colors.primaryLight};
  border: 1px dashed ${({ theme }) => theme.colors.primary};
  border-radius: 8px;
  margin-bottom: 1.5rem;
  font-family: monospace;
  word-break: break-all;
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
  const [newToken, setNewToken] = useState<string | null>(null);
  const [newTokenExpiresAt, setNewTokenExpiresAt] = useState<string | null>(null);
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
      setNewToken(result.ci_token);
      setNewTokenExpiresAt(result.expires_at);
      setFullName("");
      toast.success(`${result.full_name} 연결됨`);
      await fetchRepos();
    } finally {
      setSubmitting(false);
    }
  };

  const handleRotate = async (repoId: number) => {
    const result = await rotateToken(repoId);
    setNewToken(result.ci_token);
    setNewTokenExpiresAt(result.expires_at);
    toast.success("토큰이 재발급되었습니다");
    await fetchRepos();
  };

  const handleDisconnect = async (repoId: number) => {
    await disconnectRepo(repoId);
    toast.success("연결이 해제되었습니다");
    await fetchRepos();
  };

  if (repos === null) return <LoadingSkeleton lines={4} />;

  return (
    <div>
      <TotpSection />
      <GithubLinkSection onChange={setGithubLink} />

      {githubLink && (
        <>
          {newToken && (
            <TokenBanner>
              <strong>CI 토큰 (지금만 보입니다, 복사해두세요):</strong>
              <div style={{ marginTop: "0.5rem" }}>{newToken}</div>
              {newTokenExpiresAt && (
                <Meta style={{ marginTop: "0.5rem" }}>
                  만료일: {new Date(newTokenExpiresAt).toLocaleDateString("ko-KR")} — 그 전에 재발급하세요
                </Meta>
              )}
            </TokenBanner>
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
                    {!repo.revoked_at && (
                      <Actions>
                        <SmallButton onClick={() => handleRotate(repo.id)}>토큰 재발급</SmallButton>
                        <DangerButton onClick={() => handleDisconnect(repo.id)}>연결 해제</DangerButton>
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
