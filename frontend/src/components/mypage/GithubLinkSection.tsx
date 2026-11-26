import { useEffect, useState } from "react";
import styled from "styled-components";
import toast from "react-hot-toast";
import { getCurrentUser } from "../../services/auth";
import { disconnectGithub, getGithubLoginUrl } from "../../services/githubAccount";
import { GithubLinkDto } from "../../types/auth";

const Box = styled.div`
  display: flex;
  align-items: center;
  gap: 0.9rem;
  padding: 1rem 1.25rem;
  background: ${({ theme }) => theme.colors.surface};
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 8px;
  margin-bottom: 1.5rem;
`;

const Avatar = styled.img`
  width: 40px;
  height: 40px;
  border-radius: 50%;
  flex-shrink: 0;
`;

const Placeholder = styled.div`
  width: 40px;
  height: 40px;
  border-radius: 50%;
  background: ${({ theme }) => theme.colors.surfaceHover};
  flex-shrink: 0;
`;

const Info = styled.div`
  flex: 1;
`;

const Login = styled.div`
  font-weight: 600;
`;

const Meta = styled.div`
  font-size: 0.8rem;
  color: ${({ theme }) => theme.colors.textSecondary};
`;

const Button = styled.button`
  padding: 0.5rem 1rem;
  border-radius: 6px;
  font-weight: 600;
  cursor: pointer;
  border: none;
  &:disabled { opacity: 0.5; cursor: not-allowed; }
`;

const ConnectButton = styled(Button)`
  background: #24292f;
  color: white;
  &:hover { opacity: 0.9; }
`;

const DisconnectButton = styled(Button)`
  background: transparent;
  border: 1px solid ${({ theme }) => theme.colors.border};
  color: ${({ theme }) => theme.colors.error};
`;

interface Props {
  // 연결/해제로 상태가 바뀔 때마다 호출 — 부모가 그 아래 UI(레포 목록 등)를 가늠할 수 있게
  onChange?: (link: GithubLinkDto | null) => void;
}

export default function GithubLinkSection({ onChange }: Props) {
  // undefined = 아직 조회 중 (깜빡임 방지로 이 상태에선 아무것도 안 그린다)
  const [link, setLink] = useState<GithubLinkDto | null | undefined>(undefined);
  const [busy, setBusy] = useState(false);

  const refresh = async () => {
    try {
      const user = await getCurrentUser();
      setLink(user.github_link);
      onChange?.(user.github_link);
    } catch {
      setLink(null);
      onChange?.(null);
    }
  };

  useEffect(() => {
    refresh();
    // GitHub 콜백이 끝나면 /mypage?...&github=linked로 풀 리다이렉트되어 이 컴포넌트가
    // 새로 마운트되므로, 마운트 시 한 번 조회하는 것만으로 항상 최신 상태를 보여준다.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleConnect = async () => {
    setBusy(true);
    try {
      const url = await getGithubLoginUrl();
      window.location.href = url;
    } catch {
      toast.error("GitHub 연결을 시작하지 못했습니다");
      setBusy(false);
    }
  };

  const handleDisconnect = async () => {
    setBusy(true);
    try {
      await disconnectGithub();
      toast.success("GitHub 연결이 해제되었습니다");
      await refresh();
    } finally {
      setBusy(false);
    }
  };

  if (link === undefined) return null;

  if (!link) {
    return (
      <Box>
        <Placeholder />
        <Info>
          <Login>GitHub 계정이 연결되어 있지 않습니다</Login>
          <Meta>CI/CD 연동을 쓰려면 먼저 GitHub 계정을 연결하세요.</Meta>
        </Info>
        <ConnectButton onClick={handleConnect} disabled={busy}>
          GitHub 계정 연결하기
        </ConnectButton>
      </Box>
    );
  }

  return (
    <Box>
      {link.avatar_url ? <Avatar src={link.avatar_url} alt="" /> : <Placeholder />}
      <Info>
        <Login>{link.github_login}</Login>
        <Meta>연결됨: {new Date(link.connected_at).toLocaleString("ko-KR")}</Meta>
      </Info>
      <DisconnectButton onClick={handleDisconnect} disabled={busy}>
        연결 해제
      </DisconnectButton>
    </Box>
  );
}
