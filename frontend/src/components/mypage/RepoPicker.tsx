import { useEffect, useState } from "react";
import styled from "styled-components";
import toast from "react-hot-toast";
import { API_BASE_URL } from "../../config/env";
import { connectRepo } from "../../services/repos";
import { getAutoConnectLoginUrl, getRepoPickerLoginUrl, getRepoPickerResult } from "../../services/githubRepos";
import { GithubRepoDto } from "../../types/mypage";
import CiSetupGuide from "./CiSetupGuide";

const Box = styled.div`
  margin-bottom: 1.5rem;
`;

const LoadButton = styled.button`
  padding: 0.6rem 1.1rem;
  border-radius: 6px;
  border: none;
  font-weight: 600;
  cursor: pointer;
  background: #24292f;
  color: white;
  &:hover { opacity: 0.9; }
  &:disabled { opacity: 0.5; cursor: not-allowed; }
`;

const List = styled.div`
  margin-top: 1rem;
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 8px;
  overflow: hidden;
`;

const Row = styled.div`
  padding: 0.85rem 1.1rem;
  border-bottom: 1px solid ${({ theme }) => theme.colors.border};
  &:last-child { border-bottom: none; }
`;

const RowHead = styled.div`
  display: flex;
  align-items: center;
  gap: 0.6rem;
`;

const Name = styled.span`
  font-weight: 600;
  flex: 1;
`;

const Badge = styled.span<{ $tone: "public" | "private" }>`
  font-size: 0.72rem;
  font-weight: 700;
  padding: 0.15rem 0.5rem;
  border-radius: 9999px;
  background: ${({ $tone, theme }) => ($tone === "public" ? theme.colors.primaryLight : theme.colors.surfaceHover)};
  color: ${({ $tone, theme }) => ($tone === "public" ? theme.colors.primary : theme.colors.textSecondary)};
`;

// 연결 O/X — 사용자가 요청한 그대로, 글자 대신 색으로도 바로 구분되게.
const ConnStatus = styled.span<{ $connected: boolean }>`
  font-weight: 700;
  color: ${({ $connected, theme }) => ($connected ? theme.colors.success : theme.colors.error)};
`;

const SmallButton = styled.button`
  padding: 0.35rem 0.8rem;
  font-size: 0.8rem;
  font-weight: 600;
  border-radius: 6px;
  cursor: pointer;
  border: 1px solid ${({ theme }) => theme.colors.border};
  background: ${({ theme }) => theme.colors.surface};
  &:disabled { opacity: 0.5; cursor: not-allowed; }
`;

export default function RepoPicker() {
  const [repos, setRepos] = useState<GithubRepoDto[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [guideFor, setGuideFor] = useState<{ fullName: string; ciToken: string } | null>(null);

  useEffect(() => {
    // GitHub 동의 화면을 거쳐 돌아오면 쿼리에 결과 id가 붙어 있다 — 바로 그 목록을 불러온다.
    const params = new URLSearchParams(window.location.search);
    const pickerResultId = params.get("repo_picker");
    const autoConnect = params.get("auto_connect");
    const repoParam = params.get("repo");

    if (autoConnect === "success") {
      toast.success(`${repoParam} 자동 연동 완료`);
    } else if (autoConnect === "failed") {
      toast.error(`${repoParam} 자동 연동 실패 — 수동 설정을 이용하세요`);
    }

    if (pickerResultId) {
      setLoading(true);
      getRepoPickerResult(pickerResultId)
        .then(setRepos)
        .catch(() => toast.error("레포 목록을 불러오지 못했습니다 — 다시 시도하세요"))
        .finally(() => setLoading(false));
    }
  }, []);

  const handleLoadRepos = async () => {
    setLoading(true);
    try {
      const url = await getRepoPickerLoginUrl();
      window.location.href = url;
    } catch {
      toast.error("GitHub 레포 목록을 불러오지 못했습니다");
      setLoading(false);
    }
  };

  const handleAutoConnect = async (fullName: string) => {
    try {
      const url = await getAutoConnectLoginUrl(fullName);
      window.location.href = url;
    } catch {
      toast.error("자동 연동을 시작하지 못했습니다");
    }
  };

  const handleManualGuide = async (fullName: string) => {
    try {
      const result = await connectRepo(fullName);
      setGuideFor({ fullName, ciToken: result.ci_token });
    } catch {
      // connectRepo가 이미 409 등 에러 토스트를 띄워준다(api.ts 인터셉터)
    }
  };

  return (
    <Box>
      <LoadButton onClick={handleLoadRepos} disabled={loading}>
        {loading ? "불러오는 중..." : "GitHub에서 내 레포 가져오기"}
      </LoadButton>

      {repos && (
        <List>
          {repos.length === 0 && <Row>GitHub 계정에 레포가 없습니다.</Row>}
          {repos.map((repo) => (
            <Row key={repo.full_name}>
              <RowHead>
                <Name>{repo.full_name}</Name>
                <Badge $tone={repo.private ? "private" : "public"}>{repo.private ? "Private" : "Public"}</Badge>
                <ConnStatus $connected={repo.ci_connected}>{repo.ci_connected ? "연결 O" : "연결 X"}</ConnStatus>
                {!repo.ci_connected && !repo.private && (
                  <SmallButton onClick={() => handleAutoConnect(repo.full_name)}>자동으로 CI에 추가</SmallButton>
                )}
                {!repo.ci_connected && (
                  <SmallButton onClick={() => handleManualGuide(repo.full_name)}>수동 설정 안내</SmallButton>
                )}
              </RowHead>
              {guideFor?.fullName === repo.full_name && (
                <CiSetupGuide
                  fullName={repo.full_name}
                  ciToken={guideFor.ciToken}
                  reportUrl={`${API_BASE_URL}/ingest/snapshot`}
                />
              )}
            </Row>
          ))}
        </List>
      )}
    </Box>
  );
}
