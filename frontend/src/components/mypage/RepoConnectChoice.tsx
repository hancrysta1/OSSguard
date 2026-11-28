import styled from "styled-components";
import toast from "react-hot-toast";
import { connectRepo } from "../../services/repos";
import { getAutoConnectLoginUrl } from "../../services/githubRepos";

const Row = styled.div`
  display: flex;
  align-items: center;
  gap: 0.5rem;
  flex-wrap: wrap;
  margin-top: 0.4rem;
`;

const Label = styled.span`
  font-size: 0.8rem;
  color: ${({ theme }) => theme.colors.textSecondary};
`;

const Or = styled.span`
  font-size: 0.78rem;
  color: ${({ theme }) => theme.colors.textSecondary};
`;

const Button = styled.button`
  padding: 0.35rem 0.8rem;
  font-size: 0.8rem;
  font-weight: 600;
  border-radius: 6px;
  cursor: pointer;
  border: 1px solid ${({ theme }) => theme.colors.border};
  background: ${({ theme }) => theme.colors.surface};
  &:hover { border-color: ${({ theme }) => theme.colors.primary}; }
  &:disabled { opacity: 0.5; cursor: not-allowed; }
`;

interface Props {
  fullName: string;
  // 공개/비공개 둘 다 자동 연동을 지원한다(repo 스코프, 2026-11-29) — 지금은 항상
  // true로 쓰지만, 특정 상황에서 자동 버튼을 숨길 필요가 생기면 이 prop으로 끈다.
  allowAuto: boolean;
  onManualReady: (ciToken: string) => void;
}

// 자동 연동(버튼 한 번으로 CI 설정까지 커밋, 공개/비공개 모두)과 수동 설정(토큰+YAML
// 안내문)을 나란히 보여주는 선택 UI — 레포 피커와 "직접 입력" 양쪽에서 재사용한다.
export default function RepoConnectChoice({ fullName, allowAuto, onManualReady }: Props) {
  const handleAuto = async () => {
    try {
      const url = await getAutoConnectLoginUrl(fullName);
      window.location.href = url;
    } catch {
      // 실패하면 api.ts 인터셉터가 이미 에러 토스트를 띄워준다 — 여기서 또 안 띄움.
    }
  };

  const handleManual = async () => {
    try {
      const result = await connectRepo(fullName);
      onManualReady(result.ci_token);
    } catch {
      // connectRepo도 api.ts 인터셉터가 에러 토스트를 띄워준다(예: 이미 연결됨).
    }
  };

  return (
    <Row>
      <Label>연동 방식:</Label>
      {allowAuto && <Button onClick={handleAuto}>자동으로 CI에 추가</Button>}
      {allowAuto && <Or>또는</Or>}
      <Button onClick={handleManual}>수동 설정 보기</Button>
    </Row>
  );
}
