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
  // 공개 레포만 자동 연동이 되므로(public_repo+workflow 스코프가 비공개엔 못 씀),
  // private으로 이미 알고 있으면 자동 버튼 자체를 안 보여준다. 모르는 경우(직접
  // 타이핑)엔 true로 두고 서버가 private이면 403으로 거부 — 자동 눌렀다가 "안 된다"는
  // 걸 바로 알 수 있어 굳이 미리 막을 필요가 없다.
  allowAuto: boolean;
  onManualReady: (ciToken: string) => void;
}

// 자동 연동(공개 레포만, 버튼 한 번으로 CI 설정까지 커밋)과 수동 설정(토큰+YAML
// 안내문)을 나란히 보여주는 선택 UI — 레포 피커와 "직접 입력" 양쪽에서 재사용한다.
export default function RepoConnectChoice({ fullName, allowAuto, onManualReady }: Props) {
  const handleAuto = async () => {
    try {
      const url = await getAutoConnectLoginUrl(fullName);
      window.location.href = url;
    } catch {
      // getAutoConnectLoginUrl이 403이면 api.ts 인터셉터가 이미 "공개 레포에서만
      // 지원합니다" 토스트를 띄워준다 — 여기서 또 띄우지 않음.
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
