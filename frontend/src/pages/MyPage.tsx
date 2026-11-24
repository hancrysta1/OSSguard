import { Link, useLocation, useNavigate } from "react-router-dom";
import styled from "styled-components";
import { useAuth } from "../context/AuthContext";
import ConnectedRepos from "./mypage-tabs/ConnectedRepos";
import ScanHistory from "./mypage-tabs/ScanHistory";

const Container = styled.div`
  max-width: 1100px;
  margin: 0 auto;
  padding: 2rem;
`;

const TitleRow = styled.div`
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 1.5rem;
`;

const Title = styled.h2``;

const SettingsLink = styled.button`
  background: none;
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 6px;
  padding: 0.4rem 0.8rem;
  font-size: 0.82rem;
  color: ${({ theme }) => theme.colors.textSecondary};
  cursor: pointer;
  &:hover { border-color: ${({ theme }) => theme.colors.primary}; color: ${({ theme }) => theme.colors.primary}; }
`;

const BackLink = styled.button`
  background: none;
  border: none;
  padding: 0;
  margin-bottom: 1rem;
  font-size: 0.85rem;
  color: ${({ theme }) => theme.colors.textSecondary};
  cursor: pointer;
  &:hover { color: ${({ theme }) => theme.colors.primary}; }
`;

const LoginNotice = styled.div`
  max-width: 500px;
  margin: 4rem auto;
  padding: 2rem;
  text-align: center;
  background: ${({ theme }) => theme.colors.surface};
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 8px;
`;

const Code = styled.code`
  display: block;
  margin-top: 1rem;
  padding: 0.75rem;
  background: ${({ theme }) => theme.colors.surfaceHover};
  border-radius: 6px;
  font-size: 0.85rem;
  text-align: left;
  white-space: pre-wrap;
`;

export default function MyPage() {
  const { isAuthenticated } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const params = new URLSearchParams(location.search);
  const isSettings = params.get("view") === "settings";

  if (!isAuthenticated) {
    return (
      <Container>
        <LoginNotice>
          <p style={{ fontSize: "1.05rem", marginBottom: "0.5rem" }}>로그인이 필요합니다</p>
          <Link to="/login" style={{ display: "inline-block", marginBottom: "1rem" }}>
            GitHub로 로그인하기 →
          </Link>
          <p style={{ fontSize: "0.9rem", color: "#718096" }}>
            GitHub OAuth App이 아직 설정되지 않았다면, 데모 데이터로 화면을 확인할 수 있습니다:
          </p>
          <Code>
            {"docker compose exec backend python tools/seed_demo_data.py"}
            {"\n"}
            {"// 출력된 localStorage.setItem(...) 한 줄을 devtools 콘솔에 붙여넣고 새로고침"}
          </Code>
        </LoginNotice>
      </Container>
    );
  }

  if (isSettings) {
    return (
      <Container>
        <BackLink onClick={() => navigate("/mypage")}>{"‹"} 마이페이지로 돌아가기</BackLink>
        <TitleRow>
          <Title>레포 연결 관리</Title>
        </TitleRow>
        <ConnectedRepos />
      </Container>
    );
  }

  return (
    <Container>
      <TitleRow>
        <Title>마이페이지</Title>
        <SettingsLink onClick={() => navigate("/mypage?view=settings")}>레포 연결 관리</SettingsLink>
      </TitleRow>
      <ScanHistory />
    </Container>
  );
}
