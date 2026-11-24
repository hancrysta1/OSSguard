import styled from "styled-components";
import { useAuth } from "../context/AuthContext";
import { Navigate } from "react-router-dom";
import { getGithubLoginUrl } from "../services/auth";

const Wrapper = styled.div`
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  background: ${({ theme }) => theme.colors.bg};
`;

const Card = styled.div`
  width: 360px;
  padding: 2.5rem 2rem;
  background: ${({ theme }) => theme.colors.surface};
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 12px;
  text-align: center;
`;

const Logo = styled.div`
  font-size: 1.6rem;
  font-weight: 700;
  margin-bottom: 0.5rem;
  color: ${({ theme }) => theme.colors.text};
`;

const Subtitle = styled.p`
  color: ${({ theme }) => theme.colors.textSecondary};
  font-size: 0.9rem;
  margin-bottom: 2rem;
`;

const GithubButton = styled.a`
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 0.5rem;
  width: 100%;
  padding: 0.75rem;
  background: #24292f;
  color: white;
  border-radius: 8px;
  font-weight: 600;
  text-decoration: none;
  &:hover { opacity: 0.9; }
`;

export default function LoginPage() {
  const { isAuthenticated } = useAuth();

  if (isAuthenticated) {
    return <Navigate to="/mypage" replace />;
  }

  return (
    <Wrapper>
      <Card>
        <Logo>OSSGuard</Logo>
        <Subtitle>마이페이지에서 연결한 레포의 CI 스캔 히스토리를 확인하세요.</Subtitle>
        <GithubButton href={getGithubLoginUrl()}>GitHub로 로그인</GithubButton>
      </Card>
    </Wrapper>
  );
}
