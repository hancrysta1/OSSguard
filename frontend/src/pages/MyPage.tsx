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

const Title = styled.h2`
  margin-bottom: 1.5rem;
`;

const TabBar = styled.div`
  display: flex;
  gap: 0.5rem;
  border-bottom: 1px solid ${({ theme }) => theme.colors.border};
  margin-bottom: 1.5rem;
`;

const Tab = styled.button<{ $active: boolean }>`
  padding: 0.6rem 1rem;
  background: none;
  border: none;
  border-bottom: 2px solid ${({ $active, theme }) => ($active ? theme.colors.primary : "transparent")};
  color: ${({ $active, theme }) => ($active ? theme.colors.primary : theme.colors.textSecondary)};
  font-weight: 600;
  cursor: pointer;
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

const TABS = [
  { key: "history", label: "스캔 히스토리" },
  { key: "repos", label: "연결된 레포" },
];

export default function MyPage() {
  const { isAuthenticated } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const params = new URLSearchParams(location.search);
  const activeTab = params.get("tab") || "history";

  const setTab = (tab: string) => {
    const next = new URLSearchParams(location.search);
    next.set("tab", tab);
    navigate(`/mypage?${next.toString()}`);
  };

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

  return (
    <Container>
      <Title>마이페이지</Title>
      <TabBar>
        {TABS.map((t) => (
          <Tab key={t.key} $active={activeTab === t.key} onClick={() => setTab(t.key)}>
            {t.label}
          </Tab>
        ))}
      </TabBar>
      {activeTab === "history" ? <ScanHistory /> : <ConnectedRepos />}
    </Container>
  );
}
