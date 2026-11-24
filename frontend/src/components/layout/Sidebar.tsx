import { useLocation, useNavigate } from "react-router-dom";
import styled from "styled-components";
import { useTheme } from "../../context/ThemeContext";
import { useAuth } from "../../context/AuthContext";

const SidebarContainer = styled.nav`
  width: 230px;
  height: 100vh;
  background: ${({ theme }) => theme.colors.sidebarBg};
  display: flex;
  flex-direction: column;
  position: fixed;
  left: 0;
  top: 0;
`;

const Logo = styled.div`
  padding: 1.5rem 1rem;
  font-size: 1.4rem;
  font-weight: 700;
  color: white;
  border-bottom: 1px solid rgba(255, 255, 255, 0.1);
`;

const Section = styled.div`
  padding: 0.75rem 0;
`;

const NavItem = styled.div<{ $active?: boolean }>`
  padding: 0.6rem 1rem;
  margin: 0.15rem 0.5rem;
  border-radius: 6px;
  font-size: 0.9rem;
  cursor: pointer;
  color: ${({ $active, theme }) => ($active ? "white" : theme.colors.sidebarText)};
  background: ${({ $active, theme }) => ($active ? theme.colors.sidebarActive : "transparent")};
  transition: all 0.15s;
  &:hover {
    background: ${({ $active, theme }) => ($active ? theme.colors.sidebarActive : "rgba(255,255,255,0.05)")};
  }
`;

const Spacer = styled.div`
  flex: 1;
`;

const ThemeToggle = styled.div`
  padding: 1rem;
  border-top: 1px solid rgba(255, 255, 255, 0.1);
`;

const ToggleBtn = styled.button`
  width: 100%;
  padding: 0.5rem;
  border: 1px solid rgba(255, 255, 255, 0.2);
  border-radius: 6px;
  background: transparent;
  color: ${({ theme }) => theme.colors.sidebarText};
  cursor: pointer;
  font-size: 0.85rem;
  &:hover { background: rgba(255, 255, 255, 0.05); }
`;

export default function Sidebar() {
  const location = useLocation();
  const navigate = useNavigate();
  const { isDark, toggleTheme } = useTheme();
  const { user, isAuthenticated, logout } = useAuth();
  const path = location.pathname;

  const navTo = (path: string) => navigate(path);

  return (
    <SidebarContainer>
      <Logo onClick={() => navTo("/")}>OSSGuard</Logo>

      {/* 분석 결과의 하위 탭(종합분석/SBOM/...)은 AnalysisPage 자체 탭바에만 있으면 된다 —
          여기서 똑같은 걸 중복으로 보여줄 필요가 없다. */}
      <Section>
        <NavItem $active={path === "/"} onClick={() => navTo("/")}>
          Home
        </NavItem>
        <NavItem $active={path === "/mypage"} onClick={() => navTo("/mypage")}>
          마이페이지{isAuthenticated && user ? ` (${user.github_login})` : ""}
        </NavItem>
      </Section>

      <Spacer />

      <ThemeToggle>
        {isAuthenticated ? (
          <ToggleBtn onClick={() => { logout(); navTo("/"); }} style={{ marginBottom: "0.5rem" }}>
            로그아웃
          </ToggleBtn>
        ) : (
          <ToggleBtn onClick={() => navTo("/login")} style={{ marginBottom: "0.5rem" }}>
            GitHub로 로그인
          </ToggleBtn>
        )}
        <ToggleBtn onClick={toggleTheme}>
          {isDark ? "Light Mode" : "Dark Mode"}
        </ToggleBtn>
      </ThemeToggle>
    </SidebarContainer>
  );
}
