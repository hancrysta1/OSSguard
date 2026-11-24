import { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import styled from "styled-components";
import { useAuth } from "../context/AuthContext";
import { getCurrentUser } from "../services/auth";

const Wrapper = styled.div`
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  color: ${({ theme }) => theme.colors.textSecondary};
`;

export default function AuthCallbackPage() {
  const [searchParams] = useSearchParams();
  const { login } = useAuth();
  const navigate = useNavigate();
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const token = searchParams.get("token");
    if (!token) {
      setError("로그인 토큰이 없습니다.");
      return;
    }

    // 임시 토큰으로 유저 정보를 조회한 뒤, 성공해야 실제로 로그인 처리한다.
    localStorage.setItem("ossguard-auth", JSON.stringify({ token, user: null }));
    getCurrentUser()
      .then((user) => {
        login(token, user);
        navigate("/mypage", { replace: true });
      })
      .catch(() => {
        localStorage.removeItem("ossguard-auth");
        setError("로그인 처리에 실패했습니다. 다시 시도해주세요.");
      });
  }, [searchParams, login, navigate]);

  return <Wrapper>{error || "로그인 처리 중..."}</Wrapper>;
}
