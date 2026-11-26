import { FormEvent, useState } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import styled from "styled-components";
import { useAuth } from "../context/AuthContext";
import { login as loginRequest, loginTotp } from "../services/auth";
import { isLoginChallenge } from "../types/auth";

const Wrapper = styled.div`
  min-height: 60vh;
  display: flex;
  align-items: center;
  justify-content: center;
`;

const Card = styled.div`
  width: 360px;
  padding: 2.5rem 2rem;
  background: ${({ theme }) => theme.colors.surface};
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 12px;
`;

const Logo = styled.div`
  font-size: 1.6rem;
  font-weight: 700;
  margin-bottom: 0.5rem;
  color: ${({ theme }) => theme.colors.text};
  text-align: center;
`;

const Subtitle = styled.p`
  color: ${({ theme }) => theme.colors.textSecondary};
  font-size: 0.9rem;
  margin-bottom: 1.5rem;
  text-align: center;
`;

const Form = styled.form`
  display: flex;
  flex-direction: column;
  gap: 0.75rem;
`;

const Input = styled.input`
  padding: 0.65rem 0.8rem;
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 6px;
  background: ${({ theme }) => theme.colors.surface};
  color: ${({ theme }) => theme.colors.text};
`;

const SubmitButton = styled.button`
  padding: 0.7rem;
  background: ${({ theme }) => theme.colors.primary};
  color: white;
  border: none;
  border-radius: 8px;
  font-weight: 600;
  cursor: pointer;
  &:hover { opacity: 0.9; }
  &:disabled { opacity: 0.5; cursor: not-allowed; }
`;

const ErrorText = styled.p`
  color: ${({ theme }) => theme.colors.error};
  font-size: 0.85rem;
  margin: 0;
`;

const Hint = styled.p`
  margin-top: 1.25rem;
  text-align: center;
  font-size: 0.85rem;
  color: ${({ theme }) => theme.colors.textSecondary};
`;

export default function LoginPage() {
  const { isAuthenticated, login: setAuth } = useAuth();
  const navigate = useNavigate();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  // null이 아니면 "비밀번호는 맞았고 TOTP 코드 입력 대기" 단계
  const [pendingToken, setPendingToken] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (isAuthenticated) {
    return <Navigate to="/mypage" replace />;
  }

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const result = await loginRequest(email.trim(), password);
      if (isLoginChallenge(result)) {
        setPendingToken(result.pending_token);
      } else {
        setAuth(result.token, result.user);
        navigate("/mypage", { replace: true });
      }
    } catch {
      setError("이메일 또는 비밀번호가 올바르지 않습니다.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleTotp = async (e: FormEvent) => {
    e.preventDefault();
    if (!pendingToken) return;
    setError(null);
    setSubmitting(true);
    try {
      const session = await loginTotp(pendingToken, code.trim());
      setAuth(session.token, session.user);
      navigate("/mypage", { replace: true });
    } catch {
      setError("인증 코드가 올바르지 않습니다.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Wrapper>
      <Card>
        <Logo>OSSGuard</Logo>
        <Subtitle>마이페이지에서 연결한 레포의 CI 스캔 히스토리를 확인하세요.</Subtitle>

        {!pendingToken ? (
          <Form onSubmit={handleLogin}>
            <Input
              type="email"
              placeholder="이메일"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
            <Input
              type="password"
              placeholder="비밀번호"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
            {error && <ErrorText>{error}</ErrorText>}
            <SubmitButton type="submit" disabled={submitting}>
              {submitting ? "로그인 중..." : "로그인"}
            </SubmitButton>
          </Form>
        ) : (
          <Form onSubmit={handleTotp}>
            <Input
              placeholder="인증 앱의 6자리 코드"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              maxLength={6}
              required
              autoFocus
            />
            {error && <ErrorText>{error}</ErrorText>}
            <SubmitButton type="submit" disabled={submitting}>
              {submitting ? "확인 중..." : "확인"}
            </SubmitButton>
          </Form>
        )}

        <Hint>
          계정이 없으신가요? <Link to="/register">회원가입</Link>
        </Hint>
      </Card>
    </Wrapper>
  );
}
