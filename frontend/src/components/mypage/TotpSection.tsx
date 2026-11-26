import { FormEvent, useEffect, useState } from "react";
import styled from "styled-components";
import toast from "react-hot-toast";
import { getCurrentUser, totpDisable, totpSetup, totpVerify } from "../../services/auth";

const Box = styled.div`
  padding: 1rem 1.25rem;
  background: ${({ theme }) => theme.colors.surface};
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 8px;
  margin-bottom: 1.5rem;
`;

const Row = styled.div`
  display: flex;
  justify-content: space-between;
  align-items: center;
`;

const Title = styled.div`
  font-weight: 600;
`;

const Meta = styled.div`
  font-size: 0.8rem;
  color: ${({ theme }) => theme.colors.textSecondary};
  margin-top: 0.2rem;
`;

const Button = styled.button`
  padding: 0.5rem 1rem;
  border-radius: 6px;
  font-weight: 600;
  cursor: pointer;
  border: 1px solid ${({ theme }) => theme.colors.border};
  background: transparent;
  color: ${({ theme }) => theme.colors.text};
  &:disabled { opacity: 0.5; cursor: not-allowed; }
`;

const DangerButton = styled(Button)`
  color: ${({ theme }) => theme.colors.error};
`;

const SetupBox = styled.div`
  margin-top: 1rem;
  padding-top: 1rem;
  border-top: 1px solid ${({ theme }) => theme.colors.border};
`;

const SecretCode = styled.code`
  display: block;
  padding: 0.6rem;
  margin: 0.5rem 0;
  background: ${({ theme }) => theme.colors.surfaceHover};
  border-radius: 6px;
  word-break: break-all;
  font-size: 0.85rem;
`;

const Input = styled.input`
  padding: 0.5rem 0.7rem;
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 6px;
  background: ${({ theme }) => theme.colors.surface};
  color: ${({ theme }) => theme.colors.text};
  margin-right: 0.5rem;
  width: 140px;
`;

type Mode = "idle" | "setup" | "disable";

export default function TotpSection() {
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const [mode, setMode] = useState<Mode>("idle");
  const [secret, setSecret] = useState<string | null>(null);
  const [uri, setUri] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);

  const refresh = async () => {
    try {
      const user = await getCurrentUser();
      setEnabled(user.totp_enabled);
    } catch {
      setEnabled(null);
    }
  };

  useEffect(() => {
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const startSetup = async () => {
    setBusy(true);
    try {
      const res = await totpSetup();
      setSecret(res.secret);
      setUri(res.provisioning_uri);
      setMode("setup");
    } finally {
      setBusy(false);
    }
  };

  const confirmSetup = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await totpVerify(code.trim());
      toast.success("2FA가 활성화되었습니다");
      setMode("idle");
      setCode("");
      setSecret(null);
      setUri(null);
      await refresh();
    } catch {
      toast.error("인증 코드가 올바르지 않습니다");
    } finally {
      setBusy(false);
    }
  };

  const confirmDisable = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await totpDisable(password, code.trim());
      toast.success("2FA가 해제되었습니다");
      setMode("idle");
      setCode("");
      setPassword("");
      await refresh();
    } catch {
      toast.error("비밀번호 또는 코드가 올바르지 않습니다");
    } finally {
      setBusy(false);
    }
  };

  if (enabled === null) return null;

  return (
    <Box>
      <Row>
        <div>
          <Title>2단계 인증 (TOTP)</Title>
          <Meta>{enabled ? "활성화됨" : "비활성화됨"}</Meta>
        </div>
        {mode === "idle" &&
          (enabled ? (
            <DangerButton onClick={() => setMode("disable")}>2FA 해제</DangerButton>
          ) : (
            <Button onClick={startSetup} disabled={busy}>
              2FA 설정하기
            </Button>
          ))}
      </Row>

      {mode === "setup" && secret && (
        <SetupBox>
          <Meta>Google Authenticator 등 OTP 앱에서 "수동 입력"으로 아래 코드를 추가하세요:</Meta>
          <SecretCode>{secret}</SecretCode>
          <Meta style={{ wordBreak: "break-all" }}>{uri}</Meta>
          <form onSubmit={confirmSetup} style={{ marginTop: "0.75rem" }}>
            <Input
              placeholder="6자리 코드"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              maxLength={6}
              required
            />
            <Button type="submit" disabled={busy}>
              확인
            </Button>
          </form>
        </SetupBox>
      )}

      {mode === "disable" && (
        <SetupBox>
          <form onSubmit={confirmDisable}>
            <Input
              type="password"
              placeholder="비밀번호"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
            <Input
              placeholder="6자리 코드"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              maxLength={6}
              required
            />
            <DangerButton type="submit" disabled={busy}>
              해제 확인
            </DangerButton>
          </form>
        </SetupBox>
      )}
    </Box>
  );
}
