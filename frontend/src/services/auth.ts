import api from "./api";
import { LoginResultDto, SessionDto, UserDto } from "../types/auth";

export const getCurrentUser = async (): Promise<UserDto> => {
  const res = await api.get("/auth/me");
  return res.data;
};

export const register = async (email: string, password: string): Promise<SessionDto> => {
  const res = await api.post("/auth/register", { email, password });
  return res.data;
};

export const login = async (email: string, password: string): Promise<LoginResultDto> => {
  const res = await api.post("/auth/login", { email, password });
  return res.data;
};

export const loginTotp = async (pendingToken: string, code: string): Promise<SessionDto> => {
  const res = await api.post("/auth/login/totp", { pending_token: pendingToken, code });
  return res.data;
};

export interface TotpSetupDto {
  secret: string;
  provisioning_uri: string;
}

export const totpSetup = async (): Promise<TotpSetupDto> => {
  const res = await api.post("/auth/totp/setup");
  return res.data;
};

export const totpVerify = async (code: string): Promise<void> => {
  await api.post("/auth/totp/verify", { code });
};

export const totpDisable = async (password: string, code: string): Promise<void> => {
  await api.post("/auth/totp/disable", { password, code });
};
