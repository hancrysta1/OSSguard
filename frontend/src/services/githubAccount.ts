// GitHub "계정 연결"(CI/CD용) API — services/github.ts(레포 분석 API)와는 무관한 별개 기능.
import api from "./api";

export const getGithubLoginUrl = async (): Promise<string> => {
  const res = await api.get("/auth/github/login");
  return res.data.authorization_url;
};

export const disconnectGithub = async (): Promise<void> => {
  await api.post("/auth/github/disconnect");
};
