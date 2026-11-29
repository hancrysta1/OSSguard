import api from "./api";
import { GithubRepoDto } from "../types/mypage";

export const getRepoPickerLoginUrl = async (): Promise<string> => {
  const res = await api.get("/github-repos/picker/login");
  return res.data.authorization_url;
};

export const getRepoPickerResult = async (resultId: string): Promise<GithubRepoDto[]> => {
  const res = await api.get(`/github-repos/picker/${resultId}`);
  return res.data.repos;
};

export const getAutoConnectLoginUrl = async (fullName: string): Promise<string> => {
  const res = await api.post("/github-repos/auto-connect/login", { full_name: fullName });
  return res.data.authorization_url;
};

export const getRerunLoginUrl = async (fullName: string): Promise<string> => {
  const res = await api.post("/github-repos/rerun/login", { full_name: fullName });
  return res.data.authorization_url;
};
