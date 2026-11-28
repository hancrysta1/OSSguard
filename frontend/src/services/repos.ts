import api from "./api";
import { ConnectedRepoDto, RepoTokenDto } from "../types/mypage";

export const listRepos = async (): Promise<ConnectedRepoDto[]> => {
  const res = await api.get("/repos");
  return res.data;
};

export const connectRepo = async (fullName: string): Promise<RepoTokenDto> => {
  const res = await api.post("/repos", { full_name: fullName });
  return res.data;
};

export const rotateToken = async (repoId: number): Promise<RepoTokenDto> => {
  const res = await api.post(`/repos/${repoId}/rotate-token`);
  return res.data;
};

export const disconnectRepo = async (repoId: number): Promise<void> => {
  await api.delete(`/repos/${repoId}`);
};

export const purgeRepo = async (repoId: number): Promise<void> => {
  await api.delete(`/repos/${repoId}/purge`);
};
