import api from "./api";
import { API_BASE_URL } from "../config/env";
import { UserDto } from "../types/auth";

export const getCurrentUser = async (): Promise<UserDto> => {
  const res = await api.get("/auth/me");
  return res.data;
};

export const getGithubLoginUrl = (): string => `${API_BASE_URL}/auth/github/login`;
