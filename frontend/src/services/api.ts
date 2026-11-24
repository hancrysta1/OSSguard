import axios from "axios";
import { API_BASE_URL } from "../config/env";
import toast from "react-hot-toast";

const api = axios.create({
  baseURL: API_BASE_URL,
  headers: { "Content-Type": "application/json" },
});

api.interceptors.request.use((config) => {
  try {
    const raw = localStorage.getItem("ossguard-auth");
    const token = raw ? JSON.parse(raw).token : null;
    if (token) {
      config.headers = config.headers ?? {};
      config.headers.Authorization = `Bearer ${token}`;
    }
  } catch {
    // ignore — 로그인 안 한 상태에선 토큰 없이 그대로 요청
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      // 만료/무효 토큰 — 다음 요청이 계속 실패하지 않도록 정리
      try {
        localStorage.removeItem("ossguard-auth");
      } catch {
        // ignore
      }
    }
    // Skip toast for silent requests (e.g. cache-miss checks)
    if (!error.config?._silent) {
      const msg = error.response?.data?.detail || error.message || "API error";
      toast.error(msg);
    }
    return Promise.reject(error);
  }
);

export default api;
