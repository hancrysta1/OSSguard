import api from "./api";
import { CalendarMonthDto, RemediationReportDto, ScanSnapshotDetailDto, ScanSnapshotDto } from "../types/mypage";

export const getSnapshots = async (params: {
  start: string;
  end: string;
  repoId?: number;
  silent?: boolean;
}): Promise<ScanSnapshotDto[]> => {
  const res = await api.get("/mypage/snapshots", {
    params: { start: params.start, end: params.end, repo_id: params.repoId },
    // 로그인 안 한 사용자에게도 보이는 알림 벨(NotificationBell)이 쓰므로, 401이
    // 나도 에러 토스트를 안 띄우게 한다(services/api.ts 인터셉터 참고).
    ...(params.silent ? ({ _silent: true } as Record<string, unknown>) : {}),
  });
  return res.data;
};

function isoDateDaysAgo(days: number): string {
  const d = new Date();
  d.setDate(d.getDate() - days);
  return d.toISOString().slice(0, 10);
}

/** 알림 벨용 — 최근 30일 안에 REVIEW/BLOCK으로 끝난 스캔만, 최신순으로. 비로그인/
 * 연결된 레포 없음 둘 다 빈 배열로 조용히 처리한다(정상 상태라 에러가 아님). */
export const getRecentAlerts = async (limit = 10): Promise<ScanSnapshotDto[]> => {
  try {
    const snapshots = await getSnapshots({ start: isoDateDaysAgo(30), end: isoDateDaysAgo(0), silent: true });
    return snapshots.filter((s) => s.verdict !== "PASS").slice(0, limit);
  } catch {
    return [];
  }
};

export const getSnapshotDetail = async (id: number): Promise<ScanSnapshotDetailDto> => {
  const res = await api.get(`/mypage/snapshots/${id}`);
  return res.data;
};

export const getCalendar = async (month: string): Promise<CalendarMonthDto> => {
  const res = await api.get("/mypage/calendar", { params: { month } });
  return res.data;
};

export const getRemediationReport = async (repoId?: number): Promise<RemediationReportDto[]> => {
  const res = await api.get("/mypage/remediation", { params: { repo_id: repoId } });
  return res.data;
};
