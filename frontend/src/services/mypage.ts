import api from "./api";
import { CalendarMonthDto, ScanSnapshotDetailDto, ScanSnapshotDto } from "../types/mypage";

export const getSnapshots = async (params: {
  start: string;
  end: string;
  repoId?: number;
}): Promise<ScanSnapshotDto[]> => {
  const res = await api.get("/mypage/snapshots", {
    params: { start: params.start, end: params.end, repo_id: params.repoId },
  });
  return res.data;
};

export const getSnapshotDetail = async (id: number): Promise<ScanSnapshotDetailDto> => {
  const res = await api.get(`/mypage/snapshots/${id}`);
  return res.data;
};

export const getCalendar = async (month: string): Promise<CalendarMonthDto> => {
  const res = await api.get("/mypage/calendar", { params: { month } });
  return res.data;
};
