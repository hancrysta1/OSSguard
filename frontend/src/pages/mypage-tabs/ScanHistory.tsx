import { useEffect, useState } from "react";
import styled from "styled-components";
import { getCalendar, getSnapshotDetail, getSnapshots } from "../../services/mypage";
import { CalendarMonthDto, ScanSnapshotDetailDto, ScanSnapshotDto, Verdict } from "../../types/mypage";
import MonthCalendar from "../../components/mypage/MonthCalendar";
import { LoadingSkeleton } from "../../components/common/LoadingSkeleton";

const Layout = styled.div`
  display: grid;
  grid-template-columns: 340px 1fr;
  gap: 1.5rem;

  @media (max-width: 768px) {
    grid-template-columns: 1fr;
  }
`;

const CalendarCard = styled.div`
  padding: 1rem;
  background: ${({ theme }) => theme.colors.surface};
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 8px;
`;

const MonthNav = styled.div`
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 0.75rem;
  font-weight: 600;
`;

const NavBtn = styled.button`
  background: none;
  border: none;
  cursor: pointer;
  font-size: 1rem;
  color: ${({ theme }) => theme.colors.text};
`;

const SnapshotCard = styled.div`
  padding: 1rem;
  background: ${({ theme }) => theme.colors.surface};
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 8px;
  margin-bottom: 0.75rem;
  cursor: pointer;
`;

const VerdictBadge = styled.span<{ $verdict: Verdict }>`
  display: inline-block;
  padding: 0.2rem 0.7rem;
  border-radius: 9999px;
  font-size: 0.8rem;
  font-weight: 700;
  color: white;
  background: ${({ $verdict, theme }) =>
    $verdict === "PASS" ? theme.colors.success : $verdict === "REVIEW" ? theme.colors.medium : theme.colors.error};
`;

const Meta = styled.div`
  font-size: 0.8rem;
  color: ${({ theme }) => theme.colors.textSecondary};
  margin-top: 0.4rem;
`;

const DetailBox = styled.pre`
  margin-top: 0.75rem;
  padding: 0.75rem;
  background: ${({ theme }) => theme.colors.surfaceHover};
  border-radius: 6px;
  font-size: 0.8rem;
  overflow-x: auto;
  white-space: pre-wrap;
`;

function today() {
  const d = new Date();
  return { year: d.getFullYear(), month: d.getMonth() + 1 };
}

export default function ScanHistory() {
  const [{ year, month }, setYearMonth] = useState(today());
  const [calendar, setCalendar] = useState<CalendarMonthDto>({});
  const [selectedDate, setSelectedDate] = useState<string | null>(null);
  const [snapshots, setSnapshots] = useState<ScanSnapshotDto[] | null>(null);
  const [detailId, setDetailId] = useState<number | null>(null);
  const [detail, setDetail] = useState<ScanSnapshotDetailDto | null>(null);

  useEffect(() => {
    const monthStr = `${year}-${String(month).padStart(2, "0")}`;
    getCalendar(monthStr)
      .then(setCalendar)
      .catch(() => setCalendar({}));
    setSelectedDate(null);
    setSnapshots(null);
  }, [year, month]);

  useEffect(() => {
    if (!selectedDate) return;
    setSnapshots(null);
    getSnapshots({ start: selectedDate, end: selectedDate })
      .then(setSnapshots)
      .catch(() => setSnapshots([]));
  }, [selectedDate]);

  const openDetail = async (id: number) => {
    if (detailId === id) {
      setDetailId(null);
      return;
    }
    setDetailId(id);
    const d = await getSnapshotDetail(id);
    setDetail(d);
  };

  const changeMonth = (delta: number) => {
    const d = new Date(year, month - 1 + delta, 1);
    setYearMonth({ year: d.getFullYear(), month: d.getMonth() + 1 });
  };

  return (
    <Layout>
      <CalendarCard>
        <MonthNav>
          <NavBtn onClick={() => changeMonth(-1)}>{"‹"}</NavBtn>
          <span>{year}년 {month}월</span>
          <NavBtn onClick={() => changeMonth(1)}>{"›"}</NavBtn>
        </MonthNav>
        <MonthCalendar year={year} month={month} markers={calendar} selectedDate={selectedDate} onSelectDate={setSelectedDate} />
      </CalendarCard>

      <div>
        {!selectedDate && <p>날짜를 선택하면 그날의 스캔 기록을 볼 수 있습니다.</p>}
        {selectedDate && snapshots === null && <LoadingSkeleton lines={4} />}
        {selectedDate && snapshots?.length === 0 && <p>{selectedDate}에는 기록이 없습니다.</p>}
        {snapshots?.map((snap) => (
          <SnapshotCard key={snap.id} onClick={() => openDetail(snap.id)}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <strong>{snap.repo_full_name}</strong>
              <VerdictBadge $verdict={snap.verdict}>{snap.verdict}</VerdictBadge>
            </div>
            <Meta>
              {new Date(snap.ran_at).toLocaleString("ko-KR")} · {snap.check_name}
              {snap.branch && ` · ${snap.branch}`}
              {snap.commit_sha && ` · ${snap.commit_sha.slice(0, 7)}`}
              {" · "}금지 {snap.banned_count}건, 검토 {snap.review_count}건
            </Meta>
            {snap.ci_run_url && (
              <Meta>
                <a href={snap.ci_run_url} target="_blank" rel="noreferrer" onClick={(e) => e.stopPropagation()}>
                  CI 실행 보기 →
                </a>
              </Meta>
            )}
            {detailId === snap.id && detail && (
              <DetailBox>{JSON.stringify(detail.raw_result, null, 2)}</DetailBox>
            )}
          </SnapshotCard>
        ))}
      </div>
    </Layout>
  );
}
