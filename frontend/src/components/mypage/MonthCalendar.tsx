import styled from "styled-components";
import { CalendarMonthDto, Verdict } from "../../types/mypage";

const VERDICT_COLOR: Record<Verdict, string> = {
  PASS: "#22c55e",
  REVIEW: "#f59e0b",
  BLOCK: "#ef4444",
};

const Grid = styled.div`
  display: grid;
  grid-template-columns: repeat(7, 1fr);
  gap: 0.35rem;
`;

const WeekdayLabel = styled.div`
  text-align: center;
  font-size: 0.75rem;
  color: ${({ theme }) => theme.colors.textSecondary};
  padding-bottom: 0.4rem;
`;

const DayCell = styled.button<{ $active: boolean; $hasData: boolean }>`
  aspect-ratio: 1;
  border-radius: 8px;
  border: 1px solid ${({ $active, theme }) => ($active ? theme.colors.primary : theme.colors.border)};
  background: ${({ $active, theme }) => ($active ? theme.colors.primaryLight : theme.colors.surface)};
  color: ${({ theme }) => theme.colors.text};
  cursor: ${({ $hasData }) => ($hasData ? "pointer" : "default")};
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 2px;
  font-size: 0.85rem;
  padding: 0;
  &:hover {
    border-color: ${({ theme }) => theme.colors.primary};
  }
`;

const Dot = styled.span<{ $color: string }>`
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: ${({ $color }) => $color};
`;

const EmptyCell = styled.div``;

const WEEKDAYS = ["일", "월", "화", "수", "목", "금", "토"];

interface Props {
  year: number;
  month: number; // 1-12
  markers: CalendarMonthDto;
  selectedDate: string | null; // YYYY-MM-DD
  onSelectDate: (date: string) => void;
}

export default function MonthCalendar({ year, month, markers, selectedDate, onSelectDate }: Props) {
  const firstDayOfWeek = new Date(year, month - 1, 1).getDay();
  const daysInMonth = new Date(year, month, 0).getDate();

  const cells: (number | null)[] = [
    ...Array(firstDayOfWeek).fill(null),
    ...Array.from({ length: daysInMonth }, (_, i) => i + 1),
  ];

  return (
    <Grid>
      {WEEKDAYS.map((w) => (
        <WeekdayLabel key={w}>{w}</WeekdayLabel>
      ))}
      {cells.map((day, i) => {
        if (day === null) return <EmptyCell key={`empty-${i}`} />;
        const dateStr = `${year}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}`;
        const marker = markers[dateStr];
        return (
          <DayCell
            key={dateStr}
            $active={selectedDate === dateStr}
            $hasData={!!marker}
            onClick={() => onSelectDate(dateStr)}
            title={marker ? `${marker.count}건 — 최악 판정 ${marker.worst_verdict}` : undefined}
          >
            <span>{day}</span>
            {marker && <Dot $color={VERDICT_COLOR[marker.worst_verdict]} />}
          </DayCell>
        );
      })}
    </Grid>
  );
}
