// 서버는 항상 UTC로 저장한다(ran_at = datetime.utcnow()) — 날짜별로 묶어서 보여주는
// 기준(KST)은 여기, 프론트에서만 적용한다. 서버의 scan_date 컬럼은 UTC 기준 날짜라
// KST 기준 날짜 경계와 다를 수 있어(KST 00~09시 사이에 돈 스캔은 UTC로는 전날 날짜)
// 캘린더 집계용으로는 안 쓰고, ran_at(전체 타임스탬프)을 받아 여기서 다시 묶는다.
const KST_TIME_ZONE = "Asia/Seoul";

// 서버가 주는 ran_at은 datetime.utcnow()를 그대로 직렬화한 거라 "Z"도 오프셋도 없는
// naive 문자열이다(예: "2026-11-28T19:59:23.212990"). JS Date는 타임존 표기가 없는
// ISO 문자열을 "브라우저 로컬 시간"으로 해석한다(UTC 아님) — 브라우저가 KST면 이
// 문자열을 "이미 KST 19:59"로 잘못 읽어서, 실제 KST(새벽으로 날짜도 넘어감)보다
// 9시간 이전으로 보이는 버그가 났다(2026-11-29, 실사용 중 새벽 시간대에 발견).
// "Z"를 강제로 붙여 UTC로 명시해서 파싱하면 이 오해가 없어진다.
export function parseAsUtc(isoUtc: string): Date {
  return new Date(/Z$|[+-]\d\d:?\d\d$/.test(isoUtc) ? isoUtc : `${isoUtc}Z`);
}

export function toKstDateKey(isoUtc: string): string {
  // en-CA 로케일은 YYYY-MM-DD로 포맷해준다 — 문자열 파싱 없이 바로 캘린더 키로 쓸 수 있음.
  return new Intl.DateTimeFormat("en-CA", { timeZone: KST_TIME_ZONE }).format(parseAsUtc(isoUtc));
}

/** 지금 이 순간의 KST 날짜 키 — 캘린더가 기본으로 "오늘"을 선택해둘 때 쓴다. */
export function todayKstDateKey(): string {
  return toKstDateKey(new Date().toISOString());
}

export function formatKst(isoUtc: string): string {
  const formatted = new Intl.DateTimeFormat("ko-KR", {
    timeZone: KST_TIME_ZONE,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  }).format(parseAsUtc(isoUtc));
  return `${formatted} KST`;
}

/** KST 기준 year-month 달력 전체를 덮는, 넉넉하게 하루씩 패딩한 UTC 날짜 범위.
 * `/mypage/snapshots?start&end`는 UTC 기준 scan_date로 거르므로, 경계에 걸친 스캔을
 * 놓치지 않으려면 하루씩 여유를 두고 받아온 뒤 ran_at으로 다시 KST 집계해야 한다. */
export function paddedUtcDateRangeForKstMonth(year: number, month: number): { start: string; end: string } {
  const firstDay = new Date(Date.UTC(year, month - 1, 1));
  const lastDay = new Date(Date.UTC(year, month, 0));
  firstDay.setUTCDate(firstDay.getUTCDate() - 1);
  lastDay.setUTCDate(lastDay.getUTCDate() + 1);
  return { start: firstDay.toISOString().slice(0, 10), end: lastDay.toISOString().slice(0, 10) };
}
