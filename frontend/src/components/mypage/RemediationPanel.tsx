import { useEffect, useState } from "react";
import styled from "styled-components";
import { RemediationReportDto } from "../../types/mypage";
import { getRemediationReport } from "../../services/mypage";

const Box = styled.div`
  margin-bottom: 1.5rem;
  padding: 1rem;
  background: ${({ theme }) => theme.colors.surface};
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 8px;
`;

const TitleRow = styled.div`
  display: flex;
  align-items: center;
  gap: 0.35rem;
  margin-bottom: 0.6rem;
`;

const Title = styled.div`
  font-weight: 700;
`;

const HelpIcon = styled.span`
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 1rem;
  height: 1rem;
  border-radius: 50%;
  font-size: 0.68rem;
  font-weight: 700;
  color: ${({ theme }) => theme.colors.textSecondary};
  background: ${({ theme }) => theme.colors.surfaceHover};
  cursor: help;
`;

const CheckGroup = styled.div`
  margin-bottom: 0.75rem;
  &:last-child { margin-bottom: 0; }
`;

const CheckName = styled.div`
  font-size: 0.82rem;
  font-weight: 600;
  color: ${({ theme }) => theme.colors.textSecondary};
  margin-bottom: 0.3rem;
`;

const Row = styled.div`
  display: flex;
  gap: 1rem;
  font-size: 0.85rem;
`;

const Count = styled.span<{ $tone: "new" | "resolved" | "open" }>`
  font-weight: 700;
  color: ${({ $tone, theme }) =>
    $tone === "new" ? theme.colors.error : $tone === "resolved" ? theme.colors.success : theme.colors.medium};
`;

const OpenList = styled.ul`
  margin: 0.3rem 0 0;
  padding-left: 1.1rem;
  font-size: 0.78rem;
  color: ${({ theme }) => theme.colors.textSecondary};
`;

interface Props {
  repoId: number;
}

// "스캔은 발견에서 끝나지만, 조치됐는지까지 본다" — 최신 스캔과 그 직전 스캔을 비교해
// 신규/해결/진행 중(+며칠째) 문제를 보여준다. SCA가 보통 스캔만 하고 끝나는 공백.
export default function RemediationPanel({ repoId }: Props) {
  const [reports, setReports] = useState<RemediationReportDto[] | null>(null);

  useEffect(() => {
    setReports(null);
    getRemediationReport(repoId)
      .then(setReports)
      .catch(() => setReports([]));
  }, [repoId]);

  if (reports === null) return null;
  if (reports.length === 0) return null;

  return (
    <Box>
      <TitleRow>
        <Title>조치 현황 (최신 스캔 vs 직전 스캔)</Title>
        <HelpIcon
          title={
            '라이선스 미판별 패키지(스캔 카드의 "검토 N건"에 포함될 수 있음)는 여기 신규/해결/진행 ' +
            '중 집계에서 빠져 있어요 — 표시용으로 20개까지만 잘리는 목록이라 추적하면 매번 다른 ' +
            '20개가 "새로 생긴 문제"로 잘못 보일 수 있어서예요.'
          }
        >
          ?
        </HelpIcon>
      </TitleRow>
      {reports.map((r) => (
        <CheckGroup key={r.check_name}>
          <CheckName>{r.check_name}</CheckName>
          <Row>
            <span>
              신규 <Count $tone="new">{r.new.length}건</Count>
            </span>
            <span>
              해결됨 <Count $tone="resolved">{r.resolved.length}건</Count>
            </span>
            <span>
              진행 중 <Count $tone="open">{r.still_open.length}건</Count>
            </span>
          </Row>
          {r.still_open.length > 0 && (
            <OpenList>
              {r.still_open.map((f) => (
                <li key={f.finding}>
                  {f.finding} — {f.days_open != null ? `${f.days_open}일째 미해결` : "기간 미확인"}
                </li>
              ))}
            </OpenList>
          )}
        </CheckGroup>
      ))}
    </Box>
  );
}
