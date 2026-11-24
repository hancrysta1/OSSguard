import { useEffect, useState } from "react";
import styled from "styled-components";
import { getLicenseCheck } from "../../services/github";
import { LicenseCheckResult } from "../../types/analysis";
import { LoadingSkeleton } from "../../components/common/LoadingSkeleton";
import toast from "react-hot-toast";

const Grid = styled.div`
  display: grid;
  grid-template-columns: 300px 1fr;
  gap: 1.5rem;
  margin-bottom: 2rem;

  @media (max-width: 768px) {
    grid-template-columns: 1fr;
  }
`;

const Card = styled.div`
  padding: 1.25rem;
  background: ${({ theme }) => theme.colors.surface};
  border-radius: 8px;
  border: 1px solid ${({ theme }) => theme.colors.border};
`;

const CardTitle = styled.h4`
  font-size: 0.95rem;
  margin-bottom: 1rem;
  color: ${({ theme }) => theme.colors.textSecondary};
`;

const SummaryText = styled.p`
  font-size: 0.95rem;
  line-height: 1.6;
  white-space: pre-wrap;
`;

const Section = styled.div`
  margin-bottom: 2rem;
`;

const SectionTitle = styled.h3`
  font-size: 1.1rem;
  margin-bottom: 1rem;
`;

const EntryCard = styled.div`
  padding: 1rem;
  background: ${({ theme }) => theme.colors.surface};
  border: 1px solid ${({ theme }) => theme.colors.border};
  border-radius: 8px;
  margin-bottom: 0.75rem;
`;

const VerdictBadge = styled.span<{ $result: string }>`
  display: inline-block;
  padding: 0.3rem 0.9rem;
  border-radius: 9999px;
  font-size: 0.9rem;
  font-weight: 700;
  color: white;
  background-color: ${({ $result, theme }) => {
    switch ($result) {
      case "PASS": return theme.colors.success;
      case "REVIEW": return theme.colors.medium;
      case "BLOCK": return theme.colors.error;
      default: return theme.colors.unknown;
    }
  }};
`;

const LicenseRow = styled.div`
  display: flex;
  justify-content: space-between;
  padding: 0.5rem 0;
  border-bottom: 1px solid ${({ theme }) => theme.colors.border};
  font-size: 0.9rem;
  &:last-child { border-bottom: none; }
`;

const PackageList = styled.p`
  font-size: 0.85rem;
  color: ${({ theme }) => theme.colors.textSecondary};
  margin-top: 0.25rem;
`;

const ReanalyzeBtn = styled.button`
  padding: 0.5rem 1.25rem;
  background: ${({ theme }) => theme.colors.primary};
  color: white;
  border: none;
  border-radius: 6px;
  font-size: 0.85rem;
  font-weight: 600;
  cursor: pointer;
  margin-bottom: 1.5rem;
  &:hover { opacity: 0.9; }
  &:disabled { opacity: 0.5; cursor: not-allowed; }
`;

const ErrorCard = styled(Card)`
  text-align: center;
  padding: 2rem;
  color: ${({ theme }) => theme.colors.textSecondary};
`;

const VERDICT_LABEL: Record<string, string> = {
  PASS: "반입 가능",
  REVIEW: "검토 필요",
  BLOCK: "반입 차단",
};

interface Props {
  repoUrl: string;
}

export default function LicenseCompliance({ repoUrl }: Props) {
  const [result, setResult] = useState<LicenseCheckResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [reanalyzing, setReanalyzing] = useState(false);

  const fetchResult = async () => {
    try {
      const data = await getLicenseCheck(repoUrl);
      setResult(data);
    } catch {
      setResult(null);
    } finally {
      setLoading(false);
      setReanalyzing(false);
    }
  };

  useEffect(() => {
    fetchResult();
  }, [repoUrl]);

  const handleReanalyze = async () => {
    setReanalyzing(true);
    await fetchResult();
    toast.success("라이선스 분석이 완료되었습니다");
  };

  if (loading) return <LoadingSkeleton lines={10} />;
  if (!result) return (
    <ErrorCard>
      <p style={{ fontSize: "1.1rem", marginBottom: "0.5rem" }}>라이선스 분석 결과가 없습니다</p>
      <p style={{ fontSize: "0.85rem" }}>먼저 저장소 분석을 실행한 후 다시 시도해주세요.</p>
      <ReanalyzeBtn onClick={handleReanalyze} disabled={reanalyzing} style={{ marginTop: "1rem" }}>
        {reanalyzing ? "분석 중..." : "라이선스 분석 실행"}
      </ReanalyzeBtn>
    </ErrorCard>
  );

  const policy = result.policy_verdict;

  return (
    <div>
      <ReanalyzeBtn onClick={handleReanalyze} disabled={reanalyzing}>
        {reanalyzing ? "재분석 중..." : "라이선스 재분석"}
      </ReanalyzeBtn>

      <Grid>
        <Card>
          <CardTitle>반입 정책 판정</CardTitle>
          <VerdictBadge $result={policy.result}>
            {policy.result} · {VERDICT_LABEL[policy.result]}
          </VerdictBadge>
          <p style={{ fontSize: "0.85rem", marginTop: "0.75rem", color: "#718096" }}>
            전체 {result.total_packages}개 패키지 중 금지 {policy.banned.length}건,
            검토 필요 {policy.review_required.length}건,
            라이선스 미상 {policy.unassessed_license_packages.length}건
          </p>
        </Card>

        <Card>
          <CardTitle>AI 라이선스 요약</CardTitle>
          <SummaryText>{result.ai_analysis || "요약을 불러오려면 '라이선스 재분석' 버튼을 클릭하세요."}</SummaryText>
        </Card>
      </Grid>

      {policy.banned.length > 0 && (
        <Section>
          <SectionTitle>🚫 반입 금지 라이선스</SectionTitle>
          {policy.banned.map((entry, i) => (
            <EntryCard key={i}>
              <strong>{entry.license}</strong>
              <PackageList>{entry.packages.join(", ")}</PackageList>
            </EntryCard>
          ))}
        </Section>
      )}

      {policy.review_required.length > 0 && (
        <Section>
          <SectionTitle>⚠️ 검토 필요 라이선스</SectionTitle>
          {policy.review_required.map((entry, i) => (
            <EntryCard key={i}>
              <strong>{entry.license}</strong>
              <PackageList>{entry.packages.join(", ")}</PackageList>
            </EntryCard>
          ))}
        </Section>
      )}

      {result.conflicts.length > 0 && (
        <Section>
          <SectionTitle>라이선스 호환성 충돌</SectionTitle>
          {result.conflicts.map((c, i) => (
            <EntryCard key={i}>
              <strong>{c.license_a}</strong> ↔ <strong>{c.license_b}</strong>
              <p style={{ fontSize: "0.85rem", marginTop: "0.25rem" }}>{c.description}</p>
            </EntryCard>
          ))}
        </Section>
      )}

      <Section>
        <SectionTitle>라이선스 분포</SectionTitle>
        <Card>
          {Object.entries(result.licenses_found).map(([license, count]) => (
            <LicenseRow key={license}>
              <span>{license}</span>
              <strong>{count}개 패키지</strong>
            </LicenseRow>
          ))}
        </Card>
      </Section>

      {result.recommendations.length > 0 && (
        <Section>
          <SectionTitle>권고 사항</SectionTitle>
          <Card>
            <ul style={{ margin: 0, paddingLeft: "1.25rem" }}>
              {result.recommendations.map((rec, i) => (
                <li key={i} style={{ fontSize: "0.9rem", marginBottom: "0.4rem" }}>{rec}</li>
              ))}
            </ul>
          </Card>
        </Section>
      )}
    </div>
  );
}
