import styled from "styled-components";
import toast from "react-hot-toast";

const Box = styled.div`
  margin-top: 0.6rem;
  padding: 1rem;
  background: ${({ theme }) => theme.colors.surfaceHover};
  border: 1px dashed ${({ theme }) => theme.colors.border};
  border-radius: 8px;
`;

const Step = styled.div`
  font-weight: 600;
  margin: 0.6rem 0 0.3rem;
  &:first-child { margin-top: 0; }
`;

const Code = styled.pre`
  position: relative;
  padding: 0.75rem;
  background: ${({ theme }) => theme.colors.surface};
  border-radius: 6px;
  font-size: 0.78rem;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-all;
`;

const CopyButton = styled.button`
  margin-top: 0.4rem;
  padding: 0.3rem 0.7rem;
  font-size: 0.78rem;
  border-radius: 6px;
  border: 1px solid ${({ theme }) => theme.colors.border};
  background: ${({ theme }) => theme.colors.surface};
  cursor: pointer;
  &:hover { opacity: 0.85; }
`;

function workflowYaml(reportUrl: string): string {
  return `name: OSSGuard Check

on:
  push:
    branches: [main]
  pull_request:

jobs:
  ossguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: License Gate
        uses: hancrysta1/OSSguard@main
        with:
          target: .
          report-url: ${reportUrl}
          report-token: \${{ secrets.OSSGUARD_CI_TOKEN }}

      - name: Typosquat Guard
        uses: hancrysta1/OSSguard/typosquat-guard@main
        with:
          files: requirements.txt pyproject.toml package.json
          report-url: ${reportUrl}
          report-token: \${{ secrets.OSSGUARD_CI_TOKEN }}
`;
}

async function copy(text: string, label: string) {
  try {
    await navigator.clipboard.writeText(text);
    toast.success(`${label} 복사됨`);
  } catch {
    toast.error("복사에 실패했습니다 — 직접 선택해서 복사하세요");
  }
}

interface Props {
  fullName: string;
  ciToken: string;
  reportUrl: string;
}

// private 레포(또는 자동 연동을 원치 않는 공개 레포)는 자동으로 커밋해주지 않는다 —
// 사용자가 직접 두 단계만 하면 끝나는 안내문. 자동 연동이 실제로 커밋하는 워크플로와
// 똑같은 내용이라, "안내대로 했는데 자동 연동이랑 다르다"는 혼란이 없다.
export default function CiSetupGuide({ fullName, ciToken, reportUrl }: Props) {
  const yaml = workflowYaml(reportUrl);
  return (
    <Box>
      <div>
        <strong>{fullName}</strong> — GitHub Actions 수동 설정 (2단계)
      </div>

      <Step>1. 레포 Settings → Secrets and variables → Actions → New repository secret</Step>
      <div>이름: <code>OSSGUARD_CI_TOKEN</code>, 값: 아래 토큰</div>
      <Code>{ciToken}</Code>
      <CopyButton onClick={() => copy(ciToken, "토큰")}>토큰 복사</CopyButton>

      <Step>2. <code>.github/workflows/ossguard.yml</code> 파일을 만들고 아래 내용을 그대로 붙여넣기</Step>
      <Code>{yaml}</Code>
      <CopyButton onClick={() => copy(yaml, "워크플로 YAML")}>YAML 복사</CopyButton>
    </Box>
  );
}
