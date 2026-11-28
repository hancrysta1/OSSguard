import { useState } from "react";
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

const EcoRow = styled.div`
  display: flex;
  gap: 0.4rem;
  flex-wrap: wrap;
  margin: 0.3rem 0 0.6rem;
`;

const EcoButton = styled.button<{ $active: boolean }>`
  padding: 0.3rem 0.7rem;
  font-size: 0.78rem;
  border-radius: 9999px;
  cursor: pointer;
  border: 1px solid ${({ $active, theme }) => ($active ? theme.colors.primary : theme.colors.border)};
  background: ${({ $active, theme }) => ($active ? theme.colors.primaryLight : theme.colors.surface)};
  color: ${({ $active, theme }) => ($active ? theme.colors.primary : theme.colors.text)};
`;

// typosquat-guard CLI는 여기 없는 파일을 넘기면 CI가 그 자리에서 실패한다(파일을
// 못 찾으면 그냥 건너뛰는 게 아니라 오류 종료) — 그래서 "모든 생태계를 다 나열"이
// 아니라 사용자가 자기 프로젝트에 맞는 걸 직접 골라야 한다. 자동 연동(공개 레포)은
// 레포를 실제로 읽어 이 선택을 대신 해주지만, 수동 안내는 그걸 알 방법이 없다.
const ECOSYSTEMS = [
  { key: "python-node", label: "Python / Node.js", files: ["requirements.txt", "pyproject.toml", "package.json"] },
  { key: "maven", label: "Java (Maven)", files: ["pom.xml"] },
  { key: "gradle", label: "Java (Gradle)", files: ["build.gradle", "build.gradle.kts"] },
  { key: "none", label: "타이포스쿼팅 검사 생략", files: [] as string[] },
] as const;

function workflowYaml(reportUrl: string, files: readonly string[]): string {
  const typosquatStep = files.length
    ? `
      - name: Typosquat Guard
        uses: hancrysta1/OSSguard/typosquat-guard@main
        with:
          files: ${files.join(" ")}
          report-url: ${reportUrl}
          report-token: \${{ secrets.OSSGUARD_CI_TOKEN }}
`
    : "";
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
${typosquatStep}`;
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
  const [ecoKey, setEcoKey] = useState<(typeof ECOSYSTEMS)[number]["key"]>("python-node");
  const files = ECOSYSTEMS.find((e) => e.key === ecoKey)!.files;
  const yaml = workflowYaml(reportUrl, files);

  return (
    <Box>
      <div>
        <strong>{fullName}</strong> — GitHub Actions 수동 설정 (2단계)
      </div>
      <div style={{ fontSize: "0.78rem", color: "inherit", opacity: 0.75, marginTop: "0.2rem" }}>
        Docker나 별도 서버 필요 없음 — GitHub이 제공하는 러너(ubuntu-latest) 위에서 그대로 실행됩니다.
      </div>

      <Step>1. 레포 Settings → Secrets and variables → Actions → New repository secret</Step>
      <div>이름: <code>OSSGUARD_CI_TOKEN</code>, 값: 아래 토큰</div>
      <Code>{ciToken}</Code>
      <CopyButton onClick={() => copy(ciToken, "토큰")}>토큰 복사</CopyButton>

      <Step>2. <code>.github/workflows/ossguard.yml</code> 파일을 만들고 아래 내용을 그대로 붙여넣기</Step>
      <div>이 프로젝트의 종류:</div>
      <EcoRow>
        {ECOSYSTEMS.map((eco) => (
          <EcoButton key={eco.key} $active={ecoKey === eco.key} onClick={() => setEcoKey(eco.key)}>
            {eco.label}
          </EcoButton>
        ))}
      </EcoRow>
      <Code>{yaml}</Code>
      <CopyButton onClick={() => copy(yaml, "워크플로 YAML")}>YAML 복사</CopyButton>
    </Box>
  );
}
