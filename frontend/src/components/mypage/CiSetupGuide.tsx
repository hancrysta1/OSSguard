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

// GHCR에 퍼블리시해둔 Docker 이미지를 docker run으로 바로 돌린다 — `uses:
// hancrysta1/OSSguard@main`처럼 이 레포 자신을 GitHub Action으로 참조하는 방식은
// OSSguard 레포가 private이라 외부 레포가 그 액션을 못 가져다 쓴다(실제로 연동해보고
// `Unable to resolve action` 오류로 확인함). 두 이미지 다 컨테이너 안에서 의존성
// 파일을 알아서 찾으므로(docker-entrypoint.sh) 어느 생태계인지 미리 고를 필요가 없다.
//
// `docker run`은 러너의 환경변수를 자동으로 물려주지 않는다 — `-e GITHUB_SHA`처럼
// 값 없이 이름만 주면 "지금 셸에 있는 값을 그대로 전달"하는 뜻이고, 이렇게 안 하면
// report.py의 커밋/브랜치/실행 링크 자동 채우기가 전부 null로 찍힌다(2026-11-29,
// 실제 스캔 기록에서 확인).
const CI_CONTEXT_ENV =
  "-e GITHUB_SHA -e GITHUB_REF_NAME -e GITHUB_SERVER_URL -e GITHUB_REPOSITORY -e GITHUB_RUN_ID";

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
        run: |
          docker run --rm -v "\${{ github.workspace }}:/workspace" \\
            -e OSSGUARD_REPORT_URL="${reportUrl}" \\
            -e OSSGUARD_REPORT_TOKEN="\${{ secrets.OSSGUARD_CI_TOKEN }}" \\
            ${CI_CONTEXT_ENV} \\
            ghcr.io/hancrysta1/ossguard-license-gate:latest

      - name: Typosquat Guard
        run: |
          docker run --rm -v "\${{ github.workspace }}:/workspace" \\
            -e OSSGUARD_REPORT_URL="${reportUrl}" \\
            -e OSSGUARD_REPORT_TOKEN="\${{ secrets.OSSGUARD_CI_TOKEN }}" \\
            ${CI_CONTEXT_ENV} \\
            ghcr.io/hancrysta1/ossguard-typosquat-guard:latest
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
      <div style={{ fontSize: "0.78rem", color: "inherit", opacity: 0.75, marginTop: "0.2rem" }}>
        별도 서버 필요 없음 — GitHub이 제공하는 러너(ubuntu-latest)에 Docker가 이미 설치돼 있어서
        아래 <code>docker run</code>이 그대로 실행됩니다. 어느 언어/빌드 도구를 쓰는지도 몰라도
        됩니다 — 이미지가 레포 안의 의존성 파일을 알아서 찾습니다.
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
