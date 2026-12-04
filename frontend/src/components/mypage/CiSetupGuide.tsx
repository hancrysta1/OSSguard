import { useState, type ReactNode } from "react";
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

const Note = styled.div`
  font-size: 0.78rem;
  color: inherit;
  opacity: 0.75;
  margin-top: 0.2rem;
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

const TabRow = styled.div`
  display: flex;
  gap: 0.4rem;
  margin: 0.8rem 0 0.6rem;
`;

const Tab = styled.button<{ $active: boolean }>`
  padding: 0.35rem 0.8rem;
  font-size: 0.8rem;
  font-weight: 600;
  border-radius: 6px;
  cursor: pointer;
  border: 1px solid ${({ theme, $active }) => ($active ? theme.colors.primary : theme.colors.border)};
  background: ${({ theme, $active }) => ($active ? theme.colors.primaryLight : theme.colors.surface)};
  color: ${({ theme, $active }) => ($active ? theme.colors.primary : "inherit")};
`;

const PrivateToggle = styled.label`
  display: flex;
  align-items: center;
  gap: 0.4rem;
  font-size: 0.8rem;
  margin-bottom: 0.5rem;
  cursor: pointer;
`;

const FieldRow = styled.div`
  font-size: 0.8rem;
  margin: 0.15rem 0;
  code {
    background: ${({ theme }) => theme.colors.surface};
    padding: 0.05rem 0.3rem;
    border-radius: 4px;
  }
`;

type CiSystem = "github" | "jenkins" | "gitlab";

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

const IMAGES = [
  { step: "License Gate", image: "ghcr.io/hancrysta1/ossguard-license-gate:latest" },
  { step: "Typosquat Guard", image: "ghcr.io/hancrysta1/ossguard-typosquat-guard:latest" },
];

function githubYaml(reportUrl: string, isPrivate: boolean): string {
  const login = isPrivate
    ? `
      - name: GHCR 로그인 (private 이미지)
        run: echo "\${{ secrets.GITHUB_TOKEN }}" | docker login ghcr.io -u \${{ github.actor }} --password-stdin
`
    : "";
  const runs = IMAGES.map(
    ({ step, image }) => `
      - name: ${step}
        run: |
          docker run --rm -v "\${{ github.workspace }}:/workspace" \\
            -e OSSGUARD_REPORT_URL="${reportUrl}" \\
            -e OSSGUARD_REPORT_TOKEN="\${{ secrets.OSSGUARD_CI_TOKEN }}" \\
            ${CI_CONTEXT_ENV} \\
            ${image}`
  ).join("\n");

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
${login}${runs}
`;
}

// Jenkins/GitLab에는 GITHUB_SHA 같은 환경변수가 없다. 각 CI가 기본으로 깔아주는
// 변수(GIT_COMMIT, CI_COMMIT_SHA 등)를 GITHUB_SHA/GITHUB_REF_NAME 이름으로 다시
// 매핑해서 넘기면, 패키지 쪽 report.py가 "GitHub Actions인가"만 보고 커밋/브랜치를
// 채우는 로직을 그대로 재사용할 수 있다. 다만 ci_run_url은 report.py가 GitHub
// Actions 러너 주소 형식으로만 조립해서, Jenkins/GitLab에서는 실행 링크 자체가
// 안 채워진다 — 이건 패키지(report.py) 쪽 코드를 고쳐야 풀리는 한계라 프론트에서는
// 안내문으로 명시만 한다.
function jenkinsSnippet(reportUrl: string, isPrivate: boolean): string {
  const ghcrAuth = isPrivate
    ? `
    GHCR_PAT = credentials('ghcr-read-packages-pat')`
    : "";
  const login = isPrivate
    ? `
                  echo "$GHCR_PAT" | docker login ghcr.io -u <github-사용자명> --password-stdin
`
    : "";
  const runs = IMAGES.map(
    ({ image }) => `
                  docker run --rm -v "$WORKSPACE":/workspace \\
                    -e OSSGUARD_REPORT_URL="${reportUrl}" \\
                    -e OSSGUARD_REPORT_TOKEN="$OSSGUARD_CI_TOKEN" \\
                    -e GITHUB_SHA="$GIT_COMMIT" \\
                    -e GITHUB_REF_NAME="$GIT_BRANCH" \\
                    ${image}`
  ).join("\n");

  return `pipeline {
    agent any
    environment {
        OSSGUARD_CI_TOKEN = credentials('ossguard-ci-token')${ghcrAuth}
    }
    stages {
        stage('OSSGuard Check') {
            steps {
                sh '''${login}${runs}
                '''
            }
        }
    }
}
`;
}

function gitlabYaml(reportUrl: string, isPrivate: boolean): string {
  const login = isPrivate
    ? `
    - echo "$GHCR_PAT" | docker login ghcr.io -u <github-사용자명> --password-stdin`
    : "";
  const runs = IMAGES.map(
    ({ image }) => `
    - docker run --rm -v "$CI_PROJECT_DIR":/workspace
        -e OSSGUARD_REPORT_URL="${reportUrl}"
        -e OSSGUARD_REPORT_TOKEN="$OSSGUARD_CI_TOKEN"
        -e GITHUB_SHA="$CI_COMMIT_SHA"
        -e GITHUB_REF_NAME="$CI_COMMIT_REF_NAME"
        ${image}`
  ).join("\n");

  return `ossguard_check:
  stage: test
  image: docker:24
  services:
    - docker:24-dind
  script:${login}${runs}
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

const CI_LABELS: Record<CiSystem, string> = {
  github: "GitHub Actions",
  jenkins: "Jenkins",
  gitlab: "GitLab CI",
};

interface TutorialStep {
  title: string;
  detail: ReactNode;
  fields?: { label: string; value: string }[];
  code?: string;
  copyLabel?: string;
}

// "어디 가서 뭘 누르고, 어느 파일에 뭘 넣는지"를 CI 시스템 × private 여부별로 그대로
// 나열한다. 네 가지(github/jenkins/gitlab × public/private) 경로가 실제로 다 다르므로
// 하나의 범용 문장으로는 설명이 안 되고, 조합별로 스텝을 따로 만든다.
function buildSteps(
  ciSystem: CiSystem,
  isPrivate: boolean,
  fullName: string,
  ciToken: string,
  reportUrl: string
): TutorialStep[] {
  const steps: TutorialStep[] = [];
  const fileLabel =
    ciSystem === "github"
      ? ".github/workflows/ossguard.yml"
      : ciSystem === "jenkins"
      ? "Jenkinsfile"
      : ".gitlab-ci.yml";
  const snippet =
    ciSystem === "github"
      ? githubYaml(reportUrl, isPrivate)
      : ciSystem === "jenkins"
      ? jenkinsSnippet(reportUrl, isPrivate)
      : gitlabYaml(reportUrl, isPrivate);

  if (isPrivate && ciSystem === "github") {
    steps.push({
      title: "(OSSGuard 이미지 소유 계정에서 1회) GHCR 패키지에 이 레포 접근 권한 추가",
      detail: (
        <>
          <code>github.com/users/hancrysta1/packages/container/ossguard-license-gate</code>와{" "}
          <code>ossguard-typosquat-guard</code> 각각에서 → <strong>Package settings</strong> →{" "}
          <strong>Manage Actions access</strong> → <strong>Add repository</strong> → 레포 이름에{" "}
          <code>{fullName}</code> 입력 → Role: <code>Read</code>. 이게 안 돼 있으면 아래 로그인
          스텝이 403으로 실패합니다.
        </>
      ),
    });
  }
  if (isPrivate && ciSystem !== "github") {
    steps.push({
      title: "(GitHub.com에서 1회) 이미지 pull용 PAT 발급",
      detail: (
        <>
          패키지를 읽을 수 있는 GitHub 계정으로 로그인 → 우측 상단 프로필 →{" "}
          <strong>Settings</strong> → <strong>Developer settings</strong> →{" "}
          <strong>Personal access tokens</strong> → <strong>Tokens (classic)</strong> →{" "}
          <strong>Generate new token (classic)</strong> → Note: 아무 이름, Expiration: 원하는 기간,
          Scopes: <code>read:packages</code> 하나만 체크 → <strong>Generate token</strong> → 토큰
          값 복사(페이지를 벗어나면 다시 못 봅니다).
        </>
      ),
    });
  }

  if (ciSystem === "github") {
    steps.push({
      title: "레포 Settings → Secrets and variables → Actions → New repository secret",
      detail: "아래 토큰을 그대로 등록합니다.",
      fields: [{ label: "Name", value: "OSSGUARD_CI_TOKEN" }],
      code: ciToken,
      copyLabel: "토큰",
    });
  } else if (ciSystem === "jenkins") {
    steps.push({
      title: "Jenkins 관리(Manage Jenkins) → Credentials → System → Global credentials → Add Credentials",
      detail: isPrivate
        ? "두 개를 각각 등록합니다 — 먼저 OSSGuard 리포팅용 토큰:"
        : "Kind를 Secret text로 선택하고 아래 토큰을 등록합니다.",
      fields: [
        { label: "Kind", value: "Secret text" },
        { label: "ID", value: "ossguard-ci-token" },
      ],
      code: ciToken,
      copyLabel: "토큰",
    });
    if (isPrivate) {
      steps.push({
        title: "같은 화면에서 Add Credentials 한 번 더",
        detail: "방금 발급한 PAT를 등록합니다.",
        fields: [
          { label: "Kind", value: "Secret text" },
          { label: "ID", value: "ghcr-read-packages-pat" },
          { label: "Secret", value: "(위에서 발급한 PAT 값)" },
        ],
      });
    }
  } else {
    steps.push({
      title: "레포 Settings → CI/CD → Variables → Add variable",
      detail: (
        <>
          저장소를 여러 개 연동할 계획이면 레포 대신 <strong>그룹(Group) Settings → CI/CD →
          Variables</strong>에 등록하면 그 그룹 하위 레포 전체가 하나의 변수를 공유합니다.
        </>
      ),
      fields: [
        { label: "Key", value: "OSSGUARD_CI_TOKEN" },
        { label: "Flags", value: "Protect variable, Mask variable 둘 다 체크" },
      ],
      code: ciToken,
      copyLabel: "토큰",
    });
    if (isPrivate) {
      steps.push({
        title: "같은 화면에서 Add variable 한 번 더",
        detail: "방금 발급한 PAT를 등록합니다. 역시 Protect + Mask 체크.",
        fields: [
          { label: "Key", value: "GHCR_PAT" },
          { label: "Value", value: "(위에서 발급한 PAT 값)" },
        ],
      });
    }
  }

  steps.push({
    title: `레포 루트에 ${fileLabel} 파일을 만들고 아래 내용을 그대로 붙여넣기`,
    detail:
      ciSystem === "jenkins"
        ? "Jenkins 멀티브랜치 파이프라인이 이 파일을 자동으로 찾습니다. Freestyle 잡이면 Pipeline script에 그대로 붙여넣어도 됩니다."
        : "",
    code: snippet,
    copyLabel: "설정 내용",
  });

  return steps;
}

// private 레포(또는 자동 연동을 원치 않는 공개 레포)는 자동으로 커밋해주지 않는다 —
// 사용자가 직접 두 단계만 하면 끝나는 안내문. 자동 연동이 실제로 커밋하는 워크플로와
// 똑같은 내용이라, "안내대로 했는데 자동 연동이랑 다르다"는 혼란이 없다.
//
// GitHub Actions 외의 CI는 자동 연동(OAuth로 워크플로 커밋) 대상이 아니라 전부
// 수동 안내다. "어느 프레임워크인지"는 이미지가 알아서 찾아서 안 갈라도 되지만,
// CI 시스템별 문법과 — 이미지가 private일 때 docker pull 인증 방법 — 은 실제로
// 다르므로 그 두 축만 선택지로 둔다.
export default function CiSetupGuide({ fullName, ciToken, reportUrl }: Props) {
  const [ciSystem, setCiSystem] = useState<CiSystem>("github");
  const [isPrivate, setIsPrivate] = useState(false);

  const steps = buildSteps(ciSystem, isPrivate, fullName, ciToken, reportUrl);

  return (
    <Box>
      <div>
        <strong>{fullName}</strong> — CI 수동 설정
      </div>
      <Note>
        별도 서버 필요 없음 — 아래 <code>docker run</code>이 어느 CI에서든 그대로 실행됩니다.
        어느 언어/빌드 도구를 쓰는지도 몰라도 됩니다 — 이미지가 레포 안의 의존성 파일을
        알아서 찾습니다.
      </Note>
      <Note>
        반입 금지 항목을 찾으면 이 스텝이 실패(exit code 1)해서 워크플로가 "실패"로 표시됩니다 —
        여기까지는 자동입니다. 다만 그것만으로는 머지가 막히지 않습니다 — 레포{" "}
        <strong>Settings → Branches → Branch protection rules</strong>에서 이 체크를{" "}
        <strong>Require status checks to pass</strong>에 추가해야 실제로 머지가 막힙니다
        (private 레포는 GitHub Pro 필요).
      </Note>

      <TabRow>
        {(Object.keys(CI_LABELS) as CiSystem[]).map((key) => (
          <Tab key={key} $active={ciSystem === key} onClick={() => setCiSystem(key)}>
            {CI_LABELS[key]}
          </Tab>
        ))}
      </TabRow>

      <PrivateToggle>
        <input
          type="checkbox"
          checked={isPrivate}
          onChange={(e) => setIsPrivate(e.target.checked)}
        />
        GHCR 이미지(ossguard-license-gate / ossguard-typosquat-guard)가 private입니다
      </PrivateToggle>

      {ciSystem !== "github" && (
        <Note>
          커밋/브랜치는 {CI_LABELS[ciSystem]}의 기본 변수를 그대로 매핑해서 채워집니다. 다만 "실행
          링크"는 GitHub Actions 러너 주소 형식으로만 만들어지는 값이라 {CI_LABELS[ciSystem]}에서는
          비어 있습니다 — 알려진 한계입니다.
        </Note>
      )}

      {steps.map((step, i) => (
        <div key={i}>
          <Step>
            {i + 1}. {step.title}
          </Step>
          {step.detail && <div style={{ fontSize: "0.82rem" }}>{step.detail}</div>}
          {step.fields?.map((f) => (
            <FieldRow key={f.label}>
              {f.label}: <code>{f.value}</code>
            </FieldRow>
          ))}
          {step.code && (
            <>
              <Code>{step.code}</Code>
              <CopyButton onClick={() => copy(step.code as string, step.copyLabel ?? "값")}>
                {step.copyLabel ?? "값"} 복사
              </CopyButton>
            </>
          )}
        </div>
      ))}
    </Box>
  );
}
