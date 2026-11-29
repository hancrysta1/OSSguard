# 배포 — Oracle Cloud(백엔드) + Vercel(프런트) 하이브리드

> 2026-11-29. 지금까지는 로컬 환경 + 임시 cloudflared 터널로만 돌렸다(README "배포는 아직
> 안 했다" 참고). 이 문서는 그걸 실제로 상시 접근 가능한 상태로 옮기는 작업 순서다.

## 왜 이 구조인가

완전 서버리스(예: Ollama → 외부 LLM API)로 가면 "코드를 외부로 안 보낸다"는 설계 원칙이
깨진다. 그래서 **LLM이 필요한 백엔드 전체(backend/worker/redis/ollama)는 Oracle Cloud
VM 하나에**, **상태가 없는 프런트엔드는 완전 무료 정적 호스팅에** 올리는 하이브리드로 간다.

이 프로젝트는 실사용자가 있는 서비스가 아니라 포트폴리오/데모용이라, VM을 24시간
상시 켜둘 필요는 없다고 판단했다. Oracle Always Free는 켜놔도 꺼놔도 과금이 0원이라
"비용 낭비"는 아니지만, 아무도 안 보는 동안 인터넷에 노출된 서버를 계속 패치·모니터링해야
하는 **운영 부담과 노출 표면**은 실제로 든다. 그래서 **VM은 평소엔 꺼두고, 데모·면접처럼
실제로 보여줄 일이 있을 때만 켠다** — Oracle 콘솔에서 Stop/Start 몇 초면 된다("평소 운영 —
켜고 끄기" 섹션 참고).

| 구성 요소 | 올라가는 곳 | 이유 |
|---|---|---|
| backend, worker, sandbox-worker, redis, ollama | Oracle Cloud Always Free VM (Ampere A1), 필요할 때만 Start | 로컬 LLM 필요(코드 외부 전송 금지 원칙), Always Free는 꺼놔도 과금 0원 |
| frontend (React/Vite 정적 빌드) | Vercel | 상태 없음 → 완전 무료 정적 호스팅이 더 적합, GitHub 연동시 자동 배포 |

비용은 **0원**이 목표다. Oracle Always Free와 Vercel 무료 플랜 모두 카드 등록은 요구하지만
(신원 확인용) 이 사용량에서는 과금되지 않는다.

---

## 1단계 — Oracle Cloud 계정 생성 (직접 해야 함)

[cloud.oracle.com/free](https://www.oracle.com/cloud/free/)에서 가입. 이메일 인증 +
휴대폰 인증 + 카드 등록(해외 결제 가능한 카드 필요, Always Free 사용량은 과금 안 됨)이
필요하다. **Home Region은 가입 후 바꿀 수 없으니** 신중히 고르되, Ampere A1(Always Free)
재고가 자주 소진되는 리전도 있어서(한국 리전 포함) 가입 직후 바로 안 되면 몇 시간~며칠
뒤 재시도하는 게 일반적이다.

## 2단계 — VM 인스턴스 생성

콘솔 → Compute → Instances → Create Instance.

- **Image**: Canonical Ubuntu 22.04 (Always Free eligible로 표시된 것)
- **Shape**: `VM.Standard.A1.Flex` 선택 → OCPU 3개, Memory 18GB 정도로 설정
  (Always Free 한도는 Ampere A1 합산 4 OCPU/24GB — 뒤에 나올 sandbox-worker 분리용으로
  1 OCPU/6GB를 남겨두는 걸 권장)
- **SSH 키**: 로컬에 없으면 `ssh-keygen -t ed25519 -f ~/.ssh/ossguard-oracle` 로 생성해서
  public key를 등록
- 생성 중 "Out of capacity" 에러가 뜨면 다른 Availability Domain으로 재시도 — 이 리전의
  Ampere A1 재고가 그 순간 소진된 것일 뿐, 설정 문제가 아니다

생성되면 **Public IP**를 받는다.

> **중요**: 기본값인 Ephemeral Public IP는 인스턴스를 Stop/Start하면 **IP가 바뀐다** —
> 평소에 꺼두는 이 구조에서는 켤 때마다 DNS를 다시 설정해야 하는 셈이라 불편하다.
> 생성 시(또는 나중에) Networking 탭에서 **Reserved Public IP**로 바꿔두면 Stop/Start와
> 무관하게 같은 IP를 유지한다 — 6단계에서 DuckDNS에 한 번만 연결해두면 그 뒤로는 손댈
> 일이 없다.

### 흔한 함정 — 방화벽이 두 군데다

포트를 열어도 접속이 안 되면, Oracle Cloud는 보통 **두 겹**으로 막혀 있다:

1. 콘솔의 VCN → Security List(또는 NSG)에서 Ingress Rule로 80/443(그리고 디버깅용
   8000)을 열어야 한다.
2. VM 안에도 `iptables`가 따로 걸려 있는 이미지가 있다 — `sudo iptables -L INPUT -n`으로
   확인하고, 막혀 있으면 `sudo iptables -I INPUT -p tcp --dport 443 -j ACCEPT` 식으로
   OS 레벨에서도 열어줘야 한다. 콘솔만 열고 이 단계를 놓쳐서 "포트는 열었는데 왜 안 되지"
   하는 경우가 많다.

## 3단계 — VM 초기 설정

```bash
ssh -i ~/.ssh/ossguard-oracle ubuntu@<PUBLIC_IP>

sudo apt update && sudo apt install -y docker.io docker-compose-v2 nginx certbot python3-certbot-nginx
sudo usermod -aG docker ubuntu
# 재로그인해서 docker 그룹 적용
```

## 4단계 — 코드 가져오기

저장소가 비공개라 일반 `git clone`은 안 된다. Fine-grained Personal Access Token(이
저장소만, 읽기 전용)을 만들어서:

```bash
git clone https://<username>:<PAT>@github.com/hancrysta1/OSSguard.git
cd OSSguard
```

## 5단계 — `.env` 작성

`.env.example`을 복사해서 실제 값을 채운다. 로컬 개발용과 다른 값이 필요한 항목:

```bash
OSSGUARD_JWT_SECRET=$(openssl rand -hex 32)   # 로컬과 다른 값으로 새로 생성
OSSGUARD_GITHUB_CLIENT_ID=...
OSSGUARD_GITHUB_CLIENT_SECRET=...
OSSGUARD_GITHUB_REDIRECT_URI=https://api.<domain>/auth/github/callback
OSSGUARD_FRONTEND_URL=https://<vercel-project>.vercel.app
OSSGUARD_PUBLIC_API_URL=https://api.<domain>
```

## 6단계 — 도메인 + TLS

직접 결제형 도메인이 없어도 된다. [DuckDNS](https://www.duckdns.org)(무료)에서
`ossguard-api.duckdns.org` 같은 서브도메인을 만들어 VM의 Public IP로 A 레코드를 건다.

nginx 리버스 프록시 + certbot:

```nginx
# /etc/nginx/sites-available/ossguard
server {
    listen 80;
    server_name ossguard-api.duckdns.org;
    location / {
        proxy_pass http://localhost:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

```bash
sudo ln -s /etc/nginx/sites-available/ossguard /etc/nginx/sites-enabled/
sudo certbot --nginx -d ossguard-api.duckdns.org
```

## 7단계 — 스택 실행

```bash
docker compose up -d --build
docker compose exec ollama ollama pull llama3.2:1b
docker compose ps   # 전부 Up인지 확인
curl https://ossguard-api.duckdns.org/docs   # 200인지 확인
```

(이미 `docker-compose.yml`의 모든 서비스에 `restart: unless-stopped`를 넣어뒀다 — VM이
재부팅되거나 컨테이너가 죽어도 자동으로 다시 뜬다. 처음엔 이 설정이 없어서, 서버가 상시
켜져 있다는 가정 자체가 성립하지 않았었다.)

## 8단계 — GitHub OAuth App 콜백 갱신

[github.com/settings/developers](https://github.com/settings/developers) → 해당 OAuth
App → Authorization callback URL을 `https://ossguard-api.duckdns.org/auth/github/callback`
로 갱신(5단계의 `OSSGUARD_GITHUB_REDIRECT_URI`와 정확히 일치해야 한다).

## 9단계 — 프런트엔드를 Vercel에 배포

1. [vercel.com](https://vercel.com) 가입(GitHub 계정으로) → New Project → 이 저장소 선택
2. **Root Directory**를 `frontend`로 지정(모노레포라 전체 루트가 아님)
3. Build Command `npm run build`, Output Directory `dist` (Vite 기본값, 자동 감지됨)
4. Environment Variables:
   ```
   VITE_API_BASE_URL=https://ossguard-api.duckdns.org
   VITE_WS_BASE_URL=wss://ossguard-api.duckdns.org
   ```
5. Deploy → 배포된 `*.vercel.app` 주소를 5단계 `OSSGUARD_FRONTEND_URL`에 반영하고 VM에서
   `docker compose up -d backend`로 재적용

## 10단계 — 끝단 검증

- [ ] Vercel 주소 접속 → GitHub 로그인 → 콜백이 Oracle 도메인을 거쳐 성공
- [ ] 마이페이지에서 "직접 검색" 분석이 끝까지 돈다 (Ollama 응답 포함)
- [ ] 외부 레포 CI 연동 버튼으로 워크플로를 커밋하고, 실제 GitHub Actions에서 성공 +
      스냅샷이 Oracle 서버로 들어오는지 확인
- [ ] VM을 재부팅해보고 컨테이너들이 `restart: unless-stopped`로 알아서 다시 뜨는지 확인

---

## 평소 운영 — 켜고 끄기

평소엔 인스턴스를 **Stop**해두고, 보여줄 일이 있을 때만 **Start**한다.

- 콘솔 → Compute → Instances → 해당 인스턴스 → Stop / Start (CLI로는
  `oci compute instance action --instance-id <ID> --action STOP|START`)
- Reserved Public IP를 썼다면(2단계) IP·DNS는 그대로라 Start 후 몇 분 안에 다시
  `https://ossguard-api.duckdns.org`로 접속 가능해진다 — docker 서비스들은
  `restart: unless-stopped`라 별도 명령 없이 자동으로 올라온다
- Vercel 프런트엔드는 정적 호스팅이라 항상 켜져 있다 — VM이 꺼진 동안 접속하면 API 호출만
  실패하고(로그인/분석 불가) 페이지 자체는 뜬다

**주의할 점**: 연결해둔 외부 레포의 GitHub Actions CI는 VM이 꺼진 동안 돌면 백엔드에 결과를
못 보낸다(이전에 겪은 "Connection refused"와 같은 증상). 상시 연동이 필요한 레포가 있다면
그 레포는 VM을 켜둔 시간에만 커밋하거나, 아예 그 레포에 대해서는 VM을 상시 켜두는 걸
감안해야 한다 — 데모용으로는 문제 없지만, "CI 연동이 항상 동작한다"고 말하려면 이 트레이드
오프를 염두에 둘 것.

---

## 선택 — RFC-0002의 호스트 분리 요건까지 만족하려면

[RFC-0002](RFC-0002-sandbox-worker.md) §10은 `sandbox-worker`(패키지를 실제로 격리
컨테이너에 설치해보는 동적 분석 워커)를 운영 환경에서는 메인 backend/worker와 **다른
호스트**에 둬야 한다고 규정한다 — `docker.sock`에 접근하는 프로세스라 격리가 뚫리면 그
호스트 자체가 위험해지기 때문이다. 위 단계까지만 하면 `sandbox-worker`도 같은 VM 안에
있어서 이 요건을 충족하지 못한다.

Always Free는 Ampere A1을 최대 4개 인스턴스까지 나눠 쓸 수 있으므로, 2단계에서 남겨둔
1 OCPU/6GB로 두 번째 VM을 만들어 `sandbox-worker`만 거기서 돌리고, 메인 VM의 Redis에
(VCN 내부 프라이빗 IP로, 외부에는 안 열고) 연결하면 추가 비용 없이 이 요건을 만족시킬 수
있다. 지금 당장 필수는 아니라 1차 배포 이후로 미뤄도 된다.
