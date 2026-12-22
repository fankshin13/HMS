# 배포·운영 가이드

## 1. 결론 (제안)
- **1단계(지금~안정화): Fly.io 운영 대행** — 웹(Next.js)·워커(Python) 두 컨테이너를 도쿄(`nrt`) 지역에 올린다. Supabase(ap-northeast-1, 도쿄)와 같은 지역이라 DB·스토리지 왕복 지연이 작다.
- **2단계(기능 완료 후): 사내 클라우드 VM 이관** — 같은 Dockerfile 두 개를 Docker Compose + systemd 로 그대로 띄운다. 코드·이미지 변경 없이 환경 변수만 옮긴다.
- 데이터(DB·인증·파일)는 두 단계 모두 Supabase 에 남는다. 이관 대상은 **실행 서버(무상태)** 뿐이라 롤백이 쉽다.

| 구성 요소 | 1단계 (Fly.io) | 2단계 (사내 VM) |
|---|---|---|
| 웹 앱 | `hms-web` 앱, 1대 상시 + 자동 확장 | `web` 컨테이너, 사내 L7/Nginx 뒤 (TLS 종료) |
| 진단 워커 | `hms-worker` 앱, 1~3대 | `worker` 컨테이너, `--scale worker=N` |
| DB·인증·저장소 | Supabase (변경 없음) | Supabase (변경 없음) |
| 시크릿 | `fly secrets` | `deploy/.env` (권한 600, root 소유) |
| 배포 파일 | `deploy/fly/*.toml` | `deploy/compose.yaml`, `deploy/hms.service` |

> 비용은 머신 크기·대수·트래픽에 따라 달라지므로 Fly.io 공식 요금표로 확정한다. 기본안: 웹 shared-cpu-1x/512MB 1대, 워커 shared-cpu-4x/8GB 1대(대량 진단 시기만 3대). 자산 200대 규모 차수의 보고서 생성에 약 5GB 가 필요해 2GB 에서 올렸다.

## 2. 이미지
| 이미지 | Dockerfile | 기반 | 특징 |
|---|---|---|---|
| 웹 | `frontend/Dockerfile` (컨텍스트: 저장소 루트) | node:22-bookworm-slim | Next.js standalone, `node` 사용자, 약 420MB |
| 워커 | `backend/Dockerfile` (컨텍스트: `backend`) | ubuntu:24.04 + Python 3.11(uv) | WeasyPrint·Pango·HarfBuzz·Noto Sans CJK KR, UID 10001, 약 1.2GB |

- 두 컨테이너 모두 **읽기 전용 루트 파일시스템 + /tmp tmpfs + 권한(capability) 전부 제거** 상태에서 동작을 확인했다(웹 응답 200, 워커 한글 PDF 생성·글꼴 임베딩 확인).
- `NEXT_PUBLIC_*` 두 값은 브라우저 번들에 들어가는 **공개 값**이라 빌드 인자로 넣는다. `SUPABASE_SERVICE_ROLE_KEY`·`DATABASE_URL`·`INVITATION_TOKEN_SALT`·`PASSWORD_HISTORY_KEY` 는 **실행 시 환경 변수로만** 주입하고 이미지·저장소·로그에 남기지 않는다.
- 보고서 글꼴을 Pretendard 로 바꾸려면 글꼴 파일을 볼륨으로 붙이고 `REPORT_FONT_DIR` 을 지정한다(없으면 Noto Sans CJK KR).

## 3. 1단계: Fly.io 배포
서비스 주소: https://hmva.fly.dev (웹 앱 `hmva`, 워커 앱 `hmva-worker`, 조직 `hms_dev`).

### 3-1. 권장: GitHub Actions 로 배포
1. Fly 조직 배포 토큰을 저장소 Settings → Secrets and variables → Actions 에 `FLY_API_TOKEN` 으로 등록(`production` 환경 사용 시 그 환경에 등록).
2. Fly 대시보드에서 워커 앱 시크릿(`DATABASE_URL`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`) 입력. 웹 앱에도 `SUPABASE_SERVICE_ROLE_KEY` 가 필요하다(로그인 확인·계정관리, 3-5 참고). `INVITATION_TOKEN_SALT` 는 두 앱에 같은 값으로 이미 대기(staged) 상태.
3. Actions → "Deploy to Fly.io" → Run workflow → 대상(web / worker / both) 선택.
- 웹 공개 값(`NEXT_PUBLIC_*`)은 `deploy/fly/web.toml` 의 `[build.args]` 에 있다.

### 3-2. 직접 배포 (flyctl 이 설치된 PC, 저장소 루트에서)
사전: `flyctl` 설치·로그인, 앱 이름 확정(`deploy/fly/*.toml` 의 `app`).

```bash
fly apps create hms-web
```
```bash
fly apps create hms-worker
```
```bash
fly secrets set -c deploy/fly/web.toml APP_URL=https://<도메인> SUPABASE_SERVICE_ROLE_KEY=<값> PASSWORD_HISTORY_KEY=<임의의 긴 값>
```
```bash
fly secrets set -c deploy/fly/worker.toml DATABASE_URL=<값> SUPABASE_URL=https://<ref>.supabase.co SUPABASE_SERVICE_ROLE_KEY=<값>
```
```bash
fly deploy -c deploy/fly/web.toml --dockerfile frontend/Dockerfile .
```
```bash
cd backend && fly deploy -c ../deploy/fly/worker.toml --dockerfile Dockerfile
```

- 웹 배포에는 `--build-arg` 를 붙이지 않는다. Supabase 주소·공개 키는 `deploy/fly/web.toml` 의 `[build.args]` 에 있고, 명령줄 값이 이를 덮어쓴다(자리 표시 값이 들어가면 상태 확인 시간 초과로 배포 실패).
- 배포 확인: `curl -s https://hmva.fly.dev/api/health` → 200, `"status":"ok"`.
- `DATABASE_URL` 은 Supabase 대시보드의 **Session pooler(세션 풀러, 접속 중계기)** 주소를 쓴다(워커는 장시간 연결 + `for update skip locked` 대기열).
- 배포 후 Supabase Auth 의 사이트 URL·리디렉션 URL(`<APP_URL>/auth/callback`)을 실제 도메인으로 등록한다.
- 대량 진단 시기: `fly scale count 3 -c deploy/fly/worker.toml` (끝나면 1로).

### 3-3. 비밀번호 재설정 메일 발송 (Resend → Supabase SMTP)
Supabase 기본 메일은 시간당 발송량이 매우 적고 프로젝트 팀원 주소로만 보낼 수 있어 운영에 쓰지 않는다.
1. Resend 가입 → API Keys 에서 **Sending access** 키 발급(값은 Supabase 화면에만 입력).
2. Supabase → Authentication → Emails → SMTP Settings → Enable custom SMTP:
   Host `smtp.resend.com`, Port `465`, Username `resend`, Password = Resend API 키,
   Sender email = 인증된 도메인의 주소, Sender name = `HMS 취약점 진단`.
3. Supabase → Authentication → Rate Limits 에서 이메일 발송 한도를 운영 규모에 맞게 조정.
- 발신 도메인을 인증하지 않으면 Resend 는 시험용 주소(`onboarding@resend.dev`)로 **Resend 가입 계정 본인 메일에만** 보낼 수 있다. 운영 전에는 별도 도메인을 인증(SPF·DKIM DNS 등록)해야 한다.
- 발송 한도 초과·연속 요청 시 화면은 "1시간 뒤 다시 시도" / "N초 뒤 다시 요청" 으로 안내한다(`frontend/lib/auth/otp-errors.ts`).

### 3-5. 아이디·비밀번호 로그인 + OTP 2차 인증 (계정관리)
로그인은 **아이디 + 비밀번호 → OTP 앱 6자리 인증** 2단계다. 메일은 비밀번호 찾기에만 쓴다. 정책(ISMS-P 2.5.4):
3종류 조합 8자 이상 또는 2종류 조합 10자 이상, 5회 연속 실패 시 잠금(소유자가 해제), 90일마다 변경, 최근 4개 재사용 금지,
임시 비밀번호는 첫 로그인 때 변경. 2차 인증(AAL2)을 마치지 않은 세션은 DB(요청 전 검사 함수)와 저장소 정책에서 모두 거부된다.

**전환 순서 (한 번만)**
1. 웹 앱 시크릿: `SUPABASE_SERVICE_ROLE_KEY`(워커와 같은 값), `PASSWORD_HISTORY_KEY`(임의의 32자 이상 값, 바꾸면 기존 이력과 비교 불가).
   ```bash
   fly secrets set -c deploy/fly/web.toml SUPABASE_SERVICE_ROLE_KEY=<값> PASSWORD_HISTORY_KEY=<값>
   ```
2. Supabase → Authentication 설정
   - Sign In / Providers → Email: **Allow new users to sign up 끔**(계정은 소유자만 생성), **Secure password change 끔**(현재 비밀번호 확인은 웹이 함), 최소 길이 8.
   - Multi-Factor → **TOTP 사용(Enabled)** 확인.
   - URL Configuration → Redirect URLs 에 `<APP_URL>/auth/callback` 이 있는지 확인(비밀번호 찾기 메일 복귀 주소).
3. 마이그레이션 `20261215090000_password_login.sql` 적용 → 기존 사용자는 이메일 앞부분이 아이디가 된다(예: `hong@…` → `hong`).
4. 웹 배포(Actions → Deploy to Fly.io → web).
5. 기존 사용자 안내: 로그인 화면 → **비밀번호를 잊으셨나요?** → 아이디·이메일 입력 → 메일 링크 → OTP 앱 등록 → 새 비밀번호.
   아이디 목록은 설정 → 계정 관리에서 확인한다.

**새 워크스페이스 첫 소유자**: `backend` 에서 `uv run python -m scripts.provision_owner --tenant-name … --owner-name … --owner-username … --owner-email …`
(환경 변수 `DATABASE_URL`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`) → 출력된 임시 비밀번호를 본인에게만 전달.
이후 계정은 소유자가 설정 → 계정 관리에서 만든다(임시 비밀번호는 생성·초기화 직후 한 번만 표시).

**문제 해결**
- "계정이 잠겼습니다": 소유자가 계정 관리 → 관리 → 잠금 해제(또는 비밀번호 초기화 — 잠금도 풀림).
- 휴대폰 분실·교체: 다른 소유자가 2차 인증 초기화 → 다음 로그인 때 OTP 앱 재등록. 소유자가 1명뿐이면 Supabase 대시보드 → Authentication → Users → 해당 사용자 → MFA factors 삭제.
- 접속·작업 기록(설정)에 `로그인 실패`, `계정관리` 분류로 남는다.

**계정 보안 보강 (마이그레이션 `20261217090000_account_security_hardening.sql`)**
- 장기 미사용 잠금: 매일 09:20(한국 시간) 예약 작업 `hms-lock-inactive-accounts` 가 90일 넘게 로그인하지 않은 활성 계정을 잠근다.
  기준 = 마지막 로그인·계정 생성·잠금 해제(재개·비밀번호 초기화 포함) 중 늦은 때. 잠금이 풀리지 않은 마지막 소유자는 잠그지 않는다.
  계정 관리 목록에 `잠김(90일 미사용)` 으로 보이고, 소유자가 잠금 해제하면 그때부터 다시 90일을 센다.
- 즉시 접속 차단: 정지·잠금·비밀번호 초기화·2차 인증 초기화(권한 검토의 비활성화 포함) 때 그 사용자의 로그인 세션을 지운다.
  DB 는 지워진 세션의 요청을 바로 거부하고, 웹은 1분 안에 로그아웃 화면으로 보낸다.
- 이전 접속 표시: 로그인 직후 화면 위에 이전 접속 일시·IP 와 그 뒤 로그인 실패 횟수를 한 번 보여준다(실패가 있으면 주의 표시).

### 워커 시작 점검
워커는 시작할 때 비공개 버킷(`diagnostic-raw`, `reports`) 정보를 service role 키로 읽어 본다. 실패하면
`시작 점검 실패: … SUPABASE_SERVICE_ROLE_KEY …` 를 로그에 남기고 종료하므로(Fly 는 재시작 반복),
Fly 대시보드 → `hmva-worker` → Live Logs 에서 바로 원인을 볼 수 있다. 키 값은 로그에 남기지 않는다.

### 3-4. 장애 알림 (분석 실패·보고서 실패·워커 중단 → 소유자·작업자 메일)
- 감지: DB 트리거(실패 시 즉시)와 워커 생존 신호(1분마다 `private.worker_heartbeats`)를
  Supabase 예약 작업(pg_cron)이 5분마다 확인 — 10분 넘게 신호가 없으면 '중단', 다시 오면 '복구' 메일 1통씩.
- 발송: 예약 작업이 1분마다 대기열(`private.alert_outbox`)을 Resend API 로 보낸다(pg_net). 받는 사람마다 따로 보내 서로의 주소가 보이지 않는다.
- 메일 키는 **Supabase Vault 에만** 둔다(워커·웹에는 없음).
  1. Resend → API Keys → 새 키(권한 **Sending access**, 도메인 `mail.hmskorea.co.kr` 로 제한).
  2. Supabase → Project Settings → Vault → **Add new secret**: 이름 `resend_alert_api_key`, 값 = 1번 키.
  3. 설정값(운영자가 1회): `insert into private.alert_settings values ('app_url','https://hmva.fly.dev'), ('alert_from','HMS 취약점 진단 <no-reply@mail.hmskorea.co.kr>');`
- 키나 설정이 없으면 알림은 보내지 않고 대기열에 남는다(키를 넣으면 다음 1분 안에 발송). 5번 실패한 알림은 `last_error` 에 사유가 남는다.
- 점검: `select kind, created_at, sent_at, last_error from private.alert_outbox order by id desc limit 10;`
- 조치 기한 알림(`hms-remediation-reminders`, 매일 09:00 KST): 담당자별 하루 한 통. 기한 3일 전 1회, 기한 초과 시 7일마다. 담당자 없는 과제·완료·위험 수용은 제외.
- 정기 진단 일정(`hms-assessment-schedule`, 매일 09:10 KST 확인): 매월 1일 이번 달 진단 대상·기한 초과 서버 요약, 그 밖의 월요일에는 기한 초과 서버가 있으면 소유자·작업자에게 알림. 주기 기준은 설정 > 진단 주기, 서버별 예외는 자산 목록.
- 사용자 권한 검토(`hms-access-review`, 매일 09:15 KST): 현재 분기 검토 건을 만들고(활성·초대 중 계정 스냅숏), 분기 마지막 달 1일·월요일에 미완료면 소유자에게 알림.
- 위험 수용 만료(`hms-risk-expiry`, 매일 09:05 KST): 만료 14일 전 담당자·소유자에게 1회, 만료일에 '미조치'로 재개(새 기한)하고 알림. 승인 요청(소유자에게)·결과(요청자에게) 메일은 요청·결정 즉시 대기열에 들어간다.

### 3-6. LLM 맞춤 조치 요약 (선택, 기본 꺼짐)
- 워크스페이스 설정이 '끔'이면 워커는 외부를 호출하지 않는다. 켤 때만 아래 시크릿을 워커에 넣는다(웹 앱에는 넣지 않는다).
- 상용(Claude API): `COMMERCIAL_LLM_API_KEY` — Anthropic Console 에서 만든 키. 저장소·로그·화면에 남기지 않는다.
- 격리(사내 모델): `ISOLATED_LLM_ALLOWED_HOSTS`(쉼표로 구분한 호스트 이름, 예: `llm.internal.example.com`)와 필요하면 `ISOLATED_LLM_API_KEY`. 화면에 넣은 주소라도 이 목록에 없으면 호출하지 않는다.

```bash
fly secrets set -c deploy/fly/worker.toml COMMERCIAL_LLM_API_KEY=<값>
```

- Opus 5.6 은 Anthropic 의 30일 데이터 보관 조건이 필요하다. 무보관(ZDR) 계약이면 화면에서 다른 모델을 고르거나 격리 방식을 쓴다.

## 4. 2단계: 사내 클라우드 VM 이관
VM 권장 사양: 2 vCPU / 4GB 이상(워커 3대 병렬 시 4 vCPU / 8GB), Ubuntu 24.04 LTS, Docker Engine + Compose v2.
아웃바운드 허용: `<ref>.supabase.co`(HTTPS 443), Supabase 풀러(5432 또는 6543). 인바운드: 사내 L7 → VM 3000 만.

```bash
sudo git clone <저장소> /opt/hms
```
```bash
sudo install -m 600 -o root -g root deploy/env.example /opt/hms/deploy/.env
```
(`/opt/hms/deploy/.env` 에 값 입력)
```bash
cd /opt/hms && sudo docker compose -f deploy/compose.yaml --env-file deploy/.env up -d --build
```
```bash
sudo cp /opt/hms/deploy/hms.service /etc/systemd/system/ && sudo systemctl enable --now hms
```

전환 순서(무중단에 가깝게):
1. VM 에서 웹·워커 기동 → 사내 주소로 로그인·업로드·보고서 생성까지 확인.
2. Fly 워커를 0대로(`fly scale count 0 -c deploy/fly/worker.toml`) — 대기열은 DB 에 있으므로 VM 워커가 이어받는다.
3. DNS(또는 사내 L7)를 VM 으로 전환 → Supabase Auth 리디렉션 URL 갱신.
4. 1~2주 병행 관찰 후 Fly 앱 삭제, Fly 시크릿 폐기 후 **service role 키 재발급(rotate)**.

## 5. 운영 점검 (ISMS-P 관점)
- 접근통제: 운영 콘솔(Fly·Supabase) 계정 MFA, 최소 인원. VM 은 SSH 키 + 사내 점프 서버 경유.
- 시크릿: 시크릿 저장소 외 보관 금지, 담당자 변경·이관 시 재발급. 로그에 출력하지 않는다(코드는 오류 코드만 기록).
- 로그: `fly logs` / `docker compose logs` 를 사내 로그 수집기로 전송, 보존 기간은 사내 정책에 맞춘다.
- 백업: DB·저장소는 Supabase 백업 정책(요금제별)을 확인하고, 필요하면 정기 `pg_dump` 를 사내 백업 체계로.
- 원본 진단 로그: 제로 리텐션(보고서 다운로드 후 파기 / 기한 만료 시 워커가 자동 파기) 동작을 이관 후에도 확인.
- 패치: 기반 이미지 월 1회 재빌드(보안 업데이트 반영).
