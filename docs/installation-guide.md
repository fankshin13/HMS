# {{제품명}} 설치 가이드 (SaaS · 온프레미스)

도입 방식별 준비 사항, 설치 절차, 첫 계정 만들기, 정상 동작 확인 방법을 안내합니다.
화면 사용법은 [사용자 매뉴얼](user-manual.md), 제품 개요는 [제품 소개서](product-overview.md)를 봅니다.

> 이 문서의 모든 값(`<...>`, `{{...}}`)은 예시 자리표시자입니다. 실제 비밀번호·키·토큰은 문서, 메신저, 저장소에 적지 않습니다.

---

## 1. 구성 요소와 도입 방식

| 구성 요소 | 역할 |
|---|---|
| 웹(Next.js) | 화면과 API. 로그인 확인, 업로드 검사, 보고서 다운로드 |
| 워커(Python 3.11) | 결과 파일 파싱·자동 판정·위험 점수, 보고서(DOCX·PDF·HWPX) 생성, 보존 기한 관리, 알림 발송 |
| Supabase | PostgreSQL(데이터·예약 작업), 인증(아이디·비밀번호 + OTP), 파일 저장소(원본 로그·보고서·증빙) |

웹과 워커는 상태를 갖지 않으며 데이터는 모두 Supabase에 있습니다. 별도의 메시지 큐(Redis 등)는 쓰지 않고, 워커가 DB 대기열을 직접 읽습니다.

| 도입 방식 | 데이터 위치 | 실행 서버 | 해당 장 |
|---|---|---|---|
| SaaS | 공급사가 운영하는 Supabase(클라우드) | 공급사가 운영하는 웹·워커 | [2장](#2-saas-도입) |
| 온프레미스(폐쇄망) | 고객사 서버 한 대(Docker) | 같은 서버 | [3장](#3-온프레미스폐쇄망-설치) |

---

## 2. SaaS 도입

### 2.1 고객사가 준비할 것

| 항목 | 내용 |
|---|---|
| 접속 환경 | 최신 Chrome·Edge·Whale. 회사 방화벽에서 `{{서비스_주소}}`(HTTPS 443) 허용 |
| 접속 IP 목록(선택) | 회사 인터넷 출구 IP·VPN 출구 IP. 공급사가 접속 허용 목록에 등록하면 그 IP에서만 접속할 수 있습니다. |
| 첫 소유자 정보 | 워크스페이스(회사·조직) 이름, 소유자 이름·아이디·업무 메일 |
| OTP 앱 | 사용자마다 휴대폰 OTP 앱(Google Authenticator, Microsoft Authenticator 등) |
| 내부 승인 | 진단 결과 외부 저장에 대한 정보보호 승인. 업로드 전 사설 IP·계정명은 브라우저에서 가명 처리됩니다. |

### 2.2 시작 절차

1. **워크스페이스 개설(공급사)**: 공급사가 아래 명령으로 워크스페이스와 첫 소유자 계정을 만듭니다. 출력되는 임시 비밀번호는 소유자 본인에게만 안전한 경로로 전달합니다.
   ```bash
   cd backend && uv run python -m scripts.provision_owner --tenant-name "<회사·조직명>" --owner-name "<이름>" --owner-username <아이디> --owner-email <메일>
   ```
   필요한 환경 변수: `DATABASE_URL`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`
2. **첫 로그인(소유자)**: `{{서비스_주소}}/auth/login`에서 아이디·임시 비밀번호로 로그인 → OTP 앱 등록(QR 코드) → 6자리 확인 → 새 비밀번호 설정.
3. **기본 설정(소유자)**: 설정 메뉴에서 위험도 정책, 진단 주기, 보고서 표기(회사명·로고·보안등급)를 정합니다.
4. **계정 만들기(소유자)**: 설정 → 계정 관리에서 작업자·열람자 계정을 만들고, 생성 직후 한 번만 표시되는 임시 비밀번호를 본인에게 전달합니다.
5. **첫 진단**: 스크립트 센터에서 스크립트를 내려받아 대상 서버에서 실행 → 진단 차수 등록에서 결과 파일 업로드 → 점검 항목 확인 → 보고서 생성.

### 2.3 공급사 운영 참고

SaaS 운영(배포, 시크릿, 장애 알림, 백업)은 저장소의 [배포·운영 가이드](deploy.md)를 따릅니다. 요약:

- 웹·워커 컨테이너는 Fly.io 도쿄 지역, Supabase는 같은 지역(ap-northeast-1)에서 운영합니다.
- 배포는 GitHub Actions의 "Deploy to Fly.io" 워크플로(대상 web / worker / both) 또는 `fly deploy`로 합니다.
- 시크릿은 `fly secrets`로만 넣습니다. 이미지·저장소·로그에 남기지 않습니다.

---

## 3. 온프레미스(폐쇄망) 설치

인터넷이 막힌 내부망 서버 한 대에 설치합니다. 번들 하나(`hms-onprem-<버전>.tar`)에 필요한 이미지와 설정이 모두 들어 있고, 설치·운영 중 외부로 나가는 통신이 없습니다.
**상세 절차와 운영(로그, 업데이트, 백업·복구)은 [폐쇄망 설치·운영 가이드](onprem-install-guide.md)가 기준입니다.** 이 장은 요약입니다.

### 3.1 사전 요구사항

| 항목 | 최소 | 권장 |
|---|---|---|
| CPU / 메모리 | 4코어 / 8GB | 8코어 / 16GB |
| 디스크 | 60GB | 200GB 이상(로그·보고서 보관량에 따라) |
| OS | Docker를 지원하는 64비트 Linux(x86_64) | Ubuntu 22.04/24.04 LTS, RHEL 9 계열 |
| 소프트웨어 | Docker Engine 24+, Docker Compose v2.20+, openssl, sha256sum | |
| 기타 | 접속 주소(예: `https://hms.<사내도메인>`), 사내 CA가 발급한 TLS 인증서 | 사내 메일 서버(비밀번호 재설정 메일용, 선택) |

### 3.2 설치 순서

1. **번들 만들기(인터넷 되는 빌드 PC, 저장소 루트)**
   ```bash
   deploy/onprem/scripts/build-bundle.sh
   ```
   결과물 `dist/hms-onprem-<버전>.tar`와 `.tar.sha256`을 승인된 매체로 반입합니다.
2. **반입 파일 확인과 압축 해제(폐쇄망 서버)**
   ```bash
   sha256sum -c hms-onprem-<버전>.tar.sha256
   ```
   ```bash
   tar -xf hms-onprem-<버전>.tar && cd hms-onprem-<버전>
   ```
3. **설정 파일 만들기**
   ```bash
   cp deploy/onprem/env.example deploy/onprem/.env && chmod 600 deploy/onprem/.env
   ```
   `APP_URL`, `ALLOWED_CLIENT_CIDRS`, `SMTP_*`를 채우고 시크릿 칸은 비워 둡니다(설치 스크립트가 난수로 채움). 항목 설명은 [폐쇄망 가이드 4-2](onprem-install-guide.md#4-2-설정-파일env).
4. **TLS 인증서 배치**: `deploy/onprem/certs/server.crt`, `server.key`(권한 600). 없으면 임시 자체 서명 인증서가 만들어지므로 운영 전에 교체합니다.
5. **설치 실행**
   ```bash
   sudo ./deploy/onprem/scripts/install.sh
   ```
   체크섬 확인 → 이미지 적재 → 빈 시크릿 생성 → 설정 확인(preflight) → DB·인증·REST·저장소 → 마이그레이션 → 웹·워커·proxy 순서로 기동합니다. 첫 기동은 DB 초기화로 1~5분 걸립니다.
6. **첫 소유자 계정 만들기**
   ```bash
   docker compose -f deploy/onprem/compose.yaml --env-file deploy/onprem/.env exec -e PYTHONPATH=/app worker python scripts/provision_owner.py --tenant-name "<회사·조직명>" --owner-name "<이름>" --owner-username <아이디> --owner-email <메일>
   ```
   이후 첫 로그인은 [2.2의 2~5단계](#22-시작-절차)와 같습니다.

### 3.3 정상 동작 확인

```bash
docker compose -f deploy/onprem/compose.yaml --env-file deploy/onprem/.env ps
```

```bash
curl -s --cacert deploy/onprem/certs/server.crt https://<APP_URL 호스트>/api/health
```

`{"status":"ok","services":{"auth":"up","database":"up","storage":"up"}}`가 나오면 정상입니다.

---

## 4. 환경 변수

### 4.1 저장소 `.env.example` 항목

| 이름 | 쓰는 곳 | 설명 |
|---|---|---|
| `DATABASE_URL` | 워커, 소유자 생성 스크립트 | PostgreSQL 접속 주소. SaaS는 Supabase **세션 풀러** 주소를 씁니다. 시크릿 |
| `REDIS_URL` | (예약, 현재 미사용) | 초기 설계의 메시지 큐 자리. 지금은 DB 대기열을 쓰므로 비워 둡니다. |
| `STORAGE_ENDPOINT_URL` · `STORAGE_ACCESS_KEY` · `STORAGE_SECRET_KEY` · `STORAGE_BUCKET_NAME` | (예약, 현재 미사용) | 초기 설계의 S3 호환 저장소 자리. 파일은 Supabase 저장소에 두므로 비워 둡니다. |
| `APP_SECRET_KEY` | (예약, 현재 미사용) | 비워 둡니다. |
| `INVITATION_TOKEN_SALT` | 웹, 워커 | 토큰 해시용 비밀 솔트. 웹과 워커에 같은 값. 시크릿 |
| `COMMERCIAL_LLM_API_KEY` | 워커(선택) | LLM 맞춤 조치 요약을 상용 모델로 쓸 때만. 시크릿 |
| `ISOLATED_LLM_API_KEY` · `ISOLATED_LLM_ALLOWED_HOSTS` | 워커(선택) | 사내 격리 LLM의 키(선택)와 허용 호스트(쉼표 구분) |
| `PORT` | 웹 | 웹 서버 포트(컨테이너 기본 3000) |
| `APP_URL` | 웹, 소유자 생성 스크립트 | 사용자 접속 주소(`https://`, 끝에 `/` 없음) |
| `NEXT_PUBLIC_API_URL` | (예약, 현재 미사용) | 화면과 API가 같은 주소를 쓰므로 비워 둡니다. |
| `NEXT_PUBLIC_SUPABASE_URL` | 웹(빌드) | Supabase 주소. 브라우저에 공개되는 값 |
| `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY` | 웹(빌드) | Supabase 공개 키. 브라우저에 공개되는 값 |
| `NODE_ENV` | 웹 | `production` |
| `PYTHON_ENV` | (예약, 현재 미사용) | 비워 둡니다. |
| `TZ` | 웹, 워커 | `Asia/Seoul`. 일정·알림·하루 한도 계산의 기준 시간대 |

### 4.2 서버 전용 추가 항목 (`backend/.env.example`, 웹 앱 시크릿)

| 이름 | 쓰는 곳 | 설명 |
|---|---|---|
| `SUPABASE_URL` | 워커, 웹 | Supabase 주소 |
| `SUPABASE_SERVICE_ROLE_KEY` | 워커, 웹 | 관리자 권한 키. 서버에만 둡니다. 시크릿 |
| `PASSWORD_HISTORY_KEY` | 웹 | 비밀번호 재사용 검사용 키(32자 이상). 바꾸면 기존 이력과 비교할 수 없습니다. 시크릿 |
| `REPORT_FONT_DIR` | 워커(선택) | 보고서 글꼴 폴더(Pretendard). 없으면 Noto Sans CJK KR |
| `ALLOWED_CLIENT_CIDRS` | 웹(선택) | 접속 허용 IP·대역(쉼표 구분). 비우면 제한 없음 |
| `SESSION_IDLE_MINUTES` · `SESSION_MAX_HOURS` | 웹(선택) | 세션 유휴(기본 30분)·최대(기본 12시간) 시간 |
| `TEST_DATABASE_URL` | 개발 PC 전용 | DB 테스트용 로컬 PostgreSQL. 운영에는 넣지 않습니다. |

온프레미스 번들은 자체 `.env`(`deploy/onprem/env.example`)를 쓰며, 시크릿은 설치 스크립트가 만듭니다.

---

## 5. 문제 해결

| 증상 | 확인할 것 |
|---|---|
| 상태 확인에서 `database`·`auth`·`storage`가 `down` | SaaS: Supabase 상태, 웹 시크릿(`SUPABASE_SERVICE_ROLE_KEY`). 온프레미스: `docker compose ... ps`로 db·auth·storage 컨테이너 상태 |
| 업로드 뒤 진단 차수가 '분석 대기'에서 넘어가지 않음 | 워커가 떠 있는지, 워커 로그의 `시작 점검 실패` 메시지(`DATABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`) |
| 보고서 생성이 '생성 중'에서 오래 멈춤 | 워커 메모리(200대 규모 약 5GB 필요). 15분 넘게 멈추면 자동 재시도됩니다. |
| "계정이 잠겼습니다" | 소유자가 설정 → 계정 관리에서 잠금 해제 또는 비밀번호 초기화 |
| 휴대폰 분실로 OTP 불가 | 다른 소유자가 계정 관리에서 2차 인증 초기화 |
| 접속 자체가 안 됨(403) | `ALLOWED_CLIENT_CIDRS`에 현재 접속 IP가 들어 있는지 |
| 비밀번호 재설정 메일이 안 옴 | SaaS: 메일 발송(SMTP) 설정. 온프레미스: `SMTP_*` 미설정 시 소유자가 계정 관리에서 초기화 |

## 6. 설치 완료 점검표

- [ ] 상태 확인 API가 `status: ok`
- [ ] 소유자가 로그인, OTP 등록, 비밀번호 변경까지 완료
- [ ] 위험도 정책·진단 주기·보고서 표기 설정 완료
- [ ] 작업자·열람자 계정 생성
- [ ] 시험 결과 파일 1건 업로드 → 점검 항목 확인 → 3종 보고서 다운로드
- [ ] (온프레미스) `.env`와 인증서 사본을 별도 보관소에 보관
- [ ] (선택) 접속 IP 허용 목록 적용 뒤 허용 IP에서만 접속되는지 확인
