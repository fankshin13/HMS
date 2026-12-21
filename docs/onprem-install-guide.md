# HMS 폐쇄망(온프레미스) 설치·운영 가이드

인터넷이 막힌 내부망 서버 한 대에 HMS를 설치하는 절차다. 번들 하나(`hms-onprem-<버전>.tar`)에 실행에 필요한 이미지와 설정이 모두 들어 있고, 설치·운영 중 외부로 나가는 통신은 없다.

## 1. 구성

| 구성 요소 | 역할 | 호스트 포트 |
|---|---|---|
| proxy (nginx) | 사용자 HTTPS 접속, 내부 게이트웨이(Supabase API 중계) | 443, 80(→443 이동) |
| web (Next.js) | 화면·API | 없음 |
| worker (Python) | 결과 파싱·판정, 보고서 조판, 보존 기한 관리 | 없음 |
| db (PostgreSQL 17, Supabase 이미지) | 데이터, 예약 작업(pg_cron) | 없음 |
| auth (Supabase Auth) | 로그인, OTP 2차 인증 | 없음 |
| rest (PostgREST) | DB API | 없음 |
| storage (Supabase Storage) | 원본 로그·보고서·증빙 파일(로컬 디스크) | 없음 |
| preflight / init | 기동 전 설정 확인 / 마이그레이션 적용(끝나면 종료) | 없음 |

- 사용자 브라우저는 proxy의 443만 접속한다. 브라우저가 Supabase에 직접 접속하지 않는다. 예외는 비밀번호 재설정 메일 링크(`/auth/v1/verify`) 하나다.
- 모든 컨테이너는 `internal` 네트워크(외부로 나가는 길이 없는 Docker 내부망)에 있다. proxy만 호스트 포트를 연다.
- 데이터는 Docker 볼륨 `hms_db_data`(DB)와 `hms_storage_data`(파일)에 남는다.

## 2. 사전 요구사항

| 항목 | 최소 | 권장 |
|---|---|---|
| CPU / 메모리 | 4코어 / 8GB | 8코어 / 16GB |
| 디스크 | 60GB(번들 압축 해제·이미지 포함) | 200GB 이상(진단 로그·보고서 보관량에 따라) |
| OS | Docker를 지원하는 64비트 Linux(x86_64) | Ubuntu 22.04/24.04 LTS, RHEL 9 계열 |
| 소프트웨어 | Docker Engine 24+, Docker Compose v2.20+, openssl, sha256sum | |

- 설치는 root(sudo)로 한다.
- 사용자 접속 주소(예: `https://hms.사내도메인`)와 그 이름의 TLS 인증서(사내 CA 발급)를 준비한다.

## 3. 번들 만들기(인터넷 되는 빌드 PC)

저장소 루트에서 실행한다.

```bash
deploy/onprem/scripts/build-bundle.sh
```

- 결과물은 `dist/hms-onprem-<버전>.tar`와 `dist/hms-onprem-<버전>.tar.sha256` 두 파일이다. 버전은 기본으로 git 커밋 앞 8자리다.
- 번들에는 HMS 이미지 2종, Supabase 이미지 4종, nginx, 설치 스크립트, 마이그레이션, 이 가이드가 들어 있다.
- 두 파일을 승인된 매체로 폐쇄망 서버에 반입한다.

## 4. 설치(폐쇄망 서버)

### 4-1. 반입 파일 확인과 압축 해제

```bash
sha256sum -c hms-onprem-<버전>.tar.sha256
```

```bash
tar -xf hms-onprem-<버전>.tar && cd hms-onprem-<버전>
```

체크섬이 맞지 않으면 설치하지 말고 다시 반입한다.

### 4-2. 설정 파일(.env)

```bash
cp deploy/onprem/env.example deploy/onprem/.env && chmod 600 deploy/onprem/.env
```

`deploy/onprem/.env`에서 아래 값을 채운다. 시크릿은 다음 단계의 설치 스크립트가 빈 값만 난수로 채운다.

| 항목 | 설명 |
|---|---|
| `APP_URL` | 사용자 접속 주소. `https://`로 시작하고 끝에 `/`는 붙이지 않는다. 인증서 이름과 같아야 한다. |
| `ALLOWED_CLIENT_CIDRS` | 접속을 허용할 사내 대역(쉼표 구분). 비우면 제한하지 않는다. |
| `ONPREM_HTTPS_PORT` / `ONPREM_HTTP_PORT` | 기본 443/80. 다른 포트를 쓰면 `APP_URL`에 포트를 포함한다(예: `https://hms.사내:8443`). |
| `SMTP_*` | 비밀번호 재설정 메일용 사내 메일 서버(선택). 없으면 비밀번호 분실 시 소유자가 계정관리에서 초기화한다. |
| `JWT_EXPIRY` | 로그인 토큰 유효 시간(초, 기본 3600). |

시크릿(`POSTGRES_PASSWORD`, `JWT_SECRET`, `ANON_KEY`, `SERVICE_ROLE_KEY`, `INVITATION_TOKEN_SALT`, `PASSWORD_HISTORY_KEY`)은 비워 둔다. 직접 넣을 때는 다음 명령으로 만든다.

```bash
deploy/onprem/scripts/gen-secrets.sh deploy/onprem/.env
```

- `.env`는 백업 대상이다. 잃어버리면 DB와 로그인 토큰을 열 수 없다. 금고 등 별도 보관소에 사본을 둔다.
- DB를 만든 뒤에는 `POSTGRES_PASSWORD`를 바꾸지 않는다(내부 역할 비밀번호가 첫 기동 때 정해진다).
- `JWT_SECRET`을 바꾸면 `ANON_KEY`와 `SERVICE_ROLE_KEY`를 비우고 `gen-secrets.sh`를 다시 실행한다. 이때 모든 사용자가 다시 로그인해야 한다.

### 4-3. TLS 인증서

사내 CA에서 `APP_URL`의 호스트 이름으로 발급한 인증서를 아래 경로에 둔다(중간 인증서는 server.crt 뒤에 이어 붙인다).

```text
deploy/onprem/certs/server.crt
deploy/onprem/certs/server.key   (chmod 600)
```

인증서가 없으면 설치 스크립트가 임시 자체 서명 인증서(397일)를 만든다. 이 경우 브라우저에 경고가 뜨므로 운영 전에 사내 CA 인증서로 바꾼다. 바꾼 뒤 proxy를 다시 만든다(6-3 참고).

### 4-4. 설치 스크립트 실행

```bash
sudo ./deploy/onprem/scripts/install.sh
```

스크립트는 아래를 순서대로 한다.

1. 번들 안 모든 파일의 체크섬(`SHA256SUMS`)을 확인한다. 하나라도 다르면 멈추고 재반입을 안내한다.
2. 이미지를 적재한다(`docker load`).
3. `.env`의 빈 시크릿을 채우고 `HMS_VERSION`을 번들 버전으로 맞춘다.
4. 인증서가 없으면 임시 인증서를 만든다.
5. 기동한다. 순서는 설정 확인(preflight) → DB·Auth·REST·Storage → 마이그레이션(init) → web·worker·proxy다.
6. 상태를 출력한다. 정상이면 `{"status":"ok", ...}`가 보인다.

첫 기동 때 DB 초기화에 1~5분이 걸린다. 설정 확인에서 막히면 이유(빈 값, 예시 값 그대로, 길이 부족, https 아님)가 모두 출력되고 아무 서비스도 시작되지 않는다. `.env`를 고친 뒤 다시 실행한다.

## 5. 초기 소유자 계정 만들기

```bash
docker compose -f deploy/onprem/compose.yaml --env-file deploy/onprem/.env exec -e PYTHONPATH=/app worker python scripts/provision_owner.py --tenant-name "<회사·조직명>" --owner-name "<이름>" --owner-username <아이디> --owner-email <메일>
```

- 출력된 임시 비밀번호는 소유자 본인에게만 안전한 경로로 전달한다. 화면 기록이나 메신저에 남기지 않는다.
- 소유자가 `APP_URL`로 접속해 로그인하면 OTP 앱 등록(2차 인증)과 비밀번호 변경을 차례로 거친다.
- 다른 사용자는 소유자가 화면의 **설정 → 계정 관리**에서 만든다.

## 6. 운영

### 6-1. 정상 동작 점검

```bash
docker compose -f deploy/onprem/compose.yaml --env-file deploy/onprem/.env ps
```

```bash
curl -s --cacert deploy/onprem/certs/server.crt https://<APP_URL 호스트>/api/health
```

- 정상 응답은 HTTP 200과 `{"status":"ok","services":{"auth":"up","database":"up","storage":"up"}}`이다.
- 하나라도 이상이면 HTTP 503과 `"degraded"`, 그리고 이상인 서비스 이름이 돌아온다. 주소·키·오류 원문은 응답에 넣지 않는다.
- 기능 점검 순서: 로그인 → 스크립트 센터에서 스크립트 받기 → 결과 업로드 → 판정 확인 → 보고서 생성·다운로드.

### 6-2. 로그 확인

```bash
docker compose -f deploy/onprem/compose.yaml --env-file deploy/onprem/.env logs --tail 100 web worker init
```

### 6-3. 설정·인증서 변경 반영

`.env`, 인증서, `nginx/nginx.conf`를 바꾼 뒤에는 해당 컨테이너를 다시 만든다(재시작만으로는 바뀐 파일을 읽지 않는다).

```bash
docker compose -f deploy/onprem/compose.yaml --env-file deploy/onprem/.env up -d --force-recreate proxy web worker
```

### 6-4. 업데이트(새 번들)

1. 새 번들을 반입해 4-1처럼 확인·압축 해제한다.
2. 기존 `deploy/onprem/.env`와 `deploy/onprem/certs/`를 새 폴더의 같은 위치로 복사한다.
3. 새 폴더에서 `install.sh`를 실행한다. 마이그레이션은 새 것만 적용되고 기존 데이터는 그대로다.

업데이트 전에는 반드시 6-5의 백업을 먼저 한다.

### 6-5. 백업·복구

DB는 논리 백업(pg_dump), 파일은 볼륨 압축본으로 백업한다. 서비스를 멈추지 않고 받을 수 있다.

```bash
docker compose -f deploy/onprem/compose.yaml --env-file deploy/onprem/.env exec -T db pg_dump -U postgres -Fc postgres > hms-db-$(date +%Y%m%d).dump
```

```bash
docker run --rm -v hms_storage_data:/data:ro -v "$PWD":/backup nginx:1.29-alpine tar -czf /backup/hms-storage-$(date +%Y%m%d).tar.gz -C /data .
```

- 백업 파일에는 진단 결과와 계정 정보가 들어 있다. 암호화된 저장소에 보관하고 접근을 제한한다.
- `.env` 사본도 함께 보관한다(4-2 참고).

복구는 같은 버전 번들을 새로 설치한 뒤 한다. 서비스를 멈추고 DB와 파일을 되돌린 다음 다시 기동한다.

```bash
docker compose -f deploy/onprem/compose.yaml --env-file deploy/onprem/.env stop web worker
```

```bash
docker compose -f deploy/onprem/compose.yaml --env-file deploy/onprem/.env exec -T db pg_restore -U postgres -d postgres --clean --if-exists < hms-db-<날짜>.dump
```

```bash
docker run --rm -v hms_storage_data:/data -v "$PWD":/backup nginx:1.29-alpine sh -c "rm -rf /data/* && tar -xzf /backup/hms-storage-<날짜>.tar.gz -C /data"
```

```bash
docker compose -f deploy/onprem/compose.yaml --env-file deploy/onprem/.env up -d
```

복구는 운영 전에 시험 서버에서 한 번 연습해 둔다.

## 7. 보안 설정 요약

- **노출 포트:** 호스트에 열리는 포트는 proxy의 443·80뿐이다. DB·Auth·REST·Storage 포트는 Docker 내부망에만 있다.
- **외부 통신:** 모든 컨테이너가 외부로 나가는 길이 없는 내부망에 있다. 웹폰트(Pretendard)와 보고서 한글 글꼴은 이미지에 들어 있다.
- **접속 IP:** proxy가 접속 IP 헤더를 자기가 본 주소로 덮어쓴다. 사용자가 보낸 헤더로 `ALLOWED_CLIENT_CIDRS`를 우회할 수 없다.
- **인증:** 가입은 막혀 있다. 계정은 5장의 스크립트와 계정관리로만 만든다. OTP 2차 인증은 필수다.
- **쿠키:** 로그인 쿠키는 HTTPS에서만 전송된다. 그래서 `APP_URL`은 반드시 https여야 한다.

## 8. 알려진 제약

- **인가 메신저 알림:** 외부로 나가는 통신이 막혀 있어 웹훅 알림이 사내 메신저에 닿지 않는다. 사내 메신저 서버로 보내야 하면 compose의 `internal` 네트워크에서 `internal: true`를 해제하고, 방화벽에서 메신저 서버로만 나가도록 제한한다.
- **비밀번호 재설정 메일:** `SMTP_*`를 설정하지 않으면 메일이 나가지 않는다. 소유자가 계정관리에서 비밀번호를 초기화한다.
- **80 → 443 이동:** 기본 포트가 아닌 HTTPS 포트를 쓰면 80번 이동이 포트를 빼고 이동한다. 사용자에게는 `APP_URL`을 그대로 안내한다.
- **단일 서버 구성:** 여러 서버로 나누는 구성과 자동 확장은 범위 밖이다. 진단이 몰리는 시기에는 워커를 늘린다.

```bash
docker compose -f deploy/onprem/compose.yaml --env-file deploy/onprem/.env up -d --scale worker=3
```
