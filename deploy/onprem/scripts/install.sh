#!/usr/bin/env bash
# [폐쇄망 서버] 번들을 풀어 놓은 폴더에서 실행한다: ./deploy/onprem/scripts/install.sh
#   1) 파일 손상 확인(SHA256SUMS)  2) 이미지 적재  3) .env 준비(빈 시크릿 생성)  4) 인증서 확인
#   5) 기동(설정 확인 → DB·Auth·Storage → 마이그레이션 → 웹·워커)  6) 상태 확인
# 다시 실행해도 된다(이미지 재적재, 마이그레이션은 새 것만 적용, 기존 데이터·시크릿 유지).
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "root(sudo)로 실행하세요" >&2; exit 1; }
root=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$root"
onprem=deploy/onprem
env_file=$onprem/.env

echo "== 1. 파일 손상 확인"
if ! sha256sum --quiet -c SHA256SUMS; then
  echo "번들 파일이 손상되었습니다. 원본 번들을 다시 반입하세요(.tar.sha256 로 먼저 확인)." >&2
  exit 1
fi
version=$(cat VERSION)

echo "== 2. 이미지 적재 ($version)"
gunzip -c images/hms-images.tar.gz | docker load -q

echo "== 3. 설정(.env)"
"$onprem/scripts/gen-secrets.sh" "$env_file"
if grep -q '^HMS_VERSION=' "$env_file"; then
  sed -i "s|^HMS_VERSION=.*|HMS_VERSION=$version|" "$env_file"
else
  printf 'HMS_VERSION=%s\n' "$version" >> "$env_file"
fi

echo "== 4. TLS 인증서"
mkdir -p "$onprem/certs"
if [ ! -f "$onprem/certs/server.crt" ] || [ ! -f "$onprem/certs/server.key" ]; then
  host=$(sed -n 's|^APP_URL=https\?://\([^/:]*\).*|\1|p' "$env_file" | tail -n 1)
  echo "인증서가 없어 임시 자체 서명 인증서를 만듭니다($host). 사내 CA 인증서로 바꾸세요(가이드 4장)."
  openssl req -x509 -nodes -newkey rsa:2048 -days 397 -subj "/CN=$host" \
    -addext "subjectAltName=DNS:$host" \
    -keyout "$onprem/certs/server.key" -out "$onprem/certs/server.crt" 2>/dev/null
fi
# 개인키는 root 만 읽는다(nginx 주 프로세스가 root 로 읽은 뒤 작업 프로세스로 넘긴다). 설치는 root(sudo)로 한다.
chmod 600 "$onprem/certs/server.key"; chmod 644 "$onprem/certs/server.crt"

echo "== 5. 기동"
dc=(docker compose -f "$onprem/compose.yaml" --env-file "$env_file")
if ! "${dc[@]}" up -d --wait; then
  echo "기동에 실패했습니다. 아래 상태와 로그를 확인하세요." >&2
  "${dc[@]}" ps -a >&2
  "${dc[@]}" logs --tail 30 preflight init >&2
  exit 1
fi

echo "== 6. 상태"
"${dc[@]}" ps
"${dc[@]}" exec -T web node -e "fetch('http://127.0.0.1:3000/api/health').then(r=>r.text()).then(t=>console.log(t))"
echo "설치 완료. 다음: 초기 소유자 계정 만들기(가이드 5장)"
