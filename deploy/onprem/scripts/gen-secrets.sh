#!/usr/bin/env bash
# .env 의 빈 시크릿만 난수로 채운다(이미 있는 값은 건드리지 않는다). 값은 화면에 출력하지 않는다.
#   ANON_KEY·SERVICE_ROLE_KEY 는 JWT_SECRET 으로 서명한 Supabase API 키(HS256, 10년)다.
# 사용: deploy/onprem/scripts/gen-secrets.sh [deploy/onprem/.env]
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
env_file=${1:-$here/.env}
command -v openssl >/dev/null || { echo "openssl 이 필요합니다" >&2; exit 1; }
[ -f "$env_file" ] || { cp "$here/env.example" "$env_file"; echo "env.example 을 복사해 $env_file 을 만들었습니다"; }
chmod 600 "$env_file"

get() { sed -n "s/^$1=//p" "$env_file" | tail -n 1; }
set_if_empty() {
  local name=$1 value=$2
  if [ -n "$(get "$name")" ]; then echo "유지: $name"; return; fi
  if grep -q "^$name=" "$env_file"; then
    # 값에 sed 특수문자가 없도록 hex·base64url 만 쓴다
    sed -i "s|^$name=.*|$name=$value|" "$env_file"
  else
    printf '%s=%s\n' "$name" "$value" >> "$env_file"
  fi
  echo "생성: $name"
}
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
sign_jwt() { # sign_jwt 역할 비밀키
  local now exp header payload sig
  now=$(date +%s); exp=$((now + 10 * 365 * 24 * 3600))
  header=$(printf '{"alg":"HS256","typ":"JWT"}' | b64url)
  payload=$(printf '{"role":"%s","iss":"supabase","iat":%s,"exp":%s}' "$1" "$now" "$exp" | b64url)
  sig=$(printf '%s.%s' "$header" "$payload" | openssl dgst -sha256 -hmac "$2" -binary | b64url)
  printf '%s.%s.%s' "$header" "$payload" "$sig"
}

set_if_empty POSTGRES_PASSWORD "$(openssl rand -hex 24)"
set_if_empty JWT_SECRET "$(openssl rand -hex 32)"
set_if_empty INVITATION_TOKEN_SALT "$(openssl rand -hex 32)"
set_if_empty PASSWORD_HISTORY_KEY "$(openssl rand -hex 32)"
secret=$(get JWT_SECRET)
set_if_empty ANON_KEY "$(sign_jwt anon "$secret")"
set_if_empty SERVICE_ROLE_KEY "$(sign_jwt service_role "$secret")"
echo "완료. JWT_SECRET 을 바꾸면 ANON_KEY·SERVICE_ROLE_KEY 를 비우고 다시 실행하세요(DB 를 만든 뒤에는 POSTGRES_PASSWORD 를 바꾸지 마세요)."
