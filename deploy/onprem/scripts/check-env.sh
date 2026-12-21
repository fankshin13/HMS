#!/bin/sh
# 기동 전 설정 확인(preflight). 필수 값이 비었거나 예시 값 그대로면 이유를 모두 출력하고 실패한다.
# 이 컨테이너가 실패하면 init·web·worker 는 시작되지 않는다. 값 자체는 출력하지 않는다.
set -u
fail=0
err() { echo "설정 오류: $1" >&2; fail=1; }

need() { # need 이름 최소길이
  eval "v=\${$1:-}"
  if [ -z "$v" ]; then err "$1 이(가) 비어 있습니다"; return; fi
  case "$v" in
    *change-me*|*CHANGE_ME*|*'<'*|*'>'*|your-*|example*) err "$1 이(가) 예시 값 그대로입니다" ; return ;;
  esac
  if [ "${#v}" -lt "$2" ]; then err "$1 은(는) ${2}자 이상이어야 합니다"; fi
}
jwt() { # jwt 이름: header.payload.signature 형식
  eval "v=\${$1:-}"
  case "$v" in
    *.*.*) : ;;
    *) err "$1 이(가) JWT 형식이 아닙니다(scripts/gen-secrets.sh 로 만드세요)" ;;
  esac
}

need POSTGRES_PASSWORD 16
need JWT_SECRET 32
need ANON_KEY 40
need SERVICE_ROLE_KEY 40
need INVITATION_TOKEN_SALT 32
need PASSWORD_HISTORY_KEY 32
jwt ANON_KEY
jwt SERVICE_ROLE_KEY
[ "${ANON_KEY:-a}" = "${SERVICE_ROLE_KEY:-b}" ] && err "ANON_KEY 와 SERVICE_ROLE_KEY 가 같습니다"

case "${APP_URL:-}" in
  *.example|*.example/*|*'<'*) err "APP_URL 이(가) 예시 값 그대로입니다" ;;
  https://*) : ;;
  http://*) err "APP_URL 은 https:// 로 시작해야 합니다(로그인 쿠키가 HTTPS 에서만 전송됩니다)" ;;
  *) err "APP_URL 이(가) 비어 있거나 형식이 틀렸습니다(예: https://hms.사내도메인)" ;;
esac

if [ "$fail" -ne 0 ]; then
  echo "deploy/onprem/.env 를 고친 뒤 다시 기동하세요(가이드: docs/onprem-install-guide.md)." >&2
  exit 1
fi
echo "설정 확인 통과"
