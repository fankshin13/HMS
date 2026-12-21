#!/usr/bin/env bash
# [인터넷 되는 빌드 PC] 폐쇄망 반입용 단일 번들을 만든다.
#   결과: dist/hms-onprem-<버전>.tar  + dist/hms-onprem-<버전>.tar.sha256
#   번들 안: 이미지 묶음(images/hms-images.tar.gz), deploy/onprem, supabase/migrations, 설치 가이드, SHA256SUMS
# 사용: deploy/onprem/scripts/build-bundle.sh [버전]   (기본: git 커밋 앞 8자리)
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$root"
version=${1:-$(git rev-parse --short=8 HEAD)}
compose=deploy/onprem/compose.yaml
out=dist/hms-onprem-$version
rm -rf "$out" "$out.tar" "$out.tar.sha256"
mkdir -p "$out/images"

echo "== HMS 이미지 빌드 ($version)"
# 웹은 실행 시 SUPABASE_URL·SUPABASE_PUBLISHABLE_KEY 를 읽는다. 빌드 인자는 자리 표시 값이다(공개 값, 비밀 아님).
docker build -f frontend/Dockerfile \
  --build-arg NEXT_PUBLIC_SUPABASE_URL=http://proxy:8000 \
  --build-arg NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY=set-at-runtime \
  -t "hms-web:$version" .
docker build -t "hms-worker:$version" backend

echo "== 외부 이미지 받기"
third_party=$(grep -E '^\s+image:' "$compose" | awk '{print $2}' | grep -v '^hms-' | sort -u)
for image in $third_party; do docker pull -q "$image"; done

echo "== 이미지 묶기"
# shellcheck disable=SC2086 # 이미지 이름 목록을 단어로 나눠 넘긴다
docker save "hms-web:$version" "hms-worker:$version" $third_party | gzip -1 > "$out/images/hms-images.tar.gz"

echo "== 설치 파일 복사"
mkdir -p "$out/deploy" "$out/supabase" "$out/docs"
cp -r deploy/onprem "$out/deploy/onprem"
rm -rf "$out/deploy/onprem/.env" "$out/deploy/onprem/certs"
cp -r supabase/migrations "$out/supabase/migrations"
cp docs/onprem-install-guide.md "$out/docs/"
printf '%s\n' "$version" > "$out/VERSION"
(cd "$out" && find . -type f -print0 | sort -z | xargs -0 sha256sum > ../SHA256SUMS.tmp && mv ../SHA256SUMS.tmp SHA256SUMS)

tar -C dist -cf "$out.tar" "hms-onprem-$version"
(cd dist && sha256sum "hms-onprem-$version.tar" > "hms-onprem-$version.tar.sha256")
rm -rf "$out"
echo "완료: $out.tar ($(du -h "$out.tar" | cut -f1))"
echo "      $out.tar.sha256  ← 반입 후 sha256sum -c 로 확인"
