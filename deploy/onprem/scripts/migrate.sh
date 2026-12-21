#!/bin/sh
# 초기화 컨테이너(init): HMS 마이그레이션을 순서대로 적용한다. 여러 번 실행해도 안전하다(멱등).
#  - 적용 기록은 Supabase CLI 와 같은 표(supabase_migrations.schema_migrations)에 남긴다.
#  - 이미 적용한 버전은 건너뛰고, 새 파일만 한 트랜잭션씩 적용한다. 하나라도 실패하면 그 자리에서 멈춘다.
#  - KISA 등 점검 기준 데이터와 저장소 버킷도 마이그레이션에 들어 있다.
set -eu

: "${PGHOST:?}" "${PGPASSWORD:?}"
export PGUSER="${PGUSER:-postgres}" PGDATABASE="${PGDATABASE:-postgres}"
DIR="${MIGRATIONS_DIR:-/migrations}"
PSQL="psql -X -q -v ON_ERROR_STOP=1"

$PSQL <<'SQL'
create schema if not exists supabase_migrations;
create table if not exists supabase_migrations.schema_migrations (
  version text primary key,
  statements text[],
  name text
);
SQL

applied=0
skipped=0
for file in "$DIR"/*.sql; do  # 글롭은 이름 순으로 펼쳐진다
  base=$(basename "$file" .sql)
  version=${base%%_*}
  name=${base#*_}
  case "$version" in *[!0-9]*|'') echo "마이그레이션 파일 이름이 올바르지 않습니다: $base" >&2; exit 1 ;; esac
  done_already=$($PSQL -tA -c "select 1 from supabase_migrations.schema_migrations where version = '$version'")
  if [ "$done_already" = "1" ]; then
    skipped=$((skipped + 1))
    continue
  fi
  echo "적용: $base"
  { cat "$file"; printf "\ninsert into supabase_migrations.schema_migrations (version, name) values ('%s', '%s');\n" "$version" "$name"; } \
    | $PSQL --single-transaction -f -
  applied=$((applied + 1))
done
echo "마이그레이션 완료: 새로 적용 ${applied}건, 이미 적용 ${skipped}건"

# 새 표·함수를 API(PostgREST)가 바로 알도록 스키마 캐시를 다시 읽게 한다.
$PSQL -c "notify pgrst, 'reload schema'"
