#!/usr/bin/env bash
# 영업·도입 문서 4종(마크다운)을 Word(.docx)로 변환한다. 결과: dist/docs/*.docx (저장소에 커밋하지 않음)
# 필요: pandoc 2.x 이상. 저장소 루트에서 실행: docs/build-word.sh
set -euo pipefail
cd "$(dirname "$0")/.."
command -v pandoc >/dev/null || { echo "pandoc 이 필요합니다(https://pandoc.org/installing.html)" >&2; exit 1; }
mkdir -p dist/docs
for name in product-overview installation-guide user-manual proposal-template; do
  pandoc "docs/${name}.md" --from gfm --to docx --toc --toc-depth=2 \
    --resource-path=docs --metadata title="" -o "dist/docs/${name}.docx"
  echo "dist/docs/${name}.docx"
done
