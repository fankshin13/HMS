import Link from "next/link";
import { buttonStyles } from "@/components/common/button-styles";
import {
  CHANGES,
  CHANGE_HELP,
  CHANGE_LABELS,
  CHANGE_TONES,
  type Change,
  type CompareRow,
  riskLabel,
  statusLabel,
  summarizeComparison,
} from "@/lib/compare/model";

const PAGE_SIZE = 50;

/** 변화 요약·서버별 변화·항목 목록. 진단 차수 비교와 진단 묶음 비교가 함께 쓴다. */
export function CompareView({
  data,
  change,
  page: requested,
  href,
  rowNote,
}: {
  data: CompareRow[];
  change: Change | undefined;
  page: number;
  href: (change?: Change, page?: number) => string;
  /** 항목 줄에 덧붙일 설명(예: 묶음 비교의 서버별 비교 기준) */
  rowNote?: (row: CompareRow) => string | null;
}) {
  const filters = { change };
  const { counts, assets } = summarizeComparison(data);
  const rows = change ? data.filter((r) => r.change === change) : data;
  const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  const page = Math.min(requested, pages);
  const shown = rows.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  return (
    <>
      <section
        aria-label="변화 요약"
        className="mb-6 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5"
      >
        {CHANGES.map((c) => (
          <Link
            key={c}
            href={href(c)}
            aria-current={filters.change === c ? "true" : undefined}
            className={`flex min-h-11 flex-col gap-1 rounded-md border bg-card p-3 hover:bg-border ${filters.change === c ? "border-primary" : "border-border"}`}
          >
            <span className={`text-body font-medium ${CHANGE_TONES[c]}`}>
              {CHANGE_LABELS[c]}
            </span>
            <span className="text-h2">
              {counts[c].toLocaleString("ko-KR")}건
            </span>
            <span className="text-caption text-muted-foreground">
              {CHANGE_HELP[c]}
            </span>
          </Link>
        ))}
      </section>

      {assets.length > 0 && (
        <section
          aria-labelledby="asset-changes"
          className="mb-6 flex flex-col gap-2"
        >
          <h2 id="asset-changes" className="text-h3">
            서버별 변화(악화·신규 취약 많은 순)
          </h2>
          <div className="overflow-x-auto rounded-md border border-border">
            <table className="w-full min-w-[520px] text-left text-body">
              <thead className="bg-card text-caption text-muted-foreground">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">
                    서버
                  </th>
                  {CHANGES.map((c) => (
                    <th
                      key={c}
                      scope="col"
                      className="px-3 py-2 text-right font-medium"
                    >
                      {CHANGE_LABELS[c]}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {assets.slice(0, 20).map((a) => (
                  <tr key={a.assetId}>
                    <th scope="row" className="px-3 py-2 font-medium">
                      {a.hostname}
                    </th>
                    {CHANGES.map((c) => (
                      <td
                        key={c}
                        className={`px-3 py-2 text-right ${a[c] > 0 ? CHANGE_TONES[c] : "text-muted-foreground"}`}
                      >
                        {a[c]}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {assets.length > 20 && (
            <p className="text-caption text-muted-foreground">
              외 {assets.length - 20}대는 CSV 로 확인하세요.
            </p>
          )}
        </section>
      )}

      <section aria-labelledby="change-items" className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 id="change-items" className="text-h3">
            {filters.change
              ? `${CHANGE_LABELS[filters.change]} 항목`
              : "변화가 있거나 취약한 항목"}
          </h2>
          {filters.change && (
            <Link href={href()} className={buttonStyles.secondary}>
              전체 보기
            </Link>
          )}
        </div>
        <p role="status" className="text-body text-muted-foreground">
          {rows.length.toLocaleString("ko-KR")}건
          {pages > 1 ? ` · ${page}/${pages}쪽` : ""}
        </p>
        {shown.length === 0 ? (
          <p className="rounded-md border border-border px-3 py-6 text-center text-body text-muted-foreground">
            해당하는 항목이 없습니다.
          </p>
        ) : (
          <ul className="flex flex-col divide-y divide-border rounded-md border border-border">
            {shown.map((r) => (
              <li
                key={`${r.change}-${r.asset_id}-${r.item_code}`}
                className="grid gap-1 px-3 py-2 sm:grid-cols-[7rem_1fr_auto] sm:items-center"
              >
                <span
                  className={`text-body font-medium ${CHANGE_TONES[r.change as Change] ?? ""}`}
                >
                  {CHANGE_LABELS[r.change as Change] ?? r.change}
                </span>
                <span className="min-w-0">
                  <span className="block font-medium">
                    {r.hostname}
                    {r.ip_address && (
                      <span className="ml-2 font-mono text-caption font-normal text-muted-foreground">
                        {r.ip_address}
                      </span>
                    )}
                  </span>
                  <span className="block text-caption text-muted-foreground">
                    <span className="font-mono">{r.item_code}</span>{" "}
                    {r.item_name} · 중요도 {riskLabel(r.risk_level)}
                  </span>
                  {rowNote?.(r) && (
                    <span className="block text-caption text-muted-foreground">
                      {rowNote(r)}
                    </span>
                  )}
                </span>
                <span className="text-body">
                  {statusLabel(r.base_status)} →{" "}
                  <span className="font-medium">
                    {statusLabel(r.target_status)}
                  </span>
                </span>
              </li>
            ))}
          </ul>
        )}
        {pages > 1 && (
          <nav
            aria-label="페이지"
            className="flex items-center justify-between gap-2"
          >
            {page > 1 ? (
              <Link
                href={href(filters.change, page - 1)}
                className={buttonStyles.secondary}
              >
                이전
              </Link>
            ) : (
              <span />
            )}
            <span className="text-body text-muted-foreground">
              {page} / {pages}
            </span>
            {page < pages ? (
              <Link
                href={href(filters.change, page + 1)}
                className={buttonStyles.secondary}
              >
                다음
              </Link>
            ) : (
              <span />
            )}
          </nav>
        )}
      </section>
    </>
  );
}
