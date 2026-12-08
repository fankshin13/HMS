import { Laptop } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { buttonStyles } from "@/components/common/button-styles";
import { EmptyState } from "@/components/common/empty-state";
import { Forbidden } from "@/components/common/forbidden";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import { PageHeader } from "@/components/common/page-header";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import {
  NO_DEPARTMENT,
  PERIODS,
  departmentLabel,
  departmentParam,
  goodRate,
  parsePcFilters,
  pcHref,
  pcOverviewSchema,
  rankDepartments,
  sinceIso,
} from "@/lib/pc-overview/model";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "PC 현황" };

type SearchParams = Promise<Record<string, string | string[] | undefined>>;

const num = (n: number) => n.toLocaleString("ko-KR");

function Stat({
  label,
  value,
  hint,
}: {
  label: string;
  value: string;
  hint?: string;
}) {
  return (
    <div className="rounded-md border border-border bg-card p-3">
      <dt className="text-caption text-muted-foreground">{label}</dt>
      <dd className="text-h3">{value}</dd>
      {hint && <dd className="text-caption text-muted-foreground">{hint}</dd>}
    </div>
  );
}

export default async function PcOverviewPage({
  searchParams,
}: {
  searchParams: SearchParams;
}) {
  const membership = await getMembershipWithRole([
    "owner",
    "operator",
    "viewer",
  ]);
  if (!membership)
    return (
      <Forbidden description="워크스페이스 구성원만 PC 현황을 볼 수 있습니다." />
    );

  const filters = parsePcFilters(await searchParams);
  const since = sinceIso(filters.days);
  const supabase = await createClient();
  const { data, error } = await supabase.rpc("get_pc_overview", {
    p_tenant_id: membership.tenantId,
    p_since: since,
    ...(filters.dept !== undefined
      ? { p_department: departmentParam(filters.dept) ?? undefined }
      : {}),
    ...(filters.item ? { p_item: filters.item } : {}),
  });
  if (error) {
    console.error("PC 현황 조회 실패", error.code);
    throw new Error("PC 현황을 불러오지 못했습니다");
  }
  const parsed = pcOverviewSchema.safeParse(data);
  if (!parsed.success) {
    console.error("PC 현황 형식 오류");
    throw new Error("PC 현황을 읽지 못했습니다");
  }
  const o = parsed.data;
  const s = o.summary;
  const rate = goodRate(s.good_items, s.vulnerable_items);
  const maxVuln = Math.max(1, ...o.items.map((i) => i.vulnerable));
  const departments = rankDepartments(o.departments);
  const selectedItem = o.items.find((i) => i.item_code === filters.item);
  const deptOptions = [...o.department_names].sort((a, b) =>
    a === "" ? 1 : b === "" ? -1 : a.localeCompare(b, "ko"),
  );

  return (
    <>
      <PageHeader
        title="PC 현황"
        description="사용자 PC(Windows 10·11) 진단 결과를 PC 마다 기간 안의 최신 결과 1건으로 모아 보여 줍니다. 양호율은 양호 항목 / (양호 + 취약) 항목이며 해당 없음은 뺍니다. 미제출은 자산 대장으로 등록했지만 기간 안에 결과가 없는 PC 입니다."
        actions={
          membership.role === "owner" ? (
            <Link href="/assets/register" className={buttonStyles.secondary}>
              자산 대장 등록
            </Link>
          ) : undefined
        }
      />

      <form method="get" className="mb-6 flex flex-wrap items-end gap-4">
        <label className="flex flex-col gap-1">
          <span className={labelStyles}>기간</span>
          <select
            name="days"
            defaultValue={String(filters.days)}
            className={inputStyles}
          >
            {PERIODS.map((p) => (
              <option key={p} value={p}>
                최근 {p}일
              </option>
            ))}
          </select>
        </label>
        <label className="flex min-w-48 flex-col gap-1">
          <span className={labelStyles}>사용부서</span>
          <select
            name="dept"
            defaultValue={filters.dept ?? ""}
            className={inputStyles}
          >
            <option value="">전체</option>
            {deptOptions.map((d) => (
              <option key={d || NO_DEPARTMENT} value={d || NO_DEPARTMENT}>
                {departmentLabel(d)}
              </option>
            ))}
          </select>
        </label>
        {filters.item && (
          <input type="hidden" name="item" value={filters.item} />
        )}
        <button type="submit" className={buttonStyles.secondary}>
          적용
        </button>
      </form>

      {s.pcs === 0 ? (
        <EmptyState
          icon={Laptop}
          title="사용자 PC 자산이 없습니다"
          description="자산 대장(엑셀)으로 PC 를 등록하거나 PC 진단 결과 파일을 업로드하면 여기에 표시됩니다."
        />
      ) : (
        <div className="flex flex-col gap-10">
          <dl className="grid grid-cols-2 gap-2 md:grid-cols-5">
            <Stat
              label="PC"
              value={`${num(s.pcs)}대`}
              hint={`대장 등록 ${num(s.registered)}대`}
            />
            <Stat label="결과 제출" value={`${num(s.assessed)}대`} />
            <Stat label="미제출" value={`${num(s.missing)}대`} />
            <Stat
              label="취약 PC"
              value={`${num(s.vulnerable_pcs)}대`}
              hint="취약 항목 1개 이상"
            />
            <Stat label="양호율" value={rate === null ? "-" : `${rate}%`} />
          </dl>

          <section aria-labelledby="pc-items" className="flex flex-col gap-2">
            <h2 id="pc-items" className="text-h3">
              항목별 취약 PC 수
            </h2>
            <p className="text-caption text-muted-foreground">
              항목을 누르면 아래에 해당 PC 목록이 나옵니다.
            </p>
            <ul className="flex flex-col gap-1">
              {o.items.map((item) => {
                const active = item.item_code === filters.item;
                return (
                  <li key={item.item_code}>
                    <Link
                      href={pcHref(filters, {
                        item: active ? undefined : item.item_code,
                      })}
                      aria-current={active ? "true" : undefined}
                      aria-label={`${item.item_code} ${item.name}: 취약 ${item.vulnerable}대, 양호 ${item.good}대`}
                      className={`grid min-h-11 grid-cols-[minmax(8rem,16rem)_1fr] items-center gap-3 rounded-md px-2 hover:bg-card ${active ? "bg-card ring-1 ring-primary" : ""}`}
                    >
                      <span className="truncate text-caption" title={item.name}>
                        <span className="font-medium">{item.item_code}</span>{" "}
                        <span className="text-muted-foreground">
                          {item.name}
                        </span>
                      </span>
                      <span className="flex items-center gap-2">
                        <span
                          className="h-4 rounded-r bg-primary"
                          style={{
                            width: `${(item.vulnerable / maxVuln) * 80}%`,
                            minWidth: item.vulnerable > 0 ? 4 : 0,
                          }}
                        />
                        <span className="text-caption tabular-nums">
                          {num(item.vulnerable)}대
                          <span className="text-muted-foreground">
                            {" "}
                            / 판정 {num(item.vulnerable + item.good)}대
                          </span>
                        </span>
                      </span>
                    </Link>
                  </li>
                );
              })}
            </ul>
          </section>

          {selectedItem && (
            <section
              aria-labelledby="pc-item-assets"
              className="flex flex-col gap-2"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 id="pc-item-assets" className="text-h3">
                  {selectedItem.item_code} {selectedItem.name} — 취약 PC{" "}
                  {num(o.item_assets.length)}대
                </h2>
                <div className="flex gap-2">
                  <Link
                    href={`/remediation?status=all&item=${selectedItem.item_code}${filters.dept ? `&dept=${encodeURIComponent(filters.dept)}` : ""}`}
                    className={buttonStyles.secondary}
                  >
                    조치 과제 보기
                  </Link>
                  <Link
                    href={pcHref(filters, { item: undefined })}
                    className={buttonStyles.secondary}
                  >
                    닫기
                  </Link>
                </div>
              </div>
              {o.item_assets.length === 0 ? (
                <p className="text-body text-muted-foreground">
                  이 항목이 취약한 PC 가 없습니다.
                </p>
              ) : (
                <ul className="divide-y divide-border rounded-md border border-border">
                  {o.item_assets.map((a) => (
                    <li
                      key={a.asset_id}
                      className="flex flex-wrap items-center justify-between gap-2 p-3"
                    >
                      <span>
                        <span className="font-medium">
                          {a.label ? `${a.label} (${a.hostname})` : a.hostname}
                        </span>
                        <span className="ml-2 text-caption text-muted-foreground">
                          {departmentLabel(a.department)} · 위험 점수{" "}
                          {a.risk_score}
                        </span>
                      </span>
                      <Link
                        href={`/assessments/${a.run_id}/items?asset=${a.asset_id}`}
                        className={buttonStyles.secondary}
                      >
                        진단 항목 보기
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          )}

          <section aria-labelledby="pc-depts" className="flex flex-col gap-2">
            <h2 id="pc-depts" className="text-h3">
              부서별 양호율 (낮은 순)
            </h2>
            <div className="overflow-x-auto rounded-md border border-border">
              <table className="w-full min-w-[36rem] text-left text-body">
                <thead className="bg-card text-caption text-muted-foreground">
                  <tr>
                    <th scope="col" className="px-3 py-2">
                      순위
                    </th>
                    <th scope="col" className="px-3 py-2">
                      사용부서
                    </th>
                    <th scope="col" className="px-3 py-2 text-right">
                      양호율
                    </th>
                    <th scope="col" className="px-3 py-2 text-right">
                      PC
                    </th>
                    <th scope="col" className="px-3 py-2 text-right">
                      제출
                    </th>
                    <th scope="col" className="px-3 py-2 text-right">
                      미제출
                    </th>
                    <th scope="col" className="px-3 py-2 text-right">
                      취약 PC
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {departments.map((d, index) => (
                    <tr key={d.department || NO_DEPARTMENT}>
                      <td className="px-3 py-2 tabular-nums">
                        {d.rate === null ? "-" : index + 1}
                      </td>
                      <td className="px-3 py-2">
                        <Link
                          href={pcHref(filters, {
                            dept: d.department || NO_DEPARTMENT,
                          })}
                          className="underline-offset-2 hover:underline"
                        >
                          {departmentLabel(d.department)}
                        </Link>
                      </td>
                      <td className="px-3 py-2 text-right tabular-nums">
                        {d.rate === null ? "-" : `${d.rate}%`}
                      </td>
                      <td className="px-3 py-2 text-right tabular-nums">
                        {num(d.pcs)}
                      </td>
                      <td className="px-3 py-2 text-right tabular-nums">
                        {num(d.assessed)}
                      </td>
                      <td className="px-3 py-2 text-right tabular-nums">
                        {num(d.missing)}
                      </td>
                      <td className="px-3 py-2 text-right tabular-nums">
                        {num(d.vulnerable_pcs)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section aria-labelledby="pc-top" className="flex flex-col gap-2">
            <h2 id="pc-top" className="text-h3">
              취약 PC 상위 {o.top.length > 0 ? num(o.top.length) : ""}
            </h2>
            {o.top.length === 0 ? (
              <p className="text-body text-muted-foreground">
                취약 항목이 있는 PC 가 없습니다.
              </p>
            ) : (
              <ol className="divide-y divide-border rounded-md border border-border">
                {o.top.map((t, index) => (
                  <li
                    key={t.asset_id}
                    className="flex flex-wrap items-center justify-between gap-2 p-3"
                  >
                    <span>
                      <span className="mr-2 tabular-nums text-muted-foreground">
                        {index + 1}
                      </span>
                      <span className="font-medium">
                        {t.label ? `${t.label} (${t.hostname})` : t.hostname}
                      </span>
                      <span className="ml-2 text-caption text-muted-foreground">
                        {departmentLabel(t.department)} · 취약 {t.vulnerable} ·
                        긴급 {t.critical} · 최고 점수 {t.max_score}
                      </span>
                    </span>
                    {t.run_id && (
                      <Link
                        href={`/assessments/${t.run_id}/items?asset=${t.asset_id}`}
                        className={buttonStyles.secondary}
                      >
                        진단 항목 보기
                      </Link>
                    )}
                  </li>
                ))}
              </ol>
            )}
          </section>

          <section aria-labelledby="pc-missing" className="flex flex-col gap-2">
            <h2 id="pc-missing" className="text-h3">
              미제출 PC {num(s.missing)}대
            </h2>
            {o.missing.length === 0 ? (
              <p className="text-body text-muted-foreground">
                {s.registered === 0
                  ? "자산 대장으로 등록한 PC 가 없어 미제출 여부를 알 수 없습니다."
                  : "대장에 등록된 PC 가 모두 결과를 제출했습니다."}
              </p>
            ) : (
              <div className="max-h-96 overflow-auto rounded-md border border-border">
                <table className="w-full text-left text-body">
                  <thead className="sticky top-0 bg-card text-caption text-muted-foreground">
                    <tr>
                      <th scope="col" className="px-3 py-2">
                        사용부서
                      </th>
                      <th scope="col" className="px-3 py-2">
                        호스트명
                      </th>
                      <th scope="col" className="px-3 py-2">
                        자산번호
                      </th>
                      {membership.role !== "viewer" && (
                        <th scope="col" className="px-3 py-2">
                          사용자
                        </th>
                      )}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {o.missing.map((m) => (
                      <tr key={m.asset_id}>
                        <td className="px-3 py-2">
                          {departmentLabel(m.department)}
                        </td>
                        <td className="px-3 py-2 font-mono">{m.hostname}</td>
                        <td className="px-3 py-2">{m.asset_no ?? "-"}</td>
                        {membership.role !== "viewer" && (
                          <td className="px-3 py-2">{m.user_name ?? "-"}</td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {s.missing > o.missing.length && (
              <p className="text-caption text-muted-foreground">
                앞의 {num(o.missing.length)}대만 표시합니다. 부서를 골라 나누어
                보세요.
              </p>
            )}
          </section>
        </div>
      )}
    </>
  );
}
