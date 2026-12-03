import { ShieldX } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { z } from "zod";
import { EmptyState } from "@/components/common/empty-state";
import { PageHeader } from "@/components/common/page-header";
import { IsmsMappingForm } from "@/components/settings/isms-mapping-form";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { formatSeoulDateTime } from "@/lib/format";
import {
  ITEM_GROUPS,
  compareItemCodes,
  indexMappings,
  itemPrefix,
  mappingSchema,
} from "@/lib/isms/model";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "ISMS-P 대응표" };

const DESCRIPTION =
  "KISA 진단 항목을 ISMS-P 인증기준 통제항목에 어떻게 연결할지 정합니다. 기본 대응표가 들어 있으며, 회사 기준에 맞게 바꾸면 진단 결과의 ISMS-P 현황과 보고서에 바로 반영됩니다. 바꾼 내용은 이력으로 남습니다.";

const filterSchema = z.object({
  group: z
    .enum(ITEM_GROUPS.map((g) => g.prefix) as [string, ...string[]])
    .catch("U"),
  control: z
    .string()
    .regex(/^2\.\d{1,2}\.\d{1,2}$/)
    .optional()
    .catch(undefined),
  changed: z.literal("1").optional().catch(undefined),
});

export default async function IsmsMappingPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const owner = await getMembershipWithRole(["owner"]);
  if (!owner) {
    return (
      <>
        <PageHeader title="ISMS-P 대응표" description={DESCRIPTION} />
        <EmptyState
          icon={ShieldX}
          title="접근 권한이 없습니다"
          description="ISMS-P 대응표는 워크스페이스 소유자만 바꿀 수 있습니다."
        />
      </>
    );
  }
  const raw = await searchParams;
  const first = (v: string | string[] | undefined) =>
    Array.isArray(v) ? v[0] : v;
  const filters = filterSchema.parse({
    group: first(raw.group),
    control: first(raw.control),
    changed: first(raw.changed),
  });

  const supabase = await createClient();
  const [
    controlsRes,
    itemsRes,
    effectiveRes,
    defaultsRes,
    eventsRes,
    usersRes,
  ] = await Promise.all([
    supabase
      .from("isms_controls")
      .select("code, domain, name")
      .order("sort_order"),
    supabase.from("compliance_guidelines").select("item_code, name"),
    supabase.rpc("isms_effective_mappings", { p_tenant_id: owner.tenantId }),
    supabase.from("isms_default_mappings").select("item_code, control_code"),
    supabase
      .from("isms_mapping_events")
      .select(
        "id, item_code, before_codes, after_codes, is_default, changed_by, created_at",
      )
      .eq("tenant_id", owner.tenantId)
      .order("created_at", { ascending: false })
      .limit(30),
    supabase.from("users").select("id, name").eq("tenant_id", owner.tenantId),
  ]);
  const failed = [
    controlsRes,
    itemsRes,
    effectiveRes,
    defaultsRes,
    eventsRes,
    usersRes,
  ].find((r) => r.error);
  if (failed?.error) {
    console.error("ISMS-P 대응표 조회 실패", failed.error.code);
    throw new Error("ISMS-P 대응표를 불러오지 못했습니다");
  }
  const controls = controlsRes.data ?? [];
  const controlNames = new Map(controls.map((c) => [c.code, c.name]));
  const effective = z.array(mappingSchema).parse(effectiveRes.data);
  const { byItem } = indexMappings(effective);
  const changedItems = new Set(
    effective.filter((m) => !m.is_default).map((m) => m.item_code),
  );
  // 연계 안 함(빈 배열)으로 바꾼 항목은 effective 에 행이 없으므로 기본표와 비교해 찾는다
  const defaults = new Map<string, string[]>();
  for (const d of defaultsRes.data ?? [])
    defaults.set(d.item_code, [
      ...(defaults.get(d.item_code) ?? []),
      d.control_code,
    ]);
  for (const code of defaults.keys())
    if (!byItem.has(code)) changedItems.add(code);
  const userNames = new Map((usersRes.data ?? []).map((u) => [u.id, u.name]));

  const items = (itemsRes.data ?? [])
    .filter((i) => itemPrefix(i.item_code) === filters.group)
    .filter(
      (i) =>
        !filters.control ||
        (byItem.get(i.item_code) ?? []).includes(filters.control),
    )
    .filter((i) => !filters.changed || changedItems.has(i.item_code))
    .sort((a, b) => compareItemCodes(a.item_code, b.item_code));
  const href = (extra: Record<string, string | undefined>) => {
    const params = new URLSearchParams();
    const next = {
      group: filters.group,
      control: filters.control,
      changed: filters.changed,
      ...extra,
    };
    for (const [k, v] of Object.entries(next)) if (v) params.set(k, v);
    return `/settings/isms?${params.toString()}`;
  };

  return (
    <>
      <PageHeader title="ISMS-P 대응표" description={DESCRIPTION} />
      <nav
        aria-label="진단 영역"
        className="mb-4 flex flex-wrap gap-1 border-b border-border"
      >
        {ITEM_GROUPS.map((g) => (
          <Link
            key={g.prefix}
            href={href({ group: g.prefix })}
            aria-current={filters.group === g.prefix ? "page" : undefined}
            className={`-mb-px inline-flex min-h-11 items-center border-b-2 px-3 text-body ${
              filters.group === g.prefix
                ? "border-primary font-medium"
                : "border-transparent text-muted-foreground"
            }`}
          >
            {g.label}
          </Link>
        ))}
      </nav>
      <form method="get" className="mb-4 flex flex-wrap items-end gap-3">
        <input type="hidden" name="group" value={filters.group} />
        <label className="flex flex-col gap-1">
          <span className="text-caption text-muted-foreground">통제항목</span>
          <select
            name="control"
            defaultValue={filters.control ?? ""}
            className="min-h-11 rounded-md border border-border bg-background px-2 text-body"
          >
            <option value="">전체</option>
            {controls.map((c) => (
              <option key={c.code} value={c.code}>
                {c.code} {c.name}
              </option>
            ))}
          </select>
        </label>
        <label className="flex min-h-11 items-center gap-2 text-body">
          <input
            type="checkbox"
            name="changed"
            value="1"
            defaultChecked={filters.changed === "1"}
            className="size-4"
          />
          바꾼 항목만
        </label>
        <button
          type="submit"
          className="min-h-11 rounded-md border border-border px-4 text-body"
        >
          적용
        </button>
      </form>
      <p role="status" className="mb-2 text-body text-muted-foreground">
        {items.length}개 항목 · 바꾼 항목 {changedItems.size}개(전체 영역)
      </p>
      <ul className="mb-8 flex flex-col divide-y divide-border rounded-md border border-border">
        {items.map((item) => {
          const current = byItem.get(item.item_code) ?? [];
          const isChanged = changedItems.has(item.item_code);
          return (
            <li key={item.item_code} className="px-3 py-2">
              <details>
                <summary className="grid min-h-11 cursor-pointer grid-cols-[4.5rem_1fr] items-center gap-x-3 gap-y-1 sm:grid-cols-[4.5rem_1fr_auto]">
                  <span className="font-mono text-caption">
                    {item.item_code}
                  </span>
                  <span className="flex flex-col">
                    <span>{item.name}</span>
                    <span className="text-caption text-muted-foreground">
                      {current.length > 0
                        ? current
                            .map((c) => `${c} ${controlNames.get(c) ?? ""}`)
                            .join(" · ")
                        : "연계 안 함"}
                    </span>
                  </span>
                  {isChanged && (
                    <span className="text-caption font-medium text-status-warning">
                      기본에서 바꿈
                    </span>
                  )}
                </summary>
                <div className="mt-2 pl-0 sm:pl-[5.25rem]">
                  <IsmsMappingForm
                    key={current.join(",")}
                    itemCode={item.item_code}
                    selected={current}
                    defaults={defaults.get(item.item_code) ?? []}
                    controls={controls}
                  />
                </div>
              </details>
            </li>
          );
        })}
      </ul>
      <section aria-labelledby="isms-history" className="flex flex-col gap-2">
        <h2 id="isms-history" className="text-h3">
          변경 이력(최근 30건)
        </h2>
        {(eventsRes.data ?? []).length === 0 ? (
          <p className="text-body text-muted-foreground">
            바꾼 이력이 없습니다.
          </p>
        ) : (
          <ul className="flex flex-col gap-1 text-body">
            {(eventsRes.data ?? []).map((e) => (
              <li key={e.id}>
                {formatSeoulDateTime(e.created_at)} ·{" "}
                {userNames.get(e.changed_by) ?? "알 수 없음"} ·{" "}
                <span className="font-mono">{e.item_code}</span>:{" "}
                {e.before_codes.join(", ") || "연계 안 함"} →{" "}
                {e.after_codes.join(", ") || "연계 안 함"}
                {e.is_default ? " (기본으로 되돌림)" : ""}
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  );
}
