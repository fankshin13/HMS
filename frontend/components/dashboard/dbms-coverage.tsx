import { TriangleAlert } from "lucide-react";
import Link from "next/link";
import type { DbmsCoverage } from "@/lib/dashboard/dbms-coverage";

const MAX_LISTED = 10;

/** 대시보드: DBMS 서버의 OS 진단 누락(비밀번호 정책 등 OS 진단에서만 판정되는 항목이 빠지지 않도록) */
export function DbmsCoverageSection({ data }: { data: DbmsCoverage }) {
  const warned = data.noOsAsset + data.osNeverAssessed;
  const cards = [
    {
      key: "no_os",
      label: "OS 자산 없음",
      value: data.noOsAsset,
      note: "IP·서버 이름이 같은 OS 자산이 없음",
      danger: data.noOsAsset > 0,
    },
    {
      key: "never",
      label: "OS 진단 이력 없음",
      value: data.osNeverAssessed,
      note: "OS 자산은 있으나 진단 전",
      danger: data.osNeverAssessed > 0,
    },
    {
      key: "ok",
      label: "OS 진단 확인",
      value: data.ok,
      note: "같은 서버의 OS 진단 기록 있음",
      danger: false,
    },
  ];
  return (
    <section
      aria-labelledby="dbms-coverage-title"
      className="mb-6 flex flex-col gap-3"
    >
      <h2 id="dbms-coverage-title" className="text-h3">
        DBMS 서버 OS 진단
        <span className="ml-2 text-body font-normal text-muted-foreground">
          DBMS 자산 {data.total}대
        </span>
      </h2>
      <p className="text-body text-muted-foreground">
        DB 종류에 따라 비밀번호 정책 등은 서버 OS 진단에서 판정합니다. 같은
        서버의 OS 진단이 없으면 해당 항목이 어디에서도 점검되지 않습니다.
      </p>
      <div className="grid gap-3 sm:grid-cols-3">
        {cards.map((c) => (
          <div
            key={c.key}
            className={`flex min-h-11 flex-col rounded-md border bg-card p-3 ${c.danger ? "border-status-danger" : "border-border"}`}
          >
            <span className="text-caption text-muted-foreground">
              {c.label}
            </span>
            <span className={`text-h2 ${c.danger ? "text-status-danger" : ""}`}>
              {c.value.toLocaleString("ko-KR")}대
            </span>
            <span className="text-caption text-muted-foreground">{c.note}</span>
          </div>
        ))}
      </div>
      {warned > 0 && (
        <ul className="flex flex-col divide-y divide-border rounded-md border border-border">
          {data.warnings.slice(0, MAX_LISTED).map((w) => (
            <li key={w.assetId}>
              <Link
                href={`/assets?q=${encodeURIComponent(w.searchName)}`}
                className="grid min-h-11 grid-cols-[auto_1fr] items-center gap-3 px-3 py-2 hover:bg-card"
              >
                <TriangleAlert
                  aria-hidden="true"
                  className="size-4 text-status-danger"
                />
                <span className="min-w-0">
                  <span className="block truncate font-medium">
                    {w.hostname}
                    <span className="ml-2 text-caption font-normal text-muted-foreground">
                      {w.dbLabel}
                    </span>
                  </span>
                  <span className="block text-caption text-muted-foreground">
                    {w.reason}
                  </span>
                </span>
              </Link>
            </li>
          ))}
          {warned > MAX_LISTED && (
            <li className="px-3 py-2 text-caption text-muted-foreground">
              외 {warned - MAX_LISTED}대
            </li>
          )}
        </ul>
      )}
    </section>
  );
}
