import {
  CalendarClock,
  CircleCheck,
  ClipboardCheck,
  TriangleAlert,
} from "lucide-react";
import Link from "next/link";
import { BarList } from "@/components/charts/bar-list";
import type { RemediationOverview } from "@/lib/remediation/summary";

/** 대시보드: 조치 이행 현황(기한 초과·이번 주 기한·완료율, 위험 등급별·담당자별 진행) */
export function RemediationOverviewSection({
  data,
}: {
  data: RemediationOverview;
}) {
  const tiles = [
    {
      key: "active",
      label: "진행 중 과제",
      value: `${data.active.toLocaleString("ko-KR")}건`,
      detail: `확인 대기 ${data.fixedPending.toLocaleString("ko-KR")}건 포함`,
      href: "/remediation",
      icon: ClipboardCheck,
      alert: false,
    },
    {
      key: "overdue",
      label: "기한 초과",
      value: `${data.overdue.toLocaleString("ko-KR")}건`,
      detail:
        data.overdue > 0
          ? "담당자·기한을 확인하세요"
          : "기한을 넘긴 과제가 없습니다",
      href: "/remediation?status=overdue",
      icon: TriangleAlert,
      alert: data.overdue > 0,
    },
    {
      key: "week",
      label: "7일 안에 기한",
      value: `${data.dueThisWeek.toLocaleString("ko-KR")}건`,
      detail: "오늘 포함 7일 이내",
      href: "/remediation",
      icon: CalendarClock,
      alert: false,
    },
    {
      key: "rate",
      label: "조치 완료율",
      value: data.completionRate === null ? "—" : `${data.completionRate}%`,
      detail: `완료 ${data.verified.toLocaleString("ko-KR")}건 · 위험 수용 ${data.riskAccepted.toLocaleString("ko-KR")}건 제외`,
      href: "/remediation?status=verified",
      icon: CircleCheck,
      alert: false,
    },
  ];

  return (
    <section
      aria-labelledby="remediation-title"
      className="mb-6 flex flex-col gap-3"
    >
      <div className="flex flex-wrap items-end justify-between gap-2">
        <h2 id="remediation-title" className="text-h3">
          조치 이행 현황
        </h2>
        <Link
          href="/remediation"
          className="inline-flex min-h-11 items-center text-body text-primary underline underline-offset-4"
        >
          조치 이행 화면으로
        </Link>
      </div>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {tiles.map((tile) => (
          <Link
            key={tile.key}
            href={tile.href}
            className={`flex min-h-11 flex-col gap-1 rounded-md border bg-card p-3 hover:bg-border ${tile.alert ? "border-status-danger" : "border-border"}`}
          >
            <span className="flex items-center gap-1 text-caption text-muted-foreground">
              <tile.icon
                aria-hidden="true"
                className={`size-4 ${tile.alert ? "text-status-danger" : ""}`}
              />
              {tile.label}
            </span>
            <span
              className={`text-h2 ${tile.alert ? "text-status-danger" : ""}`}
            >
              {tile.value}
            </span>
            <span className="text-caption text-muted-foreground">
              {tile.detail}
            </span>
          </Link>
        ))}
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <section className="rounded-md border border-border bg-card p-4">
          <BarList
            title="위험 등급별 진행 중 과제"
            unit="건"
            data={[
              {
                key: "critical",
                label: "긴급",
                value: data.activeByRisk.critical,
                detail: "기본 기한 7일",
              },
              {
                key: "warning",
                label: "경고",
                value: data.activeByRisk.warning,
                detail: "기본 기한 30일",
              },
              {
                key: "caution",
                label: "주의",
                value: data.activeByRisk.caution,
                detail: "기본 기한 90일",
              },
            ]}
          />
        </section>
        <section
          aria-labelledby="by-assignee"
          className="rounded-md border border-border bg-card p-4"
        >
          <h3 id="by-assignee" className="mb-2 text-body font-medium">
            담당자별 진행(기한 초과 많은 순)
          </h3>
          {data.byAssignee.length === 0 ? (
            <p className="text-body text-muted-foreground">
              진행 중인 과제가 없습니다.
            </p>
          ) : (
            <table className="w-full text-left text-body">
              <thead className="text-caption text-muted-foreground">
                <tr>
                  <th scope="col" className="py-1 font-medium">
                    담당자
                  </th>
                  <th scope="col" className="py-1 text-right font-medium">
                    진행 중
                  </th>
                  <th scope="col" className="py-1 text-right font-medium">
                    기한 초과
                  </th>
                  <th scope="col" className="py-1 text-right font-medium">
                    완료
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {data.byAssignee.slice(0, 10).map((row) => (
                  <tr key={row.id ?? "none"}>
                    <th scope="row" className="py-1 font-normal">
                      <Link
                        href={`/remediation?assignee=${row.id ?? "none"}`}
                        className="inline-flex min-h-11 min-w-11 items-center underline-offset-4 hover:underline"
                      >
                        {row.name}
                      </Link>
                    </th>
                    <td className="py-1 text-right">{row.active}</td>
                    <td
                      className={`py-1 text-right ${row.overdue > 0 ? "font-medium text-status-danger" : ""}`}
                    >
                      {row.overdue}
                    </td>
                    <td className="py-1 text-right">{row.verified}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      </div>
    </section>
  );
}
