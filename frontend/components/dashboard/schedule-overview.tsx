import Link from "next/link";

export type ScheduleOverview = {
  overdue: number;
  never: number;
  thisMonth: number;
  next30: number;
  managed: number;
};

/** 대시보드: 정기 진단 일정(기한 초과·이력 없음·이번 달·30일 내) */
export function ScheduleOverviewSection({ data }: { data: ScheduleOverview }) {
  const cards = [
    {
      key: "overdue",
      label: "진단 기한 초과",
      value: data.overdue + data.never,
      note: data.never
        ? `이력 없음 ${data.never}대 포함`
        : "예정일이 지난 서버",
      href: "/assets?schedule=overdue",
      danger: data.overdue + data.never > 0,
    },
    {
      key: "this_month",
      label: "이번 달 진단",
      value: data.thisMonth,
      note: "이번 달 말까지 예정",
      href: "/assets?schedule=this_month",
      danger: false,
    },
    {
      key: "next30",
      label: "30일 내 예정",
      value: data.next30,
      note: "오늘부터 30일 안",
      href: "/assets?schedule=attention",
      danger: false,
    },
  ];
  return (
    <section
      aria-labelledby="schedule-title"
      className="mb-6 flex flex-col gap-3"
    >
      <h2 id="schedule-title" className="text-h3">
        정기 진단 일정
        <span className="ml-2 text-body font-normal text-muted-foreground">
          관리 대상 {data.managed}대
        </span>
      </h2>
      <div className="grid gap-3 sm:grid-cols-3">
        {cards.map((c) => (
          <Link
            key={c.key}
            href={c.href}
            className={`flex min-h-11 flex-col rounded-md border bg-card p-3 hover:bg-border ${c.danger ? "border-status-danger" : "border-border"}`}
          >
            <span className="text-caption text-muted-foreground">
              {c.label}
            </span>
            <span className={`text-h2 ${c.danger ? "text-status-danger" : ""}`}>
              {c.value.toLocaleString("ko-KR")}대
            </span>
            <span className="text-caption text-muted-foreground">{c.note}</span>
          </Link>
        ))}
      </div>
    </section>
  );
}
