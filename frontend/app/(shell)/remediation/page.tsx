import { ClipboardCheck } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { RiskBadge } from "@/components/assessment/risk-badge";
import { buttonStyles } from "@/components/common/button-styles";
import { EmptyState } from "@/components/common/empty-state";
import { Forbidden } from "@/components/common/forbidden";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import { PageHeader } from "@/components/common/page-header";
import {
  BulkSelection,
  RowCheckbox,
} from "@/components/remediation/bulk-selection";
import {
  EvidencePanel,
  type EvidenceView,
} from "@/components/remediation/evidence-panel";
import {
  RiskPanel,
  type RiskRequestView,
} from "@/components/remediation/risk-panel";
import { TaskForm } from "@/components/remediation/task-form";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { formatSeoulDateTime } from "@/lib/format";
import {
  ACTIVE_STATUSES,
  EVENT_LABELS,
  REMEDIATION_STATUS_LABELS,
  type RemediationStatus,
  dueLabel,
  isOverdue,
  RISK_ACCEPTANCE_MAX_MONTHS,
  type RiskCategory,
  addDays,
  daysUntil,
  parseRemediationFilters,
  remediationHref,
  riskAcceptanceMaxDate,
  seoulToday,
} from "@/lib/remediation/model";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "조치 이행" };

const PAGE_SIZE = 20;
const STATUS_TONES: Record<RemediationStatus, string> = {
  open: "text-status-danger",
  in_progress: "text-status-warning",
  fixed_pending: "text-primary",
  verified: "text-status-safe",
  risk_accepted: "text-muted-foreground",
  merged: "text-muted-foreground",
};

export default async function RemediationPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const membership = await getMembershipWithRole([
    "owner",
    "operator",
    "viewer",
  ]);
  if (!membership)
    return (
      <Forbidden description="워크스페이스 구성원만 조치 이행 현황을 볼 수 있습니다." />
    );
  const filters = parseRemediationFilters(await searchParams);
  const today = seoulToday();
  const supabase = await createClient();

  const [usersRes, assetsRes, allRes, pendingRes] = await Promise.all([
    supabase
      .from("users")
      .select("id, name, email, role, status")
      .eq("tenant_id", membership.tenantId),
    supabase
      .from("assets")
      .select("id, hostname:asset_display_name, ip_address, department")
      .eq("tenant_id", membership.tenantId),
    supabase
      .from("remediation_tasks")
      .select("status, due_date")
      .eq("tenant_id", membership.tenantId),
    supabase
      .from("remediation_risk_requests")
      .select("task_id")
      .eq("tenant_id", membership.tenantId)
      .eq("status", "pending"),
  ]);
  if (usersRes.error || assetsRes.error || allRes.error || pendingRes.error) {
    console.error(
      "조치 이행 조회 실패",
      usersRes.error?.code ??
        assetsRes.error?.code ??
        allRes.error?.code ??
        pendingRes.error?.code,
    );
    throw new Error("조치 이행 현황을 불러오지 못했습니다");
  }
  const me = usersRes.data.find((u) => u.email === membership.email);
  const assignees = usersRes.data
    .filter(
      (u) =>
        u.status === "active" && (u.role === "owner" || u.role === "operator"),
    )
    .map((u) => ({ id: u.id, name: u.name }));
  const userName = new Map(usersRes.data.map((u) => [u.id, u.name]));
  const assetById = new Map(assetsRes.data.map((a) => [a.id, a]));
  const departments = [
    ...new Set(assetsRes.data.map((a) => a.department ?? "")),
  ].sort((a, b) => (a === "" ? 1 : b === "" ? -1 : a.localeCompare(b, "ko")));

  const counts = Object.fromEntries(
    (
      [
        "open",
        "in_progress",
        "fixed_pending",
        "verified",
        "risk_accepted",
      ] as const
    ).map((s) => [s, allRes.data.filter((t) => t.status === s).length]),
  ) as Record<RemediationStatus, number>;
  const overdueCount = allRes.data.filter((t) =>
    isOverdue(t.due_date, today, t.status),
  ).length;

  let query = supabase
    .from("remediation_tasks")
    .select(
      "id, asset_id, item_code, status, risk_category, risk_score, assignee_user_id, due_date, note, accepted_reason, verified_at, latest_run_id, risk_expires_on",
      { count: "exact" },
    )
    .eq("tenant_id", membership.tenantId);
  const pendingTaskIds = pendingRes.data.map((r) => r.task_id);
  if (filters.status === "active" || filters.status === "overdue")
    query = query.in("status", [...ACTIVE_STATUSES]);
  else if (filters.status === "risk_pending")
    query = query.in(
      "id",
      pendingTaskIds.length
        ? pendingTaskIds
        : ["00000000-0000-0000-0000-000000000000"],
    );
  else if (filters.status !== "all") query = query.eq("status", filters.status);
  if (filters.status === "overdue") query = query.lt("due_date", today);
  if (filters.assignee === "me")
    query = query.eq(
      "assignee_user_id",
      me?.id ?? "00000000-0000-0000-0000-000000000000",
    );
  else if (filters.assignee === "none")
    query = query.is("assignee_user_id", null);
  else if (filters.assignee)
    query = query.eq("assignee_user_id", filters.assignee);
  if (filters.risk) query = query.eq("risk_category", filters.risk);
  if (filters.item) query = query.eq("item_code", filters.item);
  if (filters.q || filters.dept) {
    const q = filters.q?.toLowerCase();
    const dept = filters.dept === "-" ? "" : filters.dept;
    const ids = assetsRes.data
      .filter(
        (a) =>
          (!q ||
            a.hostname.toLowerCase().includes(q) ||
            (a.ip_address ?? "").includes(q)) &&
          (dept === undefined || (a.department ?? "") === dept),
      )
      .map((a) => a.id);
    query = query.in(
      "asset_id",
      ids.length ? ids : ["00000000-0000-0000-0000-000000000000"],
    );
  }
  const from = (filters.page - 1) * PAGE_SIZE;
  const {
    data: tasks,
    count,
    error,
  } = await query
    .order("due_date", { ascending: true })
    .order("risk_score", { ascending: false })
    .range(from, from + PAGE_SIZE - 1);
  if (error) {
    console.error("조치 과제 조회 실패", error.code);
    throw new Error("조치 과제를 불러오지 못했습니다");
  }

  const codes = [...new Set(tasks.map((t) => t.item_code))];
  const taskIds = tasks.map((t) => t.id);
  const [guides, events, evidence, riskRes] = await Promise.all([
    codes.length
      ? supabase
          .from("compliance_guidelines")
          .select("item_code, name")
          .in("item_code", codes)
      : Promise.resolve({ data: [], error: null }),
    taskIds.length
      ? supabase
          .from("remediation_events")
          .select("task_id, event, detail, actor_user_id, created_at")
          .in("task_id", taskIds)
          .order("created_at", { ascending: false })
      : Promise.resolve({ data: [], error: null }),
    taskIds.length
      ? supabase
          .from("remediation_evidence")
          .select(
            "id, task_id, file_name, content_type, size_bytes, note, uploaded_by, created_at, voided_at, voided_by, void_reason",
          )
          .in("task_id", taskIds)
          .order("created_at", { ascending: true })
      : Promise.resolve({ data: [], error: null }),
    taskIds.length
      ? supabase
          .from("remediation_risk_requests")
          .select(
            "id, task_id, status, reason, compensating_control, expires_on, requested_by, requested_at, decided_by, decided_at, decision_note, self_approved",
          )
          .in("task_id", taskIds)
          .order("requested_at", { ascending: false })
      : Promise.resolve({ data: [], error: null }),
  ]);
  if (guides.error || events.error || evidence.error || riskRes.error) {
    console.error(
      "조치 과제 부가 정보 조회 실패",
      guides.error?.code ??
        events.error?.code ??
        evidence.error?.code ??
        riskRes.error?.code,
    );
    throw new Error("조치 과제를 불러오지 못했습니다");
  }
  const guideName = new Map(
    (guides.data ?? []).map((g) => [g.item_code, g.name]),
  );
  const eventsByTask = new Map<string, NonNullable<typeof events.data>>();
  for (const e of events.data ?? []) {
    eventsByTask.set(e.task_id, [...(eventsByTask.get(e.task_id) ?? []), e]);
  }

  const evidenceByTask = new Map<string, EvidenceView[]>();
  for (const e of evidence.data ?? []) {
    const view: EvidenceView = {
      id: e.id,
      fileName: e.file_name,
      contentType: e.content_type,
      sizeBytes: e.size_bytes,
      note: e.note,
      uploader: userName.get(e.uploaded_by) ?? "알 수 없음",
      createdAt: formatSeoulDateTime(e.created_at),
      voidedAt: e.voided_at ? formatSeoulDateTime(e.voided_at) : null,
      voidedBy: e.voided_by ? (userName.get(e.voided_by) ?? null) : null,
      voidReason: e.void_reason,
      canVoid:
        membership.role === "owner" ||
        (membership.role === "operator" && e.uploaded_by === me?.id),
    };
    evidenceByTask.set(e.task_id, [
      ...(evidenceByTask.get(e.task_id) ?? []),
      view,
    ]);
  }

  const activeOwners = usersRes.data.filter(
    (u) => u.status === "active" && u.role === "owner",
  ).length;
  const riskByTask = new Map<string, RiskRequestView[]>();
  for (const r of riskRes.data ?? []) {
    const mine = r.requested_by === me?.id;
    const isOwner = membership.role === "owner";
    const soleOwnerSelf = isOwner && mine && activeOwners <= 1;
    const view: RiskRequestView = {
      id: r.id,
      status: r.status,
      reason: r.reason,
      control: r.compensating_control,
      expiresOn: r.expires_on,
      requester: userName.get(r.requested_by) ?? "알 수 없음",
      requestedAt: formatSeoulDateTime(r.requested_at),
      decider: r.decided_by ? (userName.get(r.decided_by) ?? null) : null,
      decidedAt: r.decided_at ? formatSeoulDateTime(r.decided_at) : null,
      decisionNote: r.decision_note,
      selfApproved: r.self_approved,
      // 요청자 본인은 승인할 수 없다(활성 소유자가 1명뿐이면 예외)
      canDecide: isOwner && (!mine || soleOwnerSelf),
      canCancel: isOwner || (membership.role === "operator" && mine),
      selfDecisionNote: soleOwnerSelf
        ? "소유자가 1명뿐이라 본인 요청을 승인할 수 있습니다. 승인 기록에 '단독 소유자 본인 승인'으로 표시됩니다."
        : null,
    };
    riskByTask.set(r.task_id, [...(riskByTask.get(r.task_id) ?? []), view]);
  }
  const minRiskDate = addDays(today, 1);

  const total = count ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const canEdit = membership.role !== "viewer";
  const summary: { key: string; label: string; value: number; href: string }[] =
    [
      {
        key: "open",
        label: "미조치",
        value: counts.open,
        href: "/remediation?status=open",
      },
      {
        key: "in_progress",
        label: "조치 중",
        value: counts.in_progress,
        href: "/remediation?status=in_progress",
      },
      {
        key: "fixed_pending",
        label: "확인 대기",
        value: counts.fixed_pending,
        href: "/remediation?status=fixed_pending",
      },
      {
        key: "overdue",
        label: "기한 초과",
        value: overdueCount,
        href: "/remediation?status=overdue",
      },
      {
        key: "risk_pending",
        label: "수용 승인 대기",
        value: pendingTaskIds.length,
        href: "/remediation?status=risk_pending",
      },
      {
        key: "verified",
        label: "완료",
        value: counts.verified,
        href: "/remediation?status=verified",
      },
      {
        key: "risk_accepted",
        label: "위험 수용",
        value: counts.risk_accepted,
        href: "/remediation?status=risk_accepted",
      },
    ];

  const list = (
    <ul className="flex flex-col divide-y divide-border rounded-md border border-border">
      {tasks.map((task) => {
        const asset = assetById.get(task.asset_id);
        const host = asset?.hostname ?? "알 수 없는 자산";
        const label = `${host} ${task.item_code}`;
        const overdue = isOverdue(task.due_date, today, task.status);
        const history = eventsByTask.get(task.id) ?? [];
        const proofs = evidenceByTask.get(task.id) ?? [];
        const activeProofs = proofs.filter((e) => !e.voidedAt).length;
        const risks = riskByTask.get(task.id) ?? [];
        const riskPending = risks.some((r) => r.status === "pending");
        const category = task.risk_category as RiskCategory;
        // 완료·통합된 과제는 이력만 본다
        const editable =
          canEdit && task.status !== "verified" && task.status !== "merged";
        return (
          <li key={task.id} className="flex flex-col gap-2 px-3 py-3">
            <div className="flex items-start gap-1">
              {editable && <RowCheckbox id={task.id} label={label} />}
              <div className="flex min-w-0 flex-1 flex-wrap items-start justify-between gap-2">
                <div className="min-w-0">
                  <p className="font-medium">
                    {host}
                    {asset?.ip_address && (
                      <span className="ml-2 font-mono text-body font-normal text-muted-foreground">
                        {asset.ip_address}
                      </span>
                    )}
                  </p>
                  <p className="text-body">
                    <span className="font-mono">{task.item_code}</span>{" "}
                    {guideName.get(task.item_code) ?? ""}
                  </p>
                  <p className="text-caption text-muted-foreground">
                    담당{" "}
                    {task.assignee_user_id
                      ? (userName.get(task.assignee_user_id) ?? "알 수 없음")
                      : "미지정"}{" "}
                    · 기한{" "}
                    <span
                      className={
                        overdue ? "font-medium text-status-danger" : ""
                      }
                    >
                      {dueLabel(task.due_date, today, task.status)}
                    </span>
                    {task.verified_at
                      ? ` · 양호 확인 ${formatSeoulDateTime(task.verified_at)}`
                      : ""}
                  </p>
                  {task.status === "risk_accepted" && task.risk_expires_on && (
                    <p className="text-caption text-muted-foreground">
                      수용 만료 {task.risk_expires_on} (D-
                      {daysUntil(task.risk_expires_on, today)})
                    </p>
                  )}
                  {task.status === "merged" && (
                    <p className="text-caption text-muted-foreground">
                      자산 합치기로 같은 항목의 다른 과제에
                      통합되었습니다(이력·증빙만 보관).
                    </p>
                  )}
                  {riskPending && (
                    <p className="text-caption font-medium text-primary">
                      위험 수용 승인 대기
                    </p>
                  )}
                </div>
                <div className="flex flex-col items-start gap-1 sm:items-end">
                  <RiskBadge
                    category={
                      task.risk_category as "critical" | "warning" | "caution"
                    }
                    score={Number(task.risk_score)}
                  />
                  <span
                    className={`text-body font-medium ${STATUS_TONES[task.status]}`}
                  >
                    {REMEDIATION_STATUS_LABELS[task.status]}
                  </span>
                </div>
              </div>
            </div>
            <details className="rounded-md border border-border">
              <summary className="flex min-h-11 cursor-pointer items-center px-3 text-body">
                위험 수용{riskPending ? " (승인 대기)" : ""}
              </summary>
              <div className="border-t border-border p-3">
                <RiskPanel
                  taskId={task.id}
                  taskStatus={task.status}
                  requests={risks}
                  canRequest={canEdit}
                  maxDate={riskAcceptanceMaxDate(today, category)}
                  minDate={minRiskDate}
                  maxMonths={
                    RISK_ACCEPTANCE_MAX_MONTHS[category] ??
                    RISK_ACCEPTANCE_MAX_MONTHS.critical
                  }
                />
              </div>
            </details>
            <details className="rounded-md border border-border">
              <summary className="flex min-h-11 cursor-pointer items-center px-3 text-body">
                조치 증빙 ({activeProofs})
              </summary>
              <div className="border-t border-border p-3">
                <EvidencePanel
                  taskId={task.id}
                  label={label}
                  items={proofs}
                  canUpload={canEdit && task.status !== "merged"}
                />
              </div>
            </details>
            <details className="rounded-md border border-border">
              <summary className="flex min-h-11 cursor-pointer items-center px-3 text-body">
                {editable ? "조치 정보 수정 · 이력" : "이력"} ({history.length})
              </summary>
              <div className="flex flex-col gap-4 border-t border-border p-3">
                {canEdit &&
                  task.status !== "verified" &&
                  task.status !== "merged" && (
                    <TaskForm
                      taskId={task.id}
                      label={label}
                      status={task.status}
                      assigneeId={task.assignee_user_id}
                      dueDate={task.due_date}
                      note={task.note}
                      assignees={assignees}
                    />
                  )}
                <ol className="flex flex-col gap-1 text-caption text-muted-foreground">
                  {history.map((e) => (
                    <li key={`${e.created_at}-${e.event}`}>
                      {formatSeoulDateTime(e.created_at)} ·{" "}
                      {EVENT_LABELS[e.event] ?? e.event} ·{" "}
                      {e.actor_user_id
                        ? (userName.get(e.actor_user_id) ?? "알 수 없음")
                        : "시스템"}
                      {e.detail ? ` · ${e.detail}` : ""}
                    </li>
                  ))}
                </ol>
                <Link
                  href={`/assessments/${task.latest_run_id}/items?asset=${task.asset_id}`}
                  className={`${buttonStyles.secondary} self-start`}
                >
                  최근 진단에서 근거 보기
                </Link>
              </div>
            </details>
          </li>
        );
      })}
    </ul>
  );

  return (
    <>
      <PageHeader
        title="조치 이행"
        actions={
          <Link
            href="/remediation/quarterly"
            className={buttonStyles.secondary}
          >
            분기 조치 결과 보고서
          </Link>
        }
        description="진단에서 발견된 취약 항목(서버 × 점검 항목)별 조치 담당자·기한·상태를 관리합니다. 기한은 위험 등급(긴급 7일·경고 30일·주의 90일)으로 자동 지정되며 바꿀 수 있습니다. 완료는 다음 진단에서 같은 항목이 양호로 확인되면 자동으로 지정됩니다. 담당자에게는 기한 3일 전과 기한이 지난 뒤 일주일마다 메일로 알립니다."
      />
      {allRes.data.length === 0 ? (
        <EmptyState
          icon={ClipboardCheck}
          title="조치 과제가 없습니다"
          description="진단이 완료되면 취약 항목마다 조치 과제가 자동으로 만들어집니다."
        />
      ) : (
        <div className="flex flex-col gap-5">
          <section
            aria-label="조치 현황"
            className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7"
          >
            {summary.map((s) => (
              <Link
                key={s.key}
                href={s.href}
                className={`flex min-h-11 flex-col rounded-md border px-3 py-2 hover:bg-card ${s.key === "overdue" && s.value > 0 ? "border-status-danger" : "border-border"}`}
              >
                <span className="text-caption text-muted-foreground">
                  {s.label}
                </span>
                <span
                  className={`text-h3 ${s.key === "overdue" && s.value > 0 ? "text-status-danger" : ""}`}
                >
                  {s.value.toLocaleString("ko-KR")}건
                </span>
              </Link>
            ))}
          </section>

          <form
            method="get"
            role="search"
            aria-label="조치 과제 검색"
            className="grid gap-3 sm:grid-cols-2 lg:grid-cols-[2fr_1fr_1fr_1fr_1fr_1fr_auto] lg:items-end"
          >
            <div className="flex flex-col gap-1">
              <label htmlFor="rem-q" className={labelStyles}>
                호스트명 또는 IP
              </label>
              <input
                id="rem-q"
                name="q"
                type="search"
                defaultValue={filters.q ?? ""}
                maxLength={100}
                className={inputStyles}
              />
            </div>
            <div className="flex flex-col gap-1">
              <label htmlFor="rem-status" className={labelStyles}>
                상태
              </label>
              <select
                id="rem-status"
                name="status"
                defaultValue={filters.status}
                className={inputStyles}
              >
                <option value="active">진행 중 전체</option>
                <option value="overdue">기한 초과</option>
                <option value="risk_pending">수용 승인 대기</option>
                {(
                  Object.keys(REMEDIATION_STATUS_LABELS) as RemediationStatus[]
                ).map((s) => (
                  <option key={s} value={s}>
                    {REMEDIATION_STATUS_LABELS[s]}
                  </option>
                ))}
                <option value="all">전체</option>
              </select>
            </div>
            <div className="flex flex-col gap-1">
              <label htmlFor="rem-assignee" className={labelStyles}>
                담당자
              </label>
              <select
                id="rem-assignee"
                name="assignee"
                defaultValue={filters.assignee ?? ""}
                className={inputStyles}
              >
                <option value="">전체</option>
                {me && <option value="me">내 과제</option>}
                <option value="none">미지정</option>
                {assignees.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="flex flex-col gap-1">
              <label htmlFor="rem-risk" className={labelStyles}>
                위험 등급
              </label>
              <select
                id="rem-risk"
                name="risk"
                defaultValue={filters.risk ?? ""}
                className={inputStyles}
              >
                <option value="">전체</option>
                <option value="critical">긴급</option>
                <option value="warning">경고</option>
                <option value="caution">주의</option>
              </select>
            </div>
            <div className="flex flex-col gap-1">
              <label htmlFor="rem-dept" className={labelStyles}>
                사용부서
              </label>
              <select
                id="rem-dept"
                name="dept"
                defaultValue={filters.dept ?? ""}
                className={inputStyles}
              >
                <option value="">전체</option>
                {departments.map((d) => (
                  <option key={d || "-"} value={d || "-"}>
                    {d || "부서 미지정"}
                  </option>
                ))}
              </select>
            </div>
            <div className="flex flex-col gap-1">
              <label htmlFor="rem-item" className={labelStyles}>
                항목 코드
              </label>
              <input
                id="rem-item"
                name="item"
                defaultValue={filters.item ?? ""}
                maxLength={7}
                placeholder="예: PC-06"
                autoComplete="off"
                className={inputStyles}
              />
            </div>
            <div className="flex gap-2">
              <button type="submit" className={buttonStyles.primary}>
                검색
              </button>
              <Link href="/remediation" className={buttonStyles.secondary}>
                초기화
              </Link>
            </div>
          </form>

          <p role="status" className="text-body text-muted-foreground">
            {total.toLocaleString("ko-KR")}건 · 기한 빠른 순
            {pages > 1 ? ` · ${Math.min(filters.page, pages)}/${pages}쪽` : ""}
          </p>
          {tasks.length === 0 ? (
            <p className="rounded-md border border-border px-3 py-6 text-center text-body text-muted-foreground">
              조건에 맞는 조치 과제가 없습니다.
            </p>
          ) : canEdit ? (
            <BulkSelection
              selectableIds={tasks
                .filter((t) => t.status !== "verified")
                .map((t) => t.id)}
              assignees={assignees}
            >
              {list}
            </BulkSelection>
          ) : (
            list
          )}
          {pages > 1 && (
            <nav
              aria-label="페이지"
              className="flex items-center justify-between gap-2"
            >
              {filters.page > 1 ? (
                <Link
                  href={remediationHref(filters, filters.page - 1)}
                  className={buttonStyles.secondary}
                >
                  이전
                </Link>
              ) : (
                <span />
              )}
              <span className="text-body text-muted-foreground">
                {Math.min(filters.page, pages)} / {pages}
              </span>
              {filters.page < pages ? (
                <Link
                  href={remediationHref(filters, filters.page + 1)}
                  className={buttonStyles.secondary}
                >
                  다음
                </Link>
              ) : (
                <span />
              )}
            </nav>
          )}
        </div>
      )}
    </>
  );
}
