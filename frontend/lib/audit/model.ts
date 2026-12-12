import { z } from "zod";

export const AUDIT_CATEGORIES = [
  "login",
  "login_failed",
  "account",
  "report_download",
  "raw_purge",
  "item_override",
  "remediation",
  "evidence_download",
  "remediation_report",
  "access_review",
  "run_delete",
  "asset_merge",
  "run_append",
  "asset_import",
  "config_change",
  "audit_export",
] as const;
export type AuditCategory = (typeof AUDIT_CATEGORIES)[number];

export const AUDIT_CATEGORY_LABELS: Record<AuditCategory, string> = {
  login: "로그인",
  login_failed: "로그인 실패",
  account: "계정관리",
  report_download: "보고서 다운로드",
  raw_purge: "원본 파기",
  item_override: "판정 변경",
  remediation: "조치 과제 변경",
  evidence_download: "증빙 다운로드",
  remediation_report: "조치 결과 보고서 다운로드",
  access_review: "권한 검토",
  run_delete: "진단 차수 삭제",
  asset_merge: "자산 합치기",
  run_append: "추가 업로드",
  asset_import: "자산 대장 가져오기",
  config_change: "정책·설정 변경",
  audit_export: "기록 내려받기",
};

export const PERIODS = ["7", "30", "90", "365"] as const;
export const AUDIT_PAGE_SIZE = 50;
const DAY = 86_400_000;
const one = (value: unknown) => (Array.isArray(value) ? value[0] : value);

const schema = z.object({
  period: z.preprocess(one, z.enum(PERIODS).catch("30")),
  category: z.preprocess(
    one,
    z.enum(AUDIT_CATEGORIES).optional().catch(undefined),
  ),
  page: z.preprocess(one, z.coerce.number().int().min(1).catch(1)),
});
export type AuditFilters = z.infer<typeof schema>;

export function parseAuditFilters(
  params: Record<string, string | string[] | undefined>,
): AuditFilters {
  return schema.parse(params);
}

/** 조회 기간(최대 1년): 지금으로부터 period 일 전 ~ 지금 */
export function auditRange(filters: AuditFilters, now: Date = new Date()) {
  return {
    from: new Date(now.getTime() - Number(filters.period) * DAY),
    to: now,
  };
}

export function auditQuery(filters: AuditFilters, page = filters.page): string {
  const params = new URLSearchParams({ period: filters.period });
  if (filters.category) params.set("category", filters.category);
  if (page > 1) params.set("page", String(page));
  return params.toString();
}

export type AuditRow = {
  occurred_at: string;
  category: string;
  actor_name: string | null;
  actor_email: string | null;
  target: string | null;
  detail: string | null;
  ip_address: string | null;
};

/**
 * CSV 칸 하나. 따옴표·쉼표·줄바꿈은 감싸서 이스케이프하고,
 * 엑셀이 수식으로 실행하지 않도록 = + - @ 탭·CR 로 시작하는 값 앞에 ' 를 붙인다(CSV 수식 주입 방지).
 */
export function csvCell(value: string | null | undefined): string {
  let text = value ?? "";
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

const HEADER = [
  "일시(한국 시간)",
  "구분",
  "사용자",
  "이메일",
  "대상",
  "내용",
  "접속 IP",
];

/** 엑셀에서 한글이 깨지지 않도록 BOM 을 붙인 CSV */
export function toCsv(
  rows: AuditRow[],
  formatTime: (iso: string) => string,
): string {
  const lines = [HEADER.map(csvCell).join(",")];
  for (const row of rows) {
    lines.push(
      [
        formatTime(row.occurred_at),
        AUDIT_CATEGORY_LABELS[row.category as AuditCategory] ?? row.category,
        row.actor_name,
        row.actor_email,
        row.target,
        row.detail,
        row.ip_address,
      ]
        .map(csvCell)
        .join(","),
    );
  }
  return `﻿${lines.join("\r\n")}\r\n`;
}
