import { z } from "zod";

export const MAX_DELETE_REASON = 500;

export const deleteRunInputSchema = z.object({
  runId: z.string().uuid(),
  reason: z.string().trim().min(1).max(MAX_DELETE_REASON),
});

const blockerSchema = z.enum([
  "in_progress",
  "remediation_in_use",
  "remediation_only_here",
  "bundle_report_running",
  "report_running",
]);
export type DeleteBlocker = z.infer<typeof blockerSchema>;

export const deleteCheckSchema = z.object({
  blocker: blockerSchema.nullable(),
  result_count: z.number(),
  asset_count: z.number(),
  task_count: z.number(),
  bundle_count: z.number(),
});
export type DeleteCheck = z.infer<typeof deleteCheckSchema>;

export const BLOCKER_MESSAGES: Record<DeleteBlocker, string> = {
  in_progress:
    "분석이 진행 중인 진단 차수는 삭제할 수 없습니다. 끝난 뒤 다시 시도하세요.",
  remediation_in_use:
    "이 차수와 연결된 조치 과제에 담당자·메모·위험 수용·증빙 등 작업 기록이 있어 삭제할 수 없습니다.",
  remediation_only_here:
    "이 차수에서만 발견된 취약 항목의 조치 과제가 있어 삭제할 수 없습니다. 같은 서버를 다시 진단한 차수가 있어야 합니다.",
  bundle_report_running:
    "이 차수가 든 진단 묶음의 보고서를 만드는 중입니다. 끝난 뒤 다시 시도하세요.",
  report_running:
    "이 차수의 보고서를 만드는 중입니다. 끝난 뒤 다시 시도하세요.",
};

/** DB 오류의 detail(삭제를 막은 이유 코드)을 화면 문구로 바꾼다. */
export function deleteErrorMessage(
  code: string | undefined,
  detail?: string | null,
): string {
  const blocker = blockerSchema.safeParse(detail);
  if (blocker.success) return BLOCKER_MESSAGES[blocker.data];
  switch (code) {
    case "42501":
      return "진단 차수가 없거나 삭제할 권한이 없습니다.";
    case "22023":
      return `삭제 사유를 1~${MAX_DELETE_REASON}자로 입력하세요.`;
    case "55000":
      return BLOCKER_MESSAGES.in_progress;
    default:
      return "진단 차수를 삭제하지 못했습니다. 잠시 후 다시 시도하세요.";
  }
}
