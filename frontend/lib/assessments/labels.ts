import type { Database } from "@/lib/database.types";

type Enums = Database["public"]["Enums"];

export const CATEGORY_LABELS: Record<Enums["compliance_category"], string> = {
  account_management: "계정 관리",
  directory_file_management: "파일·디렉터리 관리",
  service_management: "서비스 관리",
  patch_management: "패치 관리",
  log_management: "로그 관리",
  security_management: "보안 관리",
  access_management: "접근 관리",
  option_management: "옵션 관리",
  function_management: "기능 관리",
  privilege_management: "권한 관리",
  virtual_resource_management: "가상 리소스 관리",
  operation_management: "운영 관리",
  web_application: "웹 애플리케이션",
};

export const RISK_LABELS: Record<Enums["compliance_risk_level"], string> = {
  high: "상",
  medium: "중",
  low: "하",
};

export const ITEM_STATUS_LABELS: Record<Enums["item_status"], string> = {
  good: "양호",
  vulnerable: "취약",
  na: "해당없음",
};

export const RUN_STATUS_LABELS: Record<Enums["assessment_status"], string> = {
  queued: "분석 대기",
  parsing: "파싱·판정 중",
  scoring: "위험도 산정 중",
  rendering: "보고서 생성 중",
  completed: "분석 완료",
  failed: "실패",
};

/** 차수 상태 표시. 웹(화면 입력) 차수의 parsing 은 '입력 중'이다. */
export function runStatusLabel(
  status: Enums["assessment_status"],
  kind: string,
): string {
  if (kind === "web" && status === "parsing") return "입력 중";
  return RUN_STATUS_LABELS[status];
}

/** 입력 중인 웹 차수(진단자가 화면에서 판정을 입력하는 중) */
export function isWebDraft(
  status: Enums["assessment_status"],
  kind: string,
): boolean {
  return kind === "web" && status === "parsing";
}

export function isInProgress(status: Enums["assessment_status"]): boolean {
  return status === "queued" || status === "parsing" || status === "scoring";
}

export function progressPercentage(
  status: Enums["assessment_status"],
  totalAssets: number,
  processed: number,
): number {
  if (status === "queued") return 0;
  if (status === "scoring") return 99;
  if (status !== "parsing") return 100;
  if (totalAssets === 0) return 0;
  return Math.min(99, Math.round((processed / totalAssets) * 100));
}
