/** 웹 애플리케이션(URL) 취약점 점검: 화면 입력 규칙·문구. DB 함수(save_web_finding 등)와 같은 한도를 쓴다. */
import { z } from "zod";

export const WEB_LIMITS = {
  maxTargets: 200,
  maxTitle: 200,
  pageMenu: 300,
  uris: 4000,
  parameters: 2000,
  summary: 1000,
  remediation: 2000,
  note: 1000,
  maxSteps: 30,
  stepDescription: 1000,
  maxImageBytes: 10 * 1024 * 1024,
  serviceName: 100,
} as const;

export const WEB_BUCKET = "web-findings";

export type WebStatus = "good" | "vulnerable" | "na";

/** 웹 점검에서 아직 판정하지 않은 항목. 도구가 찾지 못했다고 양호가 되지 않도록 따로 둔다. */
export const UNCHECKED_LABEL = "미점검";

export const WEB_STATUS_LABELS: Record<WebStatus, string> = {
  good: "양호",
  vulnerable: "취약",
  na: "해당없음",
};

export const RECHECK_LABELS = {
  good: "조치 완료(양호)",
  vulnerable: "미조치(취약)",
} as const;

const statusSchema = z.enum(["good", "vulnerable", "na"]);

/** 저장소 경로: <tenant>/<run>/<uuid>.png|jpg */
const IMAGE_PATH =
  /^[0-9a-f-]{36}\/[0-9a-f-]{36}\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.(png|jpg)$/;

export function isImagePathFor(
  path: string,
  tenantId: string,
  runId: string,
): boolean {
  return IMAGE_PATH.test(path) && path.startsWith(`${tenantId}/${runId}/`);
}

export const stepSchema = z.object({
  description: z
    .string()
    .trim()
    .min(1, "재현 절차 설명을 입력해 주세요.")
    .max(WEB_LIMITS.stepDescription, "재현 절차 설명은 1000자 이하입니다."),
  image_path: z.string().regex(IMAGE_PATH).nullable(),
});
export type WebStep = z.infer<typeof stepSchema>;

export const findingInputSchema = z
  .object({
    resultId: z.string().uuid(),
    status: statusSchema,
    pageMenu: z.string().trim().max(WEB_LIMITS.pageMenu).default(""),
    uris: z.string().trim().max(WEB_LIMITS.uris).default(""),
    parameters: z.string().trim().max(WEB_LIMITS.parameters).default(""),
    summary: z.string().trim().max(WEB_LIMITS.summary).default(""),
    remediation: z.string().trim().max(WEB_LIMITS.remediation).default(""),
    note: z.string().trim().max(WEB_LIMITS.note).default(""),
    steps: z.array(stepSchema).max(WEB_LIMITS.maxSteps).default([]),
  })
  .superRefine((value, ctx) => {
    if (value.status === "vulnerable" && value.summary.length === 0)
      ctx.addIssue({
        code: "custom",
        path: ["summary"],
        message: "취약 항목은 내용 요약을 입력해 주세요.",
      });
  });
export type FindingInput = z.infer<typeof findingInputSchema>;

export const newUrlSchema = z.object({
  url: z.string().trim().min(1, "URL 을 입력해 주세요.").max(300),
  ip: z
    .string()
    .trim()
    .max(45)
    .regex(/^[0-9a-fA-F:.]*$/, "공인 IP 형식을 확인해 주세요.")
    .default(""),
  serviceName: z
    .string()
    .trim()
    .max(WEB_LIMITS.serviceName, "서비스명은 100자 이하입니다.")
    .regex(/^[^\u0000-\u001f\u007f]*$/, "서비스명은 한 줄로 입력해 주세요.")
    .default(""),
});
export type NewUrl = z.infer<typeof newUrlSchema>;

export const createWebInputSchema = z
  .object({
    title: z
      .string()
      .trim()
      .min(1, "진단명을 입력해 주세요.")
      .max(WEB_LIMITS.maxTitle, "진단명은 200자 이하입니다."),
    assetIds: z.array(z.string().uuid()).max(WEB_LIMITS.maxTargets),
    newUrls: z.array(newUrlSchema).max(WEB_LIMITS.maxTargets),
  })
  .refine(
    (v) =>
      v.assetIds.length + v.newUrls.length >= 1 &&
      v.assetIds.length + v.newUrls.length <= WEB_LIMITS.maxTargets,
    { message: "점검 대상 URL 을 1~200개 골라 주세요." },
  );

/**
 * URL 표시용 정규화(DB private.normalize_web_url 과 같은 규칙): 스킴·질의 문자열·#·끝의 / 를 빼고 호스트만
 * 소문자로 바꾼다. 형식이 틀리면 null. 최종 판단은 DB 가 한다.
 */
export function normalizeWebUrl(input: string): string | null {
  let v = input.trim();
  v = v.replace(/^[A-Za-z][A-Za-z0-9+.-]*:\/\//, "");
  v = v.replace(/[?#].*$/, "");
  v = v.replace(/\/+$/, "");
  const host = v.split("/")[0] ?? "";
  const path = v.slice(host.length);
  if (
    !/^[A-Za-z0-9가-힣]([A-Za-z0-9가-힣.-]*[A-Za-z0-9가-힣])?(:[0-9]{1,5})?$/.test(
      host,
    ) ||
    /[\s\u0000-\u001f\u007f\\]/.test(path)
  )
    return null;
  const out = host.toLowerCase() + path;
  return out.length > 255 ? null : out;
}

/** DB 오류 코드 → 화면 문구. DB 가 준 한국어 메시지는 그대로 보여 주지 않고 코드로만 고른다. */
export function webErrorMessage(
  code: string | undefined,
  dbMessage?: string,
): string {
  switch (code) {
    case "HMT01":
      // 자산 티어 한도 초과: DB 문구에 한도·요청 수가 들어 있다
      return `${dbMessage ?? "설정된 자산 티어 한도를 초과하여 진단을 생성할 수 없습니다"}. 소유자에게 티어 상향을 요청하세요.`;
    case "42501":
      return "웹 진단 차수가 없거나 수정할 권한이 없습니다.";
    case "23505":
      return "같은 이름의 다른 종류 자산(서버·PC 등)이 있어 URL 로 등록할 수 없습니다.";
    case "55000":
      // 상태 때문에 막힌 경우: 완료 후 판정 변경·대상 변경 등
      return dbMessage && /판정 변경/.test(dbMessage)
        ? "점검을 완료한 차수의 판정은 '점검 항목 상세 열람'의 판정 변경으로 바꿔 주세요."
        : dbMessage && /이미 점검을 완료/.test(dbMessage)
          ? "이미 점검을 완료한 차수입니다."
          : "지금 상태에서는 바꿀 수 없습니다. 화면을 새로 고쳐 주세요.";
    case "22023": {
      const unchecked = dbMessage?.match(/미점검\) 항목이 (\d+)건/);
      if (unchecked)
        return `판정하지 않은(미점검) 항목이 ${unchecked[1]}건 있습니다. 21개 항목을 모두 판정한 뒤 완료해 주세요.`;
      const missing = dbMessage?.match(/내용 요약이 없는 취약 항목이 (\d+)건/);
      if (missing)
        return `내용 요약이 없는 취약 항목이 ${missing[1]}건 있습니다. 모두 입력한 뒤 완료해 주세요.`;
      if (dbMessage && /URL 형식/.test(dbMessage))
        return "URL 형식이 올바르지 않습니다(예: www.example.com/admin).";
      if (dbMessage && /공인 IP/.test(dbMessage))
        return "공인 IP 형식이 올바르지 않습니다.";
      if (dbMessage && /화면 캡처/.test(dbMessage))
        return "화면 캡처를 다시 올려 주세요.";
      return "입력값을 확인해 주세요.";
    }
    default:
      return "저장하지 못했습니다. 잠시 후 다시 시도해 주세요.";
  }
}

const PNG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

/** 화면 캡처 형식은 파일 내용으로 판별한다(PNG·JPEG만). */
export function detectImageType(
  bytes: Uint8Array,
): "image/png" | "image/jpeg" | null {
  if (bytes.length >= PNG.length && PNG.every((b, i) => bytes[i] === b))
    return "image/png";
  if (
    bytes.length >= 3 &&
    bytes[0] === 0xff &&
    bytes[1] === 0xd8 &&
    bytes[2] === 0xff
  )
    return "image/jpeg";
  return null;
}
