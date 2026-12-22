import { z } from "zod";

/** LLM 맞춤 조치 요약: 연동 방식·모델·요약 상태 표시와 설정 입력 검증(DB 함수와 같은 규칙). */

export const LLM_MODES = ["disabled", "commercial", "isolated"] as const;
export type LlmMode = (typeof LLM_MODES)[number];

export const LLM_MODE_LABELS: Record<LlmMode, string> = {
  disabled: "끔 (외부 전송 없음)",
  commercial: "상용 모델 (Claude API)",
  isolated: "격리 모델 (사내 호스팅)",
};

export const COMMERCIAL_MODELS = [
  { value: "claude-opus-5-6", label: "Claude Opus 5.6 (권장, 품질 우선)" },
  { value: "claude-sonnet-5-6", label: "Claude Sonnet 5.6 (균형)" },
  { value: "claude-haiku-5-5", label: "Claude Haiku 5.5 (비용 우선)" },
] as const;
export type CommercialModel = (typeof COMMERCIAL_MODELS)[number]["value"];

export const DEFAULT_DAILY_LIMIT = 300;

const ENDPOINT =
  /^https?:\/\/[A-Za-z0-9.-]+(:[0-9]{1,5})?(\/[A-Za-z0-9._~/-]*)?$/;
const MODEL_NAME = /^[A-Za-z0-9._:/-]+$/;

export const llmSettingsSchema = z
  .object({
    mode: z.enum(LLM_MODES),
    commercialModel: z.enum(
      COMMERCIAL_MODELS.map((m) => m.value) as [
        CommercialModel,
        ...CommercialModel[],
      ],
    ),
    isolatedEndpoint: z
      .string()
      .trim()
      .max(300, "격리 모델 주소는 300자 이하여야 합니다.")
      .refine((v) => v === "" || ENDPOINT.test(v), {
        message:
          "격리 모델 주소는 http(s)://호스트[:포트]/경로 형식이어야 합니다.",
      }),
    isolatedModel: z
      .string()
      .trim()
      .max(100, "격리 모델 이름은 100자 이하여야 합니다.")
      .refine((v) => v === "" || MODEL_NAME.test(v), {
        message: "격리 모델 이름에는 영문·숫자·. _ : / - 만 쓸 수 있습니다.",
      }),
    sendEvidence: z.boolean(),
    dailyLimit: z.coerce
      .number()
      .int("하루 한도는 정수여야 합니다.")
      .min(1, "하루 한도는 1 이상이어야 합니다.")
      .max(5000, "하루 한도는 5,000 이하여야 합니다."),
  })
  .refine(
    (v) =>
      v.mode !== "isolated" ||
      (v.isolatedEndpoint !== "" && v.isolatedModel !== ""),
    {
      message: "격리 방식은 모델 주소와 모델 이름이 필요합니다.",
      path: ["isolatedEndpoint"],
    },
  );
export type LlmSettingsInput = z.infer<typeof llmSettingsSchema>;

export const SUMMARY_STATUSES = [
  "queued",
  "generating",
  "completed",
  "failed",
] as const;
export type SummaryStatus = (typeof SUMMARY_STATUSES)[number];

export const SUMMARY_STATUS_LABELS: Record<SummaryStatus, string> = {
  queued: "생성 대기 중",
  generating: "생성 중",
  completed: "생성 완료",
  failed: "생성 실패",
};

export function isSummaryStatus(value: string): value is SummaryStatus {
  return (SUMMARY_STATUSES as readonly string[]).includes(value);
}

export function isLlmMode(value: string): value is LlmMode {
  return (LLM_MODES as readonly string[]).includes(value);
}

/** 요약 요청 RPC 오류 코드 → 화면 문구 */
export function summaryErrorMessage(code: string | undefined): string {
  switch (code) {
    case "42501":
      return "조치 요약을 요청할 권한이 없습니다(소유자·작업자만).";
    case "55000":
      return "LLM 연동이 꺼져 있습니다. 소유자가 설정 > LLM 연동에서 켤 수 있습니다.";
    case "54000":
      return "오늘 요청 한도를 모두 썼습니다. 내일 다시 요청하거나 소유자에게 한도 조정을 요청해 주세요.";
    case "22023":
      return "취약 항목만 조치 요약을 만들 수 있습니다.";
    default:
      return "요청하지 못했습니다. 잠시 뒤 다시 시도해 주세요.";
  }
}

export const bulkResultSchema = z.object({
  queued: z.number().int().nonnegative(),
  over_limit: z.number().int().nonnegative(),
});
