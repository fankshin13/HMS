"use client";

import { LoaderCircle } from "lucide-react";
import { useActionState, useState } from "react";
import {
  type LlmSettingsState,
  saveLlmSettings,
} from "@/app/(shell)/settings/llm/actions";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import {
  COMMERCIAL_MODELS,
  LLM_MODES,
  LLM_MODE_LABELS,
  type LlmSettingsInput,
} from "@/lib/llm/model";

const initial: LlmSettingsState = { status: "idle", message: "" };

const MODE_HELP = {
  disabled:
    "외부로 아무것도 보내지 않습니다. 보고서는 표준 조치 방법(KISA)만 씁니다.",
  commercial:
    "호스트명·IP·계정명·메일을 가린 뒤 Claude API 로 보냅니다. 스크립트 원문(증적)은 아래에서 켤 때만 가려서 보냅니다.",
  isolated:
    "사내에서 운영하는 OpenAI 호환 모델로 보냅니다(가림 없이 증적 포함). 워커의 허용 호스트 목록에 있는 주소만 호출합니다.",
} as const;

/** LLM 연동 설정(소유자). API 키는 화면에서 받지 않고 워커 환경 변수로만 둔다. */
export function LlmSettingsForm({ values }: { values: LlmSettingsInput }) {
  const [state, action, pending] = useActionState(saveLlmSettings, initial);
  const [mode, setMode] = useState(values.mode);
  return (
    <form action={action} className="flex flex-col gap-6">
      <fieldset className="flex flex-col gap-2">
        <legend className={`${labelStyles} mb-1`}>연동 방식</legend>
        {LLM_MODES.map((m) => (
          <label
            key={m}
            className="flex cursor-pointer items-start gap-3 rounded-md border border-border p-3 has-[:checked]:border-primary"
          >
            <input
              type="radio"
              name="mode"
              value={m}
              checked={mode === m}
              onChange={() => setMode(m)}
              className="mt-1"
            />
            <span className="flex flex-col gap-0.5">
              <span className="font-medium">{LLM_MODE_LABELS[m]}</span>
              <span className="text-caption text-muted-foreground">
                {MODE_HELP[m]}
              </span>
            </span>
          </label>
        ))}
      </fieldset>

      <fieldset
        className="flex flex-col gap-3"
        disabled={mode !== "commercial"}
        hidden={mode !== "commercial"}
      >
        <legend className="text-h3 mb-1">상용 모델</legend>
        <label className="flex flex-col gap-1">
          <span className={labelStyles}>모델</span>
          <select
            name="commercialModel"
            defaultValue={values.commercialModel}
            className={inputStyles}
          >
            {COMMERCIAL_MODELS.map((m) => (
              <option key={m.value} value={m.value}>
                {m.label}
              </option>
            ))}
          </select>
          <span className="text-caption text-muted-foreground">
            Opus 5.6 은 Anthropic 의 30일 데이터 보관 조건이 필요합니다.
            무보관(ZDR) 계약이면 다른 모델을 고르거나 격리 방식을 쓰세요.
          </span>
        </label>
        <label className="flex items-start gap-2">
          <input
            type="checkbox"
            name="sendEvidence"
            defaultChecked={values.sendEvidence}
            className="mt-1"
          />
          <span className="flex flex-col gap-0.5">
            <span className={labelStyles}>스크립트 원문(증적)도 보내기</span>
            <span className="text-caption text-muted-foreground">
              켜면 증적을 가린 뒤 최대 3,000자까지 보냅니다. 권고 정확도는
              올라가지만 외부 전송량이 늘어납니다. 기본은 끔.
            </span>
          </span>
        </label>
      </fieldset>
      {/* 상용 칸이 숨겨져도 모델 값은 함께 저장한다(다시 켤 때 그대로 쓰도록) */}
      {mode !== "commercial" && (
        <input
          type="hidden"
          name="commercialModel"
          value={values.commercialModel}
        />
      )}
      {mode !== "commercial" && values.sendEvidence && (
        <input type="hidden" name="sendEvidence" value="on" />
      )}

      <fieldset
        className="flex flex-col gap-3"
        disabled={mode !== "isolated"}
        hidden={mode !== "isolated"}
      >
        <legend className="text-h3 mb-1">격리 모델</legend>
        <label className="flex flex-col gap-1">
          <span className={labelStyles}>모델 주소</span>
          <input
            name="isolatedEndpoint"
            defaultValue={values.isolatedEndpoint}
            placeholder="https://llm.internal.example.com/v1"
            maxLength={300}
            className={inputStyles}
          />
          <span className="text-caption text-muted-foreground">
            OpenAI 호환 /v1 주소. 워커의 ISOLATED_LLM_ALLOWED_HOSTS 에 이
            호스트가 있어야 호출합니다.
          </span>
        </label>
        <label className="flex flex-col gap-1">
          <span className={labelStyles}>모델 이름</span>
          <input
            name="isolatedModel"
            defaultValue={values.isolatedModel}
            placeholder="qwen2.5-72b-instruct"
            maxLength={100}
            className={inputStyles}
          />
        </label>
      </fieldset>
      {mode !== "isolated" && (
        <>
          <input
            type="hidden"
            name="isolatedEndpoint"
            value={values.isolatedEndpoint}
          />
          <input
            type="hidden"
            name="isolatedModel"
            value={values.isolatedModel}
          />
        </>
      )}

      <label className="flex max-w-xs flex-col gap-1">
        <span className={labelStyles}>하루 요청 한도(항목 수)</span>
        <input
          type="number"
          name="dailyLimit"
          min={1}
          max={5000}
          defaultValue={values.dailyLimit}
          className={inputStyles}
        />
        <span className="text-caption text-muted-foreground">
          한국 시간 기준 하루에 요청할 수 있는 항목 수입니다(비용 관리).
        </span>
      </label>

      <div className="flex flex-col items-start gap-2">
        <button
          type="submit"
          className={buttonStyles.primary}
          disabled={pending}
        >
          {pending && (
            <LoaderCircle
              aria-hidden="true"
              className="size-4 motion-safe:animate-spin"
            />
          )}
          저장
        </button>
        <p
          role="status"
          aria-live="polite"
          className={`text-body ${state.status === "error" ? "text-status-danger" : "text-status-safe"}`}
        >
          {state.message}
        </p>
      </div>
    </form>
  );
}
