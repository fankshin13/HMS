import { ShieldX } from "lucide-react";
import type { Metadata } from "next";
import { EmptyState } from "@/components/common/empty-state";
import { PageHeader } from "@/components/common/page-header";
import { LlmSettingsForm } from "@/components/settings/llm-settings-form";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import {
  type CommercialModel,
  COMMERCIAL_MODELS,
  DEFAULT_DAILY_LIMIT,
  isLlmMode,
} from "@/lib/llm/model";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "LLM 연동" };

const DESCRIPTION =
  "취약 항목의 자산 환경에 맞춘 조치 권고문(조치 요약)을 LLM 으로 만듭니다. 기본값은 '끔'이며, 판정·위험 점수는 바뀌지 않습니다.";

function commercialModel(value: string | undefined): CommercialModel {
  return (
    COMMERCIAL_MODELS.find((m) => m.value === value)?.value ??
    COMMERCIAL_MODELS[0].value
  );
}

export default async function LlmSettingsPage() {
  const owner = await getMembershipWithRole(["owner"]);
  if (!owner) {
    return (
      <>
        <PageHeader title="LLM 연동" description={DESCRIPTION} />
        <EmptyState
          icon={ShieldX}
          title="접근 권한이 없습니다"
          description="LLM 연동 설정은 워크스페이스 소유자만 바꿀 수 있습니다."
        />
      </>
    );
  }
  const supabase = await createClient();
  const { data, error } = await supabase
    .from("llm_settings")
    .select(
      "mode, commercial_model, isolated_endpoint, isolated_model, send_evidence, daily_limit",
    )
    .eq("tenant_id", owner.tenantId)
    .maybeSingle();
  if (error) {
    console.error("LLM 연동 설정 조회 실패", error.code);
    throw new Error("LLM 연동 설정을 불러오지 못했습니다");
  }
  return (
    <>
      <PageHeader title="LLM 연동" description={DESCRIPTION} />
      <div className="flex max-w-2xl flex-col gap-8">
        <LlmSettingsForm
          values={{
            mode: data && isLlmMode(data.mode) ? data.mode : "disabled",
            commercialModel: commercialModel(data?.commercial_model),
            isolatedEndpoint: data?.isolated_endpoint ?? "",
            isolatedModel: data?.isolated_model ?? "",
            sendEvidence: data?.send_evidence ?? false,
            dailyLimit: data?.daily_limit ?? DEFAULT_DAILY_LIMIT,
          }}
        />
      </div>
    </>
  );
}
