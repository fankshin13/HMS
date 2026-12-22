import "server-only";
import {
  type ConsultantReview,
  parseConsultantReview,
} from "@/lib/billing/model";
import type { createClient } from "@/lib/supabase/server";

type Supabase = Awaited<ReturnType<typeof createClient>>;

/** 차수의 컨설턴트 리뷰 상태. 읽지 못하면 null(화면은 리뷰 표시를 건너뛴다). */
export async function loadConsultantReview(
  supabase: Supabase,
  runId: string,
): Promise<ConsultantReview | null> {
  const { data, error } = await supabase.rpc("get_consultant_review", {
    p_run_id: runId,
  });
  if (error) {
    console.error("컨설턴트 리뷰 조회 실패", error.code);
    return null;
  }
  return parseConsultantReview(data);
}
