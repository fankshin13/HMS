"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { generateRunnerToken, hashRunnerToken } from "@/lib/scan-runner/token";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";

type Result<T> = { ok: true; value: T } | { ok: false; message: string };

const DENIED = "스캔 실행기는 워크스페이스 소유자만 관리할 수 있습니다.";

async function ownerContext() {
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  return membership?.role === "owner" ? { supabase, membership } : null;
}

const nameSchema = z
  .string()
  .trim()
  .min(1, "실행기 이름을 입력해 주세요.")
  .max(100, "실행기 이름은 100자 이하입니다.")
  .regex(/^[^\u0000-\u001f\u007f]*$/, "실행기 이름은 한 줄로 입력해 주세요.");

/**
 * 실행기 등록(소유자). 토큰은 여기서 만들어 SHA-256 값만 DB 에 넘기고, 원문은 이 응답으로 한 번만 돌려준다.
 */
export async function createScanRunner(
  name: unknown,
): Promise<Result<{ token: string }>> {
  const parsed = nameSchema.safeParse(name);
  if (!parsed.success)
    return {
      ok: false,
      message: parsed.error.issues[0]?.message ?? "이름을 확인해 주세요.",
    };
  const ctx = await ownerContext();
  if (!ctx) return { ok: false, message: DENIED };
  const token = generateRunnerToken();
  const { error } = await ctx.supabase.rpc("create_web_scan_runner", {
    p_tenant_id: ctx.membership.tenantId,
    p_name: parsed.data,
    p_token_hash: hashRunnerToken(token),
  });
  if (error) {
    console.error("스캔 실행기 등록 실패", error.code);
    return {
      ok: false,
      message:
        error.code === "42501"
          ? DENIED
          : error.code === "22023"
            ? "이름을 확인하거나, 사용 중인 실행기(최대 10개)를 먼저 폐기해 주세요."
            : "등록하지 못했습니다. 다시 시도해 주세요.",
    };
  }
  revalidatePath("/settings/scan-runners");
  return { ok: true, value: { token } };
}

/** 실행기 폐기(소유자). 실행 중이던 작업은 실패로 닫힌다. */
export async function revokeScanRunner(id: unknown): Promise<Result<null>> {
  const parsed = z.string().uuid().safeParse(id);
  if (!parsed.success) return { ok: false, message: DENIED };
  const ctx = await ownerContext();
  if (!ctx) return { ok: false, message: DENIED };
  const { error } = await ctx.supabase.rpc("revoke_web_scan_runner", {
    p_runner_id: parsed.data,
  });
  if (error) {
    console.error("스캔 실행기 폐기 실패", error.code);
    return {
      ok: false,
      message:
        error.code === "42501"
          ? DENIED
          : "폐기하지 못했습니다. 다시 시도해 주세요.",
    };
  }
  revalidatePath("/settings/scan-runners");
  return { ok: true, value: null };
}
