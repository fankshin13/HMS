"use server";

import { revalidatePath } from "next/cache";
import {
  type ImportResult,
  importResultSchema,
  registerRequestSchema,
} from "@/lib/asset-register/model";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";

export type RegisterActionResult =
  { ok: true; result: ImportResult } | { ok: false; message: string };

/** 대장 행을 미리보기(apply=false)하거나 등록(apply=true)한다. 소유자만. */
export async function importAssetRegister(
  input: unknown,
  apply: boolean,
): Promise<RegisterActionResult> {
  const parsed = registerRequestSchema.safeParse(input);
  if (!parsed.success)
    return {
      ok: false,
      message: "대장 내용이 올바르지 않습니다. 파일을 다시 선택해 주세요.",
    };
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  if (membership?.role !== "owner")
    return {
      ok: false,
      message: "자산 대장은 워크스페이스 소유자만 등록할 수 있습니다.",
    };
  const { data, error } = await supabase.rpc("import_asset_register", {
    p_tenant_id: membership.tenantId,
    p_kind: parsed.data.kind,
    p_rows: parsed.data.rows,
    p_apply: apply,
    p_file_name: parsed.data.fileName,
    p_sheet_name: parsed.data.sheetName,
  });
  if (error) {
    console.error("자산 대장 등록 실패", error.code);
    return {
      ok: false,
      message:
        error.code === "42501"
          ? "자산 대장은 워크스페이스 소유자만 등록할 수 있습니다."
          : error.code === "22023"
            ? "대장 행 수(1~3000)나 파일 이름을 확인해 주세요."
            : "처리하지 못했습니다. 다시 시도해 주세요.",
    };
  }
  const result = importResultSchema.safeParse(data);
  if (!result.success) {
    console.error("자산 대장 결과 형식 오류");
    return { ok: false, message: "처리 결과를 읽지 못했습니다." };
  }
  if (apply) revalidatePath("/assets");
  return { ok: true, result: result.data };
}
