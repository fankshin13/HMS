"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { messengerNameSchema } from "@/lib/authorized-messengers/model";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";

export type MessengerState = {
  status: "idle" | "saved" | "error";
  message: string;
};

const DENIED: MessengerState = {
  status: "error",
  message: "인가 메신저는 워크스페이스 소유자만 바꿀 수 있습니다.",
};

async function ownerContext() {
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  return membership?.role === "owner" ? { supabase, membership } : null;
}

function rpcError(code: string, fallback: string): MessengerState {
  const message =
    code === "23505"
      ? "이미 등록된 메신저입니다."
      : code === "22023"
        ? "이름이 규칙에 맞지 않거나 등록 한도(50개)를 넘었습니다."
        : code === "42501"
          ? DENIED.message
          : fallback;
  return { status: "error", message };
}

/** 인가 메신저 추가(소유자) */
export async function addAuthorizedMessenger(
  _prev: MessengerState,
  formData: FormData,
): Promise<MessengerState> {
  const parsed = messengerNameSchema.safeParse(formData.get("name") ?? "");
  if (!parsed.success)
    return {
      status: "error",
      message: parsed.error.issues[0]?.message ?? "이름을 확인해 주세요.",
    };
  const ctx = await ownerContext();
  if (!ctx) return DENIED;
  const { error } = await ctx.supabase.rpc("add_authorized_messenger", {
    p_tenant_id: ctx.membership.tenantId,
    p_name: parsed.data,
  });
  if (error) {
    console.error("인가 메신저 추가 실패", error.code);
    return rpcError(error.code, "추가하지 못했습니다. 다시 시도해 주세요.");
  }
  revalidatePath("/settings/messengers");
  return {
    status: "saved",
    message: `${parsed.data} 을(를) 추가했습니다. 다음 판정부터 반영됩니다.`,
  };
}

/** 인가 메신저 삭제(소유자) */
export async function removeAuthorizedMessenger(
  _prev: MessengerState,
  formData: FormData,
): Promise<MessengerState> {
  const id = z.string().uuid().safeParse(formData.get("id"));
  if (!id.success) return { status: "error", message: "잘못된 요청입니다." };
  const ctx = await ownerContext();
  if (!ctx) return DENIED;
  const { error } = await ctx.supabase.rpc("remove_authorized_messenger", {
    p_tenant_id: ctx.membership.tenantId,
    p_id: id.data,
  });
  if (error) {
    console.error("인가 메신저 삭제 실패", error.code);
    return rpcError(error.code, "삭제하지 못했습니다. 다시 시도해 주세요.");
  }
  revalidatePath("/settings/messengers");
  return {
    status: "saved",
    message: "삭제했습니다. 다음 판정부터 반영됩니다.",
  };
}
