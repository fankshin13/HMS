"use server";

import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";

export async function signOut(): Promise<void> {
  const supabase = await createClient();
  const { error } = await supabase.auth.signOut({ scope: "local" });
  if (error) {
    console.error("로그아웃 실패", error.code ?? error.status);
    throw new Error("로그아웃하지 못했습니다");
  }
  redirect("/auth/login");
}
