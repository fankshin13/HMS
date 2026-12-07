"use server";

import { cookies } from "next/headers";
import { LAST_LOGIN_COOKIE } from "@/lib/auth/last-login";

/** 이전 접속 안내를 닫는다 */
export async function dismissLastLogin(): Promise<void> {
  (await cookies()).delete({
    name: LAST_LOGIN_COOKIE.name,
    path: LAST_LOGIN_COOKIE.options.path,
  });
}
