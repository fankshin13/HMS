import "server-only";

import { createClient as createSupabaseClient } from "@supabase/supabase-js";
import type { Database } from "@/lib/database.types";
import { publicEnv } from "@/lib/env";
import { serverEnv } from "@/lib/server-env";

const NO_SESSION = {
  persistSession: false,
  autoRefreshToken: false,
  detectSessionInUrl: false,
} as const;

/**
 * service_role 클라이언트. 로그인 확인·계정관리 DB 함수와 Auth 관리 API 전용.
 * RLS 를 건너뛰므로 호출하는 DB 함수가 요청자(p_actor)의 권한을 다시 확인한다.
 */
export function createAdminClient() {
  return createSupabaseClient<Database>(
    publicEnv.supabaseUrl(),
    serverEnv.supabaseServiceRoleKey(),
    { auth: NO_SESSION },
  );
}

/** 현재 비밀번호 확인용 1회성 클라이언트. 세션을 쿠키에 남기지 않는다. */
export function createThrowawayClient() {
  return createSupabaseClient<Database>(
    publicEnv.supabaseUrl(),
    publicEnv.supabasePublishableKey(),
    { auth: NO_SESSION },
  );
}
