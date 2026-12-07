import "server-only";

// 서버 전용 설정. 클라이언트 번들에 포함되지 않는다.
function required(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`환경 변수 ${name} 이(가) 설정되지 않았습니다`);
  }
  return value;
}

export const serverEnv = {
  /** Supabase service_role 키 (시크릿). 로그인 확인·계정관리 서버 코드에서만 쓴다. */
  supabaseServiceRoleKey: () => required("SUPABASE_SERVICE_ROLE_KEY"),
  /** 비밀번호 재사용 확인·재설정 표식 서명용 키 (시크릿). 없으면 기존 INVITATION_TOKEN_SALT 를 쓴다. */
  passwordHistoryKey: () =>
    process.env.PASSWORD_HISTORY_KEY || required("INVITATION_TOKEN_SALT"),
  /** 비밀번호 재설정 메일 복귀 주소에 쓰는 서비스 기본 주소 */
  appUrl: () => required("APP_URL").replace(/\/+$/, ""),
};
