// Supabase 접속 설정. Supabase publishable(anon) 키는 공개용으로 문서화된 값이다.
// 이 값은 서버(라우트·서버 컴포넌트·proxy.ts)에서만 쓴다. 브라우저는 Supabase 에 직접 접속하지 않는다.
// 실행 시 SUPABASE_URL·SUPABASE_PUBLISHABLE_KEY 가 있으면 그것을 쓴다(온프레미스: 설치마다 주소·키가 다르고
// 이미지는 한 번만 빌드한다). 없으면 빌드 때 넣은 NEXT_PUBLIC_* 값을 쓴다(Fly 배포).
function required(name: string, value: string | undefined): string {
  if (!value) {
    throw new Error(`환경 변수 ${name} 이(가) 설정되지 않았습니다`);
  }
  return value;
}

export const publicEnv = {
  supabaseUrl: () =>
    required(
      "SUPABASE_URL 또는 NEXT_PUBLIC_SUPABASE_URL",
      process.env.SUPABASE_URL || process.env.NEXT_PUBLIC_SUPABASE_URL,
    ),
  supabasePublishableKey: () =>
    required(
      "SUPABASE_PUBLISHABLE_KEY 또는 NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY",
      process.env.SUPABASE_PUBLISHABLE_KEY ||
        process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY,
    ),
};
