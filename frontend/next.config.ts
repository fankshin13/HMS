import path from "node:path";
import type { NextConfig } from "next";

const isProd = process.env.NODE_ENV === "production";

/**
 * 보안 헤더. 브라우저는 우리 서버(같은 출처)하고만 통신한다(Supabase 호출은 모두 서버에서 한다).
 * Next.js 가 넣는 인라인 스크립트·스타일 때문에 'unsafe-inline' 은 남긴다(외부 스크립트는 막음).
 */
const csp = [
  "default-src 'self'",
  `script-src 'self' 'unsafe-inline'${isProd ? "" : " 'unsafe-eval'"}`,
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self'",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "object-src 'none'",
].join("; ");

const securityHeaders = [
  // HTTPS 응답에서만 브라우저가 따른다(Fly 는 force_https). 로컬 http 에는 영향 없음.
  ...(isProd
    ? [
        {
          key: "Strict-Transport-Security",
          value: "max-age=63072000; includeSubDomains",
        },
      ]
    : []),
  { key: "X-Frame-Options", value: "DENY" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "same-origin" },
  {
    key: "Permissions-Policy",
    value:
      "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
  },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
  { key: "X-Robots-Tag", value: "noindex, nofollow" },
];

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  // 자산 대장 등록(최대 3000행)이 서버 액션으로 전달되므로 기본 1MB 보다 조금 늘린다
  experimental: { serverActions: { bodySizeLimit: "3mb" } },
  // 컨테이너 배포용 독립 실행 번들(.next/standalone). pnpm 작업 공간 루트 기준으로 의존성을 추적한다.
  output: "standalone",
  outputFileTracingRoot: path.join(__dirname, ".."),
  async headers() {
    return [
      { source: "/:path*", headers: securityHeaders },
      // 화면용 CSP 와 API 용 CSP 를 나눈다. API 응답(JSON·파일)은 sandbox 로 실행 자체를 막는다.
      {
        source: "/((?!api/).*)",
        headers: [{ key: "Content-Security-Policy", value: csp }],
      },
      {
        source: "/api/:path*",
        headers: [
          {
            key: "Content-Security-Policy",
            value: "sandbox; default-src 'none'; frame-ancestors 'none'",
          },
        ],
      },
    ];
  },
};

export default nextConfig;
