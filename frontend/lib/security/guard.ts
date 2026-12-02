import { NextResponse } from "next/server";
import { ipAllowed, parseCidrs, requestIp } from "./ip";
import { hit } from "./rate-limit";

const allowed = parseCidrs(process.env.ALLOWED_CLIENT_CIDRS);

/**
 * API 라우트 공통 관문: 접속 IP 허용 목록과 요청 횟수 제한(IP 기준).
 * 통과하면 null, 막으면 오류 응답을 돌려준다. /api 는 프록시를 거치지 않으므로 라우트에서 부른다.
 */
export function guardApi(
  request: Request,
  bucket: string,
  limit = 60,
  windowMs = 60_000,
): NextResponse | null {
  const ip = requestIp(request.headers);
  if (!ipAllowed(ip, allowed))
    return NextResponse.json(
      {
        error: {
          code: "forbidden_network",
          message: "허용된 네트워크에서만 접속할 수 있습니다.",
        },
      },
      { status: 403 },
    );
  const result = hit(`${bucket}:${ip ?? "unknown"}`, limit, windowMs);
  if (!result.allowed)
    return NextResponse.json(
      {
        error: {
          code: "rate_limited",
          message: `요청이 너무 많습니다. ${result.retryAfterSeconds}초 뒤 다시 시도해 주세요.`,
        },
      },
      {
        status: 429,
        headers: { "Retry-After": String(result.retryAfterSeconds) },
      },
    );
  return null;
}
