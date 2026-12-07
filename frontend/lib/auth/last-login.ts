import { z } from "zod";

/** 로그인 직후 한 번 보여줄 이전 접속 정보(ISMS-P: 최근 접속 일시·IP 확인). */
export type LastLogin = {
  at: string | null;
  ip: string | null;
  failedSince: number;
};

export const LAST_LOGIN_COOKIE = {
  name: "hms_last_login",
  options: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax" as const,
    path: "/",
    maxAge: 10 * 60,
  },
};

const schema = z.object({
  at: z.string().datetime({ offset: true }).nullable(),
  ip: z.string().max(64).nullable(),
  failedSince: z.number().int().min(0).max(100_000),
});

export function encodeLastLogin(value: LastLogin): string {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

/** 쿠키 값을 해석한다. 형식이 맞지 않으면 null */
export function decodeLastLogin(raw: string | undefined): LastLogin | null {
  if (!raw) return null;
  try {
    const parsed = schema.safeParse(
      JSON.parse(Buffer.from(raw, "base64url").toString("utf8")),
    );
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}
