import { createHmac, randomInt, timingSafeEqual } from "node:crypto";

/**
 * 비밀번호 이력용 HMAC-SHA256. 평문은 DB 로 보내지 않고, 서버 비밀키 없이는 되돌리거나
 * 대입해 볼 수 없는 값만 저장한다. 사용자 ID 를 섞어 같은 비밀번호도 사용자마다 값이 다르다.
 */
export function passwordHmac(
  authUserId: string,
  password: string,
  key: string,
): string {
  return createHmac("sha256", key)
    .update(`password-history\0${authUserId}\0${password}`)
    .digest("hex");
}

const LOWER = "abcdefghijkmnpqrstuvwxyz";
const UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS = "23456789";
const SYMBOLS = "!@#$%^&*-_=+?";

/** 대·소문자·숫자·특수문자를 모두 포함한 임시 비밀번호(혼동되는 문자 제외) */
export function temporaryPassword(length = 16): string {
  const pools = [LOWER, UPPER, DIGITS, SYMBOLS];
  const pick = (pool: string) => pool[randomInt(pool.length)] ?? "";
  const chars = pools.map(pick);
  const everything = pools.join("");
  while (chars.length < length) chars.push(pick(everything));
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j] ?? "", chars[i] ?? ""];
  }
  return chars.join("");
}

export const RESET_TICKET_TTL_MS = 15 * 60_000;

function ticketSignature(authUserId: string, expires: number, key: string) {
  return createHmac("sha256", key)
    .update(`password-reset\0${authUserId}\0${expires}`)
    .digest("hex");
}

/** 비밀번호 재설정 메일 링크로 들어온 사용자 표식(15분). 현재 비밀번호 확인을 건너뛰는 데만 쓴다. */
export function issueResetTicket(
  authUserId: string,
  key: string,
  now = Date.now(),
): string {
  const expires = now + RESET_TICKET_TTL_MS;
  return `${expires}.${ticketSignature(authUserId, expires, key)}`;
}

export function resetTicketValid(
  ticket: string | undefined,
  authUserId: string,
  key: string,
  now = Date.now(),
): boolean {
  if (!ticket) return false;
  const [expiresText, signature] = ticket.split(".");
  const expires = Number(expiresText);
  if (!signature || !Number.isSafeInteger(expires) || expires <= now)
    return false;
  const expected = Buffer.from(ticketSignature(authUserId, expires, key));
  const actual = Buffer.from(signature);
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

export const RESET_COOKIE = {
  name: "hms_pw_reset",
  options: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax" as const,
    path: "/auth",
    maxAge: RESET_TICKET_TTL_MS / 1000,
  },
};
