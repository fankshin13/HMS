/**
 * 스캔 실행기 토큰: "hmsr_" + 무작위 32바이트(base64url). DB 에는 SHA-256(16진수)만 저장한다.
 * 토큰은 발급할 때 한 번만 화면에 보여 준다.
 */
import { createHash, randomBytes } from "node:crypto";

const TOKEN = /^hmsr_[A-Za-z0-9_-]{43}$/;

export function generateRunnerToken(): string {
  return `hmsr_${randomBytes(32).toString("base64url")}`;
}

export function hashRunnerToken(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

/** Authorization: Bearer hmsr_... 에서 토큰을 꺼낸다. 형식이 틀리면 null */
export function bearerToken(header: string | null): string | null {
  const m = header?.match(/^Bearer\s+(\S+)$/);
  return m?.[1] && TOKEN.test(m[1]) ? m[1] : null;
}
