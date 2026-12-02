/** 세션 유휴·최대 시간(ISMS-P 세션 타임아웃). 환경 변수로 바꿀 수 있다. */
export const SESSION_SEEN_COOKIE = "hms_seen";
export const SESSION_START_COOKIE = "hms_start";

export function sessionLimits(
  env: Record<string, string | undefined> = process.env,
) {
  const idle = Number(env.SESSION_IDLE_MINUTES ?? "30");
  const max = Number(env.SESSION_MAX_HOURS ?? "12");
  return {
    idleMs: (Number.isFinite(idle) && idle > 0 ? idle : 30) * 60_000,
    maxMs: (Number.isFinite(max) && max > 0 ? max : 12) * 3_600_000,
  };
}

/** 쿠키 값(밀리초 문자열) 기준으로 만료 여부를 판단한다. 값이 없으면 새 세션으로 본다. */
export function sessionExpired(
  seen: string | undefined,
  start: string | undefined,
  now: number,
  limits: { idleMs: number; maxMs: number },
): "idle" | "max" | null {
  const seenAt = Number(seen);
  const startAt = Number(start);
  if (start && Number.isFinite(startAt) && now - startAt > limits.maxMs)
    return "max";
  if (seen && Number.isFinite(seenAt) && now - seenAt > limits.idleMs)
    return "idle";
  return null;
}
