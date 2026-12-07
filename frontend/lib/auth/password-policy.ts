// 비밀번호 정책 (ISMS-P 2.5.4): 3종류 이상 조합 8자 이상 또는 2종류 이상 조합 10자 이상,
// 연속 5회 오류 시 잠금(DB), 90일마다 변경, 최근 4개 재사용 금지(DB 이력)
export const PASSWORD_MAX_LENGTH = 72; // bcrypt 가 72바이트 이후를 무시하므로 그 이상은 받지 않는다
export const PASSWORD_MAX_AGE_DAYS = 90;
export const PASSWORD_HISTORY_COUNT = 4;
export const LOGIN_LOCK_THRESHOLD = 5;
export const USERNAME_PATTERN = /^[a-z][a-z0-9._-]{2,29}$/;

export const PASSWORD_RULE_TEXT =
  "영문 대문자·소문자·숫자·특수문자 중 3종류 이상으로 8자 이상, 또는 2종류 이상으로 10자 이상. 아이디를 포함하거나 같은 문자를 4번 이상 연속으로 쓸 수 없고, 최근 4개 비밀번호는 다시 쓸 수 없습니다.";

const DAY = 86_400_000;

export function passwordClasses(password: string): number {
  return [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((pattern) =>
    pattern.test(password),
  ).length;
}

/** 정책 위반 사유. 통과하면 null */
export function passwordProblem(
  password: string,
  username?: string | null,
): string | null {
  if (new TextEncoder().encode(password).length > PASSWORD_MAX_LENGTH)
    return `비밀번호는 ${PASSWORD_MAX_LENGTH}바이트 이하여야 합니다.`;
  if (/\s/.test(password)) return "비밀번호에 공백을 쓸 수 없습니다.";
  const classes = passwordClasses(password);
  const strongEnough =
    (classes >= 3 && password.length >= 8) ||
    (classes >= 2 && password.length >= 10);
  if (!strongEnough)
    return "영문 대문자·소문자·숫자·특수문자 중 3종류 이상으로 8자 이상, 또는 2종류 이상으로 10자 이상이어야 합니다.";
  if (/(.)\1{3}/.test(password))
    return "같은 문자를 4번 이상 연속으로 쓸 수 없습니다.";
  if (username && password.toLowerCase().includes(username.toLowerCase()))
    return "비밀번호에 아이디를 포함할 수 없습니다.";
  return null;
}

/** 마지막 변경 후 90일이 지났거나 변경 기록이 없으면 만료 */
export function passwordExpired(
  changedAt: string | null | undefined,
  now: Date = new Date(),
): boolean {
  if (!changedAt) return true;
  const changed = new Date(changedAt).getTime();
  if (Number.isNaN(changed)) return true;
  return now.getTime() - changed >= PASSWORD_MAX_AGE_DAYS * DAY;
}

/** 비밀번호를 바꿔야 하는 이유. 바꿀 필요가 없으면 null */
export function passwordChangeReason(state: {
  mustChangePassword: boolean;
  passwordChangedAt: string | null;
}): "must_change" | "expired" | null {
  if (state.mustChangePassword) return "must_change";
  if (passwordExpired(state.passwordChangedAt)) return "expired";
  return null;
}

/** 다음 변경 기한까지 남은 일수(지났으면 0 이하). 변경 기록이 없으면 null */
export function passwordDaysLeft(
  changedAt: string | null | undefined,
  now: Date = new Date(),
): number | null {
  if (!changedAt) return null;
  const changed = new Date(changedAt).getTime();
  if (Number.isNaN(changed)) return null;
  return PASSWORD_MAX_AGE_DAYS - Math.floor((now.getTime() - changed) / DAY);
}
