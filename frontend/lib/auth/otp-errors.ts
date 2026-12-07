/** 재설정 메일 발송 실패를 사용자에게 보일 안내 문구로 바꾼다. 원인 코드는 서버 로그에만 남긴다. */

export const SEND_FAILED =
  "비밀번호 재설정 메일을 보내지 못했습니다. 잠시 후 다시 시도해 주세요.";

/** Supabase Auth 오류에서 필요한 부분만 (AuthError 와 호환) */
export type OtpErrorLike = { code?: string; status?: number; message: string };

const COOLDOWN = /after (\d+) seconds?/i;

export function otpErrorMessage(error: OtpErrorLike): string {
  const rateLimited =
    error.code === "over_email_send_rate_limit" ||
    error.code === "over_request_rate_limit" ||
    error.status === 429;
  if (rateLimited) {
    // 같은 주소로 연달아 요청한 경우: Supabase 가 남은 대기 시간(초)을 알려 준다
    const wait = COOLDOWN.exec(error.message);
    if (wait) {
      return `비밀번호 재설정 메일을 방금 보냈습니다. ${wait[1]}초 뒤에 다시 요청할 수 있으며, 가장 최근에 받은 메일의 링크만 유효합니다.`;
    }
    return "비밀번호 재설정 메일 요청이 많아 발송 한도에 도달했습니다. 1시간 뒤 다시 시도해 주세요. 이미 받은 메일이 있다면 가장 최근 메일의 링크를 이용하세요.";
  }
  if (error.code === "email_address_not_authorized") {
    return "현재 메일 발송 설정으로는 이 주소에 비밀번호 재설정 메일을 보낼 수 없습니다. 관리자에게 메일 발송 설정을 요청해 주세요.";
  }
  return SEND_FAILED;
}
