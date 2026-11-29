import { describe, expect, it } from "vitest";
import { SEND_FAILED, otpErrorMessage } from "./otp-errors";

describe("otpErrorMessage", () => {
  it("시간당 발송 한도 초과는 1시간 뒤 재시도 안내", () => {
    const message = otpErrorMessage({
      code: "over_email_send_rate_limit",
      status: 429,
      message: "email rate limit exceeded",
    });
    expect(message).toContain("1시간 뒤");
  });

  it("같은 주소 연속 요청은 남은 초를 안내", () => {
    const message = otpErrorMessage({
      code: "over_email_send_rate_limit",
      status: 429,
      message:
        "For security purposes, you can only request this after 42 seconds.",
    });
    expect(message).toContain("42초 뒤");
    expect(message).toContain("가장 최근");
  });

  it("코드가 없어도 429 는 발송 한도로 본다", () => {
    expect(
      otpErrorMessage({ status: 429, message: "Too Many Requests" }),
    ).toContain("1시간 뒤");
  });

  it("허용되지 않은 수신 주소는 관리자 안내", () => {
    const message = otpErrorMessage({
      code: "email_address_not_authorized",
      status: 400,
      message: "Email address not authorized",
    });
    expect(message).toContain("메일 발송 설정");
  });

  it("그 밖의 오류는 일반 안내", () => {
    expect(
      otpErrorMessage({
        code: "unexpected_failure",
        status: 500,
        message: "boom",
      }),
    ).toBe(SEND_FAILED);
  });
});
