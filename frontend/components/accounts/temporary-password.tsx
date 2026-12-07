"use client";

import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";

/** 임시 비밀번호는 이 응답에서 한 번만 보여준다. 창을 닫으면 다시 볼 수 없다. */
export function TemporaryPassword({
  username,
  password,
}: {
  username: string;
  password: string;
}) {
  const [copy, setCopy] = useState<"idle" | "copied" | "failed">("idle");
  const copyPassword = async () => {
    try {
      await navigator.clipboard.writeText(password);
      setCopy("copied");
    } catch {
      setCopy("failed"); // 권한 거부 등: 직접 선택해 복사하도록 안내한다
    }
  };

  return (
    <div className="flex flex-col gap-3">
      <p className="text-body">
        아이디 <strong className="font-mono">{username}</strong> 의 임시
        비밀번호입니다. 이 창을 닫으면 다시 볼 수 없으니 지금 복사해 사내 메신저
        등 안전한 경로로 본인에게만 전달하세요. 첫 로그인 때 OTP 앱을 등록하고
        새 비밀번호로 바꿔야 합니다.
      </p>
      <label htmlFor="temporary-password" className={labelStyles}>
        임시 비밀번호
      </label>
      <input
        id="temporary-password"
        readOnly
        value={password}
        className={`${inputStyles} font-mono`}
        onFocus={(event) => event.currentTarget.select()}
      />
      <button
        type="button"
        className={buttonStyles.primary}
        onClick={copyPassword}
      >
        {copy === "copied" ? (
          <Check aria-hidden="true" className="size-4" />
        ) : (
          <Copy aria-hidden="true" className="size-4" />
        )}
        {copy === "copied" ? "복사됨" : "임시 비밀번호 복사"}
      </button>
      <p role="status" className="text-caption text-muted-foreground">
        {copy === "copied" && "클립보드에 복사했습니다."}
        {copy === "failed" &&
          "자동 복사에 실패했습니다. 위 입력란을 선택해 직접 복사해 주세요."}
      </p>
    </div>
  );
}
