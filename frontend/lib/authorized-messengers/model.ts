import { z } from "zod";

export const MAX_MESSENGERS = 50;

/** 판정 비교 기준: 영문 소문자·숫자·한글만 남긴다(DB match_key·워커와 같은 규칙). */
export function messengerKey(name: string): string {
  return name.toLowerCase().replace(/[^0-9a-z가-힣]/g, "");
}

// 줄바꿈·제어 문자 금지(DB 함수와 같은 규칙)
const NO_CONTROL = /^[^\u0000-\u001f\u007f]*$/;

export const messengerNameSchema = z
  .string()
  .trim()
  .max(60, "이름은 60자 이하여야 합니다.")
  .regex(NO_CONTROL, "줄바꿈·제어 문자는 쓸 수 없습니다.")
  .refine(
    (v) => messengerKey(v).length >= 3,
    "영문·숫자·한글 기준 3자 이상 입력해 주세요.",
  );
