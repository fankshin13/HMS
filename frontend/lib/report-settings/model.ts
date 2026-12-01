import { z } from "zod";

export const MAX_LOGO_BYTES = 256 * 1024;
export const CLASSIFICATION_PRESETS = ["대외비", "내부용", "일반"] as const;
export const DEFAULT_CLASSIFICATION = "대외비";

// 줄바꿈·제어 문자 금지(문서 머리글·바닥글이 깨지지 않도록, DB 함수와 같은 규칙)
const NO_CONTROL = /^[^\u0000-\u001f\u007f]*$/;

export const reportSettingsSchema = z.object({
  companyName: z
    .string()
    .trim()
    .max(100, "회사명은 100자 이하여야 합니다.")
    .regex(NO_CONTROL, "회사명에 줄바꿈·제어 문자는 쓸 수 없습니다."),
  classification: z
    .string()
    .trim()
    .max(30, "보안등급은 30자 이하여야 합니다.")
    .regex(NO_CONTROL, "보안등급에 줄바꿈·제어 문자는 쓸 수 없습니다."),
});

export type LogoType = "image/png" | "image/jpeg";

/** 파일 내용의 서명 바이트로 형식을 판별한다(확장자·브라우저가 알려 준 형식은 믿지 않음). */
export function detectLogoType(bytes: Uint8Array): LogoType | null {
  const png = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (bytes.length >= 8 && png.every((b, i) => bytes[i] === b))
    return "image/png";
  if (
    bytes.length >= 3 &&
    bytes[0] === 0xff &&
    bytes[1] === 0xd8 &&
    bytes[2] === 0xff
  )
    return "image/jpeg";
  return null;
}

export function validateLogo(
  bytes: Uint8Array,
): { ok: true; type: LogoType } | { ok: false; message: string } {
  if (bytes.length === 0)
    return { ok: false, message: "로고 파일을 선택해 주세요." };
  if (bytes.length > MAX_LOGO_BYTES)
    return { ok: false, message: "로고는 256KB 이하여야 합니다." };
  const type = detectLogoType(bytes);
  if (!type)
    return {
      ok: false,
      message: "로고는 PNG 또는 JPEG 파일만 쓸 수 있습니다.",
    };
  return { ok: true, type };
}

/** PostgREST 가 돌려주는 bytea(16진 문자열 "\\x89504e…")를 미리보기용 data URL 로 바꾼다. */
export function byteaToDataUrl(
  hex: string | null,
  contentType: string | null,
): string | null {
  if (!hex || !contentType || !hex.startsWith("\\x")) return null;
  if (contentType !== "image/png" && contentType !== "image/jpeg") return null;
  const body = hex.slice(2);
  if (body.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(body)) return null;
  return `data:${contentType};base64,${Buffer.from(body, "hex").toString("base64")}`;
}

/** 보고서에 실제로 찍힐 문구(미리보기) */
export function previewLines(
  companyName: string,
  classification: string,
  workspaceName: string,
) {
  const company = companyName.trim() || workspaceName;
  const footer = [company, classification.trim()].filter(Boolean).join(" · ");
  return {
    company,
    header: `${company} · (진단명)`,
    footer: `${footer} · 3 / 27`,
  };
}
