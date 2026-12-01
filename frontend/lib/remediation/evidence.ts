/** 조치 증빙 파일 규칙: 형식은 파일 내용으로 판별하고, 다운로드는 항상 첨부 파일로 내려보낸다. */

export const EVIDENCE_LIMITS = {
  maxBytes: 10 * 1024 * 1024,
  maxActiveFiles: 5,
  minNoteLength: 5,
  maxNoteLength: 1000,
  minVoidReason: 5,
  maxVoidReason: 500,
} as const;

export const EVIDENCE_BUCKET = "remediation-evidence";

export type EvidenceType =
  "image/png" | "image/jpeg" | "application/pdf" | "text/plain";

export const EVIDENCE_EXT: Record<EvidenceType, string> = {
  "image/png": "png",
  "image/jpeg": "jpg",
  "application/pdf": "pdf",
  "text/plain": "txt",
};

const PNG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const PDF = [0x25, 0x50, 0x44, 0x46, 0x2d]; // %PDF-

function startsWith(bytes: Uint8Array, sig: number[]): boolean {
  return bytes.length >= sig.length && sig.every((b, i) => bytes[i] === b);
}

/** 텍스트: UTF-8 로 읽히고 NUL·이진 제어 문자가 없어야 한다(탭·줄바꿈 제외). */
function isPlainText(bytes: Uint8Array): boolean {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return false;
  }
  return !/[\u0000-\u0008\u000b\u000e-\u001f\u007f]/.test(text);
}

export function detectEvidenceType(bytes: Uint8Array): EvidenceType | null {
  if (startsWith(bytes, PNG)) return "image/png";
  if (startsWith(bytes, [0xff, 0xd8, 0xff])) return "image/jpeg";
  if (startsWith(bytes, PDF)) return "application/pdf";
  if (bytes.length > 0 && isPlainText(bytes)) return "text/plain";
  return null;
}

export function validateEvidenceFile(
  bytes: Uint8Array,
): { ok: true; type: EvidenceType } | { ok: false; message: string } {
  if (bytes.length === 0)
    return { ok: false, message: "빈 파일은 올릴 수 없습니다." };
  if (bytes.length > EVIDENCE_LIMITS.maxBytes)
    return { ok: false, message: "증빙 파일은 10MB 이하여야 합니다." };
  const type = detectEvidenceType(bytes);
  if (!type)
    return {
      ok: false,
      message: "PNG·JPEG·PDF·TXT 파일만 올릴 수 있습니다.",
    };
  return { ok: true, type };
}

/** 저장·표시용 파일 이름: 경로·제어 문자를 없애고 200자로 자른다. */
export function safeFileName(name: string): string {
  const base = name.split(/[\\/]/).pop() ?? "";
  const clean = base.replace(/[\u0000-\u001f\u007f]/g, "").trim();
  return (clean || "evidence").slice(0, 200);
}

/** Content-Disposition: ASCII 대체 이름 + RFC 5987 UTF-8 이름 */
export function attachmentDisposition(name: string): string {
  const ascii = name.replace(/[^\x20-\x7e]/g, "_").replace(/["\\]/g, "_");
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(name)}`;
}

export function formatBytes(size: number): string {
  if (size < 1024) return `${size}B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)}KB`;
  return `${(size / 1024 / 1024).toFixed(1)}MB`;
}
