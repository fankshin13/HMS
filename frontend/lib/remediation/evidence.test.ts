import { describe, expect, it } from "vitest";
import {
  EVIDENCE_LIMITS,
  attachmentDisposition,
  detectEvidenceType,
  formatBytes,
  safeFileName,
  validateEvidenceFile,
} from "./evidence";

const enc = (s: string) => new TextEncoder().encode(s);

describe("detectEvidenceType", () => {
  it("detects by content", () => {
    expect(
      detectEvidenceType(
        new Uint8Array([0x89, 0x50, 0x4e, 0x47, 13, 10, 26, 10]),
      ),
    ).toBe("image/png");
    expect(detectEvidenceType(new Uint8Array([0xff, 0xd8, 0xff, 0xe0]))).toBe(
      "image/jpeg",
    );
    expect(detectEvidenceType(enc("%PDF-1.7\n"))).toBe("application/pdf");
    expect(detectEvidenceType(enc("PermitRootLogin no\n\tok\r\n"))).toBe(
      "text/plain",
    );
  });
  it("rejects binaries and invalid UTF-8", () => {
    expect(
      detectEvidenceType(new Uint8Array([0x4d, 0x5a, 0x90, 0])),
    ).toBeNull();
    expect(detectEvidenceType(new Uint8Array([0xc3, 0x28]))).toBeNull();
    expect(detectEvidenceType(new Uint8Array())).toBeNull();
  });
});

describe("validateEvidenceFile", () => {
  it("enforces size", () => {
    expect(validateEvidenceFile(new Uint8Array()).ok).toBe(false);
    const big = new Uint8Array(EVIDENCE_LIMITS.maxBytes + 1).fill(0x41);
    expect(validateEvidenceFile(big).ok).toBe(false);
    expect(validateEvidenceFile(enc("조치 완료"))).toEqual({
      ok: true,
      type: "text/plain",
    });
  });
});

describe("file names", () => {
  it("strips paths and control characters", () => {
    expect(safeFileName("C:\\temp\\..\\캡처.png")).toBe("캡처.png");
    expect(safeFileName("../../etc/passwd")).toBe("passwd");
    expect(safeFileName("a\nb.txt")).toBe("ab.txt");
    expect(safeFileName("/")).toBe("evidence");
    expect(safeFileName("가".repeat(300))).toHaveLength(200);
  });
  it("builds a safe attachment header", () => {
    expect(attachmentDisposition('설정 "화면".png')).toBe(
      "attachment; filename=\"__ ____.png\"; filename*=UTF-8''%EC%84%A4%EC%A0%95%20%22%ED%99%94%EB%A9%B4%22.png",
    );
  });
  it("formats sizes", () => {
    expect(formatBytes(512)).toBe("512B");
    expect(formatBytes(2048)).toBe("2.0KB");
    expect(formatBytes(3 * 1024 * 1024)).toBe("3.0MB");
  });
});
