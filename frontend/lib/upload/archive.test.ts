import { strToU8, zipSync } from "fflate";
import { describe, expect, it } from "vitest";
import { decodeLogText, extractLogFiles, packLogFiles } from "./archive";
import { UPLOAD_LIMITS, UploadError } from "./limits";
import { sampleLog } from "./test-fixtures";

function zip(entries: Record<string, string | Uint8Array>): Uint8Array {
  return zipSync(
    Object.fromEntries(
      Object.entries(entries).map(([name, value]) => [
        name,
        typeof value === "string" ? strToU8(value) : value,
      ]),
    ),
  );
}

function codeOf(fn: () => unknown): string | null {
  try {
    fn();
    return null;
  } catch (error) {
    return error instanceof UploadError ? error.code : "other";
  }
}

describe("extractLogFiles", () => {
  it("reads a single text log", () => {
    const files = extractLogFiles("web-01.log", strToU8(sampleLog()));
    expect(files.map((f) => f.name)).toEqual(["web-01.log"]);
  });

  it("reads only .txt/.log entries from a zip, flattening folders and ignoring junk", () => {
    const files = extractLogFiles(
      "results.zip",
      zip({
        "a/web-01.txt": sampleLog(),
        "b/web-01.txt": sampleLog({ hostname: "web-02" }),
        "readme.pdf": "x",
        "__MACOSX/._web-01.txt": "x",
        ".hidden.txt": "x",
      }),
    );
    expect(files.map((f) => f.name)).toEqual(["web-01.txt", "2_web-01.txt"]);
  });

  it("rejects unsupported extensions, oversized uploads and broken zips", () => {
    expect(codeOf(() => extractLogFiles("x.exe", new Uint8Array(1)))).toBe(
      "unsupported_type",
    );
    expect(
      codeOf(() =>
        extractLogFiles(
          "x.txt",
          new Uint8Array(UPLOAD_LIMITS.maxUploadBytes + 1),
        ),
      ),
    ).toBe("too_large");
    expect(codeOf(() => extractLogFiles("x.zip", strToU8("not a zip")))).toBe(
      "bad_zip",
    );
    expect(codeOf(() => extractLogFiles("x.zip", zip({ "a.pdf": "x" })))).toBe(
      "no_logs",
    );
  });

  it("stops zip bombs above the extraction limit", () => {
    // 압축률이 높은 0 바이트 210MB → 압축 후 수백 KB
    const bomb = zip({
      "bomb.txt": new Uint8Array(
        UPLOAD_LIMITS.maxExtractedBytes + 10 * 1024 * 1024,
      ),
    });
    expect(bomb.byteLength).toBeLessThan(UPLOAD_LIMITS.maxUploadBytes);
    expect(codeOf(() => extractLogFiles("bomb.zip", bomb))).toBe(
      "zip_too_large",
    );
  });

  it("limits the number of log files", () => {
    const many = Object.fromEntries(
      Array.from({ length: UPLOAD_LIMITS.maxEntries + 1 }, (_, i) => [
        `h${i}.txt`,
        "x",
      ]),
    );
    expect(codeOf(() => extractLogFiles("many.zip", zip(many)))).toBe(
      "too_many_files",
    );
  });
});

describe("packLogFiles", () => {
  it("keeps a single text upload as text and zips multiple files", () => {
    const one = packLogFiles(
      [{ name: "a.txt", text: "hello", sizeBytes: 5 }],
      "a.txt",
    );
    expect(one.name).toBe("a.txt");
    const many = packLogFiles(
      [
        { name: "a.txt", text: "a", sizeBytes: 1 },
        { name: "b.txt", text: "b", sizeBytes: 1 },
      ],
      "results.zip",
    );
    expect(many.name).toBe("results.zip");
    expect(extractLogFiles(many.name, many.bytes).map((f) => f.text)).toEqual([
      "a",
      "b",
    ]);
  });
});

function utf16(text: string, bigEndian: boolean, bom: boolean): Uint8Array {
  const out = new Uint8Array((text.length + (bom ? 1 : 0)) * 2);
  const view = new DataView(out.buffer);
  let offset = 0;
  if (bom) {
    view.setUint16(0, 0xfeff, !bigEndian);
    offset = 2;
  }
  for (let i = 0; i < text.length; i += 1)
    view.setUint16(offset + i * 2, text.charCodeAt(i), !bigEndian);
  return out;
}

describe("decodeLogText", () => {
  const text = "[START] OS=Windows HOSTNAME=web-01\r\n한글 결과\r\n";

  it("reads UTF-16 with a BOM (PowerShell redirect)", () => {
    expect(decodeLogText(utf16(text, false, true))).toBe(text);
    expect(decodeLogText(utf16(text, true, true))).toBe(text);
  });

  it("reads UTF-16 without a BOM", () => {
    expect(decodeLogText(utf16(text, false, false))).toBe(text);
    expect(decodeLogText(utf16(text, true, false))).toBe(text);
  });

  it("strips a UTF-8 BOM and keeps plain UTF-8", () => {
    const bytes = strToU8(text);
    const withBom = new Uint8Array([0xef, 0xbb, 0xbf, ...bytes]);
    expect(decodeLogText(withBom)).toBe(text);
    expect(decodeLogText(bytes)).toBe(text);
  });

  it("reads Korean Windows (CP949) text", () => {
    // "한글" in CP949
    const bytes = new Uint8Array([
      0x5b, 0x53, 0x5d, 0x20, 0xc7, 0xd1, 0xb1, 0xdb,
    ]);
    expect(decodeLogText(bytes)).toBe("[S] 한글");
  });

  it("lets a UTF-16 result file pass the header check after extraction", () => {
    const [file] = extractLogFiles(
      "web-01.txt",
      utf16(sampleLog(), false, true),
    );
    expect(file?.text.startsWith("[START]")).toBe(true);
    expect(file?.text.includes("\u0000")).toBe(false);
  });
});
