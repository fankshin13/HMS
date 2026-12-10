import { strToU8, unzipSync, zipSync } from "fflate";
import { UPLOAD_LIMITS, UploadError, extensionOf } from "./limits";

export interface LogFile {
  /** 압축 파일 안의 경로를 뺀 파일 이름 */
  name: string;
  text: string;
  sizeBytes: number;
}

// 결과 파일(.txt·.log)과 장비 설정 원문(.conf·.cfg·.xml, 업로드 전에 표준 형식 .txt 로 바뀜)
const LOG_EXTENSIONS = new Set([".txt", ".log", ".conf", ".cfg", ".xml"]);
const FIXED_MTIME = new Date("1980-01-01T00:00:00Z");

/** UTF-16 (BOM 없음) 추정: 앞부분 바이트 중 짝수·홀수 위치 한쪽에만 0 이 몰려 있으면 UTF-16 으로 본다. */
function guessUtf16(bytes: Uint8Array): "utf-16le" | "utf-16be" | null {
  const sample = Math.min(bytes.byteLength - (bytes.byteLength % 2), 4096);
  if (sample < 4) return null;
  let evenZeros = 0;
  let oddZeros = 0;
  for (let i = 0; i < sample; i += 2) {
    if (bytes[i] === 0) evenZeros += 1;
    if (bytes[i + 1] === 0) oddZeros += 1;
  }
  const pairs = sample / 2;
  if (oddZeros > pairs * 0.3 && evenZeros < pairs * 0.05) return "utf-16le";
  if (evenZeros > pairs * 0.3 && oddZeros < pairs * 0.05) return "utf-16be";
  return null;
}

/**
 * 결과 파일 바이트를 글자로 바꾼다. PowerShell 리다이렉트(>)로 저장한 UTF-16 파일,
 * BOM 이 붙은 UTF-8, 한글 Windows 기본 인코딩(CP949) 파일도 읽는다. 결과에서 BOM 은 뺀다.
 */
export function decodeLogText(bytes: Uint8Array): string {
  if (bytes[0] === 0xff && bytes[1] === 0xfe)
    return new TextDecoder("utf-16le").decode(bytes.subarray(2));
  if (bytes[0] === 0xfe && bytes[1] === 0xff)
    return new TextDecoder("utf-16be").decode(bytes.subarray(2));
  if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf)
    return new TextDecoder("utf-8").decode(bytes.subarray(3));
  const utf16 = guessUtf16(bytes);
  if (utf16) return new TextDecoder(utf16).decode(bytes);
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    try {
      return new TextDecoder("euc-kr", { fatal: true }).decode(bytes);
    } catch {
      return new TextDecoder("utf-8").decode(bytes);
    }
  }
}

function baseName(path: string): string {
  return path.split(/[\\/]/).filter(Boolean).at(-1) ?? path;
}

/** 업로드 파일(.txt/.log/.conf/.cfg/.xml 또는 .zip)에서 로그 텍스트 파일 목록을 꺼낸다. 압축 폭탄·과다 항목을 막는다. */
export function extractLogFiles(
  fileName: string,
  bytes: Uint8Array,
): LogFile[] {
  if (bytes.byteLength > UPLOAD_LIMITS.maxUploadBytes)
    throw new UploadError("too_large");
  const ext = extensionOf(fileName);

  if (LOG_EXTENSIONS.has(ext)) {
    return [
      {
        name: baseName(fileName),
        text: decodeLogText(bytes),
        sizeBytes: bytes.byteLength,
      },
    ];
  }
  if (ext !== ".zip") throw new UploadError("unsupported_type");

  let declaredTotal = 0;
  let entries = 0;
  let unzipped: Record<string, Uint8Array>;
  try {
    unzipped = unzipSync(bytes, {
      filter: (file) => {
        const name = baseName(file.name);
        if (
          file.name.endsWith("/") ||
          file.name.includes("__MACOSX") ||
          name.startsWith(".")
        )
          return false;
        if (!LOG_EXTENSIONS.has(extensionOf(name))) return false;
        entries += 1;
        declaredTotal += file.originalSize;
        if (entries > UPLOAD_LIMITS.maxEntries)
          throw new UploadError("too_many_files");
        if (declaredTotal > UPLOAD_LIMITS.maxExtractedBytes)
          throw new UploadError("zip_too_large");
        return true;
      },
    });
  } catch (error) {
    if (error instanceof UploadError) throw error;
    throw new UploadError("bad_zip");
  }

  // 머리말의 크기 정보를 속이는 압축 폭탄에 대비해 실제 해제 크기도 다시 확인한다
  let actualTotal = 0;
  const files: LogFile[] = [];
  const usedNames = new Set<string>();
  for (const [path, content] of Object.entries(unzipped)) {
    actualTotal += content.byteLength;
    if (actualTotal > UPLOAD_LIMITS.maxExtractedBytes)
      throw new UploadError("zip_too_large");
    let name = baseName(path);
    for (let n = 2; usedNames.has(name); n += 1)
      name = `${n}_${baseName(path)}`;
    usedNames.add(name);
    files.push({
      name,
      text: decodeLogText(content),
      sizeBytes: content.byteLength,
    });
  }
  if (files.length === 0) throw new UploadError("no_logs");
  return files;
}

/** 마스킹한 로그 파일들을 전송용 파일 하나로 만든다(여러 개면 zip). */
export function packLogFiles(
  files: LogFile[],
  originalName: string,
): { name: string; bytes: Uint8Array } {
  const [only] = files;
  if (files.length === 1 && only && extensionOf(originalName) !== ".zip") {
    return { name: only.name, bytes: strToU8(only.text) };
  }
  const entries = Object.fromEntries(
    files.map((file) => [file.name, strToU8(file.text)]),
  );
  const zipName =
    extensionOf(originalName) === ".zip" ? baseName(originalName) : "logs.zip";
  // 같은 내용이면 같은 체크섬이 나오도록 파일 시각을 고정한다(중복 업로드 감지에 필요)
  return {
    name: zipName,
    bytes: zipSync(entries, { level: 1, mtime: FIXED_MTIME }),
  };
}

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  // 복사본은 항상 ArrayBuffer 기반이라 WebCrypto 타입 요구사항을 만족한다
  const digest = await crypto.subtle.digest("SHA-256", new Uint8Array(bytes));
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}
