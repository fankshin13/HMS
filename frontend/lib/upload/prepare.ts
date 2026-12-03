import {
  type LogFile,
  extractLogFiles,
  packLogFiles,
  sha256Hex,
} from "./archive";
import { wrapCiscoConfig } from "./cisco";
import { wrapFortigateConfig, wrapPaloAltoConfig } from "./firewall";
import { type ParsedLog, parseLog } from "./log-header";
import { type MaskingConfig, MaskingSession } from "./masking";

export interface PreparedLog extends ParsedLog {
  fileName: string;
  sizeBytes: number;
}

export interface PreparedUpload {
  payloadName: string;
  payload: Uint8Array;
  payloadSha256: string;
  logs: PreparedLog[];
  maskedIpCount: number;
  maskedUserCount: number;
  examples: { original: string; masked: string }[];
}

/** 브라우저에서: 압축 해제 → (선택) 마스킹 → 머리말 검사 → 전송용 재압축 */
export async function prepareUpload(
  fileName: string,
  bytes: Uint8Array,
  masking: MaskingConfig,
): Promise<PreparedUpload> {
  const session = new MaskingSession(masking);
  let maskedIpCount = 0;
  let maskedUserCount = 0;

  const today = new Date().toISOString().slice(0, 10);
  const files: LogFile[] = extractLogFiles(fileName, bytes).map((file) => {
    // 네트워크 장비·방화벽 설정 원문은 표준 형식으로 감싸면서 비밀 값을 항상 가린다
    const text =
      wrapCiscoConfig(file.text, today) ??
      wrapFortigateConfig(file.text, today) ??
      wrapPaloAltoConfig(file.text, today) ??
      file.text;
    const result = session.mask(text);
    maskedIpCount += result.maskedIpCount;
    maskedUserCount += result.maskedUserCount;
    // 설정 원문(.conf·.cfg·.xml)은 표준 결과 형식으로 바뀌었으므로 .txt 로 보낸다
    const name = /\.(txt|log)$/i.test(file.name)
      ? file.name
      : `${file.name}.txt`;
    return { ...file, name, text: result.processedText };
  });

  const packed = packLogFiles(files, fileName);
  return {
    payloadName: packed.name,
    payload: packed.bytes,
    payloadSha256: await sha256Hex(packed.bytes),
    logs: files.map((file) => ({
      fileName: file.name,
      sizeBytes: file.sizeBytes,
      ...parseLog(file.text),
    })),
    maskedIpCount,
    maskedUserCount,
    examples: session.examples(),
  };
}
