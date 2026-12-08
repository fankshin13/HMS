import { unzipSync } from "fflate";

/**
 * 엑셀(.xlsx) 파일에서 시트 이름과 셀 값만 읽는 최소 파서.
 * 수식은 저장된 계산 결과(<v>)를 쓰고, 서식·병합 정보는 무시한다.
 * 외부 라이브러리 없이 브라우저와 테스트(Node) 양쪽에서 동작하도록 정규식으로 XML 을 읽는다.
 */

export const XLSX_LIMITS = {
  maxFileBytes: 10 * 1024 * 1024,
  maxExtractedBytes: 60 * 1024 * 1024,
  maxRows: 5000,
  maxColumns: 60,
} as const;

export class XlsxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "XlsxError";
  }
}

export type Workbook = {
  sheetNames: string[];
  /** 시트 이름 → 행 목록(각 행은 열 순서대로의 문자열, 빈 칸은 "") */
  readSheet: (name: string) => string[][];
};

const decoder = new TextDecoder("utf-8");

function decodeEntities(text: string): string {
  return text.replace(
    /&(amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);/g,
    (_, entity: string) => {
      switch (entity) {
        case "amp":
          return "&";
        case "lt":
          return "<";
        case "gt":
          return ">";
        case "quot":
          return '"';
        case "apos":
          return "'";
        default: {
          const code = entity.startsWith("#x")
            ? Number.parseInt(entity.slice(2), 16)
            : Number.parseInt(entity.slice(1), 10);
          return Number.isFinite(code) && code <= 0x10ffff
            ? String.fromCodePoint(code)
            : "";
        }
      }
    },
  );
}

function attr(tag: string, name: string): string | null {
  const match = new RegExp(`\\s${name}="([^"]*)"`).exec(tag);
  return match ? decodeEntities(match[1] ?? "") : null;
}

/** <t> 조각을 모두 이어 붙인다(서식 있는 텍스트 <r><t> 포함, 윗주 <rPh> 제외) */
function textRuns(xml: string): string {
  const withoutPhonetic = xml.replace(/<rPh\b[\s\S]*?<\/rPh>/g, "");
  let text = "";
  for (const m of withoutPhonetic.matchAll(/<t(?:\s[^>]*)?>([\s\S]*?)<\/t>/g))
    text += decodeEntities(m[1] ?? "");
  return text;
}

/** "AB12" → 27 (0부터) */
export function columnIndex(ref: string): number {
  const letters = /^[A-Z]+/.exec(ref)?.[0] ?? "";
  let n = 0;
  for (const ch of letters) n = n * 26 + (ch.charCodeAt(0) - 64);
  return n - 1;
}

function resolveTarget(target: string): string {
  const path = target.startsWith("/") ? target.slice(1) : `xl/${target}`;
  const parts: string[] = [];
  for (const part of path.split("/")) {
    if (part === "..") parts.pop();
    else if (part && part !== ".") parts.push(part);
  }
  return parts.join("/");
}

export function readWorkbook(bytes: Uint8Array): Workbook {
  if (bytes.byteLength > XLSX_LIMITS.maxFileBytes)
    throw new XlsxError("엑셀 파일은 10MB 이하만 올릴 수 있습니다.");
  let files: Record<string, Uint8Array>;
  let declared = 0;
  try {
    files = unzipSync(bytes, {
      filter: (file) => {
        const wanted =
          file.name === "xl/workbook.xml" ||
          file.name === "xl/_rels/workbook.xml.rels" ||
          file.name === "xl/sharedStrings.xml" ||
          /^xl\/worksheets\/[^/]+\.xml$/.test(file.name);
        if (!wanted) return false;
        declared += file.originalSize;
        if (declared > XLSX_LIMITS.maxExtractedBytes)
          throw new XlsxError(
            "압축을 푼 크기가 너무 큽니다. 필요한 시트만 남겨 다시 저장해 주세요.",
          );
        return true;
      },
    });
  } catch (error) {
    if (error instanceof XlsxError) throw error;
    throw new XlsxError(
      "엑셀 파일을 열 수 없습니다. .xlsx 형식인지 확인해 주세요.",
    );
  }
  const text = (name: string) => {
    const data = files[name];
    return data ? decoder.decode(data) : null;
  };
  const workbookXml = text("xl/workbook.xml");
  const relsXml = text("xl/_rels/workbook.xml.rels");
  if (!workbookXml || !relsXml)
    throw new XlsxError(
      "엑셀 파일을 열 수 없습니다. .xlsx 형식인지 확인해 주세요.",
    );

  const targets = new Map<string, string>();
  for (const m of relsXml.matchAll(/<Relationship\b[^>]*>/g)) {
    const id = attr(m[0], "Id");
    const target = attr(m[0], "Target");
    if (id && target) targets.set(id, resolveTarget(target));
  }
  const sheets = new Map<string, string>();
  for (const m of workbookXml.matchAll(/<sheet\b[^>]*>/g)) {
    const name = attr(m[0], "name");
    const rid = attr(m[0], "r:id");
    const path = rid ? targets.get(rid) : undefined;
    if (name && path) sheets.set(name, path);
  }

  const shared: string[] = [];
  const sharedXml = text("xl/sharedStrings.xml");
  if (sharedXml)
    for (const m of sharedXml.matchAll(/<si>([\s\S]*?)<\/si>/g))
      shared.push(textRuns(m[1] ?? ""));

  return {
    sheetNames: [...sheets.keys()],
    readSheet(name) {
      const path = sheets.get(name);
      const xml = path ? text(path) : null;
      if (!xml) throw new XlsxError(`'${name}' 시트를 읽을 수 없습니다.`);
      const rows: string[][] = [];
      for (const rowMatch of xml.matchAll(
        /<row\b([^>]*?)(?:\/>|>([\s\S]*?)<\/row>)/g,
      )) {
        const rowNumber = Number(
          attr(rowMatch[1] ?? "", "r") ?? rows.length + 1,
        );
        if (rowNumber > XLSX_LIMITS.maxRows)
          throw new XlsxError(
            `시트의 행이 ${XLSX_LIMITS.maxRows}개를 넘습니다.`,
          );
        const cells: string[] = [];
        for (const cellMatch of (rowMatch[2] ?? "").matchAll(
          /<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g,
        )) {
          const head = cellMatch[1] ?? "";
          const body = cellMatch[2] ?? "";
          const ref = attr(head, "r");
          const col = ref ? columnIndex(ref) : cells.length;
          if (col < 0 || col >= XLSX_LIMITS.maxColumns) continue;
          const type = attr(head, "t");
          const raw = /<v>([\s\S]*?)<\/v>/.exec(body)?.[1];
          let value = "";
          if (type === "s") value = shared[Number(raw)] ?? "";
          else if (type === "inlineStr") value = textRuns(body);
          else if (raw !== undefined) value = decodeEntities(raw);
          while (cells.length < col) cells.push("");
          cells[col] = value;
        }
        while (rows.length < rowNumber - 1) rows.push([]);
        rows[rowNumber - 1] = cells;
      }
      return rows;
    },
  };
}
