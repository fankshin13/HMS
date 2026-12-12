import { strToU8, zipSync } from "fflate";
import { describe, expect, it } from "vitest";
import { defaultSheet, guessKind, parseRegisterSheet } from "./model";
import { XlsxError, columnIndex, readWorkbook } from "./xlsx";

const SHARED = [
  "7. PC",
  "자산 정보",
  "보안등급",
  "NO",
  "hostname",
  "IP",
  "사용자",
  "사용부서",
  "기밀성",
  "desktop-a01",
  "정보보호팀",
  "홍&amp;길동",
];

function sheetXml(): string {
  const s = (ref: string, index: number) =>
    `<c r="${ref}" t="s"><v>${index}</v></c>`;
  return `<?xml version="1.0"?><worksheet><sheetData>
<row r="1">${s("A1", 0)}</row>
<row r="3">${s("A3", 1)}${s("G3", 2)}</row>
<row r="4">${s("A4", 3)}${s("B4", 4)}${s("C4", 5)}${s("D4", 6)}${s("E4", 7)}${s("F4", 8)}<c r="G4"/></row>
<row r="5"><c r="A5"><v>1</v></c>${s("B5", 9)}<c r="C5" t="inlineStr"><is><t>10.0.0.5</t></is></c>${s("D5", 11)}${s("E5", 10)}<c r="F5"><v>3</v></c><c r="G5" t="str"><v>가</v></c></row>
<row r="6"><c r="A6"><v>2</v></c><c r="F6"><v>2</v></c></row>
<row r="7"><c r="A7"/></row>
</sheetData></worksheet>`;
}

function workbook(): Uint8Array {
  return zipSync({
    "xl/workbook.xml": strToU8(
      `<workbook><sheets><sheet name="1.서버" sheetId="1" r:id="rId1"/><sheet name="7.PC" sheetId="2" r:id="rId2"/></sheets></workbook>`,
    ),
    "xl/_rels/workbook.xml.rels": strToU8(
      `<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="/xl/worksheets/sheet7.xml"/></Relationships>`,
    ),
    "xl/sharedStrings.xml": strToU8(
      `<sst>${SHARED.map((t) => `<si><r><t>${t}</t></r><rPh><t>읽기</t></rPh></si>`).join("")}</sst>`,
    ),
    "xl/worksheets/sheet1.xml": strToU8("<worksheet><sheetData/></worksheet>"),
    "xl/worksheets/sheet7.xml": strToU8(sheetXml()),
  });
}

describe("readWorkbook", () => {
  it("lists sheets and reads shared, inline and numeric cells", () => {
    const book = readWorkbook(workbook());
    expect(book.sheetNames).toEqual(["1.서버", "7.PC"]);
    expect(defaultSheet(book.sheetNames)).toBe("7.PC");
    const rows = book.readSheet("7.PC");
    expect(rows[3]?.[1]).toBe("hostname");
    expect(rows[4]).toEqual([
      "1",
      "desktop-a01",
      "10.0.0.5",
      "홍&길동",
      "정보보호팀",
      "3",
      "가",
    ]);
  });

  it("rejects files that are not xlsx", () => {
    expect(() => readWorkbook(strToU8("not a zip"))).toThrow(XlsxError);
  });

  it("converts column letters", () => {
    expect(columnIndex("A1")).toBe(0);
    expect(columnIndex("Z9")).toBe(25);
    expect(columnIndex("AB12")).toBe(27);
  });
});

describe("parseRegisterSheet", () => {
  it("finds the header row, uses the merged upper header and skips blank rows", () => {
    const parsed = parseRegisterSheet(
      readWorkbook(workbook()).readSheet("7.PC"),
    );
    expect(parsed.headerRow).toBe(4);
    expect(parsed.columns).toMatchObject({
      hostname: 1,
      ip: 2,
      user_name: 3,
      department: 4,
      c: 5,
      security_grade: 6,
    });
    expect(parsed.rows).toEqual([
      {
        row: 5,
        hostname: "desktop-a01",
        ip: "10.0.0.5",
        user_name: "홍&길동",
        department: "정보보호팀",
        c: "3",
        security_grade: "가",
      },
      { row: 6, c: "2" },
    ]);
    expect(parsed.missing).toContain("자산번호");
    expect(parsed.missing).not.toContain("호스트명");
  });

  it("matches headers with a parenthesized note", () => {
    const parsed = parseRegisterSheet([
      ["호스트명", "운영체제(OS)", "공인 IP / URL", "IP"],
      ["pc-01", "Windows 11", "", "10.0.0.9"],
    ]);
    expect(parsed.columns).toMatchObject({ hostname: 0, os_version: 1, ip: 3 });
    expect(parsed.rows[0]).toMatchObject({ os_version: "Windows 11" });
  });

  it("reads server sheet headers", () => {
    const parsed = parseRegisterSheet([
      [
        "자산번호",
        "자산명",
        "호스트명",
        "위치",
        "공인 IP / URL",
        "사설 IP / 저장경로",
        "운영체제(OS) / 버전 / 모델",
        "소유 부서",
      ],
      ["SV-01", "ERP", "erp-01", "IDC", "", "10.0.0.1", "Rocky 9", "IT"],
    ]);
    expect(parsed.columns).toMatchObject({
      asset_no: 0,
      purpose: 1,
      hostname: 2,
      location: 3,
      ip: 5,
      os_version: 6,
      department: 7,
    });
  });

  it("guesses the register kind from the sheet name", () => {
    expect(guessKind("01.서버")).toBe("server");
    expect(guessKind("04. DBMS")).toBe("dbms");
    expect(guessKind("07. PC")).toBe("pc");
    expect(guessKind("06. 웹_앱 서비스")).toBe("webapp");
  });

  it("reads the web/app sheet with URL as the asset name", () => {
    const parsed = parseRegisterSheet(
      [
        ["공인 IP", "URL", "호스트명"],
        ["203.0.113.5", "https://www.example.com", "web01"],
        ["", "www.example.com/admin", ""],
      ],
      "webapp",
    );
    expect(parsed.rows).toEqual([
      { row: 2, ip: "203.0.113.5", hostname: "https://www.example.com" },
      { row: 3, hostname: "www.example.com/admin" },
    ]);
    expect(parsed.missing).toEqual([]);
    expect(() => parseRegisterSheet([["호스트명"]], "webapp")).toThrow(/URL/);
  });

  it("reads a web/app sheet whose URL shares the public IP column", () => {
    const parsed = parseRegisterSheet(
      [
        ["", "", "", "인증대상"],
        [
          "NO",
          "자산명",
          "호스트명",
          "공인 IP / URL",
          "사설 IP / 저장경로",
          "소유 부서",
        ],
        ["1", "홈페이지", "web01", "www.example.com", "10.0.0.5", "IT"],
        ["2", "관리자", "web02", "203.0.113.7", "", "IT"],
        ["3", "예정", "web03", "", "", "IT"],
      ],
      "webapp",
    );
    expect(parsed.headerRow).toBe(2);
    expect(parsed.columns).toMatchObject({ hostname: 3, department: 5 });
    expect(parsed.columns.ip).toBeUndefined();
    expect(parsed.rows[0]).toMatchObject({ hostname: "www.example.com" });
    expect(parsed.rows[0]?.ip).toBeUndefined();
    expect(parsed.rows[1]).toMatchObject({
      hostname: "203.0.113.7",
      ip: "203.0.113.7",
    });
    expect(parsed.rows[2]?.hostname).toBeUndefined();
  });

  it("ignores Sub URL columns on the web/app sheet", () => {
    const parsed = parseRegisterSheet(
      [
        ["Sub URL", "URL"],
        ["/a", "www.example.com"],
      ],
      "webapp",
    );
    expect(parsed.columns.hostname).toBe(1);
  });

  it("requires a hostname header", () => {
    expect(() => parseRegisterSheet([["NO", "부서"]])).toThrow(/호스트명/);
  });
});
