import { describe, expect, it } from "vitest";
import {
  REPORT_TITLES,
  REPORT_TYPES,
  contentDisposition,
  reportTypeSchema,
  reportTypesFor,
  reportFileName,
  safeFileName,
  stepLabel,
} from "./reports";

describe("report file names", () => {
  it("builds a Korean file name and strips unsafe characters", () => {
    expect(
      reportFileName("risk_plan", "2026/하반기: 정기", "20261128", "pdf"),
    ).toBe("위험평가_결과_및_조치계획서_2026_하반기__정기_20261128.pdf");
    expect(reportFileName("isms", "정기", "20261203", "docx")).toBe(
      "ISMS-P_통제항목_이행_현황_보고서_정기_20261203.docx",
    );
    expect(safeFileName('a"b<c>|d')).toBe("a_b_c__d");
    expect(safeFileName("")).toBe("진단");
  });

  it("encodes Content-Disposition per RFC 5987 with an ASCII fallback", () => {
    const header = contentDisposition("보고서 1.pdf");
    expect(header).toBe(
      `attachment; filename="___ 1.pdf"; filename*=UTF-8''%EB%B3%B4%EA%B3%A0%EC%84%9C%201.pdf`,
    );
  });

  it("lists the ISMS-P report as the fourth type", () => {
    expect(REPORT_TYPES).toEqual(["detailed", "summary", "risk_plan", "isms"]);
    expect(REPORT_TITLES.isms).toContain("ISMS-P");
    expect(stepLabel("isms")).toContain("ISMS-P");
  });

  it("adds the web report only for web assessment runs", () => {
    expect(reportTypesFor("web")).toEqual([...REPORT_TYPES, "web"]);
    expect(reportTypesFor("script")).toEqual(REPORT_TYPES);
    expect(reportTypesFor(null)).toEqual(REPORT_TYPES);
    expect(reportTypeSchema.safeParse("web").success).toBe(true);
    expect(REPORT_TITLES.web).toBe("웹 취약점 진단 결과보고서");
    expect(stepLabel("web")).toContain("웹");
    expect(reportFileName("web", "정기", "20261212", "pdf")).toBe(
      "웹_취약점_진단_결과보고서_정기_20261212.pdf",
    );
  });

  it("labels known steps and falls back for unknown ones", () => {
    expect(stepLabel("uploading")).toContain("저장");
    expect(stepLabel("mystery")).toBe("보고서를 조판하는 중입니다");
  });
});
