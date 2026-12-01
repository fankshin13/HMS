import { describe, expect, it } from "vitest";
import {
  auditQuery,
  auditRange,
  csvCell,
  parseAuditFilters,
  toCsv,
} from "./model";

describe("CSV", () => {
  it("따옴표·쉼표·줄바꿈 이스케이프", () => {
    expect(csvCell('사유: "긴급", 조치')).toBe('"사유: ""긴급"", 조치"');
    expect(csvCell("줄1\n줄2")).toBe('"줄1\n줄2"');
    expect(csvCell(null)).toBe("");
  });

  it("수식으로 시작하는 값은 무력화", () => {
    expect(csvCell('=HYPERLINK("http://x")')).toBe(
      '"\'=HYPERLINK(""http://x"")"',
    );
    expect(csvCell("+1")).toBe("'+1");
    expect(csvCell("-cmd")).toBe("'-cmd");
    expect(csvCell("@SUM(A1)")).toBe("'@SUM(A1)");
  });

  it("BOM·머리글·한글 구분", () => {
    const csv = toCsv(
      [
        {
          occurred_at: "2026-12-01T00:00:00Z",
          category: "login",
          actor_name: "홍길동",
          actor_email: "a@example.com",
          target: "",
          detail: "매직 링크 로그인",
          ip_address: "10.0.0.7",
        },
      ],
      () => "2026-12-01 09:00",
    );
    expect(csv.startsWith("﻿일시(한국 시간),구분,")).toBe(true);
    expect(csv).toContain(
      "2026-12-01 09:00,로그인,홍길동,a@example.com,,매직 링크 로그인,10.0.0.7\r\n",
    );
  });
});

describe("필터", () => {
  it("기본 30일, 최대 1년, 잘못된 값 무시", () => {
    expect(parseAuditFilters({})).toMatchObject({ period: "30", page: 1 });
    expect(parseAuditFilters({ period: "9999", category: "x" })).toMatchObject({
      period: "30",
      category: undefined,
    });
    const range = auditRange(
      parseAuditFilters({ period: "365" }),
      new Date("2026-12-01T00:00:00Z"),
    );
    expect(range.from.toISOString()).toBe("2025-12-01T00:00:00.000Z");
  });

  it("주소", () => {
    expect(
      auditQuery(parseAuditFilters({ period: "90", category: "login" }), 2),
    ).toBe("period=90&category=login&page=2");
  });
});
