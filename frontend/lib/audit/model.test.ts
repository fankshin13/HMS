import { describe, expect, it } from "vitest";
import {
  auditQuery,
  AUDIT_CATEGORY_LABELS,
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

describe("감사 기록 추가 종류", () => {
  it("차수 삭제·자산 합치기·추가 업로드·대장 가져오기·정책 변경을 고를 수 있다", () => {
    for (const category of [
      "run_delete",
      "asset_merge",
      "run_append",
      "asset_import",
      "config_change",
    ] as const) {
      expect(parseAuditFilters({ category }).category).toBe(category);
      expect(AUDIT_CATEGORY_LABELS[category]).toBeTruthy();
    }
  });
});
