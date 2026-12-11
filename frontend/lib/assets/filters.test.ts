import { describe, expect, it } from "vitest";
import {
  assetDisplayName,
  assetsHref,
  collectTags,
  filterAssets,
  paginate,
  parseAssetFilters,
  parseTags,
} from "./filters";

const thresholds = { critical: 15, warning: 8 };
const assets = [
  {
    hostname: "WIN-MTOPSTI53EO",
    ip_address: "10.0.1.5",
    os_type: "windows",
    vulnerable: 16,
    max_risk_score: "18.00",
  },
  {
    hostname: "web-01",
    ip_address: null,
    os_type: "linux",
    vulnerable: 2,
    max_risk_score: "12.00",
  },
  {
    hostname: "db-01",
    ip_address: "10.0.2.7",
    department: "정보보호팀",
    asset_no: "SV-0007",
    os_type: "linux",
    vulnerable: 1,
    max_risk_score: "6.00",
  },
  {
    hostname: "sac",
    ip_address: null,
    os_type: "linux",
    vulnerable: 0,
    max_risk_score: "0",
  },
];
const run = (params: Record<string, string>) =>
  filterAssets(assets, parseAssetFilters(params), thresholds).map(
    (a) => a.hostname,
  );

describe("자산 필터", () => {
  it("호스트명·IP 부분 일치, 대소문자 무시", () => {
    expect(run({ q: "win-" })).toEqual(["WIN-MTOPSTI53EO"]);
    expect(run({ q: "10.0.2" })).toEqual(["db-01"]);
    expect(run({ q: "  " })).toEqual(assets.map((a) => a.hostname));
    expect(run({ q: "정보보호" })).toEqual(["db-01"]);
    expect(run({ q: "sv-0007" })).toEqual(["db-01"]);
  });

  it("운영체제·IP 미입력", () => {
    expect(run({ os: "linux", ip: "missing" })).toEqual(["web-01", "sac"]);
  });

  it("위험 등급: 최고 점수 기준, 취약 없음", () => {
    expect(run({ risk: "critical" })).toEqual(["WIN-MTOPSTI53EO"]);
    expect(run({ risk: "warning" })).toEqual(["web-01"]);
    expect(run({ risk: "caution" })).toEqual(["db-01"]);
    expect(run({ risk: "clean" })).toEqual(["sac"]);
  });

  it("잘못된 값은 무시", () => {
    const filters = parseAssetFilters({
      os: "mac",
      risk: "x",
      page: "-3",
      ip: "yes",
    });
    expect(filters).toEqual({
      q: undefined,
      os: undefined,
      risk: undefined,
      ip: undefined,
      page: 1,
    });
  });
});

describe("페이지", () => {
  it("범위를 넘으면 마지막 페이지", () => {
    const items = Array.from({ length: 45 }, (_, i) => i);
    expect(paginate(items, 9)).toMatchObject({
      page: 3,
      pages: 3,
      items: [40, 41, 42, 43, 44],
    });
    expect(paginate([], 1)).toMatchObject({ page: 1, pages: 1, items: [] });
  });

  it("필터를 유지한 주소", () => {
    const filters = parseAssetFilters({ q: "web", os: "linux" });
    expect(assetsHref(filters, 2)).toBe("/assets?q=web&os=linux&page=2");
    expect(assetsHref(parseAssetFilters({}), 1)).toBe("/assets");
  });
});

describe("asset labels and tags", () => {
  const tagged = [
    {
      hostname: "aws-111122223333",
      ip_address: null,
      os_type: "aws",
      vulnerable: 3,
      max_risk_score: "9.00",
      label: "운영 AWS 계정",
      tags: ["CSP:AWS", "운영"],
    },
    {
      hostname: "web-01",
      ip_address: "10.0.1.7",
      os_type: "linux",
      vulnerable: 0,
      max_risk_score: "0",
      label: null,
      tags: ["운영"],
    },
  ];

  it("shows the label with the hostname, or the hostname alone", () => {
    expect(
      assetDisplayName({
        hostname: "aws-111122223333",
        label: "운영 AWS 계정",
      }),
    ).toBe("운영 AWS 계정 (aws-111122223333)");
    expect(assetDisplayName({ hostname: "web-01", label: null })).toBe(
      "web-01",
    );
  });

  it("parses comma-separated tags, trimming and dropping duplicates", () => {
    expect(parseTags(" CSP:AWS , 운영,,csp:aws,  dev  team ")).toEqual([
      "CSP:AWS",
      "운영",
      "dev team",
    ]);
    expect(parseTags("")).toEqual([]);
  });

  it("collects distinct tags across assets", () => {
    expect(collectTags(tagged)).toEqual(["운영", "CSP:AWS"]);
  });

  it("searches labels and tags and filters by tag ignoring case", () => {
    const filters = parseAssetFilters({ q: "aws 계정" });
    expect(
      filterAssets(tagged, filters, thresholds).map((a) => a.hostname),
    ).toEqual(["aws-111122223333"]);
    const byTag = parseAssetFilters({ tag: "csp:aws" });
    expect(
      filterAssets(tagged, byTag, thresholds).map((a) => a.hostname),
    ).toEqual(["aws-111122223333"]);
    const shared = parseAssetFilters({ tag: "운영" });
    expect(filterAssets(tagged, shared, thresholds)).toHaveLength(2);
    expect(assetsHref({ ...byTag, page: 1 }, 1)).toContain("tag=csp%3Aaws");
  });
});

describe("PC 표시 이름 검색", () => {
  it("자산번호로 표시된 PC 를 실제 컴퓨터 이름으로도 찾는다(소유자·작업자 화면)", () => {
    const pcs = [
      {
        hostname: "IT-0001",
        computer_name: "OFFICE-PC",
        ip_address: null,
        os_type: "windows_pc",
        vulnerable: 0,
        max_risk_score: 0,
      },
    ];
    for (const q of ["office", "it-0001"])
      expect(
        filterAssets(pcs, parseAssetFilters({ q }), thresholds),
      ).toHaveLength(1);
  });
});
