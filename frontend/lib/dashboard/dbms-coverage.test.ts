import { describe, expect, it } from "vitest";
import { summarizeDbmsCoverage } from "./dbms-coverage";

describe("summarizeDbmsCoverage", () => {
  it("counts each status and lists warnings with reasons", () => {
    const result = summarizeDbmsCoverage([
      {
        asset_id: "a1",
        hostname: "HRDB@hr-db2",
        os_type: "db2",
        os_hostname: null,
        os_type_matched: null,
        coverage_status: "no_os_asset",
      },
      {
        asset_id: "a2",
        hostname: "MSSQLSERVER@mes01",
        os_type: "mssql",
        os_hostname: "mes-win",
        os_type_matched: "windows",
        coverage_status: "os_never_assessed",
      },
      {
        asset_id: "a3",
        hostname: "ORCL@erp-db",
        os_type: "oracle",
        os_hostname: "erp-db",
        os_type_matched: "linux",
        coverage_status: "ok",
      },
    ]);
    expect(result).toMatchObject({
      total: 3,
      noOsAsset: 1,
      osNeverAssessed: 1,
      ok: 1,
    });
    expect(result.warnings).toEqual([
      {
        assetId: "a1",
        hostname: "HRDB@hr-db2",
        dbLabel: "Db2",
        reason: "같은 서버의 OS 자산 없음",
        searchName: "HRDB@hr-db2",
      },
      {
        assetId: "a2",
        hostname: "MSSQLSERVER@mes01",
        dbLabel: "MSSQL",
        reason: "Windows 자산(mes-win) 진단 이력 없음",
        searchName: "mes-win",
      },
    ]);
  });

  it("returns zeros for a workspace without DBMS assets", () => {
    expect(summarizeDbmsCoverage([])).toEqual({
      total: 0,
      noOsAsset: 0,
      osNeverAssessed: 0,
      ok: 0,
      warnings: [],
    });
  });
});
