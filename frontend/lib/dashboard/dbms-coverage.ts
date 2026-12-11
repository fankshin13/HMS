import { osLabel } from "../os";

/** get_dbms_os_coverage 한 행(DBMS 자산 1대와 같은 서버의 OS 자산) */
export type DbmsCoverageRow = {
  asset_id: string;
  hostname: string;
  os_type: string;
  os_hostname: string | null;
  os_type_matched: string | null;
  coverage_status: string;
};

export type DbmsCoverageWarning = {
  assetId: string;
  hostname: string;
  dbLabel: string;
  reason: string;
  /** 자산 목록에서 찾아볼 이름(OS 자산이 있으면 OS 자산, 없으면 DBMS 자산) */
  searchName: string;
};

export type DbmsCoverage = {
  total: number;
  noOsAsset: number;
  osNeverAssessed: number;
  ok: number;
  warnings: DbmsCoverageWarning[];
};

/** 대시보드: DBMS 자산마다 같은 서버의 OS 진단 기록이 있는지 모은다(경고가 먼저 오도록 DB 가 정렬). */
export function summarizeDbmsCoverage(rows: DbmsCoverageRow[]): DbmsCoverage {
  const warnings: DbmsCoverageWarning[] = [];
  let noOsAsset = 0;
  let osNeverAssessed = 0;
  for (const row of rows) {
    if (row.coverage_status === "no_os_asset") {
      noOsAsset += 1;
      warnings.push({
        assetId: row.asset_id,
        hostname: row.hostname,
        dbLabel: osLabel(row.os_type, null),
        reason: "같은 서버의 OS 자산 없음",
        searchName: row.hostname,
      });
    } else if (row.coverage_status === "os_never_assessed") {
      osNeverAssessed += 1;
      const os = row.os_type_matched
        ? osLabel(row.os_type_matched, null)
        : "OS";
      warnings.push({
        assetId: row.asset_id,
        hostname: row.hostname,
        dbLabel: osLabel(row.os_type, null),
        reason: `${os} 자산(${row.os_hostname ?? "-"}) 진단 이력 없음`,
        searchName: row.os_hostname ?? row.hostname,
      });
    }
  }
  return {
    total: rows.length,
    noOsAsset,
    osNeverAssessed,
    ok: rows.length - noOsAsset - osNeverAssessed,
    warnings,
  };
}
