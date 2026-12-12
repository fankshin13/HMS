import Link from "next/link";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import {
  type AssetFilters,
  RISK_FILTERS,
  RISK_FILTER_LABELS,
} from "@/lib/assets/filters";
import { SCHEDULE_FILTERS, SCHEDULE_FILTER_LABELS } from "@/lib/schedule/model";

/** 자산 검색·필터 (GET 폼이라 자바스크립트 없이도 동작) */
export function AssetFilterForm({
  filters,
  tags,
}: {
  filters: AssetFilters;
  tags: string[];
}) {
  return (
    <form
      method="get"
      role="search"
      aria-label="자산 검색"
      className="grid gap-3 sm:grid-cols-2 lg:grid-cols-[2fr_1fr_1fr_1fr_1fr_1fr_auto] lg:items-end"
    >
      <div className="flex flex-col gap-1">
        <label htmlFor="asset-q" className={labelStyles}>
          호스트명·IP·라벨·태그
        </label>
        <input
          id="asset-q"
          name="q"
          type="search"
          defaultValue={filters.q ?? ""}
          maxLength={100}
          autoComplete="off"
          spellCheck={false}
          placeholder="예: web-01, 10.0.1, 운영, 부서"
          className={inputStyles}
        />
      </div>
      <div className="flex flex-col gap-1">
        <label htmlFor="asset-os" className={labelStyles}>
          운영체제
        </label>
        <select
          id="asset-os"
          name="os"
          defaultValue={filters.os ?? ""}
          className={inputStyles}
        >
          <option value="">전체</option>
          <option value="linux">Linux</option>
          <option value="aix">AIX</option>
          <option value="hpux">HP-UX</option>
          <option value="solaris">Solaris</option>
          <option value="windows">Windows</option>
          <option value="oracle">Oracle</option>
          <option value="mssql">MSSQL</option>
          <option value="apache">Apache</option>
          <option value="tomcat">Tomcat</option>
          <option value="iis">IIS</option>
          <option value="jeus">JEUS</option>
          <option value="webtob">WebtoB</option>
          <option value="cisco">Cisco</option>
          <option value="fortigate">FortiGate</option>
          <option value="paloalto">Palo Alto</option>
          <option value="mysql">MySQL</option>
          <option value="mariadb">MariaDB</option>
          <option value="postgresql">PostgreSQL</option>
          <option value="aws">AWS</option>
          <option value="azure">Azure</option>
          <option value="ncp">NCP</option>
          <option value="oci">OCI</option>
          <option value="tibero">Tibero</option>
          <option value="altibase">Altibase</option>
          <option value="db2">Db2</option>
          <option value="cubrid">CUBRID</option>
          <option value="windows_pc">Windows PC</option>
          <option value="webapp">웹 애플리케이션(URL)</option>
        </select>
      </div>
      <div className="flex flex-col gap-1">
        <label htmlFor="asset-risk" className={labelStyles}>
          최고 위험 등급
        </label>
        <select
          id="asset-risk"
          name="risk"
          defaultValue={filters.risk ?? ""}
          className={inputStyles}
        >
          <option value="">전체</option>
          {RISK_FILTERS.map((risk) => (
            <option key={risk} value={risk}>
              {RISK_FILTER_LABELS[risk]}
            </option>
          ))}
        </select>
      </div>
      <div className="flex flex-col gap-1">
        <label htmlFor="asset-ip" className={labelStyles}>
          IP
        </label>
        <select
          id="asset-ip"
          name="ip"
          defaultValue={filters.ip ?? ""}
          className={inputStyles}
        >
          <option value="">전체</option>
          <option value="missing">IP 미입력만</option>
        </select>
      </div>
      <div className="flex flex-col gap-1">
        <label htmlFor="asset-schedule" className={labelStyles}>
          진단 일정
        </label>
        <select
          id="asset-schedule"
          name="schedule"
          defaultValue={filters.schedule ?? ""}
          className={inputStyles}
        >
          <option value="">전체</option>
          {SCHEDULE_FILTERS.map((f) => (
            <option key={f} value={f}>
              {SCHEDULE_FILTER_LABELS[f]}
            </option>
          ))}
        </select>
      </div>
      <div className="flex flex-col gap-1">
        <label htmlFor="asset-tag" className={labelStyles}>
          태그
        </label>
        <select
          id="asset-tag"
          name="tag"
          defaultValue={filters.tag ?? ""}
          className={inputStyles}
        >
          <option value="">전체</option>
          {filters.tag &&
            !tags.some(
              (t) => t.toLowerCase() === filters.tag?.toLowerCase(),
            ) && <option value={filters.tag}>{filters.tag}</option>}
          {tags.map((tag) => (
            <option key={tag} value={tag}>
              {tag}
            </option>
          ))}
        </select>
      </div>
      <div className="flex gap-2">
        <button type="submit" className={buttonStyles.primary}>
          검색
        </button>
        <Link href="/assets" className={buttonStyles.secondary}>
          초기화
        </Link>
      </div>
    </form>
  );
}
