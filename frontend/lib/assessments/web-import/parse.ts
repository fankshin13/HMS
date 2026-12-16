/**
 * Burp Suite("Report issues" XML)·OWASP ZAP(XML 보고서) 결과를 공통 형태로 읽는다.
 * 원본 요청·응답 본문은 읽지 않는다(이슈 이름·위치·위험도·신뢰도·CWE 만).
 */
import { ToolReportError, attr, childText, elements, prepareXml } from "./xml";

export type Tool = "burp" | "zap";
export type Severity = "high" | "medium" | "low" | "info" | "false_positive";

export type ToolIssue = {
  tool: Tool;
  /** 도구의 이슈 종류(Burp type, ZAP pluginid) */
  typeId: string;
  name: string;
  severity: Severity;
  /** 화면·요약에 쓰는 신뢰도 글자(한국어) */
  confidence: string;
  url: string;
  parameter: string;
  cwes: number[];
};

export type ToolReport = { tool: Tool; version: string; issues: ToolIssue[] };

export const TOOL_LABELS: Record<Tool, string> = {
  burp: "Burp Suite",
  zap: "OWASP ZAP",
};

export const MAX_REPORT_BYTES = 50 * 1024 * 1024;
const MAX_ISSUES = 20000;

const BURP_SEVERITY: Record<string, Severity> = {
  high: "high",
  medium: "medium",
  low: "low",
  information: "info",
  "false positive": "false_positive",
};
const BURP_CONFIDENCE: Record<string, string> = {
  certain: "확실",
  firm: "높음",
  tentative: "낮음",
};
const ZAP_SEVERITY: Record<string, Severity> = {
  "3": "high",
  "2": "medium",
  "1": "low",
  "0": "info",
};
const ZAP_CONFIDENCE: Record<string, string> = {
  "4": "확인됨",
  "3": "높음",
  "2": "보통",
  "1": "낮음",
};

function cwesIn(text: string): number[] {
  const out = new Set<number>();
  for (const m of text.matchAll(/CWE-(\d{1,5})/gi)) out.add(Number(m[1]));
  return [...out];
}

/** Burp location "/search [q parameter]" → "q" */
export function burpParameter(location: string): string {
  const m = location.match(/\[([^\]]+)\]\s*$/);
  if (!m?.[1]) return "";
  return m[1]
    .replace(/\s+(parameter|cookie|header)$/i, "")
    .replace(/^(URL|body|JSON|XML|multipart)\s+/i, "")
    .trim();
}

function limit(issues: ToolIssue[]): ToolIssue[] {
  if (issues.length > MAX_ISSUES)
    throw new ToolReportError(
      `이슈가 너무 많습니다(${MAX_ISSUES.toLocaleString("ko-KR")}건 초과). 대상별로 나눠 내보내 주세요.`,
    );
  return issues;
}

function parseBurp(text: string): ToolReport {
  const doc = prepareXml(text);
  const root = elements(doc.body, "issues")[0];
  if (!root) throw new ToolReportError("Burp Suite 결과 형식이 아닙니다.");
  const issues: ToolIssue[] = [];
  for (const el of elements(root.inner, "issue")) {
    const host = childText(doc, el.inner, "host").replace(/\/+$/, "");
    const path = childText(doc, el.inner, "path");
    const location = childText(doc, el.inner, "location");
    issues.push({
      tool: "burp",
      typeId: childText(doc, el.inner, "type"),
      name: childText(doc, el.inner, "name"),
      severity:
        BURP_SEVERITY[childText(doc, el.inner, "severity").toLowerCase()] ??
        "info",
      confidence:
        BURP_CONFIDENCE[childText(doc, el.inner, "confidence").toLowerCase()] ??
        "-",
      url: host + path,
      parameter: burpParameter(location),
      cwes: cwesIn(childText(doc, el.inner, "vulnerabilityClassifications")),
    });
    limit(issues);
  }
  return { tool: "burp", version: attr(root.attrs, "burpVersion"), issues };
}

function parseZap(text: string): ToolReport {
  const doc = prepareXml(text);
  const root = elements(doc.body, "OWASPZAPReport")[0];
  if (!root) throw new ToolReportError("OWASP ZAP 결과 형식이 아닙니다.");
  const issues: ToolIssue[] = [];
  for (const site of elements(root.inner, "site")) {
    const siteName = attr(site.attrs, "name");
    for (const alert of elements(site.inner, "alertitem")) {
      const riskcode = childText(doc, alert.inner, "riskcode");
      const confidenceCode = childText(doc, alert.inner, "confidence");
      const cwe = Number(childText(doc, alert.inner, "cweid"));
      const base = {
        tool: "zap" as const,
        typeId: childText(doc, alert.inner, "pluginid"),
        name:
          childText(doc, alert.inner, "alert") ||
          childText(doc, alert.inner, "name"),
        // 신뢰도 0 은 ZAP 이 '오탐'으로 표시한 것
        severity:
          confidenceCode === "0"
            ? ("false_positive" as const)
            : (ZAP_SEVERITY[riskcode] ?? ("info" as const)),
        confidence: ZAP_CONFIDENCE[confidenceCode] ?? "-",
        cwes: Number.isInteger(cwe) && cwe > 0 ? [cwe] : [],
      };
      const instances = elements(alert.inner, "instance");
      if (instances.length === 0)
        issues.push({
          ...base,
          url: childText(doc, alert.inner, "uri") || siteName,
          parameter: childText(doc, alert.inner, "param"),
        });
      for (const inst of instances)
        issues.push({
          ...base,
          url: childText(doc, inst.inner, "uri") || siteName,
          parameter: childText(doc, inst.inner, "param"),
        });
      limit(issues);
    }
  }
  return { tool: "zap", version: attr(root.attrs, "version"), issues };
}

/** 파일 내용으로 도구를 알아내 읽는다. */
export function parseToolReport(text: string): ToolReport {
  const head = text.slice(0, 4096);
  if (/<issues[\s>]/.test(head) && /burpVersion/.test(head))
    return parseBurp(text);
  if (/<OWASPZAPReport[\s>]/.test(head)) return parseZap(text);
  if (/<issues[\s>]/.test(text.slice(0, 65536))) return parseBurp(text);
  throw new ToolReportError(
    "OWASP ZAP 'Traditional XML Report' 또는 Burp Suite(Professional) 이슈 XML 보고서만 읽을 수 있습니다.",
  );
}
