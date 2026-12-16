import { describe, expect, it } from "vitest";
import { buildImportPlan, matchTarget } from "./build";
import { mapIssue } from "./map";
import { burpParameter, parseToolReport } from "./parse";
import { ToolReportError } from "./xml";

const BURP = `<?xml version="1.0"?>
<!DOCTYPE issues [
<!ELEMENT issues (issue*)>
<!ATTLIST issues burpVersion CDATA "">
]>
<issues burpVersion="2026.1" exportTime="Mon Jan 01 00:00:00 KST 2026">
  <issue>
    <serialNumber>1</serialNumber>
    <type>1049088</type>
    <name>SQL injection</name>
    <host ip="203.0.113.10">https://www.example.com</host>
    <path><![CDATA[/search]]></path>
    <location><![CDATA[/search [q parameter]]]></location>
    <severity>High</severity>
    <confidence>Certain</confidence>
    <vulnerabilityClassifications><![CDATA[<ul><li><a href="https://cwe.mitre.org/data/definitions/89.html">CWE-89: SQL Injection</a></li></ul>]]></vulnerabilityClassifications>
    <issueDetail><![CDATA[응답 본문에 </issue><name>가짜</name> 가 있어도 무시]]></issueDetail>
  </issue>
  <issue>
    <type>2097920</type>
    <name>Cross-site scripting (reflected)</name>
    <host ip="203.0.113.10">https://www.example.com</host>
    <path>/admin/list</path>
    <location>/admin/list [keyword parameter]</location>
    <severity>Medium</severity>
    <confidence>Firm</confidence>
  </issue>
  <issue>
    <type>5245344</type>
    <name>Frameable response (potential Clickjacking)</name>
    <host>https://www.example.com</host>
    <path>/</path>
    <location>/</location>
    <severity>Information</severity>
    <confidence>Firm</confidence>
  </issue>
  <issue>
    <type>16777472</type>
    <name>Cookie without HttpOnly flag set</name>
    <host>https://other.example.net</host>
    <path>/</path>
    <location>/ [session cookie]</location>
    <severity>Low</severity>
    <confidence>Firm</confidence>
  </issue>
</issues>`;

const ZAP = `<?xml version="1.0"?><OWASPZAPReport programName="ZAP" version="2.16.0" generated="Mon, 1 Jan 2026">
<site name="https://www.example.com" host="www.example.com" port="443" ssl="true">
<alerts>
<alertitem>
  <pluginid>40018</pluginid><alertRef>40018</alertRef>
  <alert>SQL Injection</alert><name>SQL Injection</name>
  <riskcode>3</riskcode><confidence>2</confidence>
  <desc>&lt;p&gt;SQL injection may be possible.&lt;/p&gt;</desc>
  <instances>
    <instance><uri>https://www.example.com/search?q=1&amp;page=2</uri><method>GET</method><param>q</param></instance>
    <instance><uri>https://www.example.com/list</uri><method>POST</method><param>id</param></instance>
  </instances>
  <count>2</count><cweid>89</cweid>
</alertitem>
<alertitem>
  <pluginid>10010</pluginid><alert>Cookie No HttpOnly Flag</alert>
  <riskcode>1</riskcode><confidence>2</confidence>
  <instances><instance><uri>https://www.example.com/</uri><param>JSESSIONID</param></instance></instances>
  <cweid>1004</cweid>
</alertitem>
<alertitem>
  <pluginid>10202</pluginid><alert>Absence of Anti-CSRF Tokens</alert>
  <riskcode>2</riskcode><confidence>0</confidence>
  <instances><instance><uri>https://www.example.com/form</uri></instance></instances>
  <cweid>352</cweid>
</alertitem>
<alertitem>
  <pluginid>10096</pluginid><alert>Timestamp Disclosure - Unix</alert>
  <riskcode>0</riskcode><confidence>1</confidence>
  <instances><instance><uri>https://www.example.com/</uri></instance></instances>
  <cweid>497</cweid>
</alertitem>
</alerts>
</site>
</OWASPZAPReport>`;

const TARGETS = [
  { assetId: "a1", url: "www.example.com" },
  { assetId: "a2", url: "www.example.com/admin" },
];

describe("parseToolReport", () => {
  it("reads Burp issues without trusting CDATA markup", () => {
    const report = parseToolReport(BURP);
    expect(report.tool).toBe("burp");
    expect(report.version).toBe("2026.1");
    expect(report.issues).toHaveLength(4);
    expect(report.issues[0]).toMatchObject({
      name: "SQL injection",
      severity: "high",
      confidence: "확실",
      url: "https://www.example.com/search",
      parameter: "q",
      cwes: [89],
    });
    expect(report.issues[2]?.severity).toBe("info");
  });

  it("reads ZAP instances and marks confidence 0 as false positive", () => {
    const report = parseToolReport(ZAP);
    expect(report.tool).toBe("zap");
    expect(report.version).toBe("2.16.0");
    expect(report.issues).toHaveLength(5);
    expect(report.issues[0]).toMatchObject({
      name: "SQL Injection",
      severity: "high",
      url: "https://www.example.com/search?q=1&page=2",
      parameter: "q",
      cwes: [89],
    });
    expect(report.issues[3]?.severity).toBe("false_positive");
  });

  it("rejects other files", () => {
    expect(() => parseToolReport("<html></html>")).toThrow(ToolReportError);
  });

  it("does not expand custom entities", () => {
    const evil = `<!DOCTYPE issues [<!ENTITY x "PWNED">]><issues burpVersion="1"><issue><name>&x;</name><host>https://www.example.com</host><path>/</path><severity>High</severity></issue></issues>`;
    expect(parseToolReport(evil).issues[0]?.name).toBe("&x;");
  });
});

describe("burpParameter", () => {
  it("extracts the parameter name", () => {
    expect(burpParameter("/search [q parameter]")).toBe("q");
    expect(burpParameter("/ [session cookie]")).toBe("session");
    expect(burpParameter("/api [JSON id parameter]")).toBe("id");
    expect(burpParameter("/")).toBe("");
  });
});

describe("mapIssue", () => {
  it("maps by CWE first, then by name", () => {
    expect(mapIssue({ cwes: [89], name: "x" })).toBe("WA-02");
    expect(mapIssue({ cwes: [1004], name: "x" })).toBe("WA-16");
    expect(mapIssue({ cwes: [614], name: "x" })).toBe("WA-17");
    expect(
      mapIssue({
        cwes: [20],
        name: "User Controllable Attribute (Potential XSS)",
      }),
    ).toBe("WA-06");
    expect(mapIssue({ cwes: [], name: "HTTP TRACE method is enabled" })).toBe(
      "WA-21",
    );
    expect(
      mapIssue({ cwes: [1021], name: "Missing Anti-clickjacking Header" }),
    ).toBeNull();
  });

  it("외부 도메인 스크립트 포함은 코드 인젝션이 아니다", () => {
    expect(
      mapIssue({
        cwes: [829],
        name: "Cross-Domain JavaScript Source File Inclusion",
      }),
    ).toBeNull();
    expect(mapIssue({ cwes: [], name: "Remote File Inclusion" })).toBe("WA-01");
    expect(mapIssue({ cwes: [], name: "Local File Inclusion" })).toBe("WA-01");
  });
});

describe("matchTarget", () => {
  it("prefers the longest matching target", () => {
    expect(
      matchTarget("https://www.example.com/admin/x", TARGETS)?.assetId,
    ).toBe("a2");
    expect(
      matchTarget("https://www.example.com/administrator", TARGETS)?.assetId,
    ).toBe("a1");
    expect(matchTarget("http://WWW.EXAMPLE.COM/", TARGETS)?.assetId).toBe("a1");
    expect(matchTarget("https://other.example.net/", TARGETS)).toBeNull();
  });
});

describe("buildImportPlan", () => {
  it("groups Burp issues by target and item", () => {
    const plan = buildImportPlan(parseToolReport(BURP), TARGETS, {
      includeInfo: false,
    });
    expect(plan.stats).toEqual({
      total: 4,
      mapped: 2,
      unmapped: 0,
      out_of_scope: 1,
      filtered: 1,
    });
    expect(plan.items).toEqual([
      {
        asset_id: "a1",
        item_code: "WA-02",
        uris: ["https://www.example.com/search"],
        parameters: ["q"],
        issues: ["Burp Suite: SQL injection (위험도 높음·신뢰도 확실)"],
      },
      {
        asset_id: "a2",
        item_code: "WA-06",
        uris: ["https://www.example.com/admin/list"],
        parameters: ["keyword"],
        issues: [
          "Burp Suite: Cross-site scripting (reflected) (위험도 보통·신뢰도 높음)",
        ],
      },
    ]);
    expect(plan.outOfScopeHosts).toEqual([
      { host: "other.example.net", count: 1 },
    ]);
  });

  it("includes informational issues only when asked and lists unmapped names", () => {
    const plan = buildImportPlan(parseToolReport(BURP), TARGETS, {
      includeInfo: true,
    });
    expect(plan.stats.filtered).toBe(0);
    expect(plan.unmappedNames).toEqual([
      { name: "Frameable response (potential Clickjacking)", count: 1 },
    ]);
  });

  it("merges ZAP instances and skips false positives", () => {
    const plan = buildImportPlan(parseToolReport(ZAP), TARGETS, {
      includeInfo: false,
    });
    expect(plan.stats).toEqual({
      total: 5,
      mapped: 3,
      unmapped: 0,
      out_of_scope: 0,
      filtered: 2,
    });
    const sqli = plan.items.find((i) => i.item_code === "WA-02");
    expect(sqli?.uris).toEqual([
      "https://www.example.com/search?q=1&page=2",
      "https://www.example.com/list",
    ]);
    expect(sqli?.parameters).toEqual(["q", "id"]);
    expect(plan.items.map((i) => i.item_code)).toEqual(["WA-02", "WA-16"]);
  });

  it("caps URIs per item and notes the rest", () => {
    const issues = Array.from({ length: 25 }, (_, i) => ({
      tool: "burp" as const,
      typeId: "1",
      name: "SQL injection",
      severity: "high" as const,
      confidence: "확실",
      url: `https://www.example.com/p${i}`,
      parameter: "q",
      cwes: [89],
    }));
    const plan = buildImportPlan(
      { tool: "burp", version: "", issues },
      TARGETS,
      { includeInfo: false },
    );
    expect(plan.items[0]?.uris).toHaveLength(21);
    expect(plan.items[0]?.uris.at(-1)).toBe("(외 5개 URL)");
  });
});
