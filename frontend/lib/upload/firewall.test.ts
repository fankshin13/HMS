import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  flattenFortigate,
  flattenPaloAlto,
  looksLikeFortigateConfig,
  looksLikePaloAltoConfig,
  wrapFortigateConfig,
  wrapPaloAltoConfig,
} from "./firewall";
import { parseLog } from "./log-header";
import { MaskingSession } from "./masking";

const RAW = `${__dirname}/../../../backend/tests/fixtures/raw`;
const FIXTURES = `${__dirname}/../../../backend/tests/fixtures`;
const read = (path: string) => readFileSync(path, "utf8");

describe("FortiGate config wrapper", () => {
  const raw = read(`${RAW}/fortigate_default.conf`);

  it("matches the backend fixture exactly (shared contract)", () => {
    expect(wrapFortigateConfig(raw, "2026-12-03")).toBe(
      read(`${FIXTURES}/fortigate_default.txt`),
    );
    expect(
      wrapFortigateConfig(read(`${RAW}/fortigate_hardened.conf`), "2026-12-03"),
    ).toBe(read(`${FIXTURES}/fortigate_hardened.txt`));
  });

  it("produces a valid standard header", () => {
    const parsed = parseLog(wrapFortigateConfig(raw, "2026-12-03") ?? "");
    expect(parsed.parseStatus).toBe("success");
    expect(parsed.osType).toBe("fortigate");
    expect(parsed.hostname).toBe("FGT-EDGE-01");
  });

  it("always hides passwords, keys and community strings", () => {
    const wrapped = wrapFortigateConfig(raw, "2026-12-03") ?? "";
    for (const secret of [
      "SH2nlSm9",
      "kQ7cBf7Y",
      "BEGIN ENCRYPTED",
      "MIIFHzBJ",
      '"public"',
    ]) {
      expect(wrapped).not.toContain(secret);
    }
    expect(wrapped).toContain(
      "system snmp community 1 name (가림:len=6,classes=1,default=1)",
    );
  });

  it("drops vdom/global wrappers and multi-line values", () => {
    const { lines, complete } = flattenFortigate(
      [
        "config global",
        "config system global",
        '    set hostname "FGT-V"',
        "end",
        "end",
        "config vdom",
        "edit root",
        "config firewall policy",
        "    edit 7",
        '        set comments "line one',
        'line two"',
        "    next",
        "end",
        "end",
      ].join("\n"),
    );
    expect(lines).toEqual([
      'system global hostname "FGT-V"',
      "firewall policy 7",
      "firewall policy 7 comments (여러 줄·긴 값 생략)",
    ]);
    expect(complete).toBe(true);
  });

  it("does not add [END] to a truncated backup", () => {
    const cut = raw.slice(0, raw.indexOf("config firewall policy") + 40);
    expect(wrapFortigateConfig(cut, "2026-12-03")).not.toContain("[END]");
  });

  it("recognises FortiGate output only", () => {
    expect(looksLikeFortigateConfig(raw)).toBe(true);
    expect(looksLikeFortigateConfig("hostname R1\nversion 15.2\n")).toBe(false);
    expect(looksLikePaloAltoConfig(raw)).toBe(false);
  });
});

describe("Palo Alto config wrapper", () => {
  const raw = read(`${RAW}/paloalto_default.xml`);

  it("matches the backend fixture exactly (shared contract)", () => {
    expect(wrapPaloAltoConfig(raw, "2026-12-03")).toBe(
      read(`${FIXTURES}/paloalto_default.txt`),
    );
    expect(
      wrapPaloAltoConfig(read(`${RAW}/paloalto_hardened.xml`), "2026-12-03"),
    ).toBe(read(`${FIXTURES}/paloalto_hardened.txt`));
  });

  it("produces a valid standard header and hides secrets", () => {
    const wrapped = wrapPaloAltoConfig(raw, "2026-12-03") ?? "";
    const parsed = parseLog(wrapped);
    expect(parsed.parseStatus).toBe("success");
    expect(parsed.osType).toBe("paloalto");
    expect(parsed.hostname).toBe("PA-EDGE-01");
    for (const secret of ["$5$abcdefgh", "EncryptedKey", ">public<"]) {
      expect(wrapped).not.toContain(secret);
    }
    expect(wrapped).toContain("snmp-community-string (가림:len=6");
  });

  it("flattens entries, members, empty elements and entities", () => {
    const { lines, complete } = flattenPaloAlto(
      `<config version="11.0.0"><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">
        <address><entry name="a &amp; b"><description>x &lt; y</description></entry></address>
        <rulebase><security><rules><entry name="r1"><from><member>trust</member><member>dmz</member></from><tag/></entry></rules></security></rulebase>
      </entry></vsys></entry></devices></config>`,
    );
    expect(lines).toEqual([
      'address "a & b" description "x < y"',
      "rulebase security rules r1 from trust",
      "rulebase security rules r1 from dmz",
      "rulebase security rules r1 tag",
    ]);
    expect(complete).toBe(true);
  });

  it("does not add [END] without </config>", () => {
    const cut = raw.slice(0, raw.indexOf("<rulebase>"));
    expect(wrapPaloAltoConfig(cut, "2026-12-03")).not.toContain("[END]");
  });
});

describe("firewall admin masking", () => {
  it("masks admin names but keeps the default 'admin'", () => {
    const session = new MaskingSession({ maskIp: true, maskUsernames: true });
    const text = [
      'system admin admin accprofile "super_admin"',
      'system admin netops accprofile "super_admin"',
      "mgt-config users ops permissions role-based superuser yes",
    ].join("\n");
    const { processedText, maskedUserCount } = session.mask(text);
    expect(processedText).toContain("system admin admin accprofile");
    expect(processedText).toContain("system admin MASKED_USER_001");
    expect(processedText).toContain("mgt-config users MASKED_USER_002");
    expect(maskedUserCount).toBe(2);
  });
});
