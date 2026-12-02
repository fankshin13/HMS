import { describe, expect, it } from "vitest";
import {
  looksLikeCiscoConfig,
  redactCiscoLine,
  wrapCiscoConfig,
} from "./cisco";
import { parseLog } from "./log-header";

const CONFIG = [
  "Router#show version",
  "Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M), Version 15.2(4)M6, RELEASE SOFTWARE (fc2)",
  "Router#show running-config",
  "Building configuration...",
  "",
  "Current configuration : 1000 bytes",
  "version 15.2",
  "hostname BR-RTR-01",
  "enable secret 5 $1$abcd$efghijklmnop",
  "enable password Cisco123",
  "username kim.ops privilege 15 password 0 admin123",
  "snmp-server community public RO",
  "snmp-server community N3t#Mon!2026 RO 20",
  "snmp-server user v3user grp v3 auth sha AuthPass1 priv aes 128 PrivPass1",
  "tacacs-server host 10.1.1.1 key 7 0105175A0C1F12",
  "ntp authentication-key 1 md5 NtpSecret 7",
  "crypto key generate rsa modulus 2048",
  "line vty 0 4",
  " password 7 045802150C2E",
  " transport input ssh",
  "end",
  "",
  "Router#",
].join("\r\n");

describe("Cisco running-config", () => {
  it("recognises raw configs but not standard results", () => {
    expect(looksLikeCiscoConfig(CONFIG)).toBe(true);
    expect(
      looksLikeCiscoConfig(
        "[START] OS=Linux HOSTNAME=a\nhostname a\nversion 1.0",
      ),
    ).toBe(false);
  });

  it("wraps the config with a standard header and redacts every secret", () => {
    const wrapped = wrapCiscoConfig(CONFIG, "2026-12-04") ?? "";
    for (const secret of [
      "$1$abcd",
      "Cisco123",
      "admin123",
      "public",
      "N3t#Mon",
      "AuthPass1",
      "PrivPass1",
      "0105175A0C1F12",
      "NtpSecret",
      "045802150C2E",
    ])
      expect(wrapped).not.toContain(secret);
    expect(wrapped).toContain("enable secret 5 (가림)");
    expect(wrapped).toContain(
      "snmp-server community (가림:len=6,classes=1,default=1) RO",
    );
    expect(wrapped).toContain(
      "snmp-server community (가림:len=12,classes=4,default=0) RO 20",
    );
    // 비밀이 아닌 명령은 그대로 둔다
    expect(wrapped).toContain("crypto key generate rsa modulus 2048");
    expect(wrapped).not.toContain("Router#show version");
    expect(parseLog(wrapped)).toMatchObject({
      parseStatus: "success",
      hostname: "BR-RTR-01",
      osType: "cisco",
      osVersion: "Cisco IOS 15.2(4)M6",
    });
  });

  it("flags configs cut off before 'end' as truncated", () => {
    const cut = CONFIG.split("\r\nend")[0] ?? "";
    expect(parseLog(wrapCiscoConfig(cut, "2026-12-04") ?? "")).toMatchObject({
      parseStatus: "partial_error",
      problem: "truncated",
    });
  });

  it("keeps line types while hiding values", () => {
    expect(redactCiscoLine(" key-string 7 0822455D0A16")).toBe(
      " key-string 7 (가림)",
    );
    expect(redactCiscoLine("username a secret 9 $9$xyz")).toBe(
      "username a secret 9 (가림)",
    );
  });
});
