import { describe, expect, it } from "vitest";
import { parseLog } from "./log-header";
import { sampleLog } from "./test-fixtures";

describe("parseLog", () => {
  it("identifies host, OS, version and IP from a standard Linux result", () => {
    expect(parseLog(sampleLog())).toMatchObject({
      parseStatus: "success",
      hostname: "web-01",
      osType: "linux",
      osVersion: "Ubuntu 24.04.5 LTS",
      detectedIp: "192.168.1.50/24",
      problem: null,
    });
  });

  it("identifies Windows results", () => {
    expect(
      parseLog(sampleLog({ os: "Windows", hostname: "WIN-SRV-01" })),
    ).toMatchObject({
      parseStatus: "success",
      hostname: "WIN-SRV-01",
      osType: "windows",
    });
  });

  it("identifies DBMS results with instance@host names and DB version", () => {
    const oracle = [
      "[START] OS=Oracle HOSTNAME=ORCL@db-01 DATE=2026-12-02T10:00:00 SCRIPT=kisa_check_oracle.sql VERSION=1.0.0",
      "[INFO] DB_VERSION=19.0.0.0.0",
      "==== D-01 BEGIN ====",
      "==== D-01 END ====",
      "[END]",
    ].join("\n");
    expect(parseLog(oracle)).toMatchObject({
      parseStatus: "success",
      hostname: "ORCL@db-01",
      osType: "oracle",
      osVersion: "19.0.0.0.0",
      scriptVersion: "1.0.0",
    });
    const mssql = oracle
      .replace(
        "OS=Oracle HOSTNAME=ORCL@db-01",
        "OS=MSSQL HOSTNAME=MSSQLSERVER@DBWIN-01",
      )
      .replace("19.0.0.0.0", "15.0.4405.4")
      .replaceAll("\n", "\r\n");
    expect(parseLog(mssql)).toMatchObject({
      parseStatus: "success",
      hostname: "MSSQLSERVER@DBWIN-01",
      osType: "mssql",
      osVersion: "15.0.4405.4",
    });
    expect(parseLog(oracle.replace("ORCL@db-01", "ORCL@@db-01"))).toMatchObject(
      {
        parseStatus: "partial_error",
      },
    );
  });

  it("identifies Apache results with product version", () => {
    const apache = [
      "[START] OS=Apache HOSTNAME=apache@web-01 DATE=2026-12-03T10:00:00+0900 SCRIPT=kisa_check_apache VERSION=1.0.0",
      "[INFO] PRODUCT_VERSION=Apache/2.4.58 (Ubuntu)",
      "[INFO] DISTRO=Ubuntu 24.04.5 LTS",
      "==== WEB-01 BEGIN ====",
      "==== WEB-01 END ====",
      "[END]",
    ].join("\n");
    expect(parseLog(apache)).toMatchObject({
      parseStatus: "success",
      hostname: "apache@web-01",
      osType: "apache",
      osVersion: "Apache/2.4.58 (Ubuntu)",
    });
  });

  it("quarantines files without the standard header", () => {
    expect(parseLog("random text\nnot a result")).toMatchObject({
      parseStatus: "partial_error",
      hostname: null,
      problem: "missing_header",
    });
  });

  it("quarantines invalid hostnames", () => {
    expect(parseLog(sampleLog({ hostname: "../../etc" }))).toMatchObject({
      parseStatus: "partial_error",
      problem: "invalid_hostname",
    });
  });

  it("flags truncated files but keeps the host so the asset is still identified", () => {
    expect(parseLog(sampleLog({ end: false }))).toMatchObject({
      parseStatus: "partial_error",
      hostname: "web-01",
      problem: "truncated",
    });
  });

  it("flags unbalanced section markers with the first bad line", () => {
    const result = parseLog(sampleLog({ extra: "==== U-05 BEGIN ====" }));
    expect(result).toMatchObject({
      parseStatus: "partial_error",
      problem: "unbalanced_sections",
    });
    expect(result.problemLine).toBe(14);
  });

  it("rejects binary content", () => {
    expect(parseLog("PK\u0003\u0004\u0000\u0000").problem).toBe("not_text");
  });
});

describe("스크립트 버전", () => {
  it("머리말의 VERSION 을 읽는다", () => {
    expect(parseLog(sampleLog()).scriptVersion).toBe("1.0.0");
    expect(
      parseLog(sampleLog().replace("VERSION=1.0.0", "VERSION=1.3.1"))
        .scriptVersion,
    ).toBe("1.3.1");
  });

  it("버전이 없는 예전 형식은 null", () => {
    const text = sampleLog().replace(/ VERSION=\S+/, "");
    expect(parseLog(text).scriptVersion).toBeNull();
  });

  it("identifies commercial Unix results from the backend fixtures", async () => {
    const { readFileSync } = await import("node:fs");
    const fixtures = `${__dirname}/../../../backend/tests/fixtures`;
    for (const [file, os, host, version] of [
      ["aix_default.txt", "aix", "AIX-DB01", "AIX 7200-05-06-2320"],
      ["hpux_default.txt", "hpux", "HPUX-AP01", "HP-UX B.11.31"],
      [
        "solaris_default.txt",
        "solaris",
        "SOL-WEB01",
        "Oracle Solaris 11.4 SPARC",
      ],
    ] as const) {
      expect(
        parseLog(readFileSync(`${fixtures}/${file}`, "utf-8")),
      ).toMatchObject({
        parseStatus: "success",
        hostname: host,
        osType: os,
        osVersion: version,
        scriptVersion: "1.0.0",
      });
    }
  });

  it("identifies AWS account results from the backend fixture", async () => {
    const { readFileSync } = await import("node:fs");
    const fixtures = `${__dirname}/../../../backend/tests/fixtures`;
    expect(
      parseLog(readFileSync(`${fixtures}/aws_hardened.txt`, "utf-8")),
    ).toMatchObject({
      parseStatus: "success",
      hostname: "kc-prod",
      osType: "aws",
      osVersion: "AWS account 111122223333",
      scriptVersion: "1.0.1",
    });
  });

  it("identifies Azure subscription results from the backend fixture", async () => {
    const { readFileSync } = await import("node:fs");
    const fixtures = `${__dirname}/../../../backend/tests/fixtures`;
    expect(
      parseLog(readFileSync(`${fixtures}/azure_default.txt`, "utf-8")),
    ).toMatchObject({
      parseStatus: "success",
      hostname: "KC-Prod",
      osType: "azure",
      osVersion: "Azure subscription 0000aaaa-1111-2222-3333-444455556666",
      scriptVersion: "1.0.0",
    });
  });

  it("identifies NCP account results from the backend fixture", async () => {
    const { readFileSync } = await import("node:fs");
    const fixtures = `${__dirname}/../../../backend/tests/fixtures`;
    expect(
      parseLog(readFileSync(`${fixtures}/ncp_default.txt`, "utf-8")),
    ).toMatchObject({
      parseStatus: "success",
      hostname: "ncp-2710",
      osType: "ncp",
      osVersion: "NCP account 2710 VPC region KR",
      scriptVersion: "1.0.0",
    });
  });

  it("identifies OCI tenancy results from the backend fixture", async () => {
    const { readFileSync } = await import("node:fs");
    const fixtures = `${__dirname}/../../../backend/tests/fixtures`;
    expect(
      parseLog(readFileSync(`${fixtures}/oci_default.txt`, "utf-8")),
    ).toMatchObject({
      parseStatus: "success",
      hostname: "oci-kyochon",
      osType: "oci",
      osVersion: "OCI tenancy kyochon home ap-seoul-1 regions 2 compartments 3",
      scriptVersion: "1.0.1",
    });
  });

  it("identifies Tibero results from the backend fixture", async () => {
    const { readFileSync } = await import("node:fs");
    const fixtures = `${__dirname}/../../../backend/tests/fixtures`;
    expect(
      parseLog(readFileSync(`${fixtures}/tibero_default.txt`, "utf-8")),
    ).toMatchObject({
      parseStatus: "success",
      hostname: "tibero@db-tb01",
      osType: "tibero",
      scriptVersion: "1.0.0",
    });
  });

  it("identifies Altibase results from the backend fixture", async () => {
    const { readFileSync } = await import("node:fs");
    const fixtures = `${__dirname}/../../../backend/tests/fixtures`;
    expect(
      parseLog(readFileSync(`${fixtures}/altibase_default.txt`, "utf-8")),
    ).toMatchObject({
      parseStatus: "success",
      hostname: "mydb@db-alt01",
      osType: "altibase",
      scriptVersion: "1.0.0",
    });
  });

  it("identifies Db2 results from the backend fixture", async () => {
    const { readFileSync } = await import("node:fs");
    const fixtures = `${__dirname}/../../../backend/tests/fixtures`;
    expect(
      parseLog(readFileSync(`${fixtures}/db2_hardened.txt`, "utf-8")),
    ).toMatchObject({
      parseStatus: "success",
      hostname: "SAMPLE@db-db201",
      osType: "db2",
      scriptVersion: "1.0.0",
    });
  });

  it("identifies CUBRID results from the backend fixture", async () => {
    const { readFileSync } = await import("node:fs");
    const fixtures = `${__dirname}/../../../backend/tests/fixtures`;
    expect(
      parseLog(readFileSync(`${fixtures}/cubrid_hardened.txt`, "utf-8")),
    ).toMatchObject({
      parseStatus: "success",
      hostname: "demodb@db-cub01",
      osType: "cubrid",
      scriptVersion: "1.0.0",
    });
  });

  it("identifies Windows PC results from the backend fixture", async () => {
    const { readFileSync } = await import("node:fs");
    const fixtures = `${__dirname}/../../../backend/tests/fixtures`;
    expect(
      parseLog(readFileSync(`${fixtures}/pc_default.txt`, "utf-8")),
    ).toMatchObject({
      parseStatus: "success",
      hostname: "DESKTOP-7Q2K9LM",
      osType: "windows_pc",
      osVersion: "Windows 11 Professional 23H2 build 22631.4460",
      scriptVersion: "1.0.1",
    });
  });

  it("accepts Hangul computer names only for Windows", () => {
    expect(
      parseLog(
        "[START] OS=WindowsPC HOSTNAME=홍길동-PC1 DATE=2026-12-10 VERSION=1.1.0\n[END]",
      ),
    ).toMatchObject({ hostname: "홍길동-PC1", osType: "windows_pc" });
    expect(
      parseLog(
        "[START] OS=Linux HOSTNAME=홍길동 DATE=2026-12-10 VERSION=1.3.0\n[END]",
      ).problem,
    ).toBe("invalid_hostname");
  });

  it("keeps Windows server results as windows", () => {
    expect(
      parseLog(
        "[START] OS=Windows HOSTNAME=WIN-01 DATE=2026-12-05 VERSION=1.2.0\n[END]",
      ).osType,
    ).toBe("windows");
  });
});
