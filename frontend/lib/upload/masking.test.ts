import { describe, expect, it } from "vitest";
import { MaskingSession, PRIVATE_IP_REGEX } from "./masking";
import { sampleLog } from "./test-fixtures";

const both = { maskIp: true, maskUsernames: true };

describe("PRIVATE_IP_REGEX", () => {
  it.each(["10.0.0.1", "172.16.1.1", "172.31.255.255", "192.168.0.100"])(
    "matches private %s",
    (ip) => {
      expect(ip.match(PRIVATE_IP_REGEX)).toEqual([ip]);
    },
  );

  it.each(["8.8.8.8", "172.15.0.1", "172.32.0.1", "192.169.1.1", "11.0.0.1"])(
    "keeps public %s",
    (ip) => {
      expect(ip.match(PRIVATE_IP_REGEX)).toBeNull();
    },
  );
});

describe("MaskingSession", () => {
  it("masks private IPs and custom accounts but keeps public IPs and system accounts", () => {
    const { processedText, maskedIpCount, maskedUserCount } =
      new MaskingSession(both).mask(sampleLog());

    for (const secret of [
      "192.168.1.50",
      "10.20.30.40",
      "172.31.255.1",
      "hong.gildong",
    ]) {
      expect(processedText).not.toContain(secret);
    }
    for (const kept of [
      "8.8.8.8",
      "172.15.0.1",
      "172.32.0.1",
      "ACCOUNT=root",
      "HOSTNAME=web-01",
    ]) {
      expect(processedText).toContain(kept);
    }
    expect(processedText).toContain("ACCOUNT=MASKED_USER_001");
    expect(maskedIpCount).toBe(4); // 192.168.1.50 두 번, 10.20.30.40, 172.31.255.1
    expect(maskedUserCount).toBe(1);
  });

  it("masks the same account consistently in USER, OWNER, GROUP, home paths and admin members", () => {
    const session = new MaskingSession(both);
    const { processedText } = session.mask(
      [
        "USER=hong.gildong FILE=/home/hong.gildong/.bashrc OWNER=hong.gildong GROUP=hong.gildong MODE=644",
        "USER=root FILE=/root/.bashrc OWNER=root GROUP=root MODE=644",
        "FILE=/usr/bin/su OWNER=root GROUP=wheel MODE=4750",
        "ADMIN_MEMBER=WIN-SRV-01\\kim.admin CLASS=User SOURCE=Local",
        "ADMIN_MEMBER=WIN-SRV-01\\Administrator CLASS=User SOURCE=Local",
      ].join("\n"),
    );
    expect(processedText).not.toContain("hong.gildong");
    expect(processedText).not.toContain("kim.admin");
    expect(processedText).toContain(
      "USER=MASKED_USER_001 FILE=/home/MASKED_USER_001/.bashrc OWNER=MASKED_USER_001 GROUP=MASKED_USER_001",
    );
    expect(processedText).toContain("OWNER=root GROUP=root");
    expect(processedText).toContain("GROUP=wheel MODE=4750");
    expect(processedText).toContain(
      "ADMIN_MEMBER=WIN-SRV-01\\MASKED_USER_002 CLASS=User",
    );
    expect(processedText).toContain("ADMIN_MEMBER=WIN-SRV-01\\Administrator");
  });

  it("masks DBMS accounts consistently but keeps Oracle·SQL Server built-ins the rules rely on", () => {
    const session = new MaskingSession(both);
    const { processedText } = session.mask(
      [
        "DEFPWD_USER=SCOTT STATUS=OPEN",
        "USER=APP_USER STATUS=OPEN MAINTAINED=N LAST_LOGIN=2026-12-01",
        "USER=SYSTEM STATUS=OPEN MAINTAINED=Y LAST_LOGIN=2026-11-30",
        "GRANTEE=APP_USER ROLE=DBA MAINTAINED=N",
        "GRANTEE=SYS ROLE=DBA MAINTAINED=Y",
        "PWFILE_USER=SYS SYSDBA=TRUE",
        "PROCESS_USER=oracle CMD=ora_pmon_ORCL",
        "GRANTEE=SCOTT OBJECT=APP_USER.ORDERS PRIV=SELECT",
        "OWNER=APP_USER OBJECTS=12",
        "SA_LOGIN=sa DISABLED=0 POLICY=1",
        "LOGIN=CORP\\dba_kim TYPE=U DISABLED=0",
        "USER=CORP\\dba_kim",
        "SYSADMIN=NT_SERVICE\\MSSQLSERVER DISABLED=0",
        "SYSADMIN=app_user DISABLED=0",
        "GRANTEE=public OBJECT=xp_regread PRIV=EXECUTE",
        "GRANTEE=report_user OBJECT=master.xp_cmdshell PRIV=EXECUTE",
        "LOGIN_AUDIT=failure",
        "TOMCAT_USER=deploy01 ROLES=manager-script PASSWORD_WEAK=0",
        "TOMCAT_USER=admin ROLES=manager-gui PASSWORD_WEAK=1",
        "JEUS_USER=ops_park GROUPS=Administrators PASSWORD_SCHEME={SHA-256}",
        "JEUS_USER=administrator GROUPS=Administrators PASSWORD_SCHEME={base64}",
        "ACCOUNT=erp_dev@% PLUGIN=mysql_native_password",
        "ANY_HOST=erp_dev@%",
        "GRANT_OPTION=erp_dev@%",
        "ACCOUNT=mariadb.sys@localhost PLUGIN=mysql_native_password",
        "ROLE=pg_app CAN_LOGIN=1 SUPER=0",
        "LOGIN_ROLE=pg_app VALID_UNTIL=NONE",
        "ROLE=postgres CAN_LOGIN=1 SUPER=1",
        "ACL=D:\\WebRoot\\web.config ID=CORP\\web_admin RIGHTS=FullControl TYPE=Allow",
        "ACL=D:\\WebRoot\\web.config ID=NT_AUTHORITY\\SYSTEM RIGHTS=FullControl TYPE=Allow",
        "ACL=D:\\WebRoot\\web.config ID=Everyone RIGHTS=Read TYPE=Allow",
        "[INFO] SITE=ERP ID=2 POOL=ERP_Pool",
        "POOL=DefaultAppPool IDENTITY=DEFAULT USER=",
        "POOL=LegacyPool IDENTITY=LocalSystem USER=",
      ].join("\n"),
    );
    expect(processedText).not.toMatch(
      /APP_USER|dba_kim|report_user|deploy01|web_admin|ops_park|erp_dev|pg_app/,
    );
    expect(processedText).toContain("ID=CORP\\MASKED_USER_");
    expect(processedText).toContain("ID=NT_AUTHORITY\\SYSTEM RIGHTS");
    expect(processedText).toContain("ID=Everyone RIGHTS");
    expect(processedText).toContain("JEUS_USER=administrator GROUPS");
    expect(processedText).toContain("ACCOUNT=mariadb.sys@localhost");
    expect(processedText).toContain("ROLE=postgres CAN_LOGIN=1");
    expect(processedText).toContain("SITE=ERP ID=2 POOL");
    // 빈 USER= 다음 줄의 POOL 을 계정명으로 가리지 않는다
    expect(processedText).toContain(
      "USER=\nPOOL=LegacyPool IDENTITY=LocalSystem",
    );
    expect(processedText).toContain("TOMCAT_USER=admin ROLES=manager-gui");
    for (const kept of [
      "DEFPWD_USER=SCOTT",
      "USER=SYSTEM",
      "GRANTEE=SYS ROLE=DBA",
      "PWFILE_USER=SYS",
      "PROCESS_USER=oracle",
      "SA_LOGIN=sa",
      "SYSADMIN=NT_SERVICE\\MSSQLSERVER",
      "GRANTEE=public OBJECT=xp_regread",
      "OBJECT=master.xp_cmdshell",
      "LOGIN_AUDIT=failure",
      "LAST_LOGIN=2026-12-01",
    ])
      expect(processedText).toContain(kept);
    // 같은 계정은 키가 달라도 같은 가명
    expect(processedText).toContain("USER=MASKED_USER_001 STATUS=OPEN");
    expect(processedText).toContain("GRANTEE=MASKED_USER_001 ROLE=DBA");
    expect(processedText).toContain("OBJECT=MASKED_USER_001.ORDERS");
    expect(processedText).toContain("OWNER=MASKED_USER_001 OBJECTS");
    expect(processedText).toContain("LOGIN=CORP\\MASKED_USER_002 TYPE=U");
    expect(processedText).toContain("USER=CORP\\MASKED_USER_002");
  });

  it("keeps Tibero system accounts and the TESTLIKE flag while masking users", () => {
    const session = new MaskingSession(both);
    const { processedText } = session.mask(
      [
        "[START] OS=Tibero HOSTNAME=tibero@db-tb01 DATE=2026-12-11T09:00:00+0900 SCRIPT=kisa_check_tibero VERSION=1.0.0",
        "==== D-02 BEGIN ====",
        "USER=APP_TEST STATUS=OPEN CREATED=2024-05-11 SYSTEM=N TESTLIKE=1",
        "USER=TIBERO STATUS=LOCKED CREATED=2023-01-10 SYSTEM=Y TESTLIKE=0",
        "USER=SYSCAT STATUS=OPEN CREATED=2023-01-10 SYSTEM=Y TESTLIKE=0",
        "==== D-02 END ====",
      ].join("\n"),
    );
    expect(processedText).not.toContain("APP_TEST");
    expect(processedText).toContain("SYSTEM=N TESTLIKE=1");
    expect(processedText).toContain("USER=TIBERO STATUS=LOCKED");
    expect(processedText).toContain("USER=SYSCAT STATUS=OPEN");
  });

  it("keeps Altibase system accounts and masks object owners", () => {
    const { processedText } = new MaskingSession(both).mask(
      [
        "[START] OS=Altibase HOSTNAME=mydb@db-alt01 DATE=2026-12-11T09:00:00+0900 SCRIPT=kisa_check_altibase VERSION=1.0.0",
        "==== D-02 BEGIN ====",
        "USER=APP_TEST STATUS=OPEN CREATED=2024-05-11 SYSTEM=N TESTLIKE=1",
        "USER=SYSTEM_ STATUS=OPEN CREATED=2023-01-10 SYSTEM=Y TESTLIKE=0",
        "==== D-02 END ====",
        "==== D-18 BEGIN ====",
        "PUBLIC_GRANT=1 OBJECT=APP_OWNER.ORDERS PRIV=SELECT",
        "==== D-18 END ====",
        "==== D-21 BEGIN ====",
        "GRANTEE=APP_TEST OBJECT=APP_OWNER.ORDERS PRIV=SELECT",
        "==== D-21 END ====",
      ].join("\n"),
    );
    expect(processedText).not.toMatch(/APP_TEST|APP_OWNER/);
    expect(processedText).toContain("SYSTEM=N TESTLIKE=1");
    expect(processedText).toContain("USER=SYSTEM_ STATUS=OPEN");
    expect(processedText).toMatch(/OBJECT=MASKED_USER_\d+\.ORDERS/);
  });

  it("keeps Db2 install accounts and masks other Db2 authorization IDs", () => {
    const { processedText } = new MaskingSession(both).mask(
      [
        "[START] OS=DB2 HOSTNAME=SAMPLE@db-db201 DATE=2026-12-11T09:00:00+0900 SCRIPT=kisa_check_db2 VERSION=1.0.0",
        "==== D-01 BEGIN ====",
        "ACCOUNT=db2inst1 KIND=INSTANCE_OWNER",
        "ACCOUNT=db2fenc1 KIND=FENCED_USER",
        "==== D-01 END ====",
        "==== D-04 BEGIN ====",
        "GRANTEE=APP_ADMIN TYPE=U AUTH=DBADM,",
        "==== D-04 END ====",
        "==== D-14 BEGIN ====",
        "FILE_PERM=-rw-r--r-- OWNER=db2inst1 GROUP=db2iadm1 PATH=/home/db2inst1/sqllib/db2nodes.cfg",
        "==== D-14 END ====",
      ].join("\n"),
    );
    expect(processedText).toContain("ACCOUNT=db2inst1 KIND=INSTANCE_OWNER");
    expect(processedText).toContain("ACCOUNT=db2fenc1 KIND=FENCED_USER");
    expect(processedText).toContain("PATH=/home/db2inst1/sqllib");
    expect(processedText).not.toContain("APP_ADMIN");
  });

  it("keeps CUBRID built-in accounts and masks object owners", () => {
    const { processedText } = new MaskingSession(both).mask(
      [
        "[START] OS=CUBRID HOSTNAME=demodb@db-cub01 DATE=2026-12-11T09:00:00+0900 SCRIPT=kisa_check_cubrid VERSION=1.0.0",
        "==== D-02 BEGIN ====",
        "USER=APP_TEST STATUS=OPEN SYSTEM=N TESTLIKE=1",
        "USER=DBA STATUS=OPEN SYSTEM=Y TESTLIKE=0",
        "==== D-02 END ====",
        "==== D-11 BEGIN ====",
        "GRANTEE=APP_TEST OBJECT=DBA._db_class PRIV=SELECT",
        "==== D-11 END ====",
        "==== D-14 BEGIN ====",
        "FILE_PERM=-rw-r----- OWNER=cubrid GROUP=cubrid PATH=/opt/cubrid/conf/cubrid.conf",
        "==== D-14 END ====",
      ].join("\n"),
    );
    expect(processedText).not.toContain("APP_TEST");
    expect(processedText).toContain("USER=DBA STATUS=OPEN");
    expect(processedText).toContain("OBJECT=DBA._db_class");
    expect(processedText).toContain("OWNER=cubrid GROUP=cubrid");
  });

  it("masks Remote Desktop members and Windows profile folders consistently", () => {
    const { processedText } = new MaskingSession(both).mask(
      [
        "RDP_MEMBER=WIN-SRV-01\\park.ops CLASS=User",
        "HOME_DIR=C:\\Users\\park.ops EVERYONE=False",
        "HOME_DIR=C:\\Users\\Administrator EVERYONE=False",
        "HOME_DIR=C:\\Users\\Public EVERYONE=True",
      ].join("\n"),
    );
    expect(processedText).not.toContain("park.ops");
    expect(processedText).toContain("RDP_MEMBER=WIN-SRV-01\\MASKED_USER_001");
    expect(processedText).toContain(
      "HOME_DIR=C:\\Users\\MASKED_USER_001 EVERYONE=False",
    );
    expect(processedText).toContain("C:\\Users\\Administrator");
    expect(processedText).toContain("C:\\Users\\Public");
  });

  it("uses the same alias for the same value across files in one upload", () => {
    const session = new MaskingSession(both);
    const a = session.mask("[INFO] IP=192.168.1.50/24").processedText;
    const b = session.mask(
      "gateway 192.168.1.50 other 192.168.1.51",
    ).processedText;
    expect(a).toBe("[INFO] IP=MASKED_IP_001/24");
    expect(b).toBe("gateway MASKED_IP_001 other MASKED_IP_002");
    expect(session.examples()).toEqual([
      { original: "192.168.1.50", masked: "MASKED_IP_001" },
      { original: "192.168.1.51", masked: "MASKED_IP_002" },
    ]);
  });

  it("masks whole IAM user names that contain an e-mail domain", () => {
    const { processedText } = new MaskingSession(both).mask(
      [
        "USER=kim.partner@vendor-example.com CONSOLE=true",
        "USER=lee+ops@Vendor-Example.com CONSOLE=true",
        "USER=erp_dev@% HOST=any",
        "USER=app@localhost",
      ].join("\n"),
    );
    expect(processedText).not.toMatch(/vendor-example|kim|lee|ops@/i);
    expect(processedText).toContain(
      "USER=MASKED_USER_001@MASKED_DOMAIN_001 CONSOLE=true\nUSER=MASKED_USER_002@MASKED_DOMAIN_001",
    );
    // MySQL 의 계정@호스트 형식은 호스트를 그대로 둔다
    expect(processedText).toContain("@% HOST=any");
    expect(processedText).toContain("@localhost");
  });

  it("leaves text untouched when masking is off", () => {
    const text = sampleLog();
    expect(
      new MaskingSession({ maskIp: false, maskUsernames: false }).mask(text),
    ).toEqual({
      processedText: text,
      maskedIpCount: 0,
      maskedUserCount: 0,
    });
  });

  it("masks only the middle of Korean names in PC results and keeps ASCII aliases", () => {
    const { processedText, maskedUserCount } = new MaskingSession(both).mask(
      [
        "ACCOUNT=홍길동 ENABLED=True SOURCE=Local PASSWORD_EXPIRES=False",
        "ACCOUNT=pcuser ENABLED=True SOURCE=Local PASSWORD_EXPIRES=False",
        "SHARE=문서 SPECIAL=False PATH=C:\\Users\\홍길동\\Documents",
        "IE_CACHE=홍길동 PERSISTENT=1",
        "SCREENSAVER=홍길동 ACTIVE=1 SECURE=1 TIMEOUT=600 EXE=True",
        "AUTOPLAY=남궁민수 NO_DRIVE_TYPE_AUTORUN=NOT_SET DISABLE_AUTOPLAY=0",
        "AUTOPLAY=김민 NO_DRIVE_TYPE_AUTORUN=NOT_SET DISABLE_AUTOPLAY=0",
        "SCREENSAVER=pcuser ACTIVE=1 SECURE=1 TIMEOUT=600 EXE=True",
      ].join("\n"),
    );
    expect(processedText).not.toMatch(/홍길동|남궁민수|pcuser/);
    expect(processedText).toContain("ACCOUNT=홍*동 ENABLED");
    expect(processedText).toContain("C:\\Users\\홍*동\\Documents");
    expect(processedText).toContain("IE_CACHE=홍*동 PERSISTENT");
    expect(processedText).toContain("SCREENSAVER=홍*동 ACTIVE");
    expect(processedText).toContain("AUTOPLAY=남**수 NO_DRIVE");
    expect(processedText).toContain("AUTOPLAY=김* NO_DRIVE");
    // 영문 계정은 예전처럼 가명으로, 같은 이름은 같은 가명으로
    expect(processedText).toContain("ACCOUNT=MASKED_USER_002 ENABLED");
    expect(processedText).toContain("SCREENSAVER=MASKED_USER_002 ACTIVE");
    expect(maskedUserCount).toBe(8);
  });
});
