export interface MaskingConfig {
  maskIp: boolean;
  maskUsernames: boolean;
}

export interface MaskingResult {
  processedText: string;
  maskedIpCount: number;
  maskedUserCount: number;
}

// RFC 1918 사설 IP: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
export const PRIVATE_IP_REGEX =
  /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g;

// "ACCOUNT=이름", "user: 이름", "계정=이름", 파일 소유자 "OWNER=이름"·"GROUP=이름" 형태의 계정 식별자
// "도메인\이름"(예: CORP\kim) 형태는 도메인을 두고 이름만 가린다.
// 값이 빈 "USER=" 뒤 다음 줄 단어를 계정으로 오인하지 않도록 줄바꿈은 건너지 않는다.
export const USERNAME_MASK_REGEX =
  /\b(user|account|owner|group|사용자|계정)([ \t]*[:=][ \t]*(?:[A-Za-z0-9_.-]+\\)?)([A-Za-z0-9_.$#가-힣-]+)/gi;

// 가린 계정 이름 뒤에 남은 이메일 도메인(IAM 사용자 kim@vendor.com 등)과 +태그.
// MySQL 의 "계정@호스트" 형식은 유지해야 하므로 '%'·localhost 처럼 점이 없는 호스트는 그대로 둔다.
export const MASKED_EMAIL_DOMAIN_REGEX =
  /(MASKED_USER_\d+)(?:\+[A-Za-z0-9_.-]+)?@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b/g;

// DBMS 점검 결과의 계정 식별자: 권한 보유자·로그인·sysadmin 구성원·DB 구동 OS 계정 등
export const DB_ACCOUNT_REGEX =
  /\b((?:GRANTEE|LOGIN|SA_LOGIN|SYSADMIN|DEFPWD_USER|PWFILE_USER|PROCESS_USER|TOMCAT_USER|IIS_MANAGER_USER|JEUS_USER|GRANT_OPTION|ANY_HOST|LOGIN_ROLE|ROLE)=(?:[^\s\\=]+\\)?)([A-Za-z0-9_.$#-]+)/g;

// Windows 파일 권한(ACL) 줄의 계정 이름 (ACL=<경로> ID=도메인\이름)
export const ACL_ACCOUNT_REGEX =
  /(\bACL=\S+ ID=(?:[^\s\\=]+\\)?)([A-Za-z0-9_.$#-]+)/g;

// Cisco 설정의 로컬 계정 이름 (username <이름> ...)
export const CISCO_USERNAME_REGEX = /^(\s*username\s+)(\S+)/gm;

// 방화벽 관리자 계정 이름 (FortiGate: system admin "<이름>" …, Palo Alto: mgt-config users <이름> …)
export const FIREWALL_ADMIN_REGEX =
  /^((?:system admin|mgt-config users) "?)([A-Za-z0-9_.@$#-]+)/gm;

// DBMS 객체 이름 앞의 스키마(=계정) 이름 (OBJECT=APP.ORDERS 의 APP)
export const DB_SCHEMA_REGEX = /\b(OBJECT=)([A-Za-z0-9_$#]+)(?=\.)/g;

// 홈 디렉터리 경로의 계정 이름 (/home/이름)
export const HOME_PATH_REGEX = /(\/home\/)([A-Za-z0-9_.-]+)/g;

// Windows 관리자·원격 데스크톱 그룹 구성원 "ADMIN_MEMBER=컴퓨터\이름" 의 이름 부분
export const ADMIN_MEMBER_REGEX =
  /\b((?:ADMIN|RDP)_MEMBER=(?:[^\s\\]+\\)?)([A-Za-z0-9_.$가-힣-]+)/g;

// Windows 사용자 폴더 경로의 계정 이름 (C:\Users\이름)
export const WINDOWS_PROFILE_REGEX =
  /([A-Za-z]:\\Users\\)([A-Za-z0-9_.$가-힣-]+)/g;

// 사용자 PC 점검 결과의 로그온 사용자 프로필 이름 (SCREENSAVER=이름 등)
export const PC_PROFILE_REGEX =
  /\b((?:SCREENSAVER|AUTOPLAY|IE_CACHE)=)([A-Za-z0-9_.$#가-힣-]+)/g;

// 한글 실명(2~4글자)은 가명 대신 가운데 글자만 가린다(신현민 → 신*민, 남궁민수 → 남**수)
const HANGUL_NAME = /^[가-힣]{2,4}$/;

export function maskKoreanName(name: string): string {
  if (name.length === 2) return `${name[0]}*`;
  return `${name[0]}${"*".repeat(name.length - 2)}${name[name.length - 1]}`;
}

// 판정에 필요하고 조직을 식별하지 않는 OS 기본 계정은 그대로 둔다.
const SYSTEM_ACCOUNTS = new Set(
  [
    "root",
    "bin",
    "daemon",
    "adm",
    "lp",
    "sync",
    "shutdown",
    "halt",
    "mail",
    "operator",
    "games",
    "ftp",
    "anonymous",
    "nobody",
    "sshd",
    "www-data",
    "systemd-network",
    "systemd-resolve",
    "administrator",
    "guest",
    "defaultaccount",
    "wdagutilityaccount",
    "krbtgt",
    // 판정에 쓰이는 OS 기본 그룹
    "root",
    "wheel",
    "sys",
    "shadow",
    "crontab",
    "tty",
    "utmp",
    "staff",
    "users",
    "sudo",
    "nogroup",
    "systemd-journal",
    "ssl-cert",
    "postdrop",
    "smmsp",
    "named",
    "bind",
    "snmp",
    "unknown",
    // Windows 기본 프로필 폴더
    "public",
    "default",
    // Oracle 이 설치·관리하는 기본 계정과 기본 역할(판정 기준이며 조직을 식별하지 않음)
    "system",
    "sysbackup",
    "sysdg",
    "syskm",
    "sysrac",
    "sys$umf",
    "outln",
    "dbsnmp",
    "xdb",
    "ctxsys",
    "mdsys",
    "mddata",
    "ordsys",
    "orddata",
    "ordplugins",
    "si_informtn_schema",
    "wmsys",
    "dip",
    "oracle_ocm",
    "appqossys",
    "gsmadmin_internal",
    "gsmcatuser",
    "gsmuser",
    "gsmrootuser",
    "ggsys",
    "audsys",
    "ojvmsys",
    "lbacsys",
    "dvsys",
    "dvf",
    "dbsfwuser",
    "remote_scheduler_agent",
    "xs$null",
    "olapsys",
    "sysman",
    "mgmt_view",
    "exfsys",
    "owbsys",
    "flows_files",
    "apex_public_user",
    "dba",
    "connect",
    "resource",
    "select_catalog_role",
    "execute_catalog_role",
    // Tibero 시스템·예제 계정(D-01·D-02 판정 기준)
    "syscat",
    "sysgis",
    "tibero",
    "tibero1",
    // Altibase 시스템 계정(D-01·D-02 판정 기준)
    "system_",
    // Db2 설치 기본 OS 계정(D-01 판정 기준)
    "db2inst1",
    "db2fenc1",
    "dasusr1",
    "db2iadm1",
    // CUBRID 설치 기본 OS 계정
    "cubrid",
    // Oracle 샘플 스키마·흔한 테스트 계정(D-02 판정 기준)
    "scott",
    "adams",
    "blake",
    "clark",
    "jones",
    "hr",
    "oe",
    "sh",
    "pm",
    "ix",
    "bi",
    "demo",
    "test",
    "testuser",
    // Windows 기본 보안 주체(ACL 판정 기준)
    "system",
    "administrators",
    "authenticated_users",
    "trustedinstaller",
    "everyone",
    "creator_owner",
    "iis_iusrs",
    "iusr",
    "local_service",
    "network_service",
    // MySQL·MariaDB·PostgreSQL 시스템 계정(판정 제외 기준)
    "mariadb.sys",
    "mysql.sys",
    "mysql.session",
    "mysql.infoschema",
    "debian-sys-maint",
    "mysql",
    "postgres",
    // 네트워크 장비 기본 계정명(N-01 판정 기준)
    "cisco",
    // Tomcat 기본·예제 관리자 계정명(WEB-01 판정 기준)
    "admin",
    "manager",
    "role1",
    "both",
    // 웹서버·WAS 구동 계정(판정 기준: root 여부)
    "apache",
    "httpd",
    "tomcat",
    "jeus",
    "webtob",
    "tmax",
    // DB 구동 OS 계정
    "oracle",
    "grid",
    // SQL Server 기본 로그인·사용자·DB
    "sa",
    "dbo",
    "master",
    "msdb",
    "mssqlserver",
    "sqlserveragent",
  ].map((name) => name.toLowerCase()),
);

/**
 * 한 번의 업로드 안에서 같은 원본 값은 같은 가명으로 바꾼다(호스트 간 관계는 유지, 원본은 브라우저 밖으로 나가지 않음).
 * 원본↔가명 대응표는 이 객체(브라우저 메모리)에만 있다.
 */
export class MaskingSession {
  private readonly ips = new Map<string, string>();
  private readonly users = new Map<string, string>();
  private readonly domains = new Map<string, string>();

  constructor(private readonly config: MaskingConfig) {}

  mask(text: string): MaskingResult {
    let maskedIpCount = 0;
    let maskedUserCount = 0;
    let processedText = text;

    if (this.config.maskIp) {
      processedText = processedText.replace(PRIVATE_IP_REGEX, (ip) => {
        maskedIpCount += 1;
        return this.alias(this.ips, ip, "MASKED_IP");
      });
    }
    if (this.config.maskUsernames) {
      processedText = processedText.replace(
        USERNAME_MASK_REGEX,
        (match, label: string, sep: string, name: string) => {
          if (SYSTEM_ACCOUNTS.has(name.toLowerCase())) return match;
          maskedUserCount += 1;
          return `${label}${sep}${this.userAlias(name)}`;
        },
      );
      processedText = processedText.replace(
        MASKED_EMAIL_DOMAIN_REGEX,
        (_match, user: string, domain: string) =>
          `${user}@${this.alias(this.domains, domain.toLowerCase(), "MASKED_DOMAIN")}`,
      );
      const maskPrefixed = (match: string, prefix: string, name: string) => {
        if (SYSTEM_ACCOUNTS.has(name.toLowerCase())) return match;
        maskedUserCount += 1;
        return `${prefix}${this.userAlias(name)}`;
      };
      processedText = processedText
        .replace(DB_ACCOUNT_REGEX, maskPrefixed)
        .replace(ACL_ACCOUNT_REGEX, maskPrefixed)
        .replace(CISCO_USERNAME_REGEX, maskPrefixed)
        .replace(FIREWALL_ADMIN_REGEX, maskPrefixed)
        .replace(DB_SCHEMA_REGEX, maskPrefixed);
      // 같은 이름은 어디에 나오든 같은 가명이 되어야 소유자 비교 같은 판정이 유지된다
      processedText = processedText
        .replace(HOME_PATH_REGEX, (match, prefix: string, name: string) => {
          if (SYSTEM_ACCOUNTS.has(name.toLowerCase())) return match;
          maskedUserCount += 1;
          return `${prefix}${this.userAlias(name)}`;
        })
        .replace(ADMIN_MEMBER_REGEX, (match, prefix: string, name: string) => {
          if (SYSTEM_ACCOUNTS.has(name.toLowerCase())) return match;
          maskedUserCount += 1;
          return `${prefix}${this.userAlias(name)}`;
        })
        .replace(PC_PROFILE_REGEX, (match, prefix: string, name: string) => {
          if (SYSTEM_ACCOUNTS.has(name.toLowerCase())) return match;
          maskedUserCount += 1;
          return `${prefix}${this.userAlias(name)}`;
        })
        .replace(
          WINDOWS_PROFILE_REGEX,
          (match, prefix: string, name: string) => {
            if (SYSTEM_ACCOUNTS.has(name.toLowerCase())) return match;
            maskedUserCount += 1;
            return `${prefix}${this.userAlias(name)}`;
          },
        );
    }
    return { processedText, maskedIpCount, maskedUserCount };
  }

  /** 미리보기용: 원본 → 가명 예시 (브라우저 화면에만 표시) */
  examples(limit = 5): { original: string; masked: string }[] {
    return [...this.ips, ...this.users]
      .slice(0, limit)
      .map(([original, masked]) => ({ original, masked }));
  }

  /** 한글 실명은 가운데 글자만 가리고, 그 밖의 계정 이름은 한 업로드 안에서 같은 가명으로 */
  private userAlias(name: string): string {
    if (HANGUL_NAME.test(name)) {
      const masked = maskKoreanName(name);
      this.users.set(name, masked);
      return masked;
    }
    return this.alias(this.users, name, "MASKED_USER");
  }

  private alias(
    map: Map<string, string>,
    value: string,
    prefix: string,
  ): string {
    let alias = map.get(value);
    if (!alias) {
      alias = `${prefix}_${String(map.size + 1).padStart(3, "0")}`;
      map.set(value, alias);
    }
    return alias;
  }
}
