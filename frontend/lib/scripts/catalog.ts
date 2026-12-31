import "server-only";

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import type { OsType } from "@/lib/os";

export type ScriptPackage = {
  os: OsType;
  title: string;
  supported: string;
  fileName: string;
  href: string;
  version: string;
  sha256: string;
  sizeBytes: number;
  steps: { label: string; command: string }[];
  /** 실제 환경 결과로 판정을 보정하지 못한 스크립트 안내(없으면 표시 안 함) */
  notice?: string;
};

const PILOT_UNVERIFIED =
  "파일럿 미검증: 실제 결과 파일로 판정을 보정하지 못했습니다(가짜 응답으로만 검증). 취약·양호 판정을 담당자가 한 번 더 확인하세요.";

const SCRIPTS_DIR = path.join(process.cwd(), "public", "scripts");

const DEFINITIONS = [
  {
    os: "linux",
    title: "Linux 점검 스크립트",
    supported: "CentOS · RHEL · Rocky · Ubuntu · Debian",
    fileName: "kisa_check_linux.sh",
    steps: (file: string) => [
      { label: "체크섬 확인", command: `sha256sum ${file}` },
      { label: "root 권한으로 실행", command: `sudo bash ${file}` },
    ],
  },
  {
    os: "aix",
    title: "상용 Unix 점검 스크립트",
    supported:
      "AIX 6.1 이상 · HP-UX 11i v2·v3 · Solaris 10·11 (하나의 스크립트가 OS 를 자동으로 구분, ksh 로 실행)",
    fileName: "kisa_check_unix.sh",
    steps: (file: string) => [
      {
        label: "체크섬 확인 (AIX · Solaris · HP-UX)",
        command: `csum -h SHA256 ${file}   # Solaris: digest -a sha256 ${file} / HP-UX: openssl dgst -sha256 ${file}`,
      },
      { label: "root 로 로그인한 뒤 ksh 로 실행", command: `ksh ${file}` },
    ],
  },
  {
    os: "windows",
    title: "Windows 점검 스크립트",
    supported: "Windows Server 2008 R2 이상 (PowerShell 2.0 이상)",
    fileName: "kisa_check_windows.bat",
    steps: (file: string) => [
      {
        label: "체크섬 확인 (명령 프롬프트)",
        command: `certutil -hashfile ${file} SHA256`,
      },
      { label: "관리자 권한 명령 프롬프트에서 실행", command: file },
    ],
  },
  {
    os: "windows_pc",
    title: "사용자 PC 점검 스크립트",
    supported:
      "Windows 10 · 11 업무용 PC·노트북, 사용자가 로그온한 상태에서 관리자 PowerShell 또는 NAC·PC 관리 도구(SYSTEM)로 실행(읽기만 함)",
    fileName: "kisa_check_pc.ps1",
    steps: (file: string) => [
      {
        label: "체크섬 확인 (PowerShell)",
        command: `Get-FileHash .\\${file} -Algorithm SHA256`,
      },
      {
        label: "관리자 권한 PowerShell 에서 실행",
        command: `powershell -NoProfile -ExecutionPolicy Bypass -File .\\${file}`,
      },
      {
        label:
          "NAC·PC 관리 도구로 일괄 실행(SYSTEM 계정 가능, 결과 폴더 지정. 지정하지 않으면 C:\\ProgramData\\HMS)",
        command: `powershell -NoProfile -ExecutionPolicy Bypass -File .\\${file} -OutputDir C:\\ProgramData\\HMS`,
      },
    ],
    notice: PILOT_UNVERIFIED,
  },
  {
    os: "oracle",
    title: "Oracle 점검 스크립트",
    supported:
      "Oracle Database 12c R2 이상(19c 권장), DB 서버에서 SQL*Plus 로 실행",
    fileName: "kisa_check_oracle.sql",
    steps: (file: string) => [
      { label: "체크섬 확인", command: `sha256sum ${file}` },
      {
        label: "oracle 계정으로 DB 서버에서 실행(조회만, 결과를 파일로 저장)",
        command: `sqlplus -S "/ as sysdba" @${file} > ORACLE_$(hostname)_$(date +%Y%m%d%H%M%S).txt`,
      },
    ],
  },
  {
    os: "apache",
    title: "Apache 점검 스크립트",
    supported:
      "Apache httpd 2.4 (RHEL httpd · Ubuntu/Debian apache2 · 소스 설치), 실행 중인 프로세스에서 설정을 자동으로 찾음",
    fileName: "kisa_check_apache.sh",
    steps: (file: string) => [
      { label: "체크섬 확인", command: `sha256sum ${file}` },
      {
        label:
          "root 권한으로 실행(자동 탐지 실패·여러 인스턴스는 실행 파일과 이름 지정)",
        command: `sudo bash ${file}   # 또는: sudo bash ${file} /app/apache/bin/httpd web1`,
      },
    ],
  },
  {
    os: "tomcat",
    title: "Tomcat 점검 스크립트 (Linux)",
    supported:
      "Apache Tomcat 9 이상 (Linux, 패키지·압축 해제 설치), 실행 중인 프로세스에서 CATALINA_BASE 를 자동으로 찾음",
    fileName: "kisa_check_tomcat.sh",
    steps: (file: string) => [
      { label: "체크섬 확인", command: `sha256sum ${file}` },
      {
        label:
          "root 권한으로 실행(자동 탐지 실패·여러 인스턴스는 CATALINA_BASE 와 이름 지정)",
        command: `sudo bash ${file}   # 또는: sudo bash ${file} /app/tomcat/inst1 was1`,
      },
    ],
  },
  {
    os: "tomcat",
    title: "Tomcat 점검 스크립트 (Windows)",
    supported:
      "Windows 에 설치한 Apache Tomcat 9 이상 (서비스 설치 파일·압축 해제 설치), Tomcat 서비스나 실행 중인 java 에서 CATALINA_BASE 를 자동으로 찾음. 관리자 PowerShell 2.0 이상",
    fileName: "kisa_check_tomcat.ps1",
    steps: (file: string) => [
      {
        label: "체크섬 확인 (PowerShell)",
        command: `Get-FileHash .\\${file} -Algorithm SHA256`,
      },
      {
        label:
          "관리자 권한 PowerShell 에서 실행(자동 탐지 실패·여러 인스턴스는 CATALINA_BASE 와 이름 지정)",
        command: `powershell -NoProfile -ExecutionPolicy Bypass -File .\\${file}   # 또는: ... -File .\\${file} -CatalinaBase "D:\\app\\tomcat" -Instance was1`,
      },
    ],
    notice: PILOT_UNVERIFIED,
  },
  {
    os: "iis",
    title: "IIS 점검 스크립트",
    supported:
      "Windows Server 2016 이상 IIS 10, 관리자 PowerShell 에서 실행(설정 파일을 읽기만 함)",
    fileName: "kisa_check_iis.ps1",
    steps: (file: string) => [
      {
        label: "체크섬 확인 (PowerShell)",
        command: `Get-FileHash .\\${file} -Algorithm SHA256`,
      },
      {
        label: "관리자 권한 PowerShell 에서 실행",
        command: `powershell -NoProfile -ExecutionPolicy Bypass -File .\\${file}`,
      },
    ],
  },
  {
    os: "jeus",
    title: "JEUS 점검 스크립트",
    supported:
      "JEUS 8 (Linux), 실행 중인 프로세스에서 JEUS_HOME·도메인을 자동으로 찾음",
    fileName: "kisa_check_jeus.sh",
    steps: (file: string) => [
      { label: "체크섬 확인", command: `sha256sum ${file}` },
      {
        label: "root 권한으로 실행(자동 탐지 실패 시 경로 지정)",
        command: `sudo bash ${file}   # 또는: sudo bash ${file} /home/jeus/jeus8 jeus_domain`,
      },
    ],
  },
  {
    os: "webtob",
    title: "WebtoB 점검 스크립트",
    supported:
      "WebtoB 5 (Linux), 실행 중인 wsm 에서 WEBTOBDIR 를 자동으로 찾음(http.m 을 읽기만 함)",
    fileName: "kisa_check_webtob.sh",
    steps: (file: string) => [
      { label: "체크섬 확인", command: `sha256sum ${file}` },
      {
        label: "root 권한으로 실행(자동 탐지 실패 시 경로 지정)",
        command: `sudo bash ${file}   # 또는: sudo bash ${file} /home/tmax/webtob`,
      },
    ],
  },
  {
    os: "mysql",
    title: "MySQL·MariaDB 점검 스크립트",
    supported:
      "MySQL 8.4 이상·MariaDB 10.11 이상 (Linux), root 소켓 인증 또는 실행 시 비밀번호 1회 입력",
    fileName: "kisa_check_mysql.sh",
    steps: (file: string) => [
      { label: "체크섬 확인", command: `sha256sum ${file}` },
      {
        label: "DB 서버에서 root 권한으로 실행(조회만)",
        command: `sudo bash ${file}   # 또는: sudo bash ${file} /run/mysqld/mysqld2.sock db2`,
      },
    ],
  },
  {
    os: "tibero",
    title: "Tibero 점검 스크립트",
    supported:
      "Tibero 6 FS07 이상·Tibero 7 (Linux·Unix), Tibero 설치 OS 계정으로 실행(DB 관리자 비밀번호 1회 입력)",
    fileName: "kisa_check_tibero.sh",
    steps: (file: string) => [
      { label: "체크섬 확인", command: `sha256sum ${file}` },
      {
        label: "DB 서버에서 Tibero 설치 계정으로 실행(조회만)",
        command: `bash ${file}   # 인스턴스가 여러 개면: TB_SID=tibero2 bash ${file}`,
      },
    ],
    notice: PILOT_UNVERIFIED,
  },
  {
    os: "altibase",
    title: "Altibase 점검 스크립트",
    supported:
      "Altibase 7.1 이상 (Linux·Unix), Altibase 설치 OS 계정으로 실행(DB 관리자 비밀번호 1회 입력)",
    fileName: "kisa_check_altibase.sh",
    steps: (file: string) => [
      { label: "체크섬 확인", command: `sha256sum ${file}` },
      {
        label: "DB 서버에서 Altibase 설치 계정으로 실행(조회만)",
        command: `bash ${file}   # 포트가 기본값이 아니면: ALTIBASE_PORT_NO=20300 bash ${file}`,
      },
    ],
    notice: PILOT_UNVERIFIED,
  },
  {
    os: "db2",
    title: "Db2 점검 스크립트",
    supported:
      "Db2 11.5·12.1 (Linux·Unix), 인스턴스 소유 OS 계정으로 실행(비밀번호 입력 없음, DB 마다 1회)",
    fileName: "kisa_check_db2.sh",
    steps: (file: string) => [
      { label: "체크섬 확인", command: `sha256sum ${file}` },
      {
        label: "DB 서버에서 인스턴스 소유 계정(예: db2inst1)으로 실행(조회만)",
        command: `bash ${file} SAMPLE   # SAMPLE 대신 점검할 DB 이름`,
      },
    ],
    notice: PILOT_UNVERIFIED,
  },
  {
    os: "cubrid",
    title: "CUBRID 점검 스크립트",
    supported:
      "CUBRID 10.2·11.x (Linux), CUBRID 설치 OS 계정으로 실행(DBA 비밀번호 1회 입력, DB 마다 1회)",
    fileName: "kisa_check_cubrid.sh",
    steps: (file: string) => [
      { label: "체크섬 확인", command: `sha256sum ${file}` },
      {
        label: "DB 서버에서 CUBRID 설치 계정으로 실행(조회만)",
        command: `bash ${file} demodb   # demodb 대신 점검할 DB 이름`,
      },
    ],
    notice: PILOT_UNVERIFIED,
  },
  {
    os: "postgresql",
    title: "PostgreSQL 점검 스크립트",
    supported: "PostgreSQL 14 이상 (Linux), postgres OS 계정 peer 인증",
    fileName: "kisa_check_postgresql.sh",
    steps: (file: string) => [
      { label: "체크섬 확인", command: `sha256sum ${file}` },
      {
        label: "DB 서버에서 root 권한으로 실행(조회만)",
        command: `sudo bash ${file}   # 또는: sudo bash ${file} 5433 pg2`,
      },
    ],
  },
  {
    os: "aws",
    title: "AWS 클라우드 점검 스크립트",
    supported:
      "AWS 계정 1개 단위, AWS CloudShell(권장) 또는 AWS CLI v2 가 있는 Linux 에서 SecurityAudit 권한으로 실행(조회만)",
    fileName: "kisa_check_aws.sh",
    steps: (file: string) => [
      {
        label: "체크섬 확인 (CloudShell 에 업로드한 뒤)",
        command: `sha256sum ${file}`,
      },
      {
        label: "점검할 계정에서 실행(리전을 지정하면 그 리전만 점검)",
        command: `bash ${file}   # 또는: bash ${file} ap-northeast-2,us-east-1`,
      },
    ],
  },
  {
    os: "azure",
    notice: PILOT_UNVERIFIED,
    title: "Azure 클라우드 점검 스크립트",
    supported:
      "Azure 구독 1개 단위, Azure Cloud Shell(Bash, 권장)에서 구독 Reader·Security Reader 권한으로 실행(조회만)",
    fileName: "kisa_check_azure.sh",
    steps: (file: string) => [
      {
        label: "체크섬 확인 (Cloud Shell 에 업로드한 뒤)",
        command: `sha256sum ${file}`,
      },
      {
        label: "점검할 구독을 지정해 실행(생략하면 현재 선택된 구독)",
        command: `bash ${file} "<구독 ID 또는 이름>"`,
      },
    ],
  },
  {
    os: "ncp",
    notice: PILOT_UNVERIFIED,
    title: "NCP 클라우드 점검 스크립트",
    supported:
      "네이버 클라우드 플랫폼 계정 1개의 VPC 환경(리전 1개), Python 3.8 이상이 있는 PC·서버에서 조회 전용 서브 계정의 인증키로 실행(조회만)",
    fileName: "kisa_check_ncp.py",
    steps: (file: string) => [
      {
        label: "체크섬 확인 (Windows: certutil -hashfile 파일명 SHA256)",
        command: `sha256sum ${file}`,
      },
      {
        label:
          "실행 후 Access Key·Secret Key 입력(화면에 보이지 않고 저장되지 않음)",
        command: `python3 ${file}   # 또는: python3 ${file} KR <자산 이름>`,
      },
    ],
  },
  {
    os: "oci",
    title: "OCI 클라우드 점검 스크립트",
    supported:
      "Oracle Cloud Infrastructure 테넌시 1개 전체(접근 가능한 모든 구획·구독 리전), OCI Cloud Shell 에서 실행(조회만)",
    fileName: "kisa_check_oci.py",
    steps: (file: string) => [
      {
        label: "Cloud Shell 에 업로드 후 체크섬 확인",
        command: `sha256sum ${file}`,
      },
      {
        label:
          "실행(테넌시 전체·구독 리전 전체, 리소스 수에 따라 수 분~수십 분)",
        command: `python3 ${file}   # 또는: python3 ${file} <자산 이름>`,
      },
    ],
  },
  {
    os: "mssql",
    title: "MSSQL 점검 스크립트",
    supported:
      "SQL Server 2016 이상(2019 권장), DB 서버의 관리자 PowerShell 에서 인스턴스마다 실행(sqlcmd 필요). Windows 방화벽 허용 IP·ODBC 데이터 원본까지 함께 모아 자동 판정",
    fileName: "kisa_check_mssql.ps1",
    steps: (file: string) => [
      {
        label: "체크섬 확인 (PowerShell)",
        command: `Get-FileHash .\\${file} -Algorithm SHA256`,
      },
      {
        label:
          "sysadmin 권한 Windows 계정의 관리자 PowerShell 에서 실행(조회만, 이름 있는 인스턴스는 -Instance 인스턴스명)",
        command: `powershell -NoProfile -ExecutionPolicy Bypass -File .\\${file}`,
      },
      {
        label:
          "PowerShell 을 쓸 수 없을 때만: SQL 파일(/scripts/kisa_check_mssql.sql)을 sqlcmd 로 실행(방화벽·ODBC 는 수동 확인으로 남음)",
        command:
          "sqlcmd -S . -E -f 65001 -h -1 -W -i kisa_check_mssql.sql -o MSSQL_%COMPUTERNAME%.txt",
      },
    ],
  },
] as const;

function versionOf(content: string): string {
  return (
    /SCRIPT_VERSION="?=?([0-9]+\.[0-9]+\.[0-9]+)/.exec(content)?.[1] ??
    "알 수 없음"
  );
}

/** 배포 중인 공식 스크립트 목록. 파일이 없는 OS 는 목록에서 빠진다. */
export async function listScriptPackages(): Promise<ScriptPackage[]> {
  const packages = await Promise.all(
    DEFINITIONS.map(async (definition): Promise<ScriptPackage | null> => {
      let bytes: Buffer;
      try {
        bytes = await readFile(path.join(SCRIPTS_DIR, definition.fileName));
      } catch (error) {
        if (
          error instanceof Error &&
          "code" in error &&
          error.code === "ENOENT"
        )
          return null;
        throw error;
      }
      return {
        os: definition.os,
        title: definition.title,
        supported: definition.supported,
        fileName: definition.fileName,
        href: `/scripts/${definition.fileName}`,
        version: versionOf(bytes.toString("utf8")),
        sha256: createHash("sha256").update(bytes).digest("hex"),
        sizeBytes: bytes.byteLength,
        steps: definition.steps(definition.fileName),
        notice: "notice" in definition ? definition.notice : undefined,
      };
    }),
  );
  return packages.filter((item) => item !== null);
}

/** 운영체제별 최신 공식 스크립트 버전(배포 중인 파일 기준) */
export async function latestScriptVersions(): Promise<
  Partial<Record<OsType, string>>
> {
  const packages = await listScriptPackages();
  const latest: Partial<Record<OsType, string>> = Object.fromEntries(
    packages
      .filter((p) => /^\d+(\.\d+)*$/.test(p.version))
      .map((p) => [p.os, p.version]),
  );
  // Tomcat 은 Linux(.sh)·Windows(.ps1) 두 스크립트가 같은 결과 형식을 쓰므로 버전을 함께 올린다
  // 상용 Unix 스크립트 하나가 AIX·HP-UX·Solaris 를 모두 점검한다
  if (latest.aix) {
    latest.hpux = latest.aix;
    latest.solaris = latest.aix;
  }
  return latest;
}
