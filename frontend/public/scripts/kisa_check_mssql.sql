-- =============================================================================
-- 시스템 취약점 진단 - MSSQL 표준 점검 스크립트
--   대상: Microsoft SQL Server 2016 이상(2019 권장)
--   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (DBMS D-01~D-26)
--
-- 이 스크립트는 읽기 전용입니다. 카탈로그 뷰 조회만 하며 설정을 바꾸지 않습니다(로그인 감사 수준을 읽으려고
-- 임시 테이블 #loginconfig 만 만들었다 지웁니다).
-- 비밀번호·해시는 수집하지 않습니다(sa 빈 비밀번호 여부만 PWDCOMPARE 로 참·거짓 확인).
--
-- 권장: 같은 내용을 담은 kisa_check_mssql.ps1 을 DB 서버의 관리자 PowerShell 에서 실행하면
--       Windows 방화벽 허용 IP(D-10)·ODBC 데이터 원본(D-13)까지 함께 모아 자동 판정됩니다.
-- 이 파일만 실행(sysadmin 권한의 Windows 계정으로, 결과를 UTF-8 파일로 저장):
--   sqlcmd -S . -E -f 65001 -h -1 -W -i kisa_check_mssql.sql -o MSSQL_%COMPUTERNAME%.txt
-- 이름 있는 인스턴스는 -S .\인스턴스명 으로 인스턴스마다 실행합니다.
-- 반드시 sqlcmd 로 실행해 결과 파일을 업로드합니다(DBeaver·SSMS 결과 창 복사는 형식이 달라 판정할 수 없음).
-- 서버·DB 데이터 정렬(Korean_Wansung 등)이 달라도 동작하도록 문자열 열에 COLLATE DATABASE_DEFAULT 를 붙였고,
-- 구간마다 GO 로 배치를 나눠 한 구간 오류가 다른 구간 수집을 막지 않습니다.
-- SCRIPT_VERSION=1.1.0
-- =============================================================================
SET NOCOUNT ON;
GO

SELECT '[START] OS=MSSQL HOSTNAME='
  + CAST(ISNULL(SERVERPROPERTY('InstanceName'), 'MSSQLSERVER') AS nvarchar(128)) + '@'
  + CAST(SERVERPROPERTY('MachineName') AS nvarchar(128))
  + ' DATE=' + CONVERT(char(19), GETDATE(), 126) + ' SCRIPT=kisa_check_mssql.sql VERSION=1.1.0';
SELECT '[INFO] DB_VERSION=' + CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(64));
SELECT '[INFO] EDITION=' + REPLACE(CAST(SERVERPROPERTY('Edition') AS nvarchar(128)), ' ', '_');

PRINT '==== D-01 BEGIN ====';
PRINT '$ sys.sql_logins (sa 계정 상태·비밀번호 정책)';
SELECT 'SA_LOGIN=' + name COLLATE DATABASE_DEFAULT + ' DISABLED=' + CAST(is_disabled AS varchar(1))
  + ' POLICY=' + CAST(is_policy_checked AS varchar(1))
  + ' BLANK_PASSWORD=' + CAST(ISNULL(PWDCOMPARE('', password_hash), 0) AS varchar(1))
  + ' NAME_IS_SA=' + CASE WHEN name = 'sa' THEN '1' ELSE '0' END
FROM sys.sql_logins WHERE principal_id = 1;
PRINT '==== D-01 END ====';
GO

PRINT '==== D-02 BEGIN ====';
PRINT '$ sys.server_principals (사용 중인 로그인)';
SELECT 'LOGIN=' + REPLACE(name COLLATE DATABASE_DEFAULT, ' ', '_') + ' TYPE=' + type COLLATE DATABASE_DEFAULT + ' DISABLED=' + CAST(is_disabled AS varchar(1))
  + ' CREATED=' + CONVERT(char(10), create_date, 23)
  -- 업로드 전 비식별화로 이름이 가려져도 판정할 수 있게 테스트·임시 이름 여부를 미리 표시한다
  + ' TESTLIKE=' + CASE WHEN EXISTS (
      SELECT 1 FROM (VALUES ('test'), ('temp'), ('tmp'), ('sample'), ('demo')) w(word)
      WHERE LOWER(name COLLATE DATABASE_DEFAULT) LIKE w.word + '%'
         OR LOWER(name COLLATE DATABASE_DEFAULT) LIKE '%[-_.\]' + w.word + '%') THEN '1' ELSE '0' END
FROM sys.server_principals
WHERE type IN ('S', 'U', 'G') AND name NOT LIKE '##%' AND name NOT LIKE 'NT SERVICE\%'
  AND name NOT LIKE 'NT AUTHORITY\%'
ORDER BY name;
PRINT '==== D-02 END ====';
GO

PRINT '==== D-03 BEGIN ====';
PRINT '$ sys.sql_logins (비밀번호 정책·만료 적용)';
SELECT 'LOGIN=' + REPLACE(name COLLATE DATABASE_DEFAULT, ' ', '_') + ' POLICY=' + CAST(is_policy_checked AS varchar(1))
  + ' EXPIRATION=' + CAST(is_expiration_checked AS varchar(1))
FROM sys.sql_logins
WHERE is_disabled = 0 AND name NOT LIKE '##%'
ORDER BY name;
PRINT '==== D-03 END ====';
GO

PRINT '==== D-04 BEGIN ====';
PRINT '$ sysadmin 역할 구성원';
SELECT 'SYSADMIN=' + REPLACE(m.name COLLATE DATABASE_DEFAULT, ' ', '_') + ' DISABLED=' + CAST(m.is_disabled AS varchar(1))
FROM sys.server_role_members rm
JOIN sys.server_principals r ON r.principal_id = rm.role_principal_id
JOIN sys.server_principals m ON m.principal_id = rm.member_principal_id
WHERE r.name = 'sysadmin'
ORDER BY m.name;
PRINT '==== D-04 END ====';
GO

PRINT '==== D-05 BEGIN ====';
PRINT 'NOT_APPLICABLE=비밀번호 재사용 제한은 Oracle 등 대상(MSSQL 은 Windows 비밀번호 정책을 따름)';
PRINT '==== D-05 END ====';
GO

PRINT '==== D-06 BEGIN ====';
PRINT '$ 사용 중인 SQL·Windows 로그인(공용 계정 여부는 담당자 확인)';
SELECT 'USER=' + REPLACE(name COLLATE DATABASE_DEFAULT, ' ', '_')
FROM sys.server_principals
WHERE type IN ('S', 'U') AND is_disabled = 0 AND name NOT LIKE '##%'
  AND name NOT LIKE 'NT SERVICE\%' AND name NOT LIKE 'NT AUTHORITY\%'
ORDER BY name;
PRINT '==== D-06 END ====';
GO

PRINT '==== D-07 BEGIN ====';
PRINT 'NOT_APPLICABLE=root 권한 구동 점검은 Unix 계열 DBMS 대상';
PRINT '==== D-07 END ====';
GO

PRINT '==== D-08 BEGIN ====';
PRINT '$ 제품 버전(2012 이상은 SHA-512 해시)';
SELECT 'DB_VERSION=' + CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(64));
PRINT '==== D-08 END ====';
GO

PRINT '==== D-09 BEGIN ====';
PRINT 'NOT_APPLICABLE=로그인 실패 잠금은 Oracle 등 대상(MSSQL 은 Windows 계정 잠금 정책을 따름)';
PRINT '==== D-09 END ====';
GO

PRINT '==== D-10 BEGIN ====';
PRINT '$ 최근 접속 클라이언트 IP(허용 IP 제한은 Windows 방화벽에서 확인)';
SELECT DISTINCT 'CLIENT_IP=' + client_net_address COLLATE DATABASE_DEFAULT FROM sys.dm_exec_connections
WHERE client_net_address NOT IN ('<local machine>', '127.0.0.1', '::1');
PRINT '==== D-10 END ====';
GO

PRINT '==== D-11 BEGIN ====';
PRINT '$ 서버 수준 민감 권한·master 시스템 객체 권한(sysadmin·기본 계정 제외)';
SELECT 'GRANTEE=' + REPLACE(pr.name COLLATE DATABASE_DEFAULT, ' ', '_') + ' PRIV=' + REPLACE(pe.permission_name COLLATE DATABASE_DEFAULT, ' ', '_')
FROM sys.server_permissions pe
JOIN sys.server_principals pr ON pr.principal_id = pe.grantee_principal_id
WHERE pe.state IN ('G', 'W')
  AND pe.permission_name IN ('CONTROL SERVER', 'VIEW SERVER STATE', 'VIEW ANY DEFINITION', 'ALTER ANY LOGIN')
  AND pr.name NOT LIKE '##%' AND pr.name NOT LIKE 'NT SERVICE\%' AND pr.name NOT LIKE 'NT AUTHORITY\%'
  AND IS_SRVROLEMEMBER('sysadmin', pr.name) = 0
ORDER BY pr.name;
SELECT 'GRANTEE=' + REPLACE(dp.name COLLATE DATABASE_DEFAULT, ' ', '_') + ' OBJECT=master.' + o.name COLLATE DATABASE_DEFAULT
  + ' PRIV=' + REPLACE(p.permission_name COLLATE DATABASE_DEFAULT, ' ', '_')
FROM master.sys.database_permissions p
JOIN master.sys.database_principals dp ON dp.principal_id = p.grantee_principal_id
JOIN master.sys.all_objects o ON o.object_id = p.major_id
WHERE p.class = 1 AND p.state IN ('G', 'W') AND o.is_ms_shipped = 1
  AND dp.name NOT IN ('public', 'guest', 'dbo') AND dp.is_fixed_role = 0
  AND dp.name NOT LIKE '##%'
ORDER BY dp.name, o.name;
PRINT '==== D-11 END ====';
GO

PRINT '==== D-12 BEGIN ====';
PRINT 'NOT_APPLICABLE=리스너 비밀번호는 Oracle 대상';
PRINT '==== D-12 END ====';
GO

PRINT '==== D-13 BEGIN ====';
PRINT 'MANUAL=ODBC/OLE-DB 데이터 소스는 Windows [ODBC 데이터 원본 관리자]에서 확인(kisa_check_mssql.ps1 로 실행하면 자동 수집)';
PRINT '==== D-13 END ====';
GO

PRINT '==== D-14 BEGIN ====';
PRINT 'NOT_APPLICABLE=주요 파일 권한 점검은 Oracle·PostgreSQL 등 대상';
PRINT '==== D-14 END ====';
GO

PRINT '==== D-15 BEGIN ====';
PRINT 'NOT_APPLICABLE=리스너 로그·trace 파일 점검은 Oracle 대상';
PRINT '==== D-15 END ====';
GO

PRINT '==== D-16 BEGIN ====';
PRINT '$ 인증 모드·sa 상태';
SELECT 'INTEGRATED_ONLY=' + CAST(SERVERPROPERTY('IsIntegratedSecurityOnly') AS varchar(1));
SELECT 'SA_DISABLED=' + CAST(is_disabled AS varchar(1)) + ' SA_POLICY=' + CAST(is_policy_checked AS varchar(1))
FROM sys.sql_logins WHERE principal_id = 1;
PRINT '==== D-16 END ====';
GO

PRINT '==== D-17 BEGIN ====';
PRINT 'NOT_APPLICABLE=Audit Table 접근 제한은 Oracle 등 대상';
PRINT '==== D-17 END ====';
GO
PRINT '==== D-18 BEGIN ====';
PRINT 'NOT_APPLICABLE=Role 의 Public 설정 점검은 Oracle 등 대상';
PRINT '==== D-18 END ====';
GO
PRINT '==== D-19 BEGIN ====';
PRINT 'NOT_APPLICABLE=OS_ROLES 등 파라미터는 Oracle 대상';
PRINT '==== D-19 END ====';
GO
PRINT '==== D-20 BEGIN ====';
PRINT 'NOT_APPLICABLE=Object Owner 제한은 Oracle 등 대상';
PRINT '==== D-20 END ====';
GO
PRINT '==== D-21 BEGIN ====';
PRINT 'NOT_APPLICABLE=GRANT OPTION 점검은 Oracle 등 대상';
PRINT '==== D-21 END ====';
GO
PRINT '==== D-22 BEGIN ====';
PRINT 'NOT_APPLICABLE=RESOURCE_LIMIT 은 Oracle 대상';
PRINT '==== D-22 END ====';
GO

PRINT '==== D-23 BEGIN ====';
PRINT '$ xp_cmdshell 설정·public 실행 권한·sysadmin 구성원';
SELECT 'XP_CMDSHELL=' + CAST(value_in_use AS varchar(1)) FROM sys.configurations WHERE name = 'xp_cmdshell';
SELECT 'PUBLIC_EXECUTE=1' FROM master.sys.database_permissions p
JOIN master.sys.all_objects o ON o.object_id = p.major_id
WHERE o.name = 'xp_cmdshell' AND p.grantee_principal_id = 0 AND p.state IN ('G', 'W');
SELECT 'SYSADMIN=' + REPLACE(m.name COLLATE DATABASE_DEFAULT, ' ', '_')
FROM sys.server_role_members rm
JOIN sys.server_principals r ON r.principal_id = rm.role_principal_id
JOIN sys.server_principals m ON m.principal_id = rm.member_principal_id
WHERE r.name = 'sysadmin' AND m.is_disabled = 0;
PRINT '==== D-23 END ====';
GO

PRINT '==== D-24 BEGIN ====';
PRINT '$ 레지스트리 확장 저장 프로시저 권한(guest·public)';
SELECT 'GRANTEE=' + dp.name COLLATE DATABASE_DEFAULT + ' OBJECT=' + o.name COLLATE DATABASE_DEFAULT + ' PRIV=' + REPLACE(p.permission_name COLLATE DATABASE_DEFAULT, ' ', '_')
FROM master.sys.database_permissions p
JOIN master.sys.database_principals dp ON dp.principal_id = p.grantee_principal_id
JOIN master.sys.all_objects o ON o.object_id = p.major_id
WHERE o.name IN ('xp_regaddmultistring', 'xp_regdeletekey', 'xp_regdeletevalue', 'xp_regenumvalues',
                 'xp_regenumkeys', 'xp_regread', 'xp_regremovemultistring', 'xp_regwrite',
                 'xp_instance_regread', 'xp_instance_regwrite', 'xp_instance_regenumvalues',
                 'xp_instance_regenumkeys', 'xp_instance_regdeletevalue', 'xp_instance_regaddmultistring')
  AND dp.name IN ('public', 'guest') AND p.state IN ('G', 'W')
ORDER BY o.name;
PRINT '==== D-24 END ====';
GO

PRINT '==== D-25 BEGIN ====';
PRINT '$ 버전·누적 업데이트(CU)·빌드 날짜';
SELECT 'DB_VERSION=' + CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(64))
  + ' LEVEL=' + CAST(SERVERPROPERTY('ProductLevel') AS nvarchar(32))
  + ' UPDATE=' + ISNULL(CAST(SERVERPROPERTY('ProductUpdateLevel') AS nvarchar(32)), 'NONE')
  + ' KB=' + ISNULL(CAST(SERVERPROPERTY('ProductUpdateReference') AS nvarchar(32)), 'NONE');
-- @@VERSION 의 빌드 날짜(예: Jul 27 2023)는 영문 월 이름이라 서버 언어(한국어 등)와 무관하게 직접 해석한다
DECLARE @v nvarchar(4000) = @@VERSION;
DECLARE @p int = PATINDEX('%[JFMASOND][aepuco][nbrylgptvc] [0-9 ][0-9] [12][0-9][0-9][0-9]%', @v);
DECLARE @m int = CASE WHEN @p > 0
  THEN (CHARINDEX(SUBSTRING(@v, @p, 3) COLLATE Latin1_General_CI_AS, 'JanFebMarAprMayJunJulAugSepOctNovDec') + 2) / 3 END;
IF @p > 0 AND @m BETWEEN 1 AND 12
  SELECT 'BUILD_DATE=' + CONVERT(char(10), DATEFROMPARTS(
    CAST(SUBSTRING(@v, @p + 7, 4) AS int), @m, CAST(LTRIM(SUBSTRING(@v, @p + 4, 2)) AS int)), 23);
PRINT '==== D-25 END ====';
GO

PRINT '==== D-26 BEGIN ====';
PRINT '$ 로그인 감사 수준·서버 감사(Audit)';
CREATE TABLE #loginconfig (name nvarchar(64), config_value nvarchar(64));
INSERT INTO #loginconfig EXEC master.dbo.xp_loginconfig 'audit level';
SELECT 'LOGIN_AUDIT=' + config_value COLLATE DATABASE_DEFAULT FROM #loginconfig;
DROP TABLE #loginconfig;
SELECT 'SERVER_AUDIT=' + REPLACE(name COLLATE DATABASE_DEFAULT, ' ', '_') + ' ENABLED=' + CAST(is_state_enabled AS varchar(1))
FROM sys.server_audits;
PRINT '==== D-26 END ====';
-- 종료 표시는 메시지(PRINT)가 아닌 결과(SELECT)로 낸다. 일부 sqlcmd 에서 스크립트 맨 마지막
-- 메시지가 -o 결과 파일에 기록되지 않는 현상이 있어(1.0.1·1.0.2 실서버 확인), 뒤에 빈 배치를 하나 더 둔다.
SELECT '[END]';
GO
SET NOCOUNT ON;
GO
