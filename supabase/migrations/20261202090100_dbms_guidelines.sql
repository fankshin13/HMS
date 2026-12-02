-- KISA 「2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」 DBMS(D-01~D-26) 전체 항목.
-- 원문 PDF 에서 항목 코드·분야·중요도·항목명·점검 내용·판단 기준(양호/취약)·조치 방법을 추출해 적재한다.
-- 원문 오기 보정: D-19 취약 기준이 'TRUE로 설정되지 않은 경우'로 적혀 있어 'TRUE로 설정된 경우'로 바로잡았다.
-- 분야: 1. 계정 관리 → account_management, 2. 접근 관리 → access_management,
--       3. 옵션 관리 → option_management, 4. 패치 관리 → patch_management

insert into public.compliance_guidelines (
  item_code, category, name, risk_level, standard_criteria, good_condition, vulnerable_condition, remediation_guide
) values
  ('D-01', 'account_management', '기본 계정의 비밀번호, 정책 등을 변경하여 사용', 'high', 'DBMS 기본 계정의 초기 비밀번호 및 권한 정책을 변경하여 사용하는지 점검', '기본 계정의 초기 비밀번호를 변경하거나 잠금설정한 경우', '기본 계정의 초기 비밀번호를 변경하지 않거나 잠금설정을 하지 않은 경우', '기본(관리자) 계정의 초기 비밀번호 및 권한 정책 변경'),
  ('D-02', 'account_management', '데이터베이스의 불필요 계정을 제거하거나, 잠금설정 후 사용', 'high', 'DBMS에 존재하는 계정 중 DB 관리나 운용에 사용하지 않는 불필요한 계정이 존재하는지 점검', '계정 정보를 확인하여 불필요한 계정이 없는 경우', '인가되지 않은 계정, 퇴직자 계정, 테스트 계정 등 불필요한 계정이 존재하는 경우', '계정별 용도를 파악한 후 불필요한 계정 삭제'),
  ('D-03', 'account_management', '비밀번호 사용 기간 및 복잡도를 기관의 정책에 맞도록 설정', 'high', '기관 정책에 맞게 비밀번호 사용 기간 및 복잡도 설정이 적용되어 있는지 점검', '기관 정책에 맞게 비밀번호 사용 기간 및 복잡도 설정이 적용된 경우', '기관 정책에 맞게 비밀번호 사용 기간 및 복잡도 설정이 적용되지 않은 경우', '기관 정책에 맞게 비밀번호 사용 기간 및 복잡도 정책 설정'),
  ('D-04', 'account_management', '데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 대해서만 허용', 'high', '관리자 권한이 필요한 계정 및 그룹에만 관리자 권한을 부여하였는지 점검', '관리자 권한이 필요한 계정 및 그룹에만 관리자 권한이 부여된 경우', '관리자 권한이 필요 없는 계정 및 그룹에 관리자 권한이 부여된 경우', '관리자 권한이 필요한 계정 및 그룹에만 관리자 권한 부여'),
  ('D-05', 'account_management', '비밀번호 재사용에 대한 제약 설정', 'medium', '비밀번호 변경 시 이전 비밀번호를 재사용할 수 없도록 비밀번호 제약 설정이 되어있는지 점검', '비밀번호 재사용 제한 설정을 적용한 경우', '비밀번호 재사용 제한 설정을 적용하지 않은 경우', 'PASSWORD_REUSE_TIME, PASSWORD_REUSE_MAX 파라미터 설정'),
  ('D-06', 'account_management', 'DB 사용자 계정을 개별적으로 부여하여 사용', 'medium', 'DB 접근 시 사용자별로 서로 다른 계정을 사용하여 접근하는지 점검', '사용자별 계정을 사용하고 있는 경우', '공용 계정을 사용하고 있는 경우', '사용자별 계정 생성 및 권한 부여'),
  ('D-07', 'account_management', 'root 권한으로 서비스 구동 제한', 'medium', '서비스 구동 시 root 계정 또는 root 권한으로 구동되는지 점검', 'DBMS가 root 계정 또는 root 권한이 아닌 별도의 계정 및 권한으로 구동되고 있는 경우', 'DBMS가 root 계정 또는 root 권한으로 구동되고 있는 경우', 'DBMS 구동 계정 변경'),
  ('D-08', 'account_management', '안전한 암호화 알고리즘 사용', 'high', '해시 알고리즘 SHA-256 이상의 암호화 알고리즘을 사용하는지 점검', '해시 알고리즘 SHA-256 이상의 암호화 알고리즘을 사용하고 있는 경우', '해시 알고리즘 SHA-256 미만의 암호화 알고리즘을 사용하고 있는 경우', 'SHA-256 이상의 암호화 알고리즘 적용'),
  ('D-09', 'account_management', '일정 횟수의 로그인 실패 시 이에 대한 잠금정책 설정', 'medium', 'DBMS 설정 중 일정 횟수의 로그인 실패 시 계정 잠금 정책에 대한 설정이 되어있는지 점검', '로그인 시도 횟수를 제한하는 값을 설정한 경우', '로그인 시도 횟수를 제한하는 값을 설정하지 않은 경우', '로그인 시도 횟수 제한 값 설정'),
  ('D-10', 'access_management', '원격에서 DB 서버로의 접속 제한', 'high', '지정된 IP주소만 DB 서버에 접근 가능하도록 설정되어 있는지 점검', 'DB 서버에 지정된 IP주소에서만 접근 가능하도록 제한한 경우', 'DB 서버에 지정된 IP주소에서만 접근 가능하도록 제한하지 않은 경우', 'DB 서버에 대해 지정된 IP주소에서만 접근 가능하도록 설정'),
  ('D-11', 'access_management', 'DBA 이외의 인가되지 않은 사용자가 시스템 테이블에 접근할 수 없도록 설정', 'high', '시스템 테이블에 일반 사용자 계정이 접근할 수 없도록 설정되어 있는지 점검', '시스템 테이블에 DBA만 접근 가능하도록 설정되어 있는 경우', '시스템 테이블에 DBA 외 일반 사용자 계정이 접근 가능하도록 설정되어 있는 경우', '시스템 테이블에 일반 사용자 계정이 접근할 수 없도록 설정'),
  ('D-12', 'access_management', '안전한 리스너 비밀번호 설정 및 사용', 'high', '오라클 데이터베이스 Listener의 비밀번호 설정 여부 점검', 'Listener의 비밀번호가 설정된 경우', 'Listener의 비밀번호가 설정되어 있지 않은 경우', 'Listener 비밀번호 설정'),
  ('D-13', 'access_management', '불필요한 ODBC/OLE-DB 데이터 소스와 드라이브를 제거하여 사용', 'medium', '사용하지 않는 불필요한 ODBC/OLE-DB가 설치되어 있는지 점검', '불필요한 ODBC/OLE-DB가 설치되지 않은 경우', '불필요한 ODBC/OLE-DB가 설치된 경우', '불필요한 ODBC/OLE-DB 제거'),
  ('D-14', 'access_management', '데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정', 'medium', '데이터베이스의 주요 파일들에 대해 관리자를 제외한 일반 사용자의 파일 수정 권한을 제거하였는지 점검', '주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거한 경우', '주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거하지 않은 경우', '주요 설정 파일 및 디렉터리의 권한 설정 변경'),
  ('D-15', 'access_management', '관리자 이외의 사용자가 오라클 리스너의 접속을 통해 리스너 로그 및 trace 파일에 대한 변경 제한', 'low', 'Listener 관련 설정 파일의 접근 권한을 관리자만 가능하게 하고 Listener 파라미터의 변경 방지에 대한 옵션 설정 여부 점검', 'Listener 관련 설정 파일에 대한 권한이 관리자로 설정되어 있으며, Listener로 파라미터를 변경할 수 없게 옵션이 설정된 경우', 'Listener 관련 설정 파일에 대한 권한이 일반 사용자로 설정되어 있고, Listener로 파라미터를 변경할 수 없게 옵션이 설정되지 않은 경우', '주요 파일 및 로그 파일에 대한 권한을 관리자로 제한'),
  ('D-16', 'access_management', 'Windows 인증 모드 사용', 'low', 'DB 로그인 시 Windows 인증 모드 적절성 점검', 'Windows 인증 모드를 사용하고 sa 계정이 비활성화되어 있는 경우 sa 계정 활성화 시 강력한 암호 정책을 설정한 경우', '혼합 인증 모드를 사용하고, 활성화된 sa 계정에 대한 강력한 암호 정책 설정을 하지 않은 경우', 'Windows 인증 모드 사용'),
  ('D-17', 'option_management', 'Audit Table은 데이터베이스 관리자 계정으로 접근하도록 제한', 'low', 'Audit Table 접근 권한이 관리자 계정으로 제한되고 있는지 점검', 'Audit Table 접근 권한이 관리자 계정으로 설정한 경우', 'Audit Table 접근 권한이 일반 계정으로 설정한 경우', 'Audit Table 접근 권한을 관리자 계정으로 제한'),
  ('D-18', 'option_management', '응용프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정', 'high', '응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정되어 있는지 점검', 'DBA 계정의 Role이 Public으로 설정되지 않은 경우', 'DBA 계정의 Role이 Public으로 설정된 경우', 'DBA 계정의 Role 설정에서 Public 그룹 권한 취소'),
  ('D-19', 'option_management', 'OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES를 FALSE로 설정', 'high', 'OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES가 FALSE로 설정이 적용되어 있는지 점검', 'OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES 설정이 FALSE로 설정된 경우', 'OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES 중 하나라도 TRUE로 설정된 경우', 'OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES 설정을 FALSE로 변경'),
  ('D-20', 'option_management', '인가되지 않은 Object Owner의 제한', 'low', 'Object Owner가 인가된 계정에게만 존재하는지 점검', 'Object Owner가 SYS, SYSTEM, 관리자 계정 등으로 제한된 경우', 'Object Owner가 일반 사용자에게도 존재하는 경우', 'Object Owner를 SYS, SYSTEM, 관리자 계정으로 제한 설정'),
  ('D-21', 'option_management', '인가되지 않은 GRANT OPTION 사용 제한', 'medium', '일반 사용자에게 GRANT OPTION이 ROLE에 의하여 부여되어 있는지 점검', 'WITH_GRANT_OPTION이 ROLE에 의하여 설정된 경우', 'WITH_GRANT_OPTION이 ROLE에 의하여 설정되지 않은 경우', 'WITH_GRANT_OPTION이 ROLE에 의하여 설정되도록 변경'),
  ('D-22', 'option_management', '데이터베이스의 자원 제한 기능을 TRUE로 설정', 'low', 'RESOURCE_LIMIT 값이 TRUE로 설정되어 있는지 점검', 'RESOURCE_LIMIT 설정이 TRUE로 되어있는 경우', 'RESOURCE_LIMIT 설정이 FALSE로 되어있는 경우', 'RESOURCE_LIMIT 설정을 TRUE로 설정 변경'),
  ('D-23', 'option_management', 'xp_cmdshell 사용 제한', 'high', 'xp_cmdshell의 사용 여부 점검', 'xp_cmdshell이 비활성화 되어 있거나, 활성화 되어 있으면 다음의 조건을 모두 만족하는 경우 1. public의 실행(Execute) 권한이 부여되어 있지 않은 경우 2. 서비스 계정(애플리케이션 연동)에 sysadmin 권한이 부여되어 있지 않은 경우', 'xp_cmdshell이 활성화 되어 있고, 양호의 조건을 만족하지 않는 경우', 'xp_cmdshell 설정 값을 0 또는 False로 설정'),
  ('D-24', 'option_management', 'Registry Procedure 권한 제한', 'high', 'Registry Procedure의 권한 설정 확인 및 점검', '제한이 필요한 시스템 확장 저장 프로시저들이 DBA 외 guest/public에게 부여되지 않은 경우', '제한이 필요한 시스템 확장 저장 프로시저들이 DBA 외 guest/public에게 부여된 경우', 'guest/public에게 부여된 시스템 확장 저장 프로시저 권한 제거'),
  ('D-25', 'patch_management', '주기적 보안 패치 및 벤더 권고 사항 적용', 'high', '안전한 버전의 데이터베이스를 사용하고 있는지 점검', '보안 패치가 적용된 버전을 사용하는 경우', '보안 패치가 적용되지 않는 버전을 사용하는 경우', '보안 패치가 적용된 버전으로 업데이트'),
  ('D-26', 'patch_management', '데이터베이스의 접근, 변경, 삭제 등의 감사 기록이 기관의 감사 기록 정책에 적합하도록 설정', 'high', '감사 기록 정책 설정이 기관 정책에 적합하게 설정되어 있는지 점검', 'DBMS의 감사 로그 저장 정책이 수립되어 있으며, 정책 설정이 적용된 경우', 'DBMS에 대한 감사 로그 저장을 하지 않거나, 정책 설정이 적용되지 않은 경우', 'DBMS에 대한 감사 로그 저장 정책 수립, 적용')
on conflict (item_code) do update
  set category = excluded.category, name = excluded.name, risk_level = excluded.risk_level,
      standard_criteria = excluded.standard_criteria, good_condition = excluded.good_condition,
      vulnerable_condition = excluded.vulnerable_condition, remediation_guide = excluded.remediation_guide;
