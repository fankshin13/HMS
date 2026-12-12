-- 웹 애플리케이션(URL) 취약점 진단.
-- 기준: KISA 「2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」 10장 Web Application(웹)
--       21개 항목(모두 중요도 상). 항목 코드는 WA-01~WA-21, 가이드 코드(CI·SI…)는 ref_code 에 둔다.
--       (WEB-01~WEB-26 은 웹 서버 설정 점검으로 이미 쓰고 있다.)
-- 진단 방식: 진단자가 도구로 직접 점검한 뒤 화면에서 URL별·항목별 판정과 발견 내용(페이지 메뉴·URI·
--       파라미터·내용 요약·해결 방안·재현 절차·화면 캡처)을 입력한다. 결과 파일 업로드·자동 판정은 없다.
-- 흐름: 웹 진단 차수 만들기(kind 'web', 상태 parsing = 입력 중) → 판정·발견 내용 입력 → 점검 완료
--       (위험 점수 계산, 상태 completed → 기존 트리거로 조치 과제 생성). 완료 뒤 판정 변경은 기존
--       '판정 변경'(apply_item_override, 감사 기록)으로 하고, 이행점검 결과는 별도로 기록한다.
-- 자산: os_type 'webapp', hostname 은 정규화한 URL(스킴·질의 문자열·끝의 / 제외, 호스트는 소문자).

-- ---------------------------------------------------------------------------
-- 기준표
-- ---------------------------------------------------------------------------
alter table public.compliance_guidelines
  add column ref_code varchar(10) check (ref_code is null or ref_code ~ '^[A-Z]{2,10}$');

insert into public.compliance_guidelines (
  item_code, category, name, risk_level, standard_criteria, good_condition, vulnerable_condition, remediation_guide,
  ref_code
) values
  ('WA-01', 'web_application', '코드 인젝션 (Code Injection)', 'high',
   '웹 애플리케이션 내 다양한 인젝션 공격(LDAP, 운영체제 명령 실행, SSI, XPATH, XML, SSTI 인젝션 등)에 대해 외부 입력값이 쿼리나 명령어로 삽입되어 비인가된 접근이나 코드 실행의 가능 유무 점검',
   '임의의 입력값에 대하여 철저한 검증이 이루어져, 허용되지 않은 값이 필터링되고 허용된 값만 처리되는 경우',
   '임의의 입력값에 대하여 검증 없이 명령이 실행되는 경우',
   '화이트리스트 방식으로 쿼리를 허용된 값만 처리하고, 특수 문자에 대해 입력값 검증', 'CI'),
  ('WA-02', 'web_application', 'SQL 인젝션 (SQL Injection)', 'high',
   '웹 애플리케이션 내 입력값이 SQL 쿼리에 삽입되어 비인가된 데이터베이스 접근과 조작 가능 여부 점검',
   '임의로 작성된 SQL 쿼리 입력에 대한 적절한 검증을 통해 비정상적인 쿼리가 실행되지 않도록 하는 경우',
   '임의로 작성된 SQL 쿼리 입력에 대한 검증이 이루어지지 않아 비정상적인 쿼리가 실행되는 경우',
   '소스코드 내 SQL 쿼리를 입력값으로 받는 함수나 코드를 사용할 경우, 임의의 SQL 쿼리 입력에 대한 검증 로직을 구현하여 서버에 검증되지 않는 SQL 쿼리요청 시 에러 페이지가 아닌 정상 페이지가 반환되도록 필터링 처리하고 웹방화벽에 SQL 인젝션 관련 룰셋을 적용하여 SQL 인젝션 공격을 차단함', 'SI'),
  ('WA-03', 'web_application', '디렉터리 인덱싱', 'high',
   '웹 애플리케이션 서버 내 디렉터리 인덱싱 취약점 존재 여부 점검',
   '디렉터리 파일 리스트가 노출되지 않는 경우',
   '디렉터리 파일 리스트가 노출되는 경우',
   '웹 애플리케이션 서버 설정을 변경하여 디렉터리 파일 리스트가 노출되지 않도록 설정', 'DI'),
  ('WA-04', 'web_application', '에러 페이지 적용 미흡', 'high',
   '웹 애플리케이션 에러 페이지 내 불필요한 정보 노출 여부 점검',
   '에러 발생 시 자체 정의 에러 페이지를 출력하여 과도한 정보가 노출되지 않는 경우',
   '에러 발생 시 기본 에러 페이지가 출력되며, 해당 페이지에 불필요한 정보(서버 버전 정보, 시스템 경로, 스택 트레이스 등)가 노출되는 경우',
   '웹 애플리케이션 서버 내 사용자 정의 에러 페이지를 적용함으로써 불필요한 정보 노출을 방지', 'EP'),
  ('WA-05', 'web_application', '정보 누출', 'high',
   '웹 애플리케이션 내 중요 정보(개인정보, 금융 정보 등) 및 불필요한 정보(주석 내 디버깅 정보, 초기 샘플페이지, 백업 파일 등)의 노출 여부 점검',
   '중요 정보가 마스킹 처리되어 있으며, 서비스 운영 및 서버 사이드의 구조를 파악할 수 있는 불필요한 정보가 노출되지 않는 경우',
   '중요 정보가 평문으로 노출되거나, 서비스 운영 및 서버 사이드의 구조를 파악할 수 있는 과도한 정보가 노출되는 경우',
   '중요 정보를 마스킹 처리하고, 샘플 페이지나 불필요한 정보를 제공하는 요소를 삭제하여 과도한 정보 노출을 최소화함으로써 민감 정보와 내부 시스템 구조의 노출을 방지함', 'IL'),
  ('WA-06', 'web_application', '크로스사이트 스크립트', 'high',
   '웹 애플리케이션 내 악성 스크립트가 다른 사용자의 브라우저에서 실행되는 취약점 존재 여부 점검',
   '사용자 입력값에 대해 검증 및 필터링이 이루어져, 악의적인 스크립트가 실행되지 않는 경우',
   '사용자 입력값에 대한 검증 및 필터링이 이루어지지 않으며, HTML 코드가 입력 및 실행되는 경우',
   '특수문자에 대해 필터링 처리와 출력값 인코딩(HTML 엔티티, 이스케이프 등)을 적용하여 악성 스크립트 실행을 방지하며, 부득이하게 HTML 코드를 사용해야 하는 경우 화이트리스트 방식을 적용해 허용된 HTML 코드만 처리하도록 설정', 'XS'),
  ('WA-07', 'web_application', '크로스사이트 요청 위조(CSRF)', 'high',
   '웹 애플리케이션 내 사용자의 인증 세션을 악용하여 의도하지 않은 위조 요청 가능 여부 점검',
   '중요한 요청(비밀번호 변경, 송금 등)에 대해 CSRF 방어 토큰이 적용되어 있으며, 토큰 검증이 정상적으로 수행되는 경우',
   '중요한 요청에 대해 CSRF 토큰이 없거나, 토큰 검증을 수행하지 않아 인증된 사용자의 요청 위조가 가능한 경우',
   '중요한 요청에는 CSRF 방어 토큰을 포함하고, 서버 측에서 해당 토큰의 유효성을 검증하도록 설정하며, Referer/Origin 헤더 검증 및 SameSite 쿠키 옵션을 활용하여 불필요한 외부 도메인 요청이 차단되도록 구성', 'CF'),
  ('WA-08', 'web_application', '서버사이드 요청 위조(SSRF)', 'high',
   '입력값을 통해 외부에서 직접적인 접근이 제한된 내부 서버 자원에 접근하여 악의적인 요청을 처리하거나 중요 정보의 유출 여부 점검',
   '외부 입력값이 화이트리스트 방식으로 검증되어, 허용된 URL 또는 IP 범위 내에서만 처리될 경우',
   '외부 입력값이 검증이 이루어지지 않고 처리되어 허용되지 않는 자원에 임의적인 접근 및 요청이 가능한 경우',
   '입력값 검증 및 화이트리스트를 적용하여 허용된 URL과 IP주소만 접근 가능하도록 설정하며, 네트워크를 분리하여 내부 자원에 대한 비인가 접근을 차단', 'SF'),
  ('WA-09', 'web_application', '약한 비밀번호 정책', 'high',
   '웹 애플리케이션 내 로그인 폼 등 비밀번호를 설정하는 단계에서 약한 강도의 문자열 사용 여부를 점검하고, 비밀번호 복잡성 요구사항(최소 길이, 대문자 및 소문자, 숫자 및 특수문자 포함 등)을 준수 여부 점검',
   '관리자 및 사용자 계정의 비밀번호가 유추하기 어려운 값으로 설정되어 있거나 높은 복잡성의 비밀번호 정책이 설정되어 있는 경우',
   '관리자 및 사용자 계정의 비밀번호가 유추하기 쉬운 값으로 설정되어 있거나 낮은 복잡성의 비밀번호 정책이 설정되어 있는 경우',
   '높은 복잡성의 비밀번호 설정 기준을 확립하며, 계정 및 비밀번호의 체크 로직 추가 구현', 'BF'),
  ('WA-10', 'web_application', '불충분한 인증 절차', 'high',
   '중요 페이지 접근 시 추가 인증 절차 존재 여부 및 인증 로직 우회 여부 점검',
   '중요 정보 페이지 접근 시 추가 인증 절차가 존재하며, 인증 로직이 서버 사이드에서 구현되어 우회가 불가능한 경우',
   '중요 정보 페이지 접근 시 추가 인증 절차가 존재하지 않거나, 인증 로직 우회가 가능하여 비인가자가 접근 가능할 경우',
   '중요 페이지에 대한 추가 인증 절차를 도입하고, 서버 사이드에서 인증 여부를 검증하는 로직 구현', 'IA'),
  ('WA-11', 'web_application', '불충분한 권한 검증', 'high',
   '타 사용자의 권한을 탈취하여 민감한 데이터 접근 및 수정 가능 여부 점검',
   '중요 페이지에 사용자 검증 로직이 구현되어 있어, 타 사용자의 권한 탈취가 제한된 경우',
   '중요 페이지에 사용자 검증 로직이 미흡하여, 타 사용자의 권한 탈취가 가능한 경우',
   '접근 제어가 필요한 모든 페이지에 서버 사이드 방식 사용자 권한 검증 로직 구현', 'IN'),
  ('WA-12', 'web_application', '취약한 비밀번호 복구 절차', 'high',
   '비밀번호 복구 기능 사용 시, 단순 정보(이름, 사번, 아이디 등)만을 활용하거나 SMS나 이메일 인증 시 발급되는 임시 비밀번호가 동일하거나 유추 가능 여부 점검',
   '비밀번호 재설정 시 난수를 이용하여, 인증된 사용자 메일이나 SMS로 임시 비밀번호 또는 비밀번호 재설정을 위한 링크가 전송될 경우',
   '비밀번호 재설정 시 일정 패턴으로 재설정되고 웹 사이트 화면에 바로 출력될 경우',
   '비밀번호 복구 로직을 강화하고, 인증된 사용자 메일이나 SMS에서만 재설정된 비밀번호를 확인할 수 있도록 하여 비인가자가 비밀번호를 획득하지 못하도록 조치', 'PR'),
  ('WA-13', 'web_application', '프로세스 검증 누락', 'high',
   '서비스 제공에 필요한 사용자 입력 및 실행단계의 흐름에 대한 검증의 적절성 여부 점검',
   '프로세스에 대한 검증이 존재하며, 악의적인 행위(URL 직접 접근, Javascript 로직 변조 등)를 통하여 논리 오류가 발생하지 않는 경우',
   '프로세스에 대한 검증이 미흡하여, 논리 오류를 통한 의도된 기능이 왜곡되거나 보안 취약점이 노출되는 경우',
   '프로세스 검증이 필요한 경우 각 프로세스에 대한 체크 로직 구현', 'PV'),
  ('WA-14', 'web_application', '악성 파일 업로드', 'high',
   '웹 애플리케이션 내 업로드 기능 이용 시 악성 파일의 업로드 및 실행 가능 여부 점검',
   '업로드되는 파일에 대한 확장자 검증이 이루어지는 경우',
   '업로드되는 파일에 대한 확장자 검증이 이루어지지 않고 업로드 경로 접근 시 정상적으로 실행이 가능한 경우',
   '업로드되는 파일에 대한 확장자 검증 및 실행 권한 제거', 'FU'),
  ('WA-15', 'web_application', '파일 다운로드', 'high',
   '웹 사이트에서 허용된 경로 외 다른 경로의 파일 접근 및 다운로드 가능 여부 점검',
   '입력값이 검증되어 허용된 경로와 파일만 접근 가능하고, 경로 조작 및 임의 시스템 파일 다운로드가 불가능하며, 다운로드 디렉터리 외의 접근과 상위 디렉터리 접근이 차단된 경우',
   '입력값이 검증없이 처리되어 임의의 경로로 접근이 가능하거나 비인가된 파일을 다운로드할 수 있는 경우',
   '다운로드 시 허용된 경로 이외의 디렉터리와 파일에 접근할 수 없도록 구현하고, 서버 사이드에서 ../..와 같은 경로 이동 관련 문자열에 대해 입력값 검증을 수행하여 비인가된 접근을 차단함', 'FD'),
  ('WA-16', 'web_application', '불충분한 세션 관리', 'high',
   '세션 만료 기간 설정, 예측 가능한 세션 ID 생성, 고정된 세션 ID 발행 등 세션 관리 정책을 점검하고, 인증 토큰(JWT 등) 사용 시에도 안전한 서명 알고리즘 사용 여부, 안전한 비밀 키 사용 여부, 토큰 만료 등의 정책 점검',
   '추측 불가능한 세션 ID가 발급되고, 세션 종료 시간이 설정되어 있는 경우',
   '세션 ID가 일정한 패턴으로 발급되거나 세션 종료 시간이 설정되지 않아 세션 재사용이 가능한 경우',
   '추측 불가능한 세션 ID가 발급되도록 로직을 구현하고, 세션 종료 시간 설정 또는 자동 로그아웃 기능을 구현하여 사이트 특성에 맞게 적정 시간을 설정', 'IS'),
  ('WA-17', 'web_application', '데이터 평문 전송', 'high',
   '서버와 클라이언트 간 통신 시 데이터의 암호화 여부 점검',
   '중요 정보 전송구간에 암호화 통신이 적용된 경우',
   '중요 정보 전송구간에 암호화 통신이 이루어지지 않는 경우',
   '사이트의 중요 정보 전송구간(로그인, 회원가입, 회원정보관리, 게시판 등)에 대하여 암호화 통신(https, 애플리케이션방식) 적용', 'SN'),
  ('WA-18', 'web_application', '쿠키 변조', 'high',
   '쿠키 변조를 통한 임의의 타 사용자 권한 탈취 여부 점검',
   '쿠키를 사용하지 않고 서버 사이드 세션을 사용하고 있거나, 쿠키를 사용하는 경우 안전한 알고리즘(SEED, 3DES, AES)이 적용되어 있는 경우',
   '안전한 알고리즘이 적용되지 않은 쿠키를 사용하거나, 쿠키로만 인증 및 권한 부여를 적용하는 경우',
   '쿠키 대신 서버 사이드 세션 방식을 사용하거나, 쿠키를 통해 인증 등 중요한 기능을 구현해야 하는 경우 안전한 알고리즘(SEED, 3DES, AES 등)을 적용', 'CC'),
  ('WA-19', 'web_application', '관리자 페이지 노출', 'high',
   '유추 가능한 URL 또는 설계상의 오류로 인해 관리자 페이지 및 메뉴에 접근 가능 여부 점검',
   '유추하기 쉬운 URL로 관리자 페이지 접근이 불가능한 경우',
   '유추하기 쉬운 URL로 관리자 페이지 접근 또는 계정 로그인이 가능한 경우',
   '유추하기 어려운 이름(포트 번호 변경 포함)으로 관리자 페이지를 변경하여 비인가자가 접근할 수 없도록 하고, 근본적인 해결을 위해 지정된 IP만 관리자 페이지에 접근할 수 있도록 제한함. 단, 부득이하게 관리자 페이지를 외부에 노출해야 하는 경우, 관리자 페이지 로그인 시 2차 인증(OTP, VPN, 인증서 등)을 적용', 'AE'),
  ('WA-20', 'web_application', '자동화 공격', 'high',
   '웹 애플리케이션의 특정 프로세스(로그인 시도, 게시글 등록, SMS 발송 등)에 대한 반복적인 요청 시 통제 여부를 확인하여, 자동화 공격(봇 공격 등)을 방지 여부 점검',
   '웹 애플리케이션의 특정 프로세스에 대한 반복적인 요청 시 통제가 적절한 경우',
   '웹 애플리케이션의 특정 프로세스에 대한 반복적인 요청 시 통제가 미흡한 경우',
   '웹 애플리케이션의 특정 프로세스에 대한 대량 사용을 통제하는 로직을 구현하고, 웹 방화벽의 룰셋을 설정하여 대량의 불특정 프로세스 요청을 차단', 'AU'),
  ('WA-21', 'web_application', '불필요한 Method 악용', 'high',
   'PUT, DELETE, TRACE 등 불필요한 HTTP 메소드의 악용 여부 확인',
   '웹 애플리케이션에 불필요한 메소드(PUT, DELETE, TRACE, CONNECT 등)로 변조한 요청 패킷 전송 시 해당 메소드를 통하여 임의의 행위로부터 악용이 제한되는 경우',
   '웹 애플리케이션에 불필요한 메소드(PUT, DELETE, TRACE, CONNECT 등)로 변조한 요청 패킷 전송 시 해당 메소드를 통하여 임의의 행위에 대한 악용이 가능한 경우',
   'WEB/WAS의 설정파일을 변경하여 불필요한 메소드의 사용을 제한', 'WM')
on conflict (item_code) do update
  set category = excluded.category, name = excluded.name, risk_level = excluded.risk_level,
      standard_criteria = excluded.standard_criteria, good_condition = excluded.good_condition,
      vulnerable_condition = excluded.vulnerable_condition, remediation_guide = excluded.remediation_guide,
      ref_code = excluded.ref_code;

-- ---------------------------------------------------------------------------
-- URL 정규화: 스킴(http:// 등)·질의 문자열·#·끝의 / 를 빼고 호스트만 소문자로 바꾼다. 형식이 틀리면 null.
-- ---------------------------------------------------------------------------
create function private.normalize_web_url(p_url text)
returns text
language plpgsql
immutable
set search_path = ''
as $$
declare
  v text := btrim(coalesce(p_url, ''));
  v_host text;
  v_path text;
begin
  v := regexp_replace(v, '^[A-Za-z][A-Za-z0-9+.-]*://', '');
  v := regexp_replace(v, '[?#].*$', '');
  v := regexp_replace(v, '/+$', '');
  v_host := split_part(v, '/', 1);
  v_path := substr(v, char_length(v_host) + 1);
  if v_host !~ '^[A-Za-z0-9가-힣]([A-Za-z0-9가-힣.-]*[A-Za-z0-9가-힣])?(:[0-9]{1,5})?$'
     or v_path ~ '[[:space:][:cntrl:]\\]' then
    return null;
  end if;
  v := lower(v_host) || v_path;
  if char_length(v) > 255 then
    return null;
  end if;
  return v;
end;
$$;
revoke all on function private.normalize_web_url(text) from public;

-- ---------------------------------------------------------------------------
-- 진단 차수 종류: script(결과 파일 업로드) / web(화면 입력). 웹 차수는 결과 파일을 받지 않으므로
-- 대기열(queued)로 가지 않는다(추가 업로드가 웹 차수에 섞이지 않도록 막는다).
-- ---------------------------------------------------------------------------
alter table public.assessment_runs
  add column kind text not null default 'script' check (kind in ('script', 'web'));
alter table public.assessment_runs
  add constraint assessment_runs_web_not_queued check (kind = 'script' or status <> 'queued');

-- ---------------------------------------------------------------------------
-- 발견 내용(취약 판정 1건당 1개)과 재현 절차(순서대로, 화면 캡처 선택)
-- ---------------------------------------------------------------------------
create table public.web_findings (
  result_id uuid primary key,
  tenant_id uuid not null,
  assessment_run_id uuid not null,
  page_menu varchar(300) not null default '',
  uris text not null default '' check (char_length(uris) <= 4000),
  parameters text not null default '' check (char_length(parameters) <= 2000),
  summary varchar(1000) not null default '',
  remediation text not null default '' check (char_length(remediation) <= 2000),
  note varchar(1000) not null default '',
  recheck_status public.item_status check (recheck_status is null or recheck_status in ('good', 'vulnerable')),
  rechecked_at timestamptz,
  rechecked_by uuid,
  updated_by uuid not null,
  updated_at timestamptz not null default now(),
  constraint web_findings_result_fk foreign key (result_id, tenant_id)
    references public.inspection_item_results (id, tenant_id) on delete cascade,
  constraint web_findings_run_fk foreign key (assessment_run_id, tenant_id)
    references public.assessment_runs (id, tenant_id) on delete cascade,
  constraint web_findings_updated_by_fk foreign key (updated_by, tenant_id) references public.users (id, tenant_id),
  constraint web_findings_rechecked_by_fk foreign key (rechecked_by, tenant_id) references public.users (id, tenant_id),
  constraint web_findings_recheck_pair check ((recheck_status is null) = (rechecked_at is null))
);
create index web_findings_run_idx on public.web_findings (assessment_run_id, tenant_id);
create index web_findings_tenant_idx on public.web_findings (tenant_id);
create index web_findings_updated_by_idx on public.web_findings (updated_by, tenant_id);
create index web_findings_rechecked_by_idx on public.web_findings (rechecked_by, tenant_id);

create table public.web_finding_steps (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null,
  result_id uuid not null references public.web_findings (result_id) on delete cascade,
  ord smallint not null check (ord between 1 and 30),
  description varchar(1000) not null check (char_length(btrim(description)) > 0),
  image_path varchar(300),
  constraint web_finding_steps_order unique (result_id, ord)
);
create index web_finding_steps_tenant_idx on public.web_finding_steps (tenant_id);

alter table public.web_findings enable row level security;
alter table public.web_finding_steps enable row level security;
revoke all on table public.web_findings, public.web_finding_steps from public, anon, authenticated, service_role;
grant select on public.web_findings, public.web_finding_steps to authenticated;
grant select on public.web_findings, public.web_finding_steps to service_role;
create policy web_findings_select_member on public.web_findings
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));
create policy web_finding_steps_select_member on public.web_finding_steps
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));

-- 화면 캡처 저장소: web-findings/<tenant_id>/<run_id>/<uuid>.png|jpg (PNG·JPEG, 10MB)
-- 올리기는 소유자·작업자, 경로의 차수가 같은 워크스페이스의 웹 차수일 때만. 덮어쓰기·삭제 정책은 두지 않는다.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('web-findings', 'web-findings', false, 10485760, array['image/png', 'image/jpeg'])
on conflict (id) do nothing;

create policy web_findings_insert_operator on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'web-findings'
    and (select private.has_tenant_role(
      private.try_uuid((storage.foldername(name))[1]),
      array['owner', 'operator']::public.user_role[]
    ))
    and exists (
      select 1 from public.assessment_runs r
      where r.id = private.try_uuid((storage.foldername(name))[2])
        and r.tenant_id = private.try_uuid((storage.foldername(name))[1])
        and r.kind = 'web' and r.deleted_at is null
    )
  );

create policy web_findings_select_member on storage.objects
  for select to authenticated
  using (
    bucket_id = 'web-findings'
    and (select private.is_tenant_member(private.try_uuid((storage.foldername(name))[1])))
  );

-- ---------------------------------------------------------------------------
-- 공통: 호출자(소유자·작업자) 확인
-- ---------------------------------------------------------------------------
create function private.web_operator(p_tenant_id uuid)
returns uuid
language sql
stable
security definer
set search_path = ''
as $$
  select u.id from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role in ('owner', 'operator');
$$;
revoke all on function private.web_operator(uuid) from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 웹 자산(URL) 등록: 같은 URL 이 있으면 그 자산을 쓰고, 비어 있지 않은 공인 IP·서비스명만 갱신한다.
-- ---------------------------------------------------------------------------
create function public.upsert_webapp_asset(p_tenant_id uuid, p_url text, p_ip text default null,
  p_service_name text default null)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid := private.web_operator(p_tenant_id);
  v_url text := private.normalize_web_url(p_url);
  v_ip text := nullif(btrim(coalesce(p_ip, '')), '');
  v_name text := nullif(btrim(coalesce(p_service_name, '')), '');
  v_asset public.assets%rowtype;
begin
  if v_user is null then
    raise exception '웹 자산을 등록할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if v_url is null then
    raise exception 'URL 형식이 올바르지 않습니다(예: www.example.com/admin)' using errcode = 'invalid_parameter_value';
  end if;
  if v_ip is not null and (char_length(v_ip) > 45 or private.try_inet(v_ip) is null) then
    raise exception '공인 IP 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
  end if;
  if v_name is not null and (char_length(v_name) > 100 or v_name ~ '[[:cntrl:]]') then
    raise exception '서비스명은 100자 이하, 한 줄이어야 합니다' using errcode = 'invalid_parameter_value';
  end if;

  select a.* into v_asset from public.assets a
  where a.tenant_id = p_tenant_id and lower(a.hostname) = lower(v_url)
  for update;
  if v_asset.id is not null and v_asset.os_type <> 'webapp' then
    raise exception '같은 이름의 다른 종류 자산이 있습니다' using errcode = 'unique_violation';
  end if;
  if v_asset.id is null then
    insert into public.assets (tenant_id, hostname, ip_address, os_type, purpose)
    values (p_tenant_id, v_url, v_ip, 'webapp', v_name)
    returning id into v_asset.id;
  elsif v_ip is not null or v_name is not null then
    update public.assets
    set ip_address = coalesce(v_ip, ip_address), purpose = coalesce(v_name, purpose), updated_at = now()
    where id = v_asset.id;
  end if;
  return v_asset.id;
end;
$$;

-- ---------------------------------------------------------------------------
-- 웹 진단 차수 만들기: 대상 URL 마다 21개 항목을 '양호'로 채워 둔다(취약·해당없음으로 바꿔 입력).
-- ---------------------------------------------------------------------------
create function public.create_web_assessment(p_tenant_id uuid, p_title text, p_asset_ids uuid[])
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid := private.web_operator(p_tenant_id);
  v_title text := btrim(coalesce(p_title, ''));
  v_ids uuid[];
  v_run uuid;
begin
  if v_user is null then
    raise exception '웹 진단을 만들 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if char_length(v_title) not between 1 and 200 then
    raise exception '진단명은 1~200자로 입력해 주세요' using errcode = 'invalid_parameter_value';
  end if;
  select coalesce(array_agg(distinct x), '{}') into v_ids from unnest(coalesce(p_asset_ids, '{}')) x;
  if cardinality(v_ids) not between 1 and 200 then
    raise exception '점검 대상 URL 을 1~200개 골라 주세요' using errcode = 'invalid_parameter_value';
  end if;
  if (select count(*) from public.assets a
      where a.id = any (v_ids) and a.tenant_id = p_tenant_id and a.os_type = 'webapp') <> cardinality(v_ids) then
    raise exception '웹 자산(URL)이 아닌 대상이 있습니다' using errcode = 'invalid_parameter_value';
  end if;

  insert into public.assessment_runs (tenant_id, title, status, kind, total_assets, started_at)
  values (p_tenant_id, v_title, 'parsing', 'web', cardinality(v_ids), now())
  returning id into v_run;
  insert into public.inspection_item_results (tenant_id, assessment_run_id, asset_id, item_code, auto_status, final_status)
  select p_tenant_id, v_run, a, g.item_code, 'good', 'good'
  from unnest(v_ids) a
  cross join public.compliance_guidelines g
  where g.category = 'web_application';
  return v_run;
end;
$$;

-- 입력 중인 웹 차수 확인(잠금)
create function private.web_draft_run(p_run_id uuid)
returns public.assessment_runs
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_run public.assessment_runs%rowtype;
begin
  select r.* into v_run from public.assessment_runs r
  where r.id = p_run_id and r.kind = 'web' and r.deleted_at is null
  for update;
  if v_run.id is null or private.web_operator(v_run.tenant_id) is null then
    raise exception '웹 진단 차수가 없거나 수정할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  return v_run;
end;
$$;
revoke all on function private.web_draft_run(uuid) from public, anon, authenticated;

-- 대상 URL 추가·빼기(입력 중일 때만)
create function public.set_web_assessment_target(p_run_id uuid, p_asset_id uuid, p_include boolean)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_run public.assessment_runs := private.web_draft_run(p_run_id);
begin
  if v_run.status <> 'parsing' then
    raise exception '점검을 완료한 차수는 대상을 바꿀 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  if not exists (select 1 from public.assets a
                 where a.id = p_asset_id and a.tenant_id = v_run.tenant_id and a.os_type = 'webapp') then
    raise exception '웹 자산(URL)이 아닙니다' using errcode = 'invalid_parameter_value';
  end if;
  if coalesce(p_include, false) then
    insert into public.inspection_item_results (tenant_id, assessment_run_id, asset_id, item_code, auto_status, final_status)
    select v_run.tenant_id, v_run.id, p_asset_id, g.item_code, 'good', 'good'
    from public.compliance_guidelines g
    where g.category = 'web_application'
    on conflict (assessment_run_id, asset_id, item_code) do nothing;
  else
    delete from public.inspection_item_results
    where assessment_run_id = v_run.id and asset_id = p_asset_id;
  end if;
  update public.assessment_runs
  set total_assets = (select count(distinct i.asset_id) from public.inspection_item_results i
                      where i.assessment_run_id = v_run.id),
      updated_at = now()
  where id = v_run.id;
end;
$$;

-- ---------------------------------------------------------------------------
-- 판정·발견 내용 저장.
--   입력 중: 판정(양호·취약·해당없음)을 바꿀 수 있다. 취약이 아니면 발견 내용을 지운다.
--   완료 뒤: 판정은 '판정 변경'으로만 바꾸고(p_status 는 현재 판정과 같아야 함), 취약 항목의 발견 내용만 고친다.
--   p_steps: [{"description": "...", "image_path": "<tenant>/<run>/<uuid>.png" 또는 null}, ...] (최대 30개)
-- ---------------------------------------------------------------------------
create function public.save_web_finding(
  p_result_id uuid,
  p_status public.item_status,
  p_page_menu text default '',
  p_uris text default '',
  p_parameters text default '',
  p_summary text default '',
  p_remediation text default '',
  p_note text default '',
  p_steps jsonb default '[]'
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_result public.inspection_item_results%rowtype;
  v_run public.assessment_runs%rowtype;
  v_user uuid;
  v_step jsonb;
  v_ord int := 0;
  v_desc text;
  v_path text;
  v_parts text[];
begin
  select i.* into v_result from public.inspection_item_results i where i.id = p_result_id for update;
  if v_result.id is null then
    raise exception '점검 항목이 없거나 수정할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  v_run := private.web_draft_run(v_result.assessment_run_id);
  v_user := private.web_operator(v_run.tenant_id);
  if p_status is null then
    raise exception '판정을 골라 주세요' using errcode = 'invalid_parameter_value';
  end if;
  if v_run.status = 'parsing' then
    update public.inspection_item_results
    set auto_status = p_status, final_status = p_status, updated_at = now()
    where id = p_result_id;
  elsif v_run.status = 'completed' then
    if p_status <> v_result.final_status then
      raise exception '점검을 완료한 차수의 판정은 ''판정 변경''으로 바꿔 주세요' using errcode = 'object_not_in_prerequisite_state';
    end if;
  else
    raise exception '지금은 웹 진단 결과를 수정할 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;

  if p_status <> 'vulnerable' then
    delete from public.web_findings where result_id = p_result_id;
    return;
  end if;

  if char_length(coalesce(p_page_menu, '')) > 300 or char_length(coalesce(p_uris, '')) > 4000
     or char_length(coalesce(p_parameters, '')) > 2000 or char_length(coalesce(p_summary, '')) > 1000
     or char_length(coalesce(p_remediation, '')) > 2000 or char_length(coalesce(p_note, '')) > 1000 then
    raise exception '입력 길이를 확인해 주세요(내용 요약 1000자, 해결 방안 2000자 등)' using errcode = 'invalid_parameter_value';
  end if;
  if jsonb_typeof(coalesce(p_steps, '[]')) <> 'array' or jsonb_array_length(coalesce(p_steps, '[]')) > 30 then
    raise exception '재현 절차는 30단계까지 입력할 수 있습니다' using errcode = 'invalid_parameter_value';
  end if;

  insert into public.web_findings (result_id, tenant_id, assessment_run_id, page_menu, uris, parameters, summary,
    remediation, note, updated_by, updated_at)
  values (p_result_id, v_run.tenant_id, v_run.id, btrim(coalesce(p_page_menu, '')), btrim(coalesce(p_uris, '')),
    btrim(coalesce(p_parameters, '')), btrim(coalesce(p_summary, '')), btrim(coalesce(p_remediation, '')),
    btrim(coalesce(p_note, '')), v_user, now())
  on conflict (result_id) do update
    set page_menu = excluded.page_menu, uris = excluded.uris, parameters = excluded.parameters,
        summary = excluded.summary, remediation = excluded.remediation, note = excluded.note,
        updated_by = excluded.updated_by, updated_at = excluded.updated_at;

  delete from public.web_finding_steps where result_id = p_result_id;
  for v_step in select value from jsonb_array_elements(coalesce(p_steps, '[]')) loop
    v_ord := v_ord + 1;
    v_desc := btrim(coalesce(v_step ->> 'description', ''));
    v_path := nullif(btrim(coalesce(v_step ->> 'image_path', '')), '');
    if char_length(v_desc) not between 1 and 1000 then
      raise exception '재현 절차 %단계의 설명을 1~1000자로 입력해 주세요', v_ord using errcode = 'invalid_parameter_value';
    end if;
    if v_path is not null then
      v_parts := string_to_array(v_path, '/');
      if cardinality(v_parts) <> 3 or v_parts[1] <> v_run.tenant_id::text or v_parts[2] <> v_run.id::text
         or v_parts[3] !~ '^[0-9a-f-]{36}\.(png|jpg)$' or private.try_uuid(split_part(v_parts[3], '.', 1)) is null then
        raise exception '재현 절차 %단계의 화면 캡처 경로가 올바르지 않습니다', v_ord using errcode = 'invalid_parameter_value';
      end if;
      if not exists (select 1 from storage.objects o where o.bucket_id = 'web-findings' and o.name = v_path) then
        raise exception '재현 절차 %단계의 화면 캡처가 저장소에 없습니다', v_ord using errcode = 'invalid_parameter_value';
      end if;
    end if;
    insert into public.web_finding_steps (tenant_id, result_id, ord, description, image_path)
    values (v_run.tenant_id, p_result_id, v_ord, v_desc, v_path);
  end loop;
end;
$$;

-- 이행점검(조치 후 재점검) 결과: 완료한 차수의 취약 항목에만. null 이면 지운다.
create function public.set_web_recheck(p_result_id uuid, p_status public.item_status)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_finding public.web_findings%rowtype;
  v_run public.assessment_runs%rowtype;
begin
  select f.* into v_finding from public.web_findings f where f.result_id = p_result_id for update;
  if v_finding.result_id is null then
    raise exception '발견 내용이 없거나 수정할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  v_run := private.web_draft_run(v_finding.assessment_run_id);
  if v_run.status <> 'completed' then
    raise exception '점검을 완료한 뒤 이행점검 결과를 입력해 주세요' using errcode = 'object_not_in_prerequisite_state';
  end if;
  if p_status is not null and p_status not in ('good', 'vulnerable') then
    raise exception '이행점검 결과는 양호 또는 취약만 입력할 수 있습니다' using errcode = 'invalid_parameter_value';
  end if;
  update public.web_findings
  set recheck_status = p_status,
      rechecked_at = case when p_status is null then null else now() end,
      rechecked_by = case when p_status is null then null else private.web_operator(v_run.tenant_id) end
  where result_id = p_result_id;
end;
$$;

-- ---------------------------------------------------------------------------
-- 점검 완료: 위험 점수 계산 → 완료 처리(조치 과제는 기존 트리거가 만든다).
-- 취약 항목은 내용 요약이 있어야 한다(보고서에 들어간다).
-- ---------------------------------------------------------------------------
create function public.complete_web_assessment(p_run_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_run public.assessment_runs := private.web_draft_run(p_run_id);
  v_missing int;
  v_vulnerable int;
begin
  if v_run.status <> 'parsing' then
    raise exception '이미 점검을 완료한 차수입니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  if not exists (select 1 from public.inspection_item_results i where i.assessment_run_id = v_run.id) then
    raise exception '점검 대상 URL 이 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  select count(*) into v_missing
  from public.inspection_item_results i
  left join public.web_findings f on f.result_id = i.id
  where i.assessment_run_id = v_run.id and i.final_status = 'vulnerable'
    and coalesce(btrim(f.summary), '') = '';
  if v_missing > 0 then
    raise exception '내용 요약이 없는 취약 항목이 %건 있습니다', v_missing using errcode = 'invalid_parameter_value';
  end if;

  perform private.recalculate_risk_scores_for_run(v_run.id);
  select count(*) into v_vulnerable
  from public.inspection_item_results i where i.assessment_run_id = v_run.id and i.final_status = 'vulnerable';

  update public.assets a
  set last_assessed_at = now()
  where a.id in (select distinct i.asset_id from public.inspection_item_results i where i.assessment_run_id = v_run.id);
  update public.assessment_runs
  set status = 'completed', completed_at = now(), vulnerable_items_count = v_vulnerable, updated_at = now()
  where id = v_run.id;
  return jsonb_build_object('run_id', v_run.id, 'vulnerable_items', v_vulnerable);
end;
$$;

create function private.recalculate_risk_scores_for_run(p_run_id uuid)
returns int
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_count int;
begin
  update public.inspection_item_results i
  set calculated_risk_score = private.compute_risk_score(
    i.final_status, g.risk_level,
    a.confidentiality_score, a.integrity_score, a.availability_score,
    coalesce(p.confidentiality_weight, 1.00), coalesce(p.integrity_weight, 1.00), coalesce(p.availability_weight, 1.00)
  )
  from public.assets a
  left join public.risk_scoring_policies p on p.tenant_id = a.tenant_id,
    public.compliance_guidelines g
  where i.assessment_run_id = p_run_id and a.id = i.asset_id and g.item_code = i.item_code;
  get diagnostics v_count = row_count;
  return v_count;
end;
$$;
revoke all on function private.recalculate_risk_scores_for_run(uuid) from public, anon, authenticated;

revoke all on function public.upsert_webapp_asset(uuid, text, text, text),
  public.create_web_assessment(uuid, text, uuid[]),
  public.set_web_assessment_target(uuid, uuid, boolean),
  public.save_web_finding(uuid, public.item_status, text, text, text, text, text, text, jsonb),
  public.set_web_recheck(uuid, public.item_status),
  public.complete_web_assessment(uuid)
  from public, anon;
grant execute on function public.upsert_webapp_asset(uuid, text, text, text),
  public.create_web_assessment(uuid, text, uuid[]),
  public.set_web_assessment_target(uuid, uuid, boolean),
  public.save_web_finding(uuid, public.item_status, text, text, text, text, text, text, jsonb),
  public.set_web_recheck(uuid, public.item_status),
  public.complete_web_assessment(uuid)
  to authenticated;

-- ISMS-P 기본 매핑: 모든 웹 애플리케이션 항목은 2.10.3(공개서버 보안), 인증·세션·전송 항목은 해당 통제 추가
insert into public.isms_default_mappings (item_code, control_code) values
  ('WA-01', '2.10.3'),
  ('WA-02', '2.10.3'),
  ('WA-03', '2.10.3'),
  ('WA-04', '2.10.3'),
  ('WA-05', '2.10.3'),
  ('WA-06', '2.10.3'),
  ('WA-07', '2.10.3'),
  ('WA-08', '2.10.3'),
  ('WA-09', '2.10.3'), ('WA-09', '2.5.3'),
  ('WA-10', '2.10.3'), ('WA-10', '2.5.3'),
  ('WA-11', '2.10.3'), ('WA-11', '2.6.2'),
  ('WA-12', '2.10.3'), ('WA-12', '2.5.4'),
  ('WA-13', '2.10.3'),
  ('WA-14', '2.10.3'),
  ('WA-15', '2.10.3'),
  ('WA-16', '2.10.3'), ('WA-16', '2.6.2'),
  ('WA-17', '2.10.3'), ('WA-17', '2.10.5'), ('WA-17', '2.7.1'),
  ('WA-18', '2.10.3'),
  ('WA-19', '2.10.3'), ('WA-19', '2.5.5'),
  ('WA-20', '2.10.3'), ('WA-20', '2.5.3'),
  ('WA-21', '2.10.3')
on conflict do nothing;
