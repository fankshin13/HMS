-- KISA 「2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」 네트워크 장비(N-01~N-38) 전체 항목.
-- 원문 PDF 에서 항목 코드·분야·중요도·항목명·점검 내용·판단 기준(양호/취약)·조치 방법을 추출해 적재한다.
-- 분야: 1. 계정 관리 → account_management, 2. 접근 관리 → access_management, 3. 패치 관리 → patch_management,
--       4. 로그 관리 → log_management, 5. 기능 관리 → function_management
-- 조치 방법 중 추출 과정에서 다른 문단이 섞인 항목(N-05·17·18·22·30·33)은 원문 조치 문구로 정리했고,
-- N-35 원문 오기 'idnetd' 는 'identd' 로 바로잡았다.
-- 점검 내용이 PDF 줄바꿈으로 앞부분이 잘린 항목(N-01·05·06·19·21·22·27)과 N-30 취약 기준은 원문 문장으로 복원했다.

insert into public.compliance_guidelines (
  item_code, category, name, risk_level, standard_criteria, good_condition, vulnerable_condition, remediation_guide
) values
  ('N-01', 'account_management', '비밀번호 설정', 'high', '관리 터미널(콘솔, SSH, https 등)을 통해 네트워크 장비 접근 시 기본 비밀번호(기본 관리자 계정도 함께 변경하도록 권고)를 사용하는지 점검', '기본 비밀번호를 변경한 경우', '기본 비밀번호를 변경하지 않거나 비밀번호를 설정하지 않은 경우', '기본 비밀번호를 관리기관의 비밀번호 작성규칙을 준용하여 변경'),
  ('N-02', 'account_management', '비밀번호 복잡성 설정', 'high', '비밀번호 복잡성 정책 설정 기능이 장비에 존재하지 않는 경우 기관 정책에 맞게 계정 비밀번호를 설정하여 사용하는지 점검', '기관 정책에 맞는 비밀번호 복잡성 정책을 설정하거나, 비밀번호 복잡성 설정 기능이 없는 장비는 기관 정책에 맞게 비밀번호를 사용하는 경우', '기관 정책에 맞지 않는 비밀번호를 설정하여 사용하는 경우', '관리기관의 비밀번호 작성규칙에 맞게 비밀번호 복잡성 정책 및 비밀번호 설정'),
  ('N-03', 'account_management', '암호화된 비밀번호 사용', 'high', '계정 비밀번호 암호화 설정이 적용되어 있는지 점검', '비밀번호 암호화 설정을 적용한 경우', '비밀번호 암호화 설정을 적용하지 않은 경우', '비밀번호 암호화 설정 적용'),
  ('N-04', 'account_management', '계정 잠금 임계값 설정', 'high', '사용자 계정에 대해 로그인 실패 임계값이 설정되어 있는지 점검', '로그인 실패 임계값이 5회 이하의 값으로 설정된 경우', '로그인 실패 임계값이 설정되어 있지 않거나, 5회 초과의 값으로 설정된 경우', '로그인 실패 임계값을 5회 이하로 설정'),
  ('N-05', 'account_management', '사용자·명령어별 권한 설정', 'medium', '네트워크 장비 사용자의 업무에 따라 계정별로 장비 관리 권한을 차등(관리자 권한은 최소한의 계정만 허용) 부여하고 있는지 점검', '업무에 맞게 계정의 권한이 차등 부여된 경우', '업무에 맞게 계정의 권한이 차등 부여되지 않은 경우', '업무에 맞게 계정별 권한 차등(관리자 권한 최소화) 부여(한 명의 관리자가 장비를 관리하는 경우는 해당하지 않음)'),
  ('N-06', 'access_management', 'VTY 접근(ACL) 설정', 'high', '원격 터미널(VTY)을 통해 네트워크 장비 접근 시 지정된 IP에서만 접근할 수 있도록 설정되어 있는지 점검', '가상 터미널(VTY) 접근을 제한하는 ACL을 설정한 경우', '가상 터미널(VTY) 접근을 제한하는 ACL을 설정하지 않은 경우', '가상 터미널(VTY)에 특정 IP주소만 접근할 수 있도록 설정'),
  ('N-07', 'access_management', 'Session Timeout 설정', 'high', '기관 정책에 맞게 Session Timeout 설정이 적용되어 있는지 점검', 'Session Timeout 시간을 10분 이하로 설정한 경우', 'Session Timeout 시간을 설정하지 않거나 10분 초과로 설정한 경우', 'Session Timeout 설정 (10분 이하 권고)'),
  ('N-08', 'access_management', 'VTY 접속 시 안전한 프로토콜 사용', 'medium', '네트워크 장비 정책에 암호화 프로토콜(ssh)을 이용한 터미널 접근만 허용하도록 설정되어 있는지 점검', '장비 정책에 VTY 접근 시 암호화 프로토콜(ssh) 이용한 접근만 허용하고 있는 경우', '장비 정책에 VTY 접근 시 평문 프로토콜(telnet) 이용한 접근을 허용하고 있는 경우', '암호화 프로토콜만 VTY에 접근할 수 있도록 설정'),
  ('N-09', 'access_management', '불필요한 보조 입출력 포트 사용 금지', 'medium', '장비 관리나 운용에 쓰이지 않는 포트 및 인터페이스가 비활성화되어 있는지 점검', '불필요한 포트 및 인터페이스 사용을 제한한 경우', '불필요한 포트 및 인터페이스 사용을 제한하지 않은 경우', '불필요한 포트 및 인터페이스 사용 제한 또는 비활성화'),
  ('N-10', 'access_management', '로그인 시 경고 메시지 설정', 'medium', '터미널 접속 화면에 비인가자의 불법 접근에 대한 경고 메시지를 표시하도록 설정되어 있는지 점검', '로그온 시 접근에 대한 경고 메시지를 설정한 경우', '로그온 시 접근에 대한 경고 메시지를 설정하지 않거나 시스템 관련 정보가 노출되는 경우', '네트워크 장비 접속 시 경고 메시지 설정'),
  ('N-11', 'access_management', '원격로그 서버 사용', 'medium', '네트워크 장비의 로그를 별도의 원격 로그 서버에 보관하도록 설정하였는지를 점검', '별도의 로그 서버를 통해 로그를 관리하는 경우', '별도의 로그 서버가 없는 경우', 'Syslog 등을 이용하여 로그 저장 설정'),
  ('N-12', 'patch_management', '주기적 보안 패치 및 벤더 권고사항 적용', 'high', '패치 적용 정책에 따라 주기적인 패치를 하고 있는지 점검', '주기적으로 보안 패치 및 벤더 권고사항을 적용하는 경우', '주기적으로 보안 패치 및 벤더 권고사항을 적용하지 않는 경우', '장비별 제공하는 최신 취약점 정보를 파악 후 최신 패치 및 업그레이드를 수행'),
  ('N-13', 'log_management', '로깅 버퍼 크기 설정', 'medium', '버퍼 메모리의 크기를 어느 정도로 설정하고 있는지 점검', '저장되는 로그 데이터보다 버퍼 용량이 큰 경우', '저장되는 로그 데이터보다 버퍼 용량이 작은 경우', '로그에 대한 정보를 확인하여 장비 성능을 고려한 최대 버퍼 크기를 설정'),
  ('N-14', 'log_management', '정책에 따른 로깅 설정', 'medium', '정책에 따른 로깅 설정이 이루어지고 있는지 점검', '로그 기록 정책에 따라 로깅 설정이 되어 있는 경우', '로그 기록 정책 미수립 또는 로깅 설정이 미흡한 경우', '로그 기록 정책을 수립하고 정책에 따른 로깅 설정'),
  ('N-15', 'log_management', 'NTP 및 시각 동기화 설정', 'medium', '네트워크 장비의 NTP 서버 연동 및 시간 동기화 설정 적용 여부 점검', 'NTP 서버를 통한 시스템 간 실시간 시간 동기화가 설정된 경우', 'NTP 서버와 연동되어 있지 않아 시스템 간 실시간 시간 동기화 설정이 되어있지 않은 경우', 'NTP 사용 시 신뢰할 수 있는 서버로 설정'),
  ('N-16', 'log_management', 'Timestamp 로그 설정', 'low', '네트워크 장비 설정 중 timestamp를 설정하여 로그 시간을 기록할 수 있게 하였는지 점검', 'timestamp 로그 설정이 되어 있는 경우', 'timestamp 로그 설정이 되어 있지 않은 경우', '로그에 시간 정보가 기록될 수 있도록 timestamp 로그 설정'),
  ('N-17', 'function_management', 'SNMP 서비스 확인', 'high', '네트워크 장비의 SNMP 서비스를 사용하지 않는 경우 비활성화 상태인지 점검', '사용하지 않는 SNMP 서비스를 비활성화한 경우', '사용하지 않는 SNMP 서비스를 비활성화하지 않은 경우', 'SNMP 서비스를 사용하지 않는 경우 비활성화'),
  ('N-18', 'function_management', 'SNMP Community String 복잡성 설정', 'high', 'SNMP 서비스 사용 시 Community String을 기본 설정(public, private)으로 사용하고 있는지 점검', 'SNMP 서비스를 비활성화하거나 SNMP Community String을 복잡성 기준(영어 대·소문자, 숫자, 특수문자 중 3종류 이상을 조합하여 8자리 이상)에 맞게 설정한 경우', 'SNMP Community String을 기본 설정(public, private)으로 사용하고 있거나, 복잡성 기준에 맞지 않게 설정한 경우', 'public, private 외 복잡성 기준(영어 대·소문자, 숫자, 특수문자 중 3종류 이상을 조합하여 8자리 이상)에 맞는 Community String 설정'),
  ('N-19', 'function_management', 'SNMP ACL 설정', 'high', 'SNMP 서비스 사용 시 네트워크 장비 ACL(Access List)을 설정하여 SNMP 접속 대상 호스트를 지정하여 접근이 가능한 IP를 제한하였는지 점검', 'SNMP 서비스를 비활성화하거나 SNMP 접근을 제한하는 ACL을 설정한 경우', 'SNMP 접근을 제한하는 ACL을 설정하지 않은 경우', 'SNMP 접근에 대한 ACL(Access List) 설정'),
  ('N-20', 'function_management', 'SNMP Community 권한 설정', 'high', 'SNMP Community에 필요하지 않은 쓰기 권한을 허용하는지 점검', 'SNMP 커뮤니티 권한이 읽기 전용(RO)인 경우', 'SNMP 커뮤니티 권한이 불필요하게 읽기 쓰기(RW)인 경우', 'SNMP Community String 권한 설정 (RW 권한 삭제 권고)'),
  ('N-21', 'function_management', 'TFTP 서비스 차단', 'high', '네트워크 장비 서비스 중 불필요한 TFTP 서비스가 구동되어 있거나 TFTP 서비스 사용 시 ACL을 적용하여 허용된 시스템에서만 TFTP 서비스를 사용하도록 설정되어 있는지 점검', 'TFTP 서비스를 차단한 경우', '네트워크 장비의 TFTP 서비스를 차단하지 않은 경우', '네트워크 장비의 불필요한 TFTP 서비스를 비활성화 설정'),
  ('N-22', 'function_management', 'Spoofing 방지 필터링 적용', 'high', '사설 네트워크, 루프백 등 특수 용도로 배정하여 라우팅이 불가능한 IP주소를 스푸핑 방지 필터링(Anti-Spoofing Filtering)을 적용하여 차단하는지 점검', '경계 라우터 또는 보안 장비에 스푸핑 방지 필터링을 적용한 경우', '경계 라우터 또는 보안 장비에 스푸핑 방지 필터링을 적용하지 않은 경우', '경계 라우터 또는 보안 장비에서 스푸핑 방지 필터링 적용'),
  ('N-23', 'function_management', 'DDoS 공격 방어 설정 또는 DDoS 장비 사용', 'high', 'DDoS 공격 방어 설정을 적용하거나 DDoS 대응 장비를 사용하는지 점검', '경계 라우터에서 DDoS 공격 방어 설정을 하거나 DDoS 대응 장비를 사용하는 경우', '경계 라우터에서 DDoS 공격 방어 설정을 하지 않거나 DDoS 대응 장비를 사용하지 않는 경우', 'DDoS 공격 방어 설정 점검'),
  ('N-24', 'function_management', '사용하지 않는 인터페이스 비활성화', 'high', '사용하지 않는 인터페이스가 비활성화 상태인지 점검', '사용하지 않는 인터페이스가 비활성화된 경우', '사용하지 않는 인터페이스가 비활성화되지 않은 경우', '네트워크 장비에서 사용하지 않는 모든 인터페이스 비활성화 설정'),
  ('N-25', 'function_management', 'TCP Keepalive 서비스 설정', 'medium', 'TCP Keepalive 서비스를 사용하는지 점검', 'TCP Keepalive 서비스를 설정한 경우', 'TCP Keepalive 서비스를 설정하지 않은 경우', '네트워크 장비에서 TCP Keepalive 서비스를 사용하도록 설정'),
  ('N-26', 'function_management', 'Finger 서비스 차단', 'medium', '네트워크 장비 서비스 중 Finger 서비스를 비활성화하고 있는지 점검', 'Finger 서비스를 차단하는 경우', 'Finger 서비스를 차단하지 않는 경우', '장비별 Finger 서비스 제한 설정'),
  ('N-27', 'function_management', '웹 서비스 차단', 'medium', '웹 서비스를 이용하여 네트워크 장비를 관리할 경우, 웹 서비스를 비활성화하거나 허용된 IP에서만 접속할 수 있게 ACL을 적용하였는지 점검', '불필요한 웹 서비스를 차단하거나 허용된 IP에서만 웹서비스 관리 페이지에 접속이 가능한 경우', '불필요한 웹 서비스를 차단하지 않은 경우', 'HTTP 서비스 차단 또는 HTTP 서버를 관리하는 관리자 접속 IP 설정'),
  ('N-28', 'function_management', 'TCP/UDP small 서비스 차단', 'medium', 'TCP/UDP Small 서비스가 제한되어 있는지 점검', 'TCP/UDP Small 서비스가 제한된 경우', 'TCP/UDP Small 서비스가 제한되지 않은 경우', 'TCP/UDP Small Service 제한 설정'),
  ('N-29', 'function_management', 'Bootp 서비스 차단', 'medium', 'BOOTP 서비스의 차단 여부 점검', 'BOOTP 서비스가 제한된 경우', 'BOOTP 서비스가 제한되지 않은 경우', '장비별 BOOTP 서비스 제한 설정'),
  ('N-30', 'function_management', 'CDP 서비스 차단', 'medium', 'CDP 서비스를 차단하는지 점검', 'CDP 서비스를 차단하는 경우', 'CDP 서비스를 차단하지 않는 경우', 'CDP 서비스 비활성화'),
  ('N-31', 'function_management', 'Directed-broadcast 차단', 'medium', 'Directed-broadcast를 차단하는지 점검', 'Directed Broadcasts를 차단하는 경우', 'Directed Broadcasts를 차단하지 않는 경우', '장치별로 Directed Broadcasts 제한 설정'),
  ('N-32', 'function_management', 'Source Routing 차단', 'medium', 'Source Routing을 차단하는지 점검', 'ip-source-route를 차단하는 경우', 'ip-source-route를 차단하지 않는 경우', '각 인터페이스에서 ip-source-route 차단 설정'),
  ('N-33', 'function_management', 'Proxy ARP 차단', 'medium', 'Proxy ARP를 차단하는지 점검', 'Proxy ARP를 차단하는 경우', 'Proxy ARP를 차단하지 않는 경우', '각 인터페이스에서 Proxy ARP 비활성화 설정'),
  ('N-34', 'function_management', 'ICMP unreachable, redirect 차단', 'medium', 'ICMP unreachable, ICMP redirect를 차단하는지 점검', 'ICMP unreachable, ICMP redirect를 차단하는 경우', 'ICMP unreachable, ICMP redirect를 차단하지 않는 경우', '각 인터페이스에서 ICMP unreachables, ICMP redirects 비활성화'),
  ('N-35', 'function_management', 'identd 서비스 차단', 'medium', 'identd 서비스를 차단하는지 점검', 'identd 서비스를 차단하는 경우', 'identd 서비스를 차단하지 않는 경우', 'identd 서비스 비활성화'),
  ('N-36', 'function_management', 'Domain Lookup 차단', 'medium', 'Domain Lookup을 차단하는지 점검', 'Domain Lookup을 차단하는 경우', 'Domain Lookup을 차단하지 않은 경우', 'Domain Lookup 비활성화'),
  ('N-37', 'function_management', 'pad 차단', 'medium', 'PAD 서비스를 차단하는지 점검', 'PAD 서비스를 차단하는 경우', 'PAD 서비스를 차단하지 않은 경우', 'PAD 서비스 비활성화'),
  ('N-38', 'function_management', 'mask-reply 차단', 'medium', 'mask-reply를 차단하는지 점검', 'mask-reply를 차단하는 경우', 'mask-reply를 차단하지 않은 경우', '각 인터페이스에서 mask-reply 비활성화')
on conflict (item_code) do update
  set category = excluded.category, name = excluded.name, risk_level = excluded.risk_level,
      standard_criteria = excluded.standard_criteria, good_condition = excluded.good_condition,
      vulnerable_condition = excluded.vulnerable_condition, remediation_guide = excluded.remediation_guide;
