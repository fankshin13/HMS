# HMS 서비스 자체 보안 점검 (2026-12-02)

결론: 외부 공개 표면은 웹(https://hmva.fly.dev) 하나이며, 데이터 접근은 모두 DB 행 단위 권한(RLS)과
역할 검사 함수로 통제된다. 이번 점검에서 **보안 헤더 부재·세션 시간 제한 부재·요청 횟수 제한 부재**를 보강했고,
사내 전용 운영을 위해 **접속 IP 허용 목록**을 켤 수 있게 했다. 남은 조치는 아래 "운영자 확인 항목".

## 1. 점검 결과와 조치

| 영역 | 점검 결과 | 조치 |
|---|---|---|
| 보안 헤더 | 없음, `x-powered-by: Next.js` 노출 | CSP(외부 스크립트·프레임 차단, 통신은 같은 출처만), HSTS 2년, X-Frame-Options DENY, nosniff, Referrer-Policy same-origin, Permissions-Policy, COOP, noindex. `x-powered-by` 제거 |
| 세션 | Supabase 토큰 갱신만 있고 유휴·최대 시간 제한 없음 | **유휴 30분·최대 12시간** 초과 시 자동 로그아웃(환경 변수 `SESSION_IDLE_MINUTES`, `SESSION_MAX_HOURS`로 조정) |
| 무차별 대입·대량 요청 | 앱 단 제한 없음(메일 발송은 Supabase 한도) | 로그인·초대 화면 IP당 1분 30회, API IP당 1분 120회(업로드 10회, 증빙 20회, 보고서 요청 20회) |
| 접속 위치 | 인터넷 어디서나 접속 가능 | `ALLOWED_CLIENT_CIDRS`(예: `203.0.113.0/24,198.51.100.7`)를 넣으면 그 IP에서만 화면·API 접근. 비우면 꺼짐 |
| 초대 확인 함수(비로그인 실행) | Supabase 점검 경고 1건 | 의도된 설계. 토큰은 서버 비밀 솔트로 해시해 조회하므로 함수를 직접 불러도 대입 공격 불가. 위 횟수 제한 추가 |
| 관리자 권한 함수 27개(로그인 사용자 실행) | Supabase 점검 경고 | 의도된 설계. 모든 함수가 안에서 소유자·작업자 역할과 워크스페이스를 확인하며 비로그인 실행은 막힘(DB 테스트로 검증) |
| 의존성 취약점 | 2026-12-12 재점검: Python(pip-audit, uv.lock 55개) 0건, npm 운영(`pnpm audit --prod`) 0건, npm 개발 도구 4건(eslint 하위 cross-spawn·minimatch, Windows 명령 주입 등) → `pnpm-workspace.yaml` overrides 로 패치 버전 고정 후 0건 | 월 1회 재확인 권장. Python: `uv export --frozen --no-hashes --no-emit-project --format requirements-txt > req.txt && uvx pip-audit -r req.txt --no-deps --disable-pip` |
| DB 성능 | 조치 이력 복합 외래키 색인 없음 | 색인 추가 |
| 비밀값 | 저장소·이미지·로그에 없음(서버 환경 변수·Vault) | 유지 |
| 기록 | 로그인·다운로드·판정 변경·조치·권한 검토 등 1년 이상 보관, 수정·삭제 불가 | 유지 |

## 2. 운영자 확인 항목 (대시보드에서 직접)

1. **사내 IP 목록 확정 → Fly 시크릿 등록**: `ALLOWED_CLIENT_CIDRS` (회사 인터넷 출구 IP, VPN 출구 IP). 등록 전 본인 IP 포함 여부를 꼭 확인.
2. **Supabase Auth**: 로그인 링크(OTP) 유효 시간 15분 이하 권장. **유출 비밀번호 차단**(Pro 요금제 이상)은 ID·비밀번호 로그인을 쓰므로 반드시 켠다 — 2026-12-12 켬. 새로 정하거나 바꾸는 비밀번호부터 검사하며, 앱의 비밀번호 정책(3종 8자 또는 2종 10자, 90일 변경, 최근 4개 재사용 금지, 5회 오류 잠금)과 함께 적용된다. 요금제를 무료로 내리면 이 기능이 꺼지므로 다시 확인한다.
3. **관리 콘솔 MFA**: Supabase·Fly.io·GitHub·Resend·Cloudflare 계정 모두 2단계 인증.
4. **백업**: Supabase 요금제의 일일 백업·보관 기간 확인. 분기 1회 복구 리허설(별도 프로젝트에 백업 복원 → 로그인·보고서 확인) 권장.
5. **비밀값 교체 주기**: service role 키·Resend 키는 담당자 변경 시와 연 1회 교체.

## 3. ISMS-P 대응 매핑(요약)

| 인증 기준 | HMS 대응 |
|---|---|
| 2.5 인증 및 권한관리 | 역할(소유자·작업자·열람자), 분기 권한 검토, 세션 유휴·최대 시간 |
| 2.6 접근통제 | RLS, 접속 IP 허용 목록(선택), 요청 횟수 제한 |
| 2.7 암호화 적용 | 전 구간 TLS(HSTS), 저장소 AES-256(Supabase), 초대 토큰 해시 |
| 2.9 시스템 및 서비스 운영관리 | 장애 알림, 워커 생존 감시, 의존성 점검 |
| 2.10 시스템 및 서비스 보안관리 | 보안 헤더, 업로드 형식 내용 검사, 다운로드 첨부 처리 |
| 2.11 사고 예방 및 대응 | 접속·작업 기록(1년, 변조 불가) |
| 2.12 재해복구 | Supabase 백업, 무상태 실행 서버(재배포로 복구) |

## 4. 설정 값(웹 앱 환경 변수)

| 이름 | 기본값 | 설명 |
|---|---|---|
| `ALLOWED_CLIENT_CIDRS` | (비움 = 끔) | 접속 허용 IP·대역. 쉼표 구분. IPv4 는 CIDR, IPv6 는 주소 일치 |
| `SESSION_IDLE_MINUTES` | 30 | 이 시간 동안 화면 요청이 없으면 로그아웃 |
| `SESSION_MAX_HOURS` | 12 | 로그인 후 이 시간이 지나면 로그아웃 |

- Fly.io: `fly secrets set -c deploy/fly/web.toml ALLOWED_CLIENT_CIDRS="203.0.113.0/24"` (접속 IP는 Fly 앞단이 넣는 `Fly-Client-IP` 로 판단).
- 사내 VM 이관 시: 앞단 Nginx/L7 이 `X-Forwarded-For` 를 **덮어쓰도록**(클라이언트 값 무시) 설정해야 IP 제한을 우회할 수 없다.
- 요청 횟수 제한은 웹 서버 메모리 기준(인스턴스 1대). 여러 대로 늘리면 각 대마다 따로 센다.

## 5. 관리자 권한 실행 함수 점검표 (2026-12-12)

Supabase 보안 점검의 `authenticated_security_definer_function_executable` 경고 38건을 함수마다 확인했다.
관리자 권한(SECURITY DEFINER)으로 실행되는 함수는 RLS 를 건너뛰므로, 함수 안에서 직접 권한을 확인해야 한다.

**공통 확인 결과(38개 모두)**
- 검색 경로 고정(`search_path=''`) — 다른 스키마의 같은 이름 객체로 바꿔치기할 수 없다.
- 비로그인(anon) 실행 불가. 로그인 사용자는 `users` 표에서 **같은 회사·활성 상태·허용 역할**을 확인한 뒤에만 실행된다.
- 차수·자산·과제·묶음·증빙 ID 를 받는 함수는 **그 객체의 회사**로 권한을 확인한다(다른 회사 ID 를 넣어도 "없거나 권한 없음").
- 서버 전용 함수 14개(계정 관리 `account_*`, `get_accounts`, 로그인 기록·조회, 비밀번호 이력)는 로그인 사용자가 실행할 수 없다(service_role 만).

| 구분 | 함수 | 허용 역할 | 회사 확인 기준 | 기록(감사 로그) |
|---|---|---|---|---|
| 업로드 | register_assessment_upload | 소유자·작업자 | 입력 회사 | 차수·로그 행 자체 |
| 업로드 | append_assessment_upload | 소유자·작업자 | 차수의 회사 | assessment_run_appends |
| 판정 | apply_item_override | 소유자·작업자 | 결과의 회사 | override_audit_logs |
| 차수 | delete_assessment_run | 소유자·작업자 | 차수의 회사 | assessment_run_deletions, purge_audit_logs, remediation_events |
| 차수 | get_run_delete_check | 소유자·작업자 | 차수의 회사 | 조회 |
| 차수 | list_deleted_runs | 구성원 | 입력 회사 | 조회 |
| 차수 | purge_raw_diagnostic_data | 소유자·작업자 | 차수의 회사 | purge_audit_logs |
| 보고서 | request_report_generation | 소유자·작업자 | 차수의 회사 | 작업 행(requested_by) |
| 보고서 | request_bundle_report_generation | 소유자·작업자 | 묶음의 회사 | 작업 행(requested_by) |
| 보고서 | request_remediation_report | 소유자·작업자 | 입력 회사 | 작업 행(requested_by) |
| 묶음 | save_assessment_bundle | 소유자·작업자 | 입력 회사(차수도 같은 회사만) | **없음**(created_by 만) |
| 묶음 | delete_assessment_bundle | 소유자·작업자 | 묶음의 회사 | **없음** |
| 자산 | import_asset_register | 소유자 | 입력 회사 | asset_register_imports |
| 자산 | merge_assets | 소유자 | 입력 회사(두 자산 모두) | asset_merges, remediation_events |
| 자산 | update_asset_importance | 소유자·작업자 | 자산의 회사 | config_change_logs(전·후 값) |
| 자산 | update_asset_ip | 소유자·작업자 | 자산의 회사 | **없음** |
| 자산 | update_asset_label | 소유자·작업자 | 자산의 회사 | **없음** |
| 자산 | set_asset_schedule | 소유자 | 자산의 회사 | **없음** |
| 자산 | get_asset_overview, get_pc_overview | 구성원 | 입력 회사 | 조회 |
| 조치 | update_remediation_task | 소유자·작업자(담당자도 같은 회사만) | 과제의 회사 | remediation_events |
| 조치 | register_remediation_evidence | 소유자·작업자(저장 경로가 회사/과제와 일치) | 과제의 회사 | remediation_events |
| 조치 | void_remediation_evidence | 소유자 또는 올린 작업자 | 증빙의 회사 | remediation_events |
| 위험 수용 | request_risk_acceptance | 소유자·작업자 | 과제의 회사 | remediation_events |
| 위험 수용 | decide_risk_acceptance | 소유자(본인 요청은 다른 소유자) | 요청의 회사 | remediation_events |
| 위험 수용 | cancel_risk_request | 소유자 또는 요청한 작업자 | 요청의 회사 | remediation_events |
| 권한 검토 | start_access_review | 소유자 | 입력 회사 | 검토 행(started_by) |
| 권한 검토 | decide_access_review_item | 소유자(본인 계정은 다른 소유자, 마지막 소유자 보호) | 항목의 회사 | access_logs |
| 권한 검토 | complete_access_review | 소유자 | 검토의 회사 | access_logs |
| 정책·설정 | save_risk_policy | 소유자 | 입력 회사 | config_change_logs(전·후 값) |
| 정책·설정 | save_schedule_policy | 소유자 | 입력 회사 | config_change_logs(전·후 값) |
| 정책·설정 | set_isms_mapping | 소유자 | 입력 회사 | isms_mapping_events |
| 정책·설정 | save_report_settings, set_report_logo | 소유자 | 입력 회사 | **없음**(updated_by 만) |
| 정책·설정 | add_authorized_messenger | 소유자 | 입력 회사 | config_change_logs |
| 정책·설정 | remove_authorized_messenger | 소유자 | 입력 회사 | config_change_logs |
| 기록 | get_audit_trail | 소유자 | 입력 회사 | 조회 |
| 기록 | record_access_event | 본인(종류별: 구성원 또는 소유자) | 본인 소속 회사 | access_logs |

**판단**: 권한 확인이 빠진 함수는 없다. 경고는 의도된 구조이며 유지한다.

**개선 후보(미조치)**
1. 변경 기록: 위험 점수·진단 일정에 영향을 주는 위험도 정책·진단 주기 정책·자산 중요도·인가 메신저는 2026-12-12 부터 `config_change_logs` 에 전·후 값을 남긴다(추가만 가능, 소유자만 조회, '접속·작업 기록'의 '정책·설정 변경').
   남은 7개(묶음 저장·삭제, 자산 IP·라벨·진단 주기, 보고서 표기·로고)는 위험 점수에 영향이 없어 기록하지 않는다(updated_by·created_by 만).
2. `record_access_event` 의 IP·브라우저 정보는 호출하는 쪽이 넘긴다. 사용자가 함수를 직접 부르면 **본인 이름으로만** 다른 값을 남길 수 있다(남의 기록 위조·삭제는 불가).
