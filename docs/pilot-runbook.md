# 시범 진단 실행 절차 (운영 서버, 일괄 실행 도구 없음)

## 0. 사전 승인 (변경관리)
- 대상 서버 목록·실행 시간대·실행 담당자를 변경 요청서에 기재하고 승인받는다.
- 명시할 내용: 스크립트는 **설정을 읽기만 하고 바꾸지 않음**, 실행 권한(Linux root / Windows 관리자),
  Linux 는 최저 CPU·디스크 우선순위로 실행, 결과 파일 취급(아래 4번).
- 스크립트는 서비스의 **스크립트 센터**에서 내려받고 화면의 SHA-256 체크섬과 일치하는지 확인한다.

## 1. 단계별 확대
| 단계 | 대상 | 확인 |
|---|---|---|
| 1 | 3~5대 (Linux 2~3, Windows 1~2, 중요도 낮은 서버. DC·DB 서버 제외) | 실행 시간·부하·오류, 판정 정확도, 보고서 |
| 2 | 20~30대 (업무 그룹 하나) | 수집·업로드 절차, 판정 변경(예외) 흐름 |
| 3 | 나머지 | 같은 절차 반복 |

## 2. 서버별 실행
### Linux (스크립트 1.3.1 이상)
```
sha256sum kisa_check_linux.sh
sudo bash kisa_check_linux.sh
```
- 결과: 현재 폴더의 `<호스트명>_linux_<일시>.txt` (권한 600)
- 자동으로 최저 우선순위(`nice 19`, `ionice best-effort 7`)로 실행된다. 업무 부하가 높으면 시간이 더 걸릴 수 있다.
- 실행 시간을 서버 목록에 기록한다(1단계 결과로 이후 일정 산정).

### AIX · HP-UX · Solaris (상용 Unix 스크립트 1.0.0 이상, root 로 실행)
- 지원: AIX 6.1 이상, HP-UX 11i v2·v3, Solaris 10·11. 스크립트 하나(`kisa_check_unix.sh`)가 OS 를 자동으로 구분한다.
- root 로 로그인한 뒤 **ksh 로** 실행한다(Solaris 10 의 /bin/sh 는 구형 Bourne 셸이라 동작하지 않음).
```
ksh kisa_check_unix.sh
```
- 체크섬: AIX `csum -h SHA256`, Solaris `digest -a sha256`, HP-UX `openssl dgst -sha256`.
- 읽기 전용이며 비밀번호 해시는 알고리즘 종류·개수만, SNMP Community 는 기본값 여부·복잡도만 남긴다.
  전체 파일시스템 검색(U-15·U-23·U-25)이 있어 대형 서버는 수 분~수십 분 걸릴 수 있다(최저 우선순위로 실행).
- 자동 판정이 어려워 담당자가 확정하는 항목: U-64(패치 — AIX TL·SP, HP-UX QPK, Solaris SRU 최신 여부),
  HP-UX·Solaris 의 U-07(장기 미사용 계정 — `last` 로 확인). AIX 는 `lsuser time_last_login` 으로 자동 판정.
- 시작 스크립트(U-17)는 AIX·HP-UX 관례대로 소유자 root·bin·sys 를 허용한다.
- Solaris 는 hosts.deny 만으로는 적용되지 않으므로 `inetadm -M tcp_wrappers=TRUE` 여부까지 U-28 에서 본다.

### Windows (스크립트 1.2.1 이상)
- 관리자 권한 명령 프롬프트에서:
```
certutil -hashfile kisa_check_windows.bat SHA256
kisa_check_windows.bat
```
- 결과: 현재 폴더의 `<호스트명>_windows_<일시>.txt`
- **실서버 실행 이력이 없으므로 1단계에서 1대로 먼저 확인**하고, 오류 메시지·실행 시간을 기록한다.

### 사용자 PC (스크립트 1.1.0 이상, Windows 10·11, 관리자 PowerShell 또는 NAC·PC 관리 도구)

- 점검 대상: 업무용 PC·노트북 1대씩, KISA PC-01~PC-18 (Windows Server 는 위 Windows 스크립트 사용, 서버에서 실행하면 멈춤)
- 실행: PC 사용자가 로그온한 상태에서 `kisa_check_pc.ps1` 복사 → `Get-FileHash .\kisa_check_pc.ps1 -Algorithm SHA256` → 관리자 PowerShell 에서 `powershell -NoProfile -ExecutionPolicy Bypass -File .\kisa_check_pc.ps1` → 결과 `<컴퓨터이름>_pc_<일시>.txt` 업로드
  - 화면보호기(PC-16)·자동 실행(PC-17)·인터넷 옵션(PC-09)은 로그온한 사용자 설정을 읽는다. 아무도 로그온하지 않은 채(원격 일괄 실행 등) 돌리면 수동 확인으로 나온다.
- **NAC·PC 관리 도구로 일괄 실행**(1.1.0 이상): 에이전트가 SYSTEM 계정으로 실행해도 된다.
  - 명령: `powershell -NoProfile -ExecutionPolicy Bypass -File <스크립트 경로>\kisa_check_pc.ps1 -OutputDir <결과 폴더>`. `-OutputDir` 을 빼면 SYSTEM 실행 때 `C:\ProgramData\HMS`, 일반 실행 때 현재 폴더에 저장한다(폴더가 없으면 만든다. 공유 폴더 `\\서버\공유` 도 가능하나 SYSTEM 실행이면 컴퓨터 계정(도메인\PC이름$)에 쓰기 권한이 필요).
  - 사용자 설정(PC-09·16·17)은 실행 계정과 관계없이 **로그온한 사용자**의 레지스트리에서 읽는다. 업무 시간(사용자 로그온 중)에 실행하도록 예약한다. 로그온한 사용자가 없으면 SYSTEM 계정 값 대신 '수동 확인'으로 나온다(결과 머리글 `RUN_AS=SYSTEM`, `LOGGED_ON_USERS=0`).
  - 종료 코드: 0 성공, 1 관리자 권한 아님·서버 OS, 2 결과 폴더·파일 저장 실패. 도구에서 성공 여부 확인에 쓴다.
  - 모은 `<컴퓨터이름>_pc_<일시>.txt` 를 zip 하나로 묶어(최대 500개) 신규 진단에 올린다. 같은 PC 를 여러 번 올려도 PC 현황판은 마지막 결과만 센다.
  - Windows PowerShell 5.1(기본)과 PowerShell 7 모두에서 실행된다(1.0.x 는 PowerShell 7.3 이상에서 해석 오류).
  - 보안 정책 내보내기(secedit)·레지스트리·서비스·공유 폴더·백신·방화벽 상태·부팅 항목만 읽는다. 자동 로그인 비밀번호(DefaultPassword)는 있는지만 보고 값은 읽지 않는다. 설치 프로그램은 메신저로 보이는 이름만 남긴다.
- 판정 기준(요약): 최대 암호 사용 기간 90일 이하(사용 중인 로컬 계정의 '암호 사용 기간 제한 없음'도 취약), 최소 8자·복잡성, 기본 공유(C$·ADMIN$)·AutoShareWks·Everyone 공유, 가이드의 불필요한 서비스 실행(실제 프린터가 있으면 Print Spooler 제외), 개인용 상용 메신저 설치, NTFS 아닌 고정 디스크, 다른 OS 부팅 항목, 임시 인터넷 파일 비우기(또는 Edge 종료 시 캐시 삭제 정책), 마지막 업데이트 90일 이내·자동 업데이트, Microsoft 수명 주기 기준 지원 중인 빌드, 자동 로그인, 백신 설치·최신·실시간 감시, 방화벽 모든 프로필(또는 다른 방화벽 제품), 화면보호기 10분 이하 그리고 암호 보호(또는 컴퓨터 비활성 한도 10분 이하), 자동 실행 끄기(모든 드라이브), 원격 지원 끔
- 가이드와 다르게 정한 점(담당자 합의 필요):
  - PC-05: 가이드 목록 중 Automatic Updates(PC-10 과 충돌)·Cryptographic Services·DHCP Client·DNS Client·Wireless Zero Configuration(지금은 무선 PC 에 필요한 WLAN 서비스)은 판정에서 뺐다.
  - PC-06: 카카오톡·네이트온·Telegram 등 개인용 메신저만 취약, Teams·Slack·Zoom 등 업무용은 '기관 인가 여부 확인'으로 양호 처리한다. 회사가 허용한 메신저(사내 메신저·Teams 등)는 소유자가 **설정 > 인가 메신저**에 등록하면 '인가 메신저(설정 등록)'로 표시되고 담당자 확인 문구에서 빠진다. 등록한 이름이 설치 프로그램 이름에 들어 있으면 일치로 본다(대소문자·공백·기호 무시). 개인용 메신저도 등록하면 인가로 본다. 다음 판정부터 반영되므로, 이미 올린 결과에 반영하려면 결과를 다시 올린다.
  - PC-16: 가이드 취약 기준 문장은 두 조건이 모두 빠진 경우만 말하지만, 양호 기준(10분 이하 '그리고' 암호 보호)을 따라 하나라도 빠지면 취약으로 본다.
  - PC-07: 가이드 취약 기준은 FAT32 지만 NTFS·ReFS 가 아닌 모든 고정 디스크를 취약으로 본다(드라이브 문자 없는 EFI·복구 파티션은 제외).
- 담당자 확인이 필요한 점: 내부 패치·빌드·이동식 미디어 관리 절차(PC-10·11·17), Windows 10 ESU 가입 여부(PC-11), Edge 설정 화면으로만 켠 종료 시 캐시 삭제(PC-09), 업무용 메신저 인가 여부(PC-06, 설정 > 인가 메신저에 등록하지 않은 것), 남겨 둔 공유 폴더의 업무 필요성(PC-04)
- 수명 주기 표(PC-11)는 2026-12 기준이다. 새 Windows 기능 업데이트가 나오면 `backend/modules/compliance/kisa_pc.py` 의 표에 추가한다.
- 파일럿 1차(실제 PC 1대, Windows 11 Pro 22H2, 스크립트 1.0.0) 결과로 1.0.1 에서 보정했다.
  - Microsoft Entra ID 로 로그인한 PC 는 사용자 설정(PC-09·16·17)을 못 읽던 문제 → Entra ID 계정도 읽고, 없으면 실행한 사용자 설정으로 대신
  - PC-10 이 Defender 정의 업데이트 날짜 때문에 양호로 나오던 문제 → Windows Update 기록의 누적 업데이트 날짜만 쓰고, 지원 종료 빌드는 패치가 밀린 것으로 판정
  - 한컴 PDF 같은 가상 프린터를 실제 프린터로 보던 문제(PC-05), USB 외장 디스크를 NTFS 판정에 넣던 문제(PC-07)
  - 1.0.0 결과는 다시 실행해 올려야 PC-09·16·17 이 정확하다.
- 1.0.2: Google Drive 같은 클라우드 가상 드라이브(파티션 없음, FAT32)를 PC-07 에서 제외(볼륨 이름표 수집).
- 업로드 가림: 한글 실명(2~4글자)은 가명 대신 가운데 글자만 가린다(신*민, 남**수). 영문 계정은 예전처럼 MASKED_USER_번호.
- 항목 원문은 KISA 2026 상세가이드를 옮긴 자료로 적재했다. 원본 PDF 와 한 번 대조한다.

#### 사용자 PC 대장 일괄 등록 (소유자, 진단 전)
- 자산 목록 > **자산 대장 등록(엑셀)** 에서 정보자산 목록(.xlsx)을 고르면 'PC' 가 들어간 시트를 자동으로 고른다(다른 시트로 바꿀 수 있음).
- 위쪽 20행 안에서 `hostname`(또는 호스트명) 머리글이 있는 행을 찾고, 자산번호·용도·IP·운영체제·설치위치·사용자·사용부서·직책·관리부서·관리자·담당자·기밀성·무결성·가용성·보안등급 열을 읽는다. 두 줄 머리글(위 줄 병합 칸)도 읽는다.
- 파일은 브라우저에서 읽고 표의 값만 서버로 보낸다(파일 자체는 저장하지 않음). 먼저 미리보기(새로 등록·변경·변경 없음·건너뜀)를 보여 주고, 확인 후 등록한다.
- 결과 파일과는 **호스트명(Windows 컴퓨터 이름)** 으로 연결한다(대소문자 무시, 새 PC 는 대문자로 저장). 호스트명이 비었거나 형식이 틀린 행, 파일 안에서 중복된 행은 건너뛴다. 대장에 컴퓨터 이름을 먼저 채워야 한다.
  - Windows(PC·Windows 서버) 컴퓨터 이름은 **한글**도 받는다(예: 홍길동-PC). 점검 결과 머리글도 같이 받으므로 대장과 결과가 같은 이름으로 연결된다. 다른 OS 의 한글 호스트명은 '형식 오류'로 건너뛴다.
  - 컴퓨터 이름의 실명은 업로드 때 가리지 않으므로 자산 목록·보고서에 그대로 보인다(열람자 포함). 장기적으로는 자산번호 등 영문·숫자 이름으로 바꾸고, 바꾼 PC 는 자산 합치기로 정리한다.
- 대장이 기준 정보다. 자산번호·용도·위치·부서·보안등급·담당자는 대장 값으로 바뀌고(빈 칸이면 지움), IP·운영체제·중요도는 빈 칸이면 기존 값을 둔다. 라벨·태그는 바꾸지 않는다. 중요도가 바뀌면 위험 점수를 다시 계산한다.
- **서버·DBMS 시트**: 시트 이름에 '서버'·'DBMS'가 있으면 대장 종류를 자동으로 고른다(바꿀 수 있음). 서버 시트의 '소유 부서'는 사용부서, '자산명'은 용도, '사설 IP'는 IP, '운영체제(OS) / 버전 / 모델'은 운영체제로 읽는다.
  - 서버: 행마다 운영체제 칸으로 Windows·AIX·HP-UX·Solaris를 구분하고 그 밖(쿠버네티스 등 포함)은 Linux 로 등록한다.
    같은 이름이 없으면 '서버명'과 '서버명.도메인'(FQDN)을 같은 서버로 연결한다(앞부분이 같은 서버가 1대일 때만, 미리보기에 '이름이 다른 기존 서버와 연결'로 표시).
    이름으로 못 찾으면 **IP 가 같은 서버 1대**와 연결한다(대장에 업무 별칭을 적은 경우, 미리보기에 'IP가 같은 기존 서버와 연결'). 같은 서버가 파일 안에서 두 번 연결되면 뒤 행은 건너뛴다. 대장 호스트명은 가능하면 실제 서버 이름(hostname 명령 결과)으로 적는다.
  - DBMS: 새로 만들지 않는다. 점검 결과로 이미 생긴 DBMS 자산('인스턴스@서버')을 서버 이름으로 찾아 부서·중요도 등을 갱신하고, 제품 버전(운영체제 칸)은 바꾸지 않는다. 없으면 '점검 결과로 등록된 DBMS 자산 없음'으로 건너뛴다 — DBMS 점검 결과를 먼저 올린 뒤 다시 등록한다.
  - 고른 종류와 다른 종류의 기존 자산(예: PC 시트 행과 같은 이름의 AWS 계정·서버)은 덮어쓰지 않고 건너뛴다.
- 사용자·직책·관리자·담당자 이름은 별도 표에 저장하고 소유자·운영자만 볼 수 있다(열람자는 부서까지만). 등록할 때마다 누가·언제·몇 건을 바꿨는지 등록 이력에 남는다(수정 불가).

#### 자산 합치기 (소유자)
- 이름 변경·업무 별칭 등으로 **같은 자산이 두 건**이 된 경우(예: 같은 IP 의 서버 두 건, 같은 클라우드 계정 두 건) 자산 목록 > **자산 합치기** 에서 한 건으로 합친다.
- '같은 IP를 쓰는 자산' 후보를 누르거나, 없어질 자산·남길 자산을 직접 고른다(같은 종류끼리만). 미리보기로 옮길 결과·로그·과제 수를 확인한 뒤 '같은 자산임을 확인' 체크 후 합친다. **되돌릴 수 없다.**
- 없어질 자산의 진단 결과·원본 로그·조치 과제는 남길 자산으로 옮긴다. 두 자산에 같은 항목 과제가 있으면 남길 자산 과제만 살리고 나머지는 **'통합됨'** 으로 보관한다(이력·증빙은 그대로, 수정·증빙 추가 불가). 통합됨 과제는 진행 중 목록·대시보드·ISMS 현황·보고서·알림에서 빠지고, 조치 이행 > 상태 '통합됨' 또는 '전체'에서 볼 수 있다.
- 옮긴 결과로 과제 상태를 진단 차수 순서대로 다시 맞춘다(최신 결과가 양호면 완료). 남길 자산의 빈 정보(IP·부서·자산번호 등)는 없어질 자산 값으로 채우고 중요도는 남길 자산 값을 둔다. 담당자는 남길 자산에 없을 때만 옮긴다.
- 같은 진단 차수에 두 자산 결과가 함께 있으면 서로 다른 자산으로 보고 합치지 않는다. 누가 언제 무엇을 합쳤는지 합치기 이력에 남는다(수정 불가).

#### PC 현황판 (진단 > PC 현황)
- PC 마다 기간(30·90·180·365일, 기본 90일) 안의 **최신 결과 1건**만 모은다. 같은 PC 를 여러 번 올려도 마지막 것만 센다.
- 항목별 취약 PC 수(누르면 해당 PC 목록과 조치 과제로 이동), 부서별 양호율(낮은 순), 취약 PC 상위 20대, 미제출 PC(대장 등록 PC 중 기간 안 결과 없음)를 보여 준다. 사용부서로 걸러 볼 수 있다.
- 양호율 = 양호 항목 / (양호 + 취약) 항목, 해당 없음은 뺀다. 미제출 목록의 사용자 이름은 소유자·운영자에게만 보인다.
- 조치 이행 목록도 사용부서·항목 코드(예: PC-06)로 걸러 볼 수 있다.
- 성능 기준(로컬 측정): PC 200대 결과 판정 약 5초, 200대 현황 집계 1초 이내.

### Oracle (스크립트 1.0.0 이상, DBA 가 실행)
- DB 서버에서 oracle 계정으로(SYSDBA 조회만, 설정 변경 없음):
```
sha256sum kisa_check_oracle.sql
sqlplus -S "/ as sysdba" @kisa_check_oracle.sql > ORACLE_$(hostname)_$(date +%Y%m%d%H%M%S).txt
```
- 인스턴스마다 `ORACLE_SID` 를 바꿔 실행한다. 자산 이름은 `인스턴스@호스트`(예: `ORCL@db-01`)로 등록되어 같은 서버의 Linux 자산과 구분된다.
- 공용 계정(D-06)·객체 소유자(D-20)는 자동 판정이 불가해 '취약(수동 확인)'으로 나온다. DBA 확인 후 판정 변경으로 확정한다.

### MSSQL (스크립트 1.0.0 이상, DBA 가 실행)
- sysadmin 권한 Windows 계정의 명령 프롬프트에서(조회만, 임시 테이블 1개 생성·삭제):
```
certutil -hashfile kisa_check_mssql.sql SHA256
sqlcmd -S . -E -f 65001 -h -1 -W -i kisa_check_mssql.sql -o MSSQL_%COMPUTERNAME%.txt
```
- 이름 있는 인스턴스는 `-S .\인스턴스명` 으로 인스턴스마다 실행한다(결과 파일 이름도 구분).
- **반드시 sqlcmd 로 실행**한다. DBeaver·SSMS 결과 창을 복사하면 형식이 달라 판정할 수 없다.
- 1.0.3 이상을 쓴다. 1.0.1 부터 서버·DB 데이터 정렬이 다른 환경(Korean_Wansung 등)과 한국어 서버 언어에서도 오류 없이 수집된다.
- 허용 IP(D-10, Windows 방화벽)·ODBC(D-13)·공용 계정(D-06)은 '취약(수동 확인)'으로 나온다. 확인 후 판정 변경으로 확정한다.

### Apache (스크립트 1.0.0 이상, 서버 담당자가 root 로 실행)
```
sha256sum kisa_check_apache.sh
sudo bash kisa_check_apache.sh
```
- 실행 중인 httpd/apache2 프로세스에서 실행 파일·설정 파일(Include 포함)을 자동으로 찾는다. 설정은 읽기만 한다.
- 찾지 못하거나 한 서버에 인스턴스가 여러 개면 실행 파일과 이름을 지정한다: `sudo bash kisa_check_apache.sh /app/apache/bin/httpd web1`
- 결과: `<호스트명>_apache_<일시>.txt`, 자산 이름은 `apache@호스트`(이름 지정 시 `web1@호스트`).
- 업로드 경로(WEB-24)는 애플리케이션 구성에 따라 달라 '취약(수동 확인)'으로 나온다. 배포판 패키지(httpd·apache2)는 보안 수정이 백포트되므로 버전이 기준보다 낮으면 WEB-25 도 수동 확인으로 나온다.

### Tomcat (스크립트 1.0.0 이상, Linux, 서버 담당자가 root 로 실행)
```
sha256sum kisa_check_tomcat.sh
sudo bash kisa_check_tomcat.sh
```
- 실행 중인 Tomcat(java … catalina.startup.Bootstrap)에서 CATALINA_BASE·HOME 을 자동으로 찾는다. 설정은 읽기만 한다.
- 인스턴스가 여러 개면 CATALINA_BASE 와 이름을 지정한다: `sudo bash kisa_check_tomcat.sh /app/tomcat/inst1 was1`
- 관리자 비밀번호는 값을 수집하지 않고, 서버 안에서 기본값·계정명과 같음·8자 미만인지만 확인해 참·거짓으로 남긴다.
- SSL/TLS(WEB-20)·HTTP 리디렉션(WEB-21)·WebDAV(WEB-18)는 Tomcat 비대상(앞단 웹서버에서 점검), 업로드 경로(WEB-24)는 수동 확인.

### IIS (스크립트 1.0.0 이상, Windows Server 2016 이상, 관리자 PowerShell)
```
Get-FileHash .\kisa_check_iis.ps1 -Algorithm SHA256
powershell -NoProfile -ExecutionPolicy Bypass -File .\kisa_check_iis.ps1
```
- IIS 설정 파일(applicationHost.config·사이트 web.config)과 파일 권한·응용 프로그램 풀 계정·최근 Windows 업데이트 날짜만 읽는다.
- 결과: `<컴퓨터이름>_iis_<일시>.txt`, 자산 이름은 `iis@컴퓨터이름`.
- **실서버 실행 이력이 없으므로 1대로 먼저 확인**하고, 빨간 오류 메시지·실행 시간을 기록한다.
- WEB-01·17·23 은 IIS 비대상, 업로드 경로(WEB-24)는 수동 확인. 패치(WEB-25)는 마지막 Windows 업데이트가 90일을 넘으면 취약.

### JEUS 8 · WebtoB 5 (스크립트 1.0.0 이상, Linux, root 로 실행)
```
sha256sum kisa_check_jeus.sh kisa_check_webtob.sh
sudo bash kisa_check_jeus.sh      # 또는: sudo bash kisa_check_jeus.sh /home/jeus/jeus8 jeus_domain
sudo bash kisa_check_webtob.sh    # 또는: sudo bash kisa_check_webtob.sh /home/tmax/webtob
```
- JEUS: 실행 중 프로세스(-Djeus.home)에서 JEUS_HOME·도메인을 찾아 domain.xml·accounts.xml·배포 애플리케이션 설정을 읽는다.
  관리자 비밀번호는 저장 방식 접두어({SHA-256} 등)만, DB 비밀번호는 수집하지 않는다.
- WebtoB: 실행 중 wsm 의 WEBTOBDIR 에서 config/http.m 을 읽는다(컴파일·재기동 없음). SSL 비밀번호 설정은 가린다.
- **실제 제품 설정 견본 없이 가이드 예시 구조로 만들었으므로 1대로 먼저 확인**하고, 누락·오판 항목을 알려 준다.
- 패치(WEB-25)는 공개된 최신 Fix 목록이 없어 버전만 남기고 수동 확인(TmaxSoft 기술지원 확인), 업로드 경로(WEB-24)도 수동 확인.

### MySQL·MariaDB·PostgreSQL (스크립트 1.0.0 이상, DBA 가 DB 서버에서 root 로 실행)
```
sha256sum kisa_check_mysql.sh kisa_check_postgresql.sh
sudo bash kisa_check_mysql.sh         # MySQL·MariaDB 공용. 소켓 인증이 안 되면 관리자 비밀번호를 1회 입력
sudo bash kisa_check_postgresql.sh    # postgres OS 계정 peer 인증
```
- 계정·권한·변수 조회(SELECT·SHOW)만 하고, 설정 파일 권한·구동 계정을 함께 수집한다. 비밀번호 해시는 수집하지 않는다.
- MySQL 계열 비밀번호 입력 시 임시 접속 설정 파일(권한 600)을 만들고 종료 시 지운다.
- 인스턴스가 여러 개면 소켓(MySQL)·포트(PostgreSQL)와 이름을 지정한다. 자산 이름은 `mysql@호스트`·`mariadb@호스트`·`postgresql@호스트`.
- 공용 계정(D-06)·PostgreSQL 객체 소유자(D-20)는 '취약(수동 확인)'으로 나온다. 지원 종료 계열(MySQL 8.0·MariaDB 10.6·PostgreSQL 13 이하)은 D-25 취약.

### 네트워크 장비 — Cisco IOS (네트워크 담당자, 스크립트 없음)
- 관리 PC 의 SSH 터미널에서 장비마다 아래 결과를 텍스트 파일(예: `BR-RTR-01.txt`)로 저장한다(터미널 로그 저장 기능 사용).
```
terminal length 0
show version
show running-config
```
- 파일을 그대로 신규 진단 화면에 올린다. 업로드 화면이 표준 형식으로 감싸면서 **비밀번호·키·SNMP Community 값을 항상 가린다**
  (Community 는 복잡성 판정용 길이·문자 종류 수·기본값 여부만 남김). 자산 이름은 장비 hostname.
- 설정 끝 `end` 줄이 없으면 잘린 파일로 격리된다.
- 경계 라우터 전용 항목(N-22 스푸핑 방지·N-23 DDoS)은 내부 스위치면 '해당없음'으로 판정 변경, 패치(N-12)는 Cisco PSIRT 확인 후 확정.

### 보안 장비 — FortiGate · Palo Alto 방화벽 (보안 담당자, 스크립트 없음)
- FortiGate: System → Configuration → Backup 으로 `.conf` 를 받는다(**암호화 해제** 상태로). CLI 라면 `show full-configuration` 결과를 텍스트로 저장.
  기본값이 생략된 `show` 결과도 되지만, 잠금 횟수·유휴 시간·NTP 는 FortiOS 기본값으로 판단한다.
- Palo Alto: Device → Setup → Operations → Export named configuration snapshot 으로 `.xml` 을 받는다(Panorama 관리 장비는 장비 자체 running-config).
- `.conf`·`.cfg`·`.xml` 을 그대로(또는 zip 으로 묶어) 신규 진단 화면에 올린다. 업로드 화면이 표준 형식(`.txt`)으로 바꾸면서
  **비밀번호 해시·키·PSK·SNMP Community 를 항상 가리고**, 관리자 계정명은 '사용자명 가림' 선택 시 가린다(`admin` 은 기본 계정 판정용으로 유지).
- 파일 끝(FortiGate 마지막 `end`, Palo Alto `</config>`)이 없으면 잘린 파일로 격리된다.
- S-04(계정 관리)·S-09(패치)·S-12(로그 검토)·S-16(NAT)·S-19·S-20 은 설정만으로 판정할 수 없어 '수동 확인'으로 남는다.
  정책 검토(S-15)는 사용 중지·중복 정책이 없으면 수동 확인, Palo Alto 로그 보관(S-11)은 원격 로그 서버 보관 기간 확인 후 확정.

### 클라우드 — AWS (클라우드 담당자, 계정마다 1회)

- 점검 대상: AWS 계정 1개 단위, KISA 클라우드 CA-01~CA-19 (자산 이름은 계정 별칭, 없으면 `aws-<계정 ID>`)
- 권한: 실행하는 IAM 사용자·역할에 AWS 관리형 정책 `SecurityAudit` 연결(조회 전용). 권한이 모자라면 그 항목은 `조회 실패 … 수동 확인` 으로 표시된다.
- 실행: AWS 콘솔 → CloudShell → 파일 업로드(`kisa_check_aws.sh`) → `sha256sum kisa_check_aws.sh` 로 체크섬 확인 → `bash kisa_check_aws.sh`
  - 쓰는 리전만: `bash kisa_check_aws.sh ap-northeast-2,us-east-1`
  - 결과 `<별칭>_aws_<일시>.txt` 를 CloudShell 의 파일 다운로드로 받아 업로드
- 판정 기준(요약): 미사용 90일 초과 계정·키, root 사용·키, MFA, 비밀번호 복잡성(2종류 10자·3종류 8자), EC2·VPC 전체 권한의 사용자 직접 부여, Public 서브넷만 있는 VPC, 공인 IP·공개 RDS, 0.0.0.0/0 관리·DB 포트, S3 공개, RDS 암호화·로그·백업, ELB HTTP·TLS 1.0/1.1, 모든 리전 CloudTrail, VPC Flow Logs, S3 접근 로그, 로그 보관 365일, GuardDuty·알림
- 담당자 확인이 필요한 점: 퇴사자 계정 대조(CA-01), 고객 관리형 정책(CA-05·06), 보안 그룹 정기 검토 기록(CA-09), 백업 대상 포함 여부(CA-18), IAM Identity Center 잠금 정책(CA-04)
- 실계정 보정(2026-12-04, 스크립트 1.0.1):
  - CA-08: Aurora 클러스터를 구성하는 인스턴스의 외부 공개(PubliclyAccessible)도 판정한다(1.0.0 은 누락).
  - CA-09: 인터넷 전체에 100개 넘는 포트 범위를 연 규칙은 불필요한 포트 개방으로 취약(Azure·NCP 도 같음).
  - CA-17: 보안 로그 그룹(CloudTrail·VPC 흐름·RDS 감사/오류·GuardDuty·WAF·EKS 감사·Network Firewall)만 1년 기준으로 보고, 성능 지표·배포·애플리케이션 로그는 제외한다.
  - CA-12(내부 LB 의 HTTP)·CA-16(AWS 자동 생성 버킷)은 기존대로 취약 판정한다(담당자 결정).
  - 업로드 마스킹: IAM 사용자 이름의 이메일 도메인도 `MASKED_DOMAIN_n` 으로 가린다.

### 클라우드 — Azure (클라우드 담당자, 구독마다 1회)

- 점검 대상: Azure 구독 1개 단위, KISA 클라우드 CA-01~CA-19 (자산 이름은 구독 이름, 영문이 아니면 `azure-<구독 ID>`)
- 권한: 구독의 `Reader`(읽기 권한자) + `Security Reader`(보안 읽기 권한자). Entra ID 로그인 기록·보안 기본값·조건부 액세스는 `Global Reader`(전역 읽기 권한자)가 있어야 조회된다.
  - 이 조회가 안 되면 `UNAVAILABLE=` 로 남고, MFA(CA-03)는 Defender for Cloud 권고로 판정, 미사용 계정(CA-01)은 수동 확인으로 표시된다.
- 실행: Azure 포털 → Cloud Shell(Bash) → 파일 업로드(`kisa_check_azure.sh`) → `sha256sum kisa_check_azure.sh` → `bash kisa_check_azure.sh "<구독 ID 또는 이름>"`
  - 결과 `<구독 이름>_azure_<일시>.txt` 를 Cloud Shell 의 파일 다운로드로 받아 업로드
- 판정 기준(요약): 90일 미로그인 역할 보유 계정·게스트 소유자, 소유자 4명 이상·전체 허용 사용자 지정 역할, MFA(Defender 권고·보안 기본값·조건부 액세스), 스마트 잠금 10회 이하, VM·네트워크 역할의 사용자 직접 할당, 내부 서브넷 없는 VNet, 공인 IP VM·인터넷 허용 DB, NSG 의 인터넷 전체 관리·DB 포트, Blob 익명 액세스, TDE, HTTPS 전용·TLS 1.2, 활동 로그 내보내기, 흐름 로그, DB 감사 로그, Blob 로그, 로그 보관 365일, VM 백업, Defender 플랜·알림
- 담당자 확인이 필요한 점: 그룹 구성원(CA-05·06), Entra ID 로그인 로그 내보내기(CA-13), 스토리지 보관 수명 주기(CA-17), 백업 주기·보존 기간(CA-18)
- 검증 상태(2026-12-07 확정): 실제 구독 결과 파일을 받을 수 없어 가짜 Azure CLI 응답으로만 검증한 '파일럿 미검증' 상태로 운영한다. 스크립트 화면에 안내를 표시하며, 이 결과의 취약·양호 판정은 담당자가 한 번 더 확인한다. 실제 결과 파일을 받게 되면 그때 판정을 보정한다.

### 클라우드 — NCP (클라우드 담당자, 계정·리전마다 1회)

- 점검 대상: 네이버 클라우드 플랫폼 계정 1개의 VPC 환경, 리전 1개(기본 KR), KISA 클라우드 CA-01~CA-19 (자산 이름은 `ncp-<계정 번호>` 또는 실행 인자로 지정)
- 권한: 조회 전용 서브 계정을 만들고 API 접근을 허용한 뒤 인증키(Access Key·Secret Key)를 발급한다.
  - 정책: 서버·VPC·Load Balancer·Cloud DB for MySQL 조회(VIEWER) 정책, Sub Account 조회, Cloud Activity Tracer 조회, Object Storage 조회
  - API 접근 소스를 점검 PC 의 IP 로 제한하고, 점검이 끝나면 키를 비활성화하거나 삭제한다.
- 실행: Python 3.8 이상이 있는 PC·서버 → `sha256sum kisa_check_ncp.py` → `python3 kisa_check_ncp.py` (또는 `python3 kisa_check_ncp.py KR <자산 이름>`) → 화면에서 키 입력
  - 키는 입력 화면에 보이지 않고 파일·로그에 남지 않는다. 결과 `<자산 이름>_ncp_<일시>.txt` 를 업로드
  - 접속 대상: `ncloud.apigw.ntruss.com`, `subaccount.apigw.ntruss.com`, `cloudactivitytracer.apigw.ntruss.com`, `kr.object.ncloudstorage.com`
- 판정 기준(요약): 90일 미로그인 서브 계정, 관리자 정책(NCP_ADMINISTRATOR) 4개 이상, 콘솔 서브 계정 2차 인증 필수, 비밀번호 만료 90일 이하, 서버·네트워크 관리 정책의 서브 계정 직접 할당, Private 서브넷 없는 VPC, 공인 IP 서버·Public 도메인 Cloud DB, ACG 의 0.0.0.0/0 관리·DB 포트, 공개 버킷, Cloud DB 스토리지 암호화, 공개 LB 의 HTTP·TLS 1.0/1.1, Cloud Activity Tracer, Flow Log, 서버 스냅숏·Cloud DB 자동 백업
- 담당자 확인이 필요한 점: 메인 계정 2차 인증·공유 여부(CA-02·03), 비밀번호 복잡도·잠금(CA-04), 사용자 정의 정책·그룹 구성원(CA-05·06), Cloud DB 감사 로그(CA-15), 버킷 접근 로그(CA-16), 로그 보관 기간(CA-17), NCP Backup 상품 사용 여부(CA-18), Security Monitoring·이벤트 알림(CA-19)
  - 관리 정책 분류(이름에 SERVER·VPC_MANAGER·LOADBALANCER 등)는 이름 기준이다. 실제 정책 목록으로 보정하지 못했으므로 담당자가 결과를 확인한다.
- MySQL 외 Cloud DB(PostgreSQL·MSSQL·MongoDB)는 아직 수집하지 않는다(CA-08·11·18 은 담당자 확인).
- 검증 상태(2026-12-07 확정): 실제 계정 결과 파일을 받을 수 없어 가짜 NCP API 응답으로만 검증한 '파일럿 미검증' 상태로 운영한다. 스크립트 화면에 안내를 표시하며, 이 결과의 취약·양호 판정은 담당자가 한 번 더 확인한다. 실제 결과 파일을 받게 되면 그때 판정을 보정한다.

### 클라우드 — OCI (클라우드 담당자, 테넌시마다 1회)

- 점검 대상: OCI 테넌시 1개 전체(접근 가능한 모든 구획), 구독한 모든 리전, KISA 클라우드 CA-01~CA-19 (자산 이름은 `oci-<테넌시 이름>` 또는 실행 인자로 지정)
- 권한: 점검용 그룹(예: Auditors)을 만들고 아래 정책을 준 뒤 그 그룹 사용자로 Cloud Shell 을 연다.
  - `Allow group Auditors to inspect all-resources in tenancy`
  - `Allow group Auditors to read all-resources in tenancy`
  - Identity Domain 사용자 로그인 기록·MFA·비밀번호 정책은 도메인 감사자(또는 보안 관리자) 역할이 있어야 정확하다. 없으면 IAM 사용자·인증 정책으로 대신 판정한다.
- 실행: OCI 콘솔 → Cloud Shell → 메뉴 '업로드'로 `kisa_check_oci.py` 올림 → `sha256sum kisa_check_oci.py` → `python3 kisa_check_oci.py` (또는 `python3 kisa_check_oci.py <자산 이름>`) → 결과 `<자산 이름>_oci_<일시>.txt` 를 메뉴 '다운로드'로 받아 업로드
  - 조회(list·get·리소스 검색)만 하고 설정을 바꾸지 않는다. 리소스 검색으로 리소스가 있는 구획만 골라 조회한다(검색이 안 되면 모든 구획).
- 판정 기준(요약): 90일 미로그인 사용자, Administrators 구성원 4명 이상·그 밖의 테넌시 전체 관리 권한, 콘솔 사용자 MFA 미등록, 비밀번호 8자·3종·90일·잠금 10회 기준, any-user 에 인스턴스·네트워크 관리 권한, 비공개 서브넷 없는 VCN, 공인 IP 인스턴스·접근 제어 없는 공개 ADB, 0.0.0.0/0 관리·DB 포트(연결된 보안 목록·NSG), 공개 버킷, 공개 LB 의 HTTP(전환 규칙 없음)·TLS 1.0/1.1, VCN 흐름 로그, 버킷 서비스 로그, 감사 로그 365일 보관 또는 Object Storage 보관, 부트 볼륨 백업 정책·DB 자동 백업, Cloud Guard·Events 규칙·알람
- 담당자 확인이 필요한 점: 1인 1계정·그룹 구성원 적정성(CA-02·05·06), 외부 IdP 연동 사용자의 MFA(CA-03), MySQL·Base DB 감사 로그(CA-15), 알림 수신자(CA-19)
- 1.0.1(실제 테넌시 파일럿 보정): 그룹 구성원 조회를 `oci iam group list-users` 로 바꿈, 리소스 검색·부트 볼륨 백업 정책 조회의 CLI 사용 오류(EXIT2) 수정, 도메인 응답에 마지막 로그인 시각이 없으면 IAM 사용자 목록으로 보충, 비밀번호 정책은 실제 적용 정책(기본 정책·그룹·우선순위 지정)만 판정, 업로드 가림에 걸리던 키(LOGIN=·ADMIN_MEMBER=)를 SIGNIN=·MEMBER_OF= 로 변경
- 판정 방침(파일럿 확정): 인스턴스가 없는 VCN 의 SSH 전체 허용도 취약(CA-09), 메일·그룹웨어 등 공인 IP 서버는 취약으로 두고 위험 수용으로 예외 처리(CA-08), Cloud Guard 만 켜고 알림(Events 규칙·알람)이 없으면 취약(CA-19)
- 파일럿 검증 완료(2026-12-07): 실제 테넌시 결과로 판정을 보정했다. 이 테넌시는 Object Storage 버킷·데이터베이스·로드밸런서를 쓰지 않음을 담당자가 확인했으므로 CA-10·11·12·15·16 '해당없음'이 맞다. 다만 CA-12 의 인스턴스 간 통신 암호화는 담당자가 따로 확인한다. 이 자원을 새로 쓰기 시작하면 다음 정기 진단 결과를 다시 확인한다.

## 3. 수집 (도구 없이)
- 수집 PC 한 대를 정하고 결과 파일만 모은다(예: Linux 는 `scp`, Windows 는 관리 공유 또는 원격 데스크톱 복사).
- 회차별 폴더 하나에 모아 zip 으로 묶는다. **업로드 1회 한도: zip 50MB, 압축 해제 200MB, 파일 500개**
  (서버당 보통 수백 KB 라 100대는 한 번에 가능).
- 서버 목록(호스트명·OS·업무·담당자)과 결과 파일 수가 맞는지 확인한다.

## 4. 업로드와 결과 파일 처리
1. 서비스 → **새 진단 차수 등록** → zip 업로드. 사설 IP·계정명은 브라우저에서 가명으로 바뀐 뒤 전송된다.
2. 분석 완료 후 점검 항목·위험 점수 확인 → 필요 시 판정 변경(사유 기록) → **보고서 4종(ISMS-P 이행 현황 포함) 생성·다운로드**.
3. 보고서 확보 후 **원본 로그 파기**를 실행한다(감사 기록이 남는다).
4. 서버와 수집 PC 의 결과 파일·zip 을 삭제한다. 결과 파일에는 서버 설정 정보가 들어 있다.

## 5. 1단계 종료 시 정리할 것
- 서버별 실행 시간과 부하 체감, 스크립트 오류
- 자동 판정이 실제와 다른 항목(판정 변경 사유로 남김) → 규칙 보완 요청
- 보고서 문구·서식 수정 요청

## 판정 근거(스크립트 출력 원문) 표시

- 항목별 원문은 8,000자까지 저장한다. 넘으면 명령별로 나눠 공정하게 줄이며, 명령 줄(`$ ...`)과 `ERROR=`·`UNAVAILABLE=`·`NOT_FOUND=` 줄, 판정 사유에 나온 값이 있는 줄을 먼저 남기고 `…(이 명령 출력 N줄 생략)` 으로 표시한다.
- 화면에서는 15줄이 넘으면 접어 두고 '전체 N줄 펼치기' 버튼으로 연다. 보고서에는 명령별로 최대 30줄을 싣는다.
- 이 변경 전에 올린 결과는 원문이 이미 2,000자로 잘려 저장됐고 원본 로그는 지워졌으므로, 전체 근거가 필요하면 다시 업로드한다.
