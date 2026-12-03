#!/usr/bin/env bash
# =============================================================================
# 시스템 취약점 진단 - Azure 클라우드 표준 점검 스크립트
#   대상: Azure 구독 1개 (인자로 지정하거나, 지정하지 않으면 현재 선택된 구독)
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (클라우드 CA-01~CA-19)
#
# 이 스크립트는 읽기 전용입니다. Azure CLI 의 조회(list/show) 명령과 Microsoft Graph 조회(GET)만 쓰고
# 설정을 바꾸지 않습니다(az account set 도 쓰지 않음).
# 판정에 필요한 근거만 모아 현재 디렉터리에 <구독 이름>_azure_<일시>.txt 파일로 저장합니다.
# 비밀번호·키·연결 문자열·IP 주소·이메일 주소는 수집하지 않습니다.
#
# 실행 환경: Azure Cloud Shell(Bash, 권장) 또는 Azure CLI 2.60 이상과 GNU date 가 있는 Linux
# 필요 권한: 구독의 '읽기 권한자(Reader)' + '보안 읽기 권한자(Security Reader)'
#           (Entra ID 로그인 기록·조건부 액세스 조회는 '전역 읽기 권한자(Global Reader)' 가 있으면 더 정확)
#
# 실행: bash kisa_check_azure.sh                        # 현재 선택된 구독
#       bash kisa_check_azure.sh <구독 ID 또는 이름>
# =============================================================================
set -u
export LC_ALL=C
export AZURE_CORE_ONLY_SHOW_ERRORS=true
export AZURE_CORE_NO_COLOR=true
export AZURE_CORE_COLLECT_TELEMETRY=false

SCRIPT_VERSION="1.0.0"
STAMP="$(date +%Y%m%d%H%M%S)"
NOW="$(date +%s)"
IDLE_DAYS=90
GRAPH="https://graph.microsoft.com/v1.0"

if ! command -v az >/dev/null 2>&1; then
  echo "Azure CLI 가 없습니다. Azure Cloud Shell(Bash)에서 실행하거나 Azure CLI 를 설치하세요." >&2
  exit 1
fi
if ! date -d "2026-01-01T00:00:00Z" +%s >/dev/null 2>&1; then
  echo "GNU date 가 필요합니다. Azure Cloud Shell 또는 Linux 에서 실행하세요." >&2
  exit 1
fi

if [ $# -ge 1 ] && [ -n "$1" ]; then
  SUB_INFO="$(az account show --subscription "$1" --query "[id,name]" -o tsv 2>/dev/null)"
else
  SUB_INFO="$(az account show --query "[id,name]" -o tsv 2>/dev/null)"
fi
SUB="$(printf '%s\n' "$SUB_INFO" | sed -n 1p | tr -d '\r')"
SUB_NAME="$(printf '%s\n' "$SUB_INFO" | sed -n 2p | tr -d '\r')"
if [ -z "$SUB" ]; then
  echo "Azure 구독을 확인할 수 없습니다. 'az login' 후 'az account list -o table' 로 구독을 확인하세요." >&2
  exit 1
fi
# 영문이 아닌 구독 이름(예: 한글)은 자산 이름에 쓸 수 없어 구독 ID 를 쓴다
if printf '%s' "$SUB_NAME" | grep -q '[^ -~]'; then SUB_NAME=""; fi
SAFE_NAME="$(printf '%s' "$SUB_NAME" | tr -c 'A-Za-z0-9._-' '-' | sed 's/--*/-/g; s/^-//; s/-$//' | cut -c1-60)"
case "$SAFE_NAME" in "" | *[!A-Za-z0-9._-]*) HOST="azure-${SUB}" ;; *) HOST="$SAFE_NAME" ;; esac
case "$HOST" in [A-Za-z0-9]*) ;; *) HOST="azure-${SUB}" ;; esac
OUT="${HOST}_azure_${STAMP}.txt"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Azure CLI 조회 결과를 $TMP/<키>.out 에 저장한다(tsv).
# 실패하면 오류 코드만 $TMP/<키>.err 에 남긴다(오류 원문에는 사용자 UPN·객체 ID 가 들어 있어 남기지 않음).
ERRCODE=""
run_az() {
  local key="$1" level="$2"
  shift 2
  ERRCODE=""
  if az "$@" -o tsv >"$TMP/$key.out" 2>"$TMP/err.raw"; then
    tr -d '\r' <"$TMP/$key.out" | grep -v -e '^None$' -e '^$' >"$TMP/$key.tmp"
    mv "$TMP/$key.tmp" "$TMP/$key.out"
    return 0
  fi
  ERRCODE="$(grep -o -m 1 -E '\(([A-Za-z_.]+)\)|"code" *: *"[A-Za-z_.]+"' "$TMP/err.raw" | head -n 1 | sed -E 's/^\(//; s/\)$//; s/.*"([A-Za-z_.]+)"$/\1/')"
  [ -z "$ERRCODE" ] && ERRCODE="$(grep -o -m 1 -E 'Forbidden|Unauthorized|NotFound|BadRequest' "$TMP/err.raw" | head -n 1)"
  : >"$TMP/$key.out"
  printf '%s=%s CODE=%s\n' "$level" "$key" "${ERRCODE:-UNKNOWN}" >"$TMP/$key.err"
  return 1
}
# 구독 범위 조회(실패하면 ERROR=, 판정에 꼭 필요)
fetch() {
  local key="$1"
  shift
  run_az "$key" ERROR "$@" --subscription "$SUB"
}
# 테넌트 범위·보조 조회(실패하면 UNAVAILABLE=, 다른 근거로 판정)
fetch_opt() {
  local key="$1"
  shift
  run_az "$key" UNAVAILABLE "$@"
}
expected() { rm -f "$TMP/$1.err"; }
errors_of() {
  local f
  for f in "$TMP"/*"$1".err; do
    [ -f "$f" ] && cat "$f"
  done
  return 0
}
errors_pre() {
  local f
  for f in "$TMP"/"$1"*.err; do
    [ -f "$f" ] && cat "$f"
  done
  return 0
}
first() {
  local v
  v="$(head -n 1 "$TMP/$1.out" 2>/dev/null | cut -f 1)"
  printf '%s' "${v:-$2}"
}
items() { tr '\t' '\n' <"$TMP/$1.out" | grep -v -e '^$' -e '^None$'; }
days_since() {
  local s
  case "$1" in
    "" | - | None | null) echo "N/A" ;;
    *) if s="$(date -d "$1" +%s 2>/dev/null)"; then echo $(((NOW - s) / 86400)); else echo "N/A"; fi ;;
  esac
}
# 리소스 ID 의 마지막 이름
leaf() { printf '%s' "${1##*/}"; }
# 서브넷 ID → VNet ID
vnet_of() { printf '%s' "${1%/subnets/*}"; }
# 표시 이름의 공백을 _ 로 (KEY=값 한 칸 형식 유지)
slug() { printf '%s' "$1" | tr -s ' \t' '__' | tr -cd 'A-Za-z0-9_.()/-'; }

begin() { printf '==== %s BEGIN ====\n' "$1"; }
end() { printf '==== %s END ====\n\n' "$1"; }
hdr() { printf '$ %s\n' "$1"; }

# ---------------------------------------------------------------------------
# 수집
# ---------------------------------------------------------------------------
collect_identity() {
  echo "[수집] 역할 할당·사용자 로그인 기록·MFA" >&2
  fetch roles role assignment list --all --include-inherited --query \
    "[].[principalId,principalType,principalName||'-',roleDefinitionName,scope]"
  fetch customroles role definition list --custom-role-only true --query \
    "[?permissions[?contains(actions,'*')]].roleName"
  fetch assessments security assessment list --query "[].[displayName,status.code]"

  local id n=0
  : >"$TMP/users"
  for id in $(awk -F'\t' '$2 == "User" { print $1 }' "$TMP/roles.out" | sort -u); do
    n=$((n + 1))
    fetch_opt "user.$n" rest --method get \
      --url "$GRAPH/users/$id?\$select=userPrincipalName,accountEnabled,userType,createdDateTime,signInActivity" \
      --query "[userPrincipalName,accountEnabled,userType,signInActivity.lastSignInDateTime||createdDateTime||'-',signInActivity.lastSignInDateTime||'never']"
    printf '%s\t%s\n' "$id" "$n" >>"$TMP/users"
  done

  fetch_opt secdefaults rest --method get --url "$GRAPH/policies/identitySecurityDefaultsEnforcementPolicy" --query isEnabled
  fetch_opt capolicies rest --method get --url "$GRAPH/identity/conditionalAccess/policies" --query \
    "length(value[?state=='enabled' && contains(grantControls.builtInControls || [''], 'mfa')])"
  fetch_opt lockout rest --method get --url "$GRAPH/groupSettings" --query \
    "value[?displayName=='Password Rule Settings'].values[] | [?name=='LockoutThreshold'].value | [0]"
}

collect_resources() {
  local rg name id sv kind loc
  echo "[수집] 가상 머신·네트워크" >&2
  fetch vms vm list --query "[].[id,name,location]"
  fetch nics network nic list --query \
    "[].[ipConfigurations[0].subnet.id||'-',length(ipConfigurations[?publicIPAddress]),virtualMachine.id||'-']"
  fetch vnets network vnet list --query "[].[id,location]"
  fetch subnets network vnet list --query "[].subnets[].[id,networkSecurityGroup.id||'-']"

  : >"$TMP/nsgrules"
  fetch nsgs network nsg list --query "[].[resourceGroup,name]"
  while IFS=$'\t' read -r rg name; do
    [ -z "$name" ] && continue
    fetch "nsg.$name.rules" network nsg show -g "$rg" -n "$name" --query \
      "securityRules[?direction=='Inbound' && access=='Allow' && (contains(['*','Internet','0.0.0.0/0','Any'], sourceAddressPrefix || '-') || contains(sourceAddressPrefixes || ['-'], '0.0.0.0/0') || contains(sourceAddressPrefixes || ['-'], 'Internet'))].[protocol, destinationPortRange || join(',', destinationPortRanges)]"
    awk -F'\t' -v n="$name" 'NF >= 1 && $1 != "" { p = $2; gsub(/ /, "", p); if (p == "") p = "*"; printf "NSG=%s PROTO=%s PORTS=%s SOURCE=any\n", n, tolower($1), p }' \
      "$TMP/nsg.$name.rules.out" >>"$TMP/nsgrules"
  done <"$TMP/nsgs.out"

  : >"$TMP/flowtargets"
  for loc in $(cut -f 2 "$TMP/vnets.out" | sort -u); do
    fetch "flow.$loc" network watcher flow-log list --location "$loc" --query "[?enabled].targetResourceId" ||
      { case "$ERRCODE" in NotFound | ResourceNotFound | NetworkWatcherNotFound*) expected "flow.$loc" ;; esac; }
    items "flow.$loc" >>"$TMP/flowtargets"
  done

  echo "[수집] 스토리지·로그" >&2
  fetch storage storage account list --query \
    "[].[name,resourceGroup,id,to_string(allowBlobPublicAccess),publicNetworkAccess||'-',networkRuleSet.defaultAction||'-',minimumTlsVersion||'-',to_string(enableHttpsTrafficOnly)]"
  while IFS=$'\t' read -r name _ id _; do
    [ -z "$name" ] && continue
    fetch "st.$name.blobdiag" monitor diagnostic-settings list --resource "$id/blobServices/default" --query \
      "(value || @)[?logs[?enabled]].[storageAccountId||'-']"
  done <"$TMP/storage.out"
  fetch activitylog monitor diagnostic-settings subscription list --query \
    "(value || @)[].[name,length(logs[?enabled]),workspaceId||'-',storageAccountId||'-']"
  fetch workspaces monitor log-analytics workspace list --query "[].[id,name,retentionInDays]"

  echo "[수집] 데이터베이스" >&2
  : >"$TMP/dbs"
  fetch sqlservers sql server list --query "[].[id,name,resourceGroup,publicNetworkAccess||'-',minimalTlsVersion||'-']"
  while IFS=$'\t' read -r id sv rg _; do
    [ -z "$sv" ] && continue
    fetch "sql.$sv.fw" sql server firewall-rule list -g "$rg" -s "$sv" --query \
      "length([?!(startIpAddress=='0.0.0.0' && endIpAddress=='0.0.0.0')])"
    fetch "sql.$sv.audit" sql server audit-policy show -g "$rg" -n "$sv" --query state
    fetch "sql.$sv.dbs" sql db list -g "$rg" -s "$sv" --query "[?name!='master'].name"
    for name in $(items "sql.$sv.dbs"); do
      fetch "sql.$sv.$name.tde" sql db tde show -g "$rg" -s "$sv" -d "$name" --query state
    done
  done <"$TMP/sqlservers.out"
  for kind in mysql postgres; do
    fetch "$kind" "$kind" flexible-server list --query \
      "[].[id,name,resourceGroup,network.publicNetworkAccess||'-',to_string(backup.backupRetentionDays)]"
    while IFS=$'\t' read -r id sv rg _; do
      [ -z "$sv" ] && continue
      fetch "$kind.$sv.fw" "$kind" flexible-server firewall-rule list -g "$rg" -n "$sv" --query "length(@)"
      fetch "$kind.$sv.diag" monitor diagnostic-settings list --resource "$id" --query "length((value || @)[?logs[?enabled]])"
      if [ "$kind" = "mysql" ]; then
        fetch "$kind.$sv.audit" mysql flexible-server parameter show -g "$rg" -s "$sv" -n audit_log_enabled --query value
      fi
    done <"$TMP/$kind.out"
  done

  echo "[수집] 웹 앱·Application Gateway" >&2
  fetch webapps webapp list --query "[].[name,resourceGroup,to_string(httpsOnly)]"
  while IFS=$'\t' read -r name rg _; do
    [ -z "$name" ] && continue
    fetch "web.$name.tls" webapp config show -g "$rg" -n "$name" --query minTlsVersion
  done <"$TMP/webapps.out"
  fetch appgws network application-gateway list --query \
    '[].[name,length(httpListeners[?protocol==`Http`]),length(redirectConfigurations || `[]`),sslPolicy.minProtocolVersion || sslPolicy.policyName || `"-"`]'

  echo "[수집] 백업·Defender·알림" >&2
  fetch vaults backup vault list --query "[].[name,resourceGroup]"
  : >"$TMP/protected"
  while IFS=$'\t' read -r name rg; do
    [ -z "$name" ] && continue
    fetch "vault.$name.items" backup item list --vault-name "$name" -g "$rg" \
      --backup-management-type AzureIaasVM --workload-type VM --query "[].properties.virtualMachineId"
    items "vault.$name.items" | tr 'A-Z' 'a-z' >>"$TMP/protected"
  done <"$TMP/vaults.out"
  fetch pricing security pricing list --query "(value || @)[].[name,pricingTier]"
  fetch contacts security contact list --query "length(@)"
  fetch activityalerts monitor activity-log alert list --query "length([?enabled])"
  fetch metricalerts monitor metrics alert list --query "length([?enabled])"
}

# ---------------------------------------------------------------------------
# 출력 도우미
# ---------------------------------------------------------------------------
user_rows() {
  local id n upn enabled type last signin
  while IFS=$'\t' read -r id n; do
    if [ -s "$TMP/user.$n.out" ]; then
      IFS=$'\t' read -r upn enabled type last signin <"$TMP/user.$n.out"
      printf 'USER=%s ENABLED=%s TYPE=%s IDLE_DAYS=%s SIGNIN=%s ROLES=%s\n' "${upn%%@*}" \
        "$(printf '%s' "$enabled" | tr 'A-Z' 'a-z')" "$type" "$(days_since "$last")" \
        "$([ "$signin" = "never" ] && echo never || echo recorded)" \
        "$(awk -F'\t' -v id="$id" '$1 == id { gsub(/ /, "_", $4); print $4 }' "$TMP/roles.out" | sort -u | paste -sd, -)"
    else
      printf 'USER=%s IDLE_DAYS=N/A ROLES=%s\n' \
        "$(awk -F'\t' -v id="$id" '$1 == id { split($3, a, "@"); print a[1]; exit }' "$TMP/roles.out")" \
        "$(awk -F'\t' -v id="$id" '$1 == id { gsub(/ /, "_", $4); print $4 }' "$TMP/roles.out" | sort -u | paste -sd, -)"
      errors_of "user.$n"
    fi
  done <"$TMP/users"
}

# 역할 할당: RBAC_ROLE=<역할> USER|GROUP|PRINCIPAL=<이름> SCOPE=<subscription|resourceGroup|resource|managementGroup>
role_rows() {
  awk -F'\t' -v roles="$1" 'BEGIN { n = split(roles, want, "|"); for (i = 1; i <= n; i++) ok[want[i]] = 1 }
    ok[$4] {
      scope = "resource"
      if ($5 ~ /^\/subscriptions\/[^\/]+$/) scope = "subscription"
      else if ($5 ~ /^\/subscriptions\/[^\/]+\/resourceGroups\/[^\/]+$/) scope = "resourceGroup"
      else if ($5 ~ /managementGroups/ || $5 == "/") scope = "managementGroup"
      name = $3; split(name, a, "@"); name = a[1]; gsub(/ /, "_", name)
      role = $4; gsub(/ /, "_", role)
      if ($2 == "User") key = "USER"; else if ($2 == "Group") key = "GROUP"; else key = "PRINCIPAL"
      printf "RBAC_ROLE=%s %s=%s SCOPE=%s\n", role, key, name, scope
    }' "$TMP/roles.out" | sort -u
}

assessment_rows() {
  awk -F'\t' -v pat="$1" 'tolower($1) ~ pat { print }' "$TMP/assessments.out" | while IFS=$'\t' read -r name code; do
    printf 'ASSESSMENT=%s STATUS=%s\n' "$(slug "$name")" "$code"
  done
}

# 서브넷별 VM 수·공인 IP NIC 수 → VNet 별 Public/Private 서브넷 수
vnet_layout() {
  awk -F'\t' '
    FILENAME == ARGV[1] { sub_vnet[tolower($1)] = 1; next }
    FILENAME == ARGV[2] {
      s = tolower($1); if (s == "-") next
      if ($3 != "-") vms[s]++
      if ($2 + 0 > 0) pub[s] = 1
      next
    }
    END {
      for (s in sub_vnet) {
        v = s; sub(/\/subnets\/.*/, "", v); seen[v] = 1
        if (pub[s]) P[v]++; else Q[v]++
        VM[v] += vms[s]
      }
      for (v in seen) { n = split(v, a, "/"); printf "VNET=%s PUBLIC_SUBNETS=%d PRIVATE_SUBNETS=%d VMS=%d ID=%s\n", a[n], P[v], Q[v], VM[v], v }
    }' "$TMP/subnets.out" "$TMP/nics.out" | sort
}

db_rows() {
  local id sv rg pna tls name state kind days
  while IFS=$'\t' read -r id sv rg pna tls; do
    [ -z "$sv" ] && continue
    printf 'DB_SERVER=%s KIND=sql PUBLIC_ACCESS=%s FIREWALL_RULES=%s AUDIT=%s MIN_TLS=%s\n' "$sv" "$pna" \
      "$(first "sql.$sv.fw" 0)" "$(first "sql.$sv.audit" -)" "$tls"
    for name in $(items "sql.$sv.dbs"); do
      state="$(first "sql.$sv.$name.tde" -)"
      printf 'DB=%s SERVER=%s KIND=sql ENCRYPTED=%s BACKUP=automatic\n' "$name" "$sv" \
        "$([ "$state" = "Enabled" ] && echo true || { [ "$state" = "-" ] && echo unknown || echo false; })"
    done
  done <"$TMP/sqlservers.out"
  for kind in mysql postgres; do
    while IFS=$'\t' read -r id sv rg pna days; do
      [ -z "$sv" ] && continue
      printf 'DB_SERVER=%s KIND=%s PUBLIC_ACCESS=%s FIREWALL_RULES=%s AUDIT=%s DIAG_LOGS=%s\n' "$sv" "$kind" "$pna" \
        "$(first "$kind.$sv.fw" 0)" "$(first "$kind.$sv.audit" -)" "$(first "$kind.$sv.diag" 0)"
      printf 'DB=%s SERVER=%s KIND=%s ENCRYPTED=platform BACKUP_RETENTION=%s\n' "$sv" "$sv" "$kind" "$days"
    done <"$TMP/$kind.out"
  done
}

collect() {
  printf '[START] OS=Azure HOSTNAME=%s DATE=%s SCRIPT=kisa_check_azure VERSION=%s\n' \
    "$HOST" "$(date +%Y-%m-%dT%H:%M:%S%z)" "$SCRIPT_VERSION"
  printf '[INFO] DISTRO=Azure subscription %s\n' "$SUB"
  echo

  begin "CA-01" # 사용자 계정 관리
  hdr "az role assignment list + Microsoft Graph users signInActivity (역할이 있는 사용자, 미사용 기준 ${IDLE_DAYS}일)"
  printf 'IDLE_LIMIT=%s\n' "$IDLE_DAYS"
  user_rows
  errors_of roles
  hdr "az security assessment list (게스트·차단 계정 관련 권고)"
  assessment_rows "guest|blocked|deprecated"
  errors_of assessments
  end "CA-01"

  begin "CA-02" # 사용자 정책 관리
  hdr "az role assignment list (소유자·사용자 액세스 관리자)"
  role_rows "Owner|User Access Administrator"
  errors_of roles
  hdr "az role definition list --custom-role-only (모든 작업 '*' 허용 사용자 지정 역할)"
  items customroles | while read -r name; do printf 'CUSTOM_ROLE_ALL_ACTIONS=%s\n' "$(slug "$name")"; done
  errors_of customroles
  end "CA-02"

  begin "CA-03" # MFA 설정
  hdr "az security assessment list (MFA 권고)"
  assessment_rows "mfa|multi-factor"
  errors_of assessments
  hdr "Microsoft Graph 보안 기본값·조건부 액세스(MFA 요구 정책 수)"
  printf 'SECURITY_DEFAULTS=%s\n' "$(first secdefaults unknown | tr 'A-Z' 'a-z')"
  printf 'CA_MFA_POLICIES=%s\n' "$(first capolicies unknown)"
  errors_of secdefaults
  errors_of capolicies
  end "CA-03"

  begin "CA-04" # 비밀번호 정책
  hdr "Entra ID 비밀번호 정책(플랫폼 고정)·스마트 잠금(groupSettings LockoutThreshold)"
  echo "PASSWORD_POLICY=entra_fixed MIN_LENGTH=8 CLASSES_REQUIRED=3_of_4"
  printf 'LOCKOUT_THRESHOLD=%s\n' "$(first lockout default_10)"
  errors_of lockout
  end "CA-04"

  begin "CA-05" # 인스턴스 서비스 정책 관리
  hdr "az role assignment list (가상 머신 관리 역할)"
  role_rows "Virtual Machine Contributor|Classic Virtual Machine Contributor|Virtual Machine Administrator Login|Contributor"
  errors_of roles
  end "CA-05"

  begin "CA-06" # 네트워크 서비스 정책 관리
  hdr "az role assignment list (네트워크 관리 역할)"
  role_rows "Network Contributor|Classic Network Contributor|Contributor"
  errors_of roles
  end "CA-06"

  begin "CA-07" # VPC 서브넷 관리
  hdr "az network vnet list / nic list (VNet 별 공인 IP 서브넷·내부 서브넷·VM 수)"
  vnet_layout | sed 's/ ID=.*//'
  errors_of subnets
  errors_of nics
  end "CA-07"

  begin "CA-08" # 가상 네트워크 리소스 관리
  hdr "az vm list / network nic list (공인 IP 보유 VM)"
  awk -F'\t' 'FILENAME == ARGV[1] { if ($3 != "-" && $2 + 0 > 0) pub[tolower($3)] = 1; next }
    { printf "VM=%s LOCATION=%s PUBLIC_IP=%s\n", $2, $3, (tolower($1) in pub) ? "yes" : "no" }' "$TMP/nics.out" "$TMP/vms.out"
  errors_of vms
  errors_of nics
  hdr "az sql/mysql/postgres (공용 네트워크 액세스·방화벽 허용 규칙)"
  db_rows | grep '^DB_SERVER='
  errors_of sqlservers
  errors_of mysql
  errors_of postgres
  errors_of .fw
  end "CA-08"

  begin "CA-09" # 접근 제어 설정 관리
  hdr "az network nsg show (인터넷 전체 허용 인바운드 규칙)"
  cat "$TMP/nsgrules"
  errors_of nsgs
  errors_of .rules
  end "CA-09"

  begin "CA-10" # 스토리지 퍼블릭 접근 관리
  hdr "az storage account list (allowBlobPublicAccess·공용 네트워크 액세스)"
  awk -F'\t' '$1 != "" { printf "STORAGE=%s BLOB_PUBLIC=%s PUBLIC_NETWORK=%s DEFAULT_ACTION=%s\n", $1, $4, $5, $6 }' "$TMP/storage.out"
  errors_of storage
  end "CA-10"

  begin "CA-11" # RDB 암호화
  hdr "az sql db tde show / flexible-server (저장 데이터 암호화)"
  db_rows | grep '^DB='
  errors_of .tde
  errors_of .dbs
  errors_of sqlservers
  errors_of mysql
  errors_of postgres
  end "CA-11"

  begin "CA-12" # 통신 구간 암호화
  hdr "az storage account / webapp / sql server / application-gateway (HTTPS 전용·최소 TLS)"
  awk -F'\t' '$1 != "" { printf "RESOURCE=%s TYPE=storage HTTPS_ONLY=%s MIN_TLS=%s\n", $1, $8, $7 }' "$TMP/storage.out"
  while IFS=$'\t' read -r name _ https; do
    [ -z "$name" ] && continue
    printf 'RESOURCE=%s TYPE=webapp HTTPS_ONLY=%s MIN_TLS=%s\n' "$name" "$https" "$(first "web.$name.tls" -)"
  done <"$TMP/webapps.out"
  awk -F'\t' '$2 != "" { printf "RESOURCE=%s TYPE=sql HTTPS_ONLY=true MIN_TLS=%s\n", $2, $5 }' "$TMP/sqlservers.out"
  awk -F'\t' '$1 != "" { printf "RESOURCE=%s TYPE=appgw HTTP_LISTENERS=%s REDIRECTS=%s MIN_TLS=%s\n", $1, $2, $3, $4 }' "$TMP/appgws.out"
  errors_of storage
  errors_of webapps
  errors_of .tls
  errors_of appgws
  end "CA-12"

  begin "CA-13" # 사용자 계정 로깅
  hdr "az monitor diagnostic-settings subscription list (활동 로그 내보내기)"
  awk -F'\t' '$1 != "" { printf "ACTIVITY_LOG_EXPORT=%s ENABLED_CATEGORIES=%s WORKSPACE=%s STORAGE=%s\n", $1, $2, ($3 == "-" ? "no" : "yes"), ($4 == "-" ? "no" : "yes") }' "$TMP/activitylog.out"
  errors_of activitylog
  end "CA-13"

  begin "CA-14" # 인스턴스 로깅
  hdr "az network watcher flow-log list (VNet·서브넷·NSG 흐름 로그)"
  tr 'A-Z' 'a-z' <"$TMP/flowtargets" >"$TMP/flow.lc"
  awk -F'\t' '{ print tolower($1) "\t" tolower($2) }' "$TMP/subnets.out" >"$TMP/subnets.lc"
  vnet_layout | while read -r vnet _ _ vms id; do
    id="${id#ID=}"
    if grep -qx "$id" "$TMP/flow.lc" ||
      awk -F'\t' -v v="$id/subnets/" 'index($1, v) == 1 { print $1; print $2 }' "$TMP/subnets.lc" | grep -qxFf - "$TMP/flow.lc" 2>/dev/null; then
      fl=yes
    else
      fl=no
    fi
    printf '%s FLOW_LOG=%s %s\n' "$vnet" "$fl" "$vms"
  done
  errors_pre flow.
  end "CA-14"

  begin "CA-15" # RDB 로깅
  hdr "az sql server audit-policy / flexible-server 진단 설정·audit_log_enabled"
  db_rows | grep '^DB_SERVER='
  errors_of .audit
  errors_of .diag
  end "CA-15"

  begin "CA-16" # 오브젝트 스토리지 로깅
  hdr "az monitor diagnostic-settings list (Blob 서비스 로그)"
  local name target
  for name in $(cut -f 1 "$TMP/storage.out"); do
    target="$(first "st.$name.blobdiag" -)"
    printf 'STORAGE=%s BLOB_LOGS=%s TARGET=%s\n' "$name" "$([ -s "$TMP/st.$name.blobdiag.out" ] && echo on || echo off)" \
      "$([ "$target" = "-" ] && echo - || leaf "$target")"
    errors_of "st.$name.blobdiag"
  done
  end "CA-16"

  begin "CA-17" # 로그 보관 기간
  hdr "az monitor log-analytics workspace list (보관 기간) / 활동 로그 내보내기"
  awk -F'\t' '$1 != "" { printf "ACTIVITY_LOG_EXPORT=%s WORKSPACE=%s STORAGE=%s\n", $1, ($3 == "-" ? "no" : "yes"), ($4 == "-" ? "no" : "yes") }' "$TMP/activitylog.out"
  awk -F'\t' 'FILENAME == ARGV[1] { if ($3 != "-") used[tolower($3)] = 1; next }
    $2 != "" { printf "WORKSPACE=%s RETENTION_DAYS=%s ACTIVITY_LOG=%s\n", $2, $3, (tolower($1) in used) ? "yes" : "no" }' "$TMP/activitylog.out" "$TMP/workspaces.out"
  errors_of activitylog
  errors_of workspaces
  end "CA-17"

  begin "CA-18" # 백업
  hdr "az backup item list (Recovery Services 자격 증명 모음에 보호된 VM)"
  tr 'A-Z' 'a-z' <"$TMP/protected" | sort -u >"$TMP/protected.lc"
  awk -F'\t' 'FILENAME == ARGV[1] { p[$1] = 1; next } $2 != "" { printf "VM=%s BACKUP=%s\n", $2, (tolower($1) in p) ? "yes" : "no" }' "$TMP/protected.lc" "$TMP/vms.out"
  db_rows | grep '^DB='
  errors_of vms
  errors_of vaults
  errors_of .items
  end "CA-18"

  begin "CA-19" # 이상징후 알림
  hdr "az security pricing list (Microsoft Defender for Cloud 플랜) / security contact / 경고 규칙"
  awk -F'\t' '$1 != "" { printf "DEFENDER=%s TIER=%s\n", $1, $2 }' "$TMP/pricing.out"
  printf 'RESOURCES=1 VMS=%s SQL=%s OSSDB=%s STORAGE=%s\n' "$(grep -c . "$TMP/vms.out")" \
    "$(grep -c . "$TMP/sqlservers.out")" "$(($(grep -c . "$TMP/mysql.out") + $(grep -c . "$TMP/postgres.out")))" \
    "$(grep -c . "$TMP/storage.out")"
  printf 'SECURITY_CONTACTS=%s ACTIVITY_ALERTS=%s METRIC_ALERTS=%s\n' "$(first contacts 0)" \
    "$(first activityalerts 0)" "$(first metricalerts 0)"
  errors_of pricing
  errors_of contacts
  errors_of activityalerts
  errors_of metricalerts
  end "CA-19"

  echo "[END]"
}

collect_identity
collect_resources
collect >"$OUT"
echo "점검 완료: $OUT"
echo "Cloud Shell 의 '파일 관리 → 다운로드' 로 내려받아 시스템 취약점 진단 화면의 '로그 업로드' 에서 올려 주세요."
