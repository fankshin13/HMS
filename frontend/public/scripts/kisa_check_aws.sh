#!/usr/bin/env bash
# =============================================================================
# 시스템 취약점 진단 - AWS 클라우드 표준 점검 스크립트
#   대상: AWS 계정 1개 (실행한 자격 증명이 속한 계정)
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (클라우드 CA-01~CA-19)
#
# 이 스크립트는 읽기 전용입니다. AWS CLI 의 조회(describe/list/get) 명령만 쓰고 설정을 바꾸지 않습니다.
# (자격 증명 보고서를 만들기 위한 iam generate-credential-report 는 보고서 파일만 새로 만듭니다.)
# 판정에 필요한 근거만 모아 현재 디렉터리에 <계정 별칭>_aws_<일시>.txt 파일로 저장합니다.
# 비밀번호·액세스 키 값·IP 주소는 수집하지 않습니다.
#
# 실행 환경: AWS CloudShell (권장) 또는 AWS CLI v2 와 GNU date 가 있는 Linux
# 필요 권한: AWS 관리형 정책 SecurityAudit (또는 ReadOnlyAccess) 이 연결된 IAM 사용자·역할
#
# 실행: bash kisa_check_aws.sh                       # 활성화된 모든 리전 점검
#       bash kisa_check_aws.sh ap-northeast-2,us-east-1  # 지정한 리전만 점검
# =============================================================================
set -u
export LC_ALL=C
export AWS_PAGER=""

SCRIPT_VERSION="1.0.1"
STAMP="$(date +%Y%m%d%H%M%S)"
NOW="$(date +%s)"
# 미사용 계정·키 판단 기준(일)
IDLE_DAYS=90
# 출력 줄 수 상한(로그 그룹 등 개수가 많은 항목)
MAX_ITEMS=200

if ! command -v aws >/dev/null 2>&1; then
  echo "AWS CLI 가 없습니다. AWS CloudShell 에서 실행하거나 AWS CLI v2 를 설치하세요." >&2
  exit 1
fi
if ! date -d "2026-01-01T00:00:00+00:00" +%s >/dev/null 2>&1; then
  echo "GNU date 가 필요합니다. AWS CloudShell 또는 Linux 에서 실행하세요." >&2
  exit 1
fi

ACCOUNT="$(aws sts get-caller-identity --query Account --output text 2>/dev/null)"
if [ -z "$ACCOUNT" ] || [ "$ACCOUNT" = "None" ]; then
  echo "AWS 자격 증명을 확인할 수 없습니다. 'aws sts get-caller-identity' 가 성공하는지 먼저 확인하세요." >&2
  exit 1
fi
ALIAS="$(aws iam list-account-aliases --query 'AccountAliases[0]' --output text 2>/dev/null)"
case "$ALIAS" in "" | None) HOST="aws-${ACCOUNT}" ;; *) HOST="$ALIAS" ;; esac
OUT="${HOST}_aws_${STAMP}.txt"

HOME_REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-$(aws configure get region 2>/dev/null)}}"
HOME_REGION="${HOME_REGION:-ap-northeast-2}"
if [ $# -ge 1 ] && [ -n "$1" ]; then
  REGIONS="$(printf '%s' "$1" | tr ',' ' ')"
else
  REGIONS="$(aws ec2 describe-regions --region "$HOME_REGION" --query 'Regions[].RegionName' --output text 2>/dev/null | tr '\t' ' ')"
fi
if [ -z "$REGIONS" ]; then
  echo "리전 목록을 가져오지 못했습니다. 리전을 직접 지정하세요: bash $0 ap-northeast-2" >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# AWS CLI 조회 결과를 $TMP/<키>.out 에 저장한다.
# 실패하면 오류 코드·API 이름만 $TMP/<키>.err 에 남긴다(오류 원문에는 사용자 ARN 등이 들어 있어 남기지 않음).
ERRCODE=""
fetch() {
  local key="$1" op
  shift
  ERRCODE=""
  if aws "$@" --output text >"$TMP/$key.out" 2>"$TMP/err.raw"; then
    tr -d '\r' <"$TMP/$key.out" | grep -v -e '^None$' -e '^$' >"$TMP/$key.tmp"
    mv "$TMP/$key.tmp" "$TMP/$key.out"
    return 0
  fi
  ERRCODE="$(sed -n 's/.*An error occurred (\([A-Za-z0-9.]*\)).*/\1/p' "$TMP/err.raw" | head -n 1)"
  op="$(sed -n 's/.*when calling the \([A-Za-z0-9]*\) operation.*/\1/p' "$TMP/err.raw" | head -n 1)"
  : >"$TMP/$key.out"
  printf 'ERROR=%s CODE=%s OP=%s\n' "$key" "${ERRCODE:-UNKNOWN}" "${op:-unknown}" >"$TMP/$key.err"
  return 1
}

# 오류가 아닌 정상적인 '설정 없음' 응답(예: 비밀번호 정책 없음)은 오류 기록을 지운다.
expected() { rm -f "$TMP/$1.err"; }

# 키 이름이 접미사로 끝나는 조회의 오류 줄을 남긴다.
errors_of() {
  local f
  for f in "$TMP"/*"$1".err; do
    [ -f "$f" ] && cat "$f"
  done
  return 0
}

# 첫 줄 첫 값(없으면 기본값)
first() {
  local v
  v="$(head -n 1 "$TMP/$1.out" 2>/dev/null | cut -f 1)"
  printf '%s' "${v:-$2}"
}

# 탭·줄바꿈으로 나뉜 목록을 한 줄에 하나씩
items() { tr '\t' '\n' <"$TMP/$1.out" | grep -v '^$' | grep -v '^None$'; }

days_since() {
  local s
  case "$1" in
    "" | N/A | no_information | not_supported | None) echo "N/A" ;;
    *)
      if s="$(date -d "$1" +%s 2>/dev/null)"; then
        echo $(((NOW - s) / 86400))
      else
        echo "N/A"
      fi
      ;;
  esac
}

begin() { printf '==== %s BEGIN ====\n' "$1"; }
end() { printf '==== %s END ====\n\n' "$1"; }
hdr() { printf '$ %s\n' "$1"; }

# ---------------------------------------------------------------------------
# 1) 계정 전역(IAM·S3·CloudTrail) 조회
# ---------------------------------------------------------------------------
collect_global() {
  local state b
  echo "[수집] IAM 자격 증명 보고서" >&2
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    state="$(aws iam generate-credential-report --query State --output text 2>/dev/null)"
    [ "$state" = "COMPLETE" ] && break
    sleep 3
  done
  if fetch iam.credreport iam get-credential-report --query Content; then
    base64 -d <"$TMP/iam.credreport.out" 2>/dev/null | tr -d '\r' | tail -n +2 >"$TMP/cred.csv"
  else
    : >"$TMP/cred.csv"
  fi

  echo "[수집] IAM 비밀번호 정책·관리형 정책 연결" >&2
  fetch iam.pwpolicy iam get-account-password-policy --query \
    "PasswordPolicy.[MinimumPasswordLength,RequireUppercaseCharacters,RequireLowercaseCharacters,RequireNumbers,RequireSymbols,MaxPasswordAge||'none',PasswordReusePrevention||'none']" ||
    { [ "$ERRCODE" = "NoSuchEntity" ] && expected iam.pwpolicy && echo NO_POLICY >"$TMP/iam.pwpolicy.out"; }

  local policy name kind
  for policy in AdministratorAccess AmazonEC2FullAccess PowerUserAccess AmazonVPCFullAccess job-function/NetworkAdministrator; do
    name="${policy##*/}"
    for kind in User Group Role; do
      fetch "iam.$name.$kind" iam list-entities-for-policy --policy-arn "arn:aws:iam::aws:policy/$policy" \
        --entity-filter "$kind" --query "Policy${kind}s[].${kind}Name"
    done
  done

  echo "[수집] S3 공개 차단·버킷 정책·ACL·로깅" >&2
  fetch s3.account s3control get-public-access-block --account-id "$ACCOUNT" --region "$HOME_REGION" --query \
    "PublicAccessBlockConfiguration.[BlockPublicAcls,IgnorePublicAcls,BlockPublicPolicy,RestrictPublicBuckets]" ||
    { [ "$ERRCODE" = "NoSuchPublicAccessBlockConfiguration" ] && expected s3.account; }
  fetch s3.buckets s3api list-buckets --query "Buckets[].Name"
  for b in $(items s3.buckets); do
    fetch "s3.$b.pab" s3api get-public-access-block --bucket "$b" --query \
      "PublicAccessBlockConfiguration.[BlockPublicAcls,IgnorePublicAcls,BlockPublicPolicy,RestrictPublicBuckets]" ||
      { [ "$ERRCODE" = "NoSuchPublicAccessBlockConfiguration" ] && expected "s3.$b.pab"; }
    fetch "s3.$b.policy" s3api get-bucket-policy-status --bucket "$b" --query "PolicyStatus.IsPublic" ||
      { [ "$ERRCODE" = "NoSuchBucketPolicy" ] && expected "s3.$b.policy"; }
    fetch "s3.$b.acl" s3api get-bucket-acl --bucket "$b" --query \
      "length(Grants[?Grantee.URI=='http://acs.amazonaws.com/groups/global/AllUsers' || Grantee.URI=='http://acs.amazonaws.com/groups/global/AuthenticatedUsers'])"
    fetch "s3.$b.logging" s3api get-bucket-logging --bucket "$b" --query "LoggingEnabled.TargetBucket"
  done

  echo "[수집] CloudTrail" >&2
  fetch ct.trails cloudtrail describe-trails --region "$HOME_REGION" --query \
    "trailList[].[TrailARN,IsMultiRegionTrail,HomeRegion,S3BucketName||'-',CloudWatchLogsLogGroupArn||'-']"
  local arn multi home bucket cw n=0
  : >"$TMP/trails"
  while IFS=$'\t' read -r arn multi home bucket cw; do
    [ -z "$arn" ] && continue
    n=$((n + 1))
    fetch "ct.$n.status" cloudtrail get-trail-status --name "$arn" --region "$home" --query IsLogging
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "${arn##*/}" "$multi" "$(first "ct.$n.status" unknown)" "$bucket" \
      "$([ "$cw" = "-" ] && echo no || echo yes)" "$n" >>"$TMP/trails"
    if [ "$bucket" != "-" ]; then
      fetch "ct.$n.lifecycle" s3api get-bucket-lifecycle-configuration --bucket "$bucket" --query \
        "Rules[?Status=='Enabled'].Expiration.Days" ||
        { [ "$ERRCODE" = "NoSuchLifecycleConfiguration" ] && expected "ct.$n.lifecycle"; }
    fi
  done <"$TMP/ct.trails.out"
}

# ---------------------------------------------------------------------------
# 2) 리전별(EC2·VPC·RDS·ELB·로그·백업·탐지) 조회
# ---------------------------------------------------------------------------
collect_region() {
  local r="$1" sg lb type arn name
  echo "[수집] 리전 $r" >&2
  fetch "$r.instances" ec2 describe-instances --region "$r" \
    --filters Name=instance-state-name,Values=pending,running,stopping,stopped --query \
    "Reservations[].Instances[].[InstanceId,VpcId||'-',SubnetId||'-',PublicIpAddress||'-']"
  fetch "$r.vpcs" ec2 describe-vpcs --region "$r" --query "Vpcs[].[VpcId,IsDefault]"
  fetch "$r.subnets" ec2 describe-subnets --region "$r" --query "Subnets[].[SubnetId,VpcId]"
  fetch "$r.routes" ec2 describe-route-tables --region "$r" --query \
    "RouteTables[].[RouteTableId,VpcId,length(Routes[?starts_with(GatewayId||'','igw-')]),length(Associations[?Main]),join(',',Associations[?SubnetId].SubnetId)]"
  fetch "$r.flowlogs" ec2 describe-flow-logs --region "$r" --query "FlowLogs[].ResourceId"

  # 인터넷 전체(0.0.0.0/0, ::/0)에 열린 보안 그룹 규칙
  : >"$TMP/$r.sgrules"
  fetch "$r.opensg4" ec2 describe-security-groups --region "$r" \
    --filters Name=ip-permission.cidr,Values=0.0.0.0/0 --query "SecurityGroups[].GroupId"
  fetch "$r.opensg6" ec2 describe-security-groups --region "$r" \
    --filters Name=ip-permission.ipv6-cidr,Values=::/0 --query "SecurityGroups[].GroupId"
  for sg in $( (items "$r.opensg4" && items "$r.opensg6") | sort -u); do
    fetch "$r.$sg.sgrule" ec2 describe-security-groups --region "$r" --group-ids "$sg" --query \
      "SecurityGroups[0].IpPermissions[?contains(IpRanges[].CidrIp,'0.0.0.0/0') || contains(Ipv6Ranges[].CidrIpv6,'::/0')].[IpProtocol,FromPort||'-',ToPort||'-']"
    awk -F'\t' -v r="$r" -v sg="$sg" 'NF>=1 && $1!="" {
      printf "REGION=%s SG=%s PROTO=%s FROM=%s TO=%s SOURCE=any\n", r, sg, $1, ($2==""?"-":$2), ($3==""?"-":$3)
    }' "$TMP/$r.$sg.sgrule.out" >>"$TMP/$r.sgrules"
  done

  fetch "$r.rds" rds describe-db-instances --region "$r" --query \
    "DBInstances[].[DBInstanceIdentifier,Engine,PubliclyAccessible,StorageEncrypted,BackupRetentionPeriod,join(',',EnabledCloudwatchLogsExports||['-'])]"
  fetch "$r.rdsclusters" rds describe-db-clusters --region "$r" --query \
    "DBClusters[].[DBClusterIdentifier,Engine,StorageEncrypted,BackupRetentionPeriod,join(',',EnabledCloudwatchLogsExports||['-'])]"

  # 로드밸런서 리스너(ALB·NLB, Classic)
  : >"$TMP/$r.listeners"
  fetch "$r.elbv2" elbv2 describe-load-balancers --region "$r" --query "LoadBalancers[].[LoadBalancerArn,Type]"
  while IFS=$'\t' read -r arn type; do
    [ -z "$arn" ] && continue
    [ "$type" = "gateway" ] && continue
    name="$(printf '%s' "$arn" | awk -F/ '{print $(NF-1)}')"
    fetch "$r.$name.listeners" elbv2 describe-listeners --region "$r" --load-balancer-arn "$arn" --query \
      "Listeners[].[Protocol,Port,SslPolicy||'-',DefaultActions[0].Type]"
    awk -F'\t' -v r="$r" -v lb="$name" -v t="$type" 'NF>=2 {
      printf "REGION=%s LB=%s TYPE=%s LISTENER=%s PORT=%s POLICY=%s ACTION=%s\n", r, lb, t, $1, $2, $3, $4
    }' "$TMP/$r.$name.listeners.out" >>"$TMP/$r.listeners"
  done <"$TMP/$r.elbv2.out"
  fetch "$r.elb" elb describe-load-balancers --region "$r" --query "LoadBalancerDescriptions[].LoadBalancerName"
  for lb in $(items "$r.elb"); do
    fetch "$r.$lb.classic" elb describe-load-balancers --region "$r" --load-balancer-names "$lb" --query \
      "LoadBalancerDescriptions[0].ListenerDescriptions[].[Listener.Protocol,Listener.LoadBalancerPort,PolicyNames[0]||'-']"
    awk -F'\t' -v r="$r" -v lb="$lb" 'NF>=2 {
      printf "REGION=%s LB=%s TYPE=classic LISTENER=%s PORT=%s POLICY=%s ACTION=forward\n", r, lb, $1, $2, $3
    }' "$TMP/$r.$lb.classic.out" >>"$TMP/$r.listeners"
  done

  fetch "$r.loggroups" logs describe-log-groups --region "$r" --query "logGroups[].[logGroupName,retentionInDays||'never']"
  fetch "$r.backup" backup list-backup-plans --region "$r" --query "length(BackupPlansList)"
  fetch "$r.dlm" dlm get-lifecycle-policies --region "$r" --query "length(Policies[?State=='ENABLED'])"
  fetch "$r.guardduty" guardduty list-detectors --region "$r" --query "DetectorIds[0]"
  local detector
  detector="$(first "$r.guardduty" none)"
  if [ "$detector" != "none" ]; then
    fetch "$r.gdstatus" guardduty get-detector --region "$r" --detector-id "$detector" --query Status
  else
    echo DISABLED >"$TMP/$r.gdstatus.out"
  fi
  fetch "$r.alarms" cloudwatch describe-alarms --region "$r" --query \
    "length(MetricAlarms[?ActionsEnabled && AlarmActions[0]])"
  fetch "$r.eventrules" events list-rules --region "$r" --query \
    "length(Rules[?State=='ENABLED' && (contains(EventPattern||'','aws.guardduty') || contains(EventPattern||'','aws.securityhub') || contains(EventPattern||'','CloudTrail'))])"
}

# 리전·VPC 별 Public/Private 서브넷과 인스턴스 수
vpc_layout() {
  local r="$1"
  awk -F'\t' -v r="$r" '
    FILENAME == ARGV[1] {
      pub = ($3 + 0 > 0)
      if ($4 + 0 > 0) mainpub[$2] = pub
      n = split($5, a, ",")
      for (i = 1; i <= n; i++) if (a[i] != "") assoc[a[i]] = pub
      next
    }
    FILENAME == ARGV[2] { subvpc[$1] = $2; seen[$2] = 1; next }
    FILENAME == ARGV[3] { if ($2 != "-") { inst[$2]++; seen[$2] = 1 } ; next }
    FILENAME == ARGV[4] { seen[$1] = 1; next }
    END {
      for (s in subvpc) {
        v = subvpc[s]
        p = (s in assoc) ? assoc[s] : ((v in mainpub) ? mainpub[v] : 0)
        if (p) P[v]++; else Q[v]++
      }
      for (v in seen) printf "REGION=%s VPC=%s PUBLIC_SUBNETS=%d PRIVATE_SUBNETS=%d INSTANCES=%d\n", r, v, P[v], Q[v], inst[v]
    }' "$TMP/$r.routes.out" "$TMP/$r.subnets.out" "$TMP/$r.instances.out" "$TMP/$r.vpcs.out" | sort
}

# RDS 인스턴스(Aurora·DocumentDB·Neptune 은 클러스터 단위)와 클러스터를 한 형식으로
db_rows() {
  local r="$1"
  awk -F'\t' -v r="$r" '$2 !~ /^(aurora|docdb|neptune)/ && $1 != "" {
    printf "REGION=%s DB=%s ENGINE=%s PUBLIC=%s ENCRYPTED=%s BACKUP_RETENTION=%s LOG_EXPORTS=%s\n", r, $1, $2, $3, $4, $5, ($6==""?"-":$6)
  }' "$TMP/$r.rds.out"
  awk -F'\t' -v r="$r" '$1 != "" {
    printf "REGION=%s DB=%s ENGINE=%s PUBLIC=cluster ENCRYPTED=%s BACKUP_RETENTION=%s LOG_EXPORTS=%s\n", r, $1, $2, $3, $4, ($5==""?"-":$5)
  }' "$TMP/$r.rdsclusters.out"
}

# 자격 증명 보고서 한 줄 → USER=… 형식 (root 는 ROOT=1)
cred_rows() {
  local user created pw_enabled pw_used mfa k1 k1rot k1used k2 k2rot k2used pw_idle k1_idle k2_idle rest
  while IFS=, read -r user _ created pw_enabled pw_used _ _ mfa k1 k1rot k1used _ _ k2 k2rot k2used rest; do
    [ -z "$user" ] && continue
    if [ "$pw_used" = "N/A" ] || [ "$pw_used" = "no_information" ]; then
      pw_idle="$(days_since "$created")"
      [ "$pw_enabled" = "false" ] && pw_idle="N/A"
    else
      pw_idle="$(days_since "$pw_used")"
    fi
    k1_idle="N/A"
    if [ "$k1" = "true" ]; then
      case "$k1used" in N/A | "") k1_idle="$(days_since "$k1rot")" ;; *) k1_idle="$(days_since "$k1used")" ;; esac
    fi
    k2_idle="N/A"
    if [ "$k2" = "true" ]; then
      case "$k2used" in N/A | "") k2_idle="$(days_since "$k2rot")" ;; *) k2_idle="$(days_since "$k2used")" ;; esac
    fi
    if [ "$user" = "<root_account>" ]; then
      printf 'ROOT=1 MFA=%s KEY_A=%s KEY_B=%s LAST_LOGIN_DAYS=%s\n' "$mfa" "$k1" "$k2" "$(days_since "$pw_used")"
    else
      printf 'USER=%s CONSOLE=%s IDLE_DAYS=%s MFA=%s KEY_A=%s KEY_A_IDLE_DAYS=%s KEY_B=%s KEY_B_IDLE_DAYS=%s\n' \
        "$user" "$pw_enabled" "$pw_idle" "$mfa" "$k1" "$k1_idle" "$k2" "$k2_idle"
    fi
  done <"$TMP/cred.csv"
}

# 관리형 정책이 연결된 사용자·그룹·역할
policy_holders() {
  local policy kind n
  for policy in "$@"; do
    for kind in User Group Role; do
      for n in $(items "iam.$policy.$kind"); do
        case "$kind" in
          User) printf 'POLICY=%s USER=%s\n' "$policy" "$n" ;;
          Group) printf 'POLICY=%s GROUP=%s\n' "$policy" "$n" ;;
          Role) printf 'POLICY=%s ROLE=%s\n' "$policy" "$n" ;;
        esac
      done
    done
    errors_of "iam.$policy.User"
    errors_of "iam.$policy.Group"
    errors_of "iam.$policy.Role"
  done
}

collect() {
  local r b n
  printf '[START] OS=AWS HOSTNAME=%s DATE=%s SCRIPT=kisa_check_aws VERSION=%s\n' \
    "$HOST" "$(date +%Y-%m-%dT%H:%M:%S%z)" "$SCRIPT_VERSION"
  printf '[INFO] DISTRO=AWS account %s\n' "$ACCOUNT"
  printf '[INFO] REGIONS=%s\n' "$(printf '%s' "$REGIONS" | tr ' ' ',')"
  echo

  begin "CA-01" # 사용자 계정 관리
  hdr "aws iam get-credential-report (콘솔 로그인·액세스 키 미사용 일수, 기준 ${IDLE_DAYS}일)"
  printf 'IDLE_LIMIT=%s\n' "$IDLE_DAYS"
  cred_rows | grep '^USER='
  errors_of iam.credreport
  end "CA-01"

  begin "CA-02" # 사용자 정책 관리
  hdr "aws iam get-credential-report (root 계정 사용·액세스 키)"
  cred_rows | grep '^ROOT='
  errors_of iam.credreport
  hdr "aws iam list-entities-for-policy AdministratorAccess"
  policy_holders AdministratorAccess
  end "CA-02"

  begin "CA-03" # MFA 설정
  hdr "aws iam get-credential-report (MFA)"
  cred_rows
  errors_of iam.credreport
  end "CA-03"

  begin "CA-04" # 비밀번호 정책
  hdr "aws iam get-account-password-policy"
  if [ "$(first iam.pwpolicy '')" = "NO_POLICY" ]; then
    echo "PASSWORD_POLICY=none"
  else
    awk -F'\t' 'NF>=5 {
      printf "PASSWORD_POLICY=set MIN_LENGTH=%s UPPER=%s LOWER=%s NUMBERS=%s SYMBOLS=%s MAX_AGE=%s REUSE=%s\n", $1, $2, $3, $4, $5, $6, $7
    }' "$TMP/iam.pwpolicy.out"
  fi
  errors_of iam.pwpolicy
  echo "LOCKOUT=not_supported_by_iam"
  end "CA-04"

  begin "CA-05" # 인스턴스 서비스 정책 관리
  hdr "aws iam list-entities-for-policy AmazonEC2FullAccess PowerUserAccess"
  policy_holders AmazonEC2FullAccess PowerUserAccess
  end "CA-05"

  begin "CA-06" # 네트워크 서비스 정책 관리
  hdr "aws iam list-entities-for-policy AmazonVPCFullAccess NetworkAdministrator PowerUserAccess"
  policy_holders AmazonVPCFullAccess NetworkAdministrator PowerUserAccess
  end "CA-06"

  begin "CA-07" # VPC 서브넷 관리
  hdr "aws ec2 describe-route-tables/describe-subnets/describe-instances (리전별 VPC 의 Public·Private 서브넷)"
  for r in $REGIONS; do vpc_layout "$r"; done
  errors_of .routes
  errors_of .subnets
  errors_of .instances
  end "CA-07"

  begin "CA-08" # 가상 네트워크 리소스 관리
  hdr "aws ec2 describe-instances (공인 IP 보유 인스턴스)"
  for r in $REGIONS; do
    awk -F'\t' -v r="$r" '$1 != "" { printf "REGION=%s INSTANCE=%s PUBLIC_IP=%s\n", r, $1, ($4=="-"||$4==""?"no":"yes") }' "$TMP/$r.instances.out"
  done
  errors_of .instances
  hdr "aws rds describe-db-instances (PubliclyAccessible, Aurora 클러스터 구성 인스턴스 포함)"
  for r in $REGIONS; do
    awk -F'\t' -v r="$r" '$1 != "" { printf "REGION=%s DB=%s ENGINE=%s PUBLIC=%s\n", r, $1, $2, $3 }' "$TMP/$r.rds.out"
  done
  errors_of .rds
  end "CA-08"

  begin "CA-09" # 접근 제어 설정 관리
  hdr "aws ec2 describe-security-groups (0.0.0.0/0·::/0 허용 규칙)"
  for r in $REGIONS; do cat "$TMP/$r.sgrules"; done
  errors_of .opensg4
  errors_of .opensg6
  errors_of .sgrule
  end "CA-09"

  begin "CA-10" # 스토리지 퍼블릭 접근 관리
  hdr "aws s3control get-public-access-block (계정)"
  awk -F'\t' 'NF>=4 { printf "ACCOUNT_BLOCK=%s\n", ($1=="True"&&$2=="True"&&$3=="True"&&$4=="True")?"all":"partial" }' "$TMP/s3.account.out"
  [ -s "$TMP/s3.account.out" ] || [ -f "$TMP/s3.account.err" ] || echo "ACCOUNT_BLOCK=none"
  errors_of s3.account
  errors_of s3.buckets
  hdr "aws s3api get-public-access-block/get-bucket-policy-status/get-bucket-acl (버킷)"
  for b in $(items s3.buckets); do
    printf 'BUCKET=%s BLOCK=%s POLICY_PUBLIC=%s ACL_PUBLIC=%s\n' "$b" \
      "$(awk -F'\t' 'NF>=4 { print ($1=="True"&&$2=="True"&&$3=="True"&&$4=="True")?"all":"partial" }' "$TMP/s3.$b.pab.out" | grep . || echo none)" \
      "$(first "s3.$b.policy" False)" "$(first "s3.$b.acl" 0)"
    errors_of "s3.$b.pab"
    errors_of "s3.$b.policy"
    errors_of "s3.$b.acl"
  done
  end "CA-10"

  begin "CA-11" # RDB 암호화
  hdr "aws rds describe-db-instances/describe-db-clusters (StorageEncrypted)"
  for r in $REGIONS; do db_rows "$r"; done
  errors_of .rds
  errors_of .rdsclusters
  end "CA-11"

  begin "CA-12" # 통신 구간 암호화
  hdr "aws elbv2 describe-listeners / aws elb describe-load-balancers (리스너 프로토콜·TLS 정책)"
  for r in $REGIONS; do cat "$TMP/$r.listeners"; done
  errors_of .elbv2
  errors_of .listeners
  errors_of .elb
  errors_of .classic
  end "CA-12"

  begin "CA-13" # 사용자 계정 로깅
  hdr "aws cloudtrail describe-trails / get-trail-status"
  awk -F'\t' '{ printf "TRAIL=%s MULTI_REGION=%s LOGGING=%s CLOUDWATCH=%s\n", $1, tolower($2), tolower($3), $5 }' "$TMP/trails"
  errors_of ct.trails
  errors_of .status
  end "CA-13"

  begin "CA-14" # 인스턴스 로깅
  hdr "aws ec2 describe-flow-logs (VPC Flow Logs)"
  for r in $REGIONS; do
    vpc_layout "$r" | while read -r _ vpc _ _ inst; do
      vpc="${vpc#VPC=}"
      if items "$r.flowlogs" | grep -qx "$vpc"; then fl=yes; else fl=no; fi
      printf 'REGION=%s VPC=%s FLOW_LOG=%s %s\n' "$r" "$vpc" "$fl" "$inst"
    done
  done
  errors_of .flowlogs
  end "CA-14"

  begin "CA-15" # RDB 로깅
  hdr "aws rds describe-db-instances/describe-db-clusters (EnabledCloudwatchLogsExports)"
  for r in $REGIONS; do db_rows "$r"; done
  errors_of .rds
  errors_of .rdsclusters
  end "CA-15"

  begin "CA-16" # 오브젝트 스토리지 버킷 로깅
  hdr "aws s3api get-bucket-logging"
  for b in $(items s3.buckets); do
    printf 'BUCKET=%s LOGGING=%s TARGET=%s\n' "$b" \
      "$([ -s "$TMP/s3.$b.logging.out" ] && echo on || echo off)" "$(first "s3.$b.logging" -)"
    errors_of "s3.$b.logging"
  done
  errors_of s3.buckets
  end "CA-16"

  begin "CA-17" # 로그 보관 기간
  hdr "aws cloudtrail describe-trails / s3api get-bucket-lifecycle-configuration (CloudTrail 로그 버킷 만료일)"
  while IFS=$'\t' read -r name _ logging _ _ n; do
    printf 'TRAIL=%s LOGGING=%s EXPIRATION_DAYS=%s\n' "$name" "$(printf '%s' "$logging" | tr 'A-Z' 'a-z')" \
      "$(items "ct.$n.lifecycle" 2>/dev/null | sort -n | head -n 1 | grep . || echo none)"
  done <"$TMP/trails"
  errors_of ct.trails
  errors_of .lifecycle
  hdr "aws logs describe-log-groups (보관 기간이 365일 미만인 로그 그룹, 최대 ${MAX_ITEMS}개)"
  for r in $REGIONS; do
    awk -F'\t' -v r="$r" '$1 != "" { total++; if ($2 != "never" && $2 + 0 < 365) { short++; if (short <= max) printf "REGION=%s LOG_GROUP=%s RETENTION_DAYS=%s\n", r, $1, $2 } }
      END { printf "REGION=%s LOG_GROUPS=%d SHORT_RETENTION=%d\n", r, total, short }' max="$MAX_ITEMS" "$TMP/$r.loggroups.out"
  done
  errors_of .loggroups
  end "CA-17"

  begin "CA-18" # 백업 사용 여부
  hdr "aws backup list-backup-plans / dlm get-lifecycle-policies / rds BackupRetentionPeriod"
  for r in $REGIONS; do
    printf 'REGION=%s BACKUP_PLANS=%s DLM_POLICIES=%s INSTANCES=%s\n' "$r" "$(first "$r.backup" 0)" "$(first "$r.dlm" 0)" \
      "$(grep -c . "$TMP/$r.instances.out")"
    db_rows "$r"
  done
  errors_of .backup
  errors_of .dlm
  errors_of .rds
  errors_of .rdsclusters
  end "CA-18"

  begin "CA-19" # 이상징후 알림
  hdr "aws guardduty get-detector / cloudwatch describe-alarms / events list-rules"
  for r in $REGIONS; do
    n=$(($(grep -c . "$TMP/$r.instances.out") + $(grep -c . "$TMP/$r.rds.out") + $(grep -c . "$TMP/$r.rdsclusters.out")))
    printf 'REGION=%s GUARDDUTY=%s ALARMS_WITH_ACTIONS=%s FINDING_RULES=%s RESOURCES=%s\n' "$r" \
      "$(first "$r.gdstatus" DISABLED)" "$(first "$r.alarms" 0)" "$(first "$r.eventrules" 0)" "$n"
  done
  errors_of .guardduty
  errors_of .gdstatus
  errors_of .alarms
  errors_of .eventrules
  end "CA-19"

  echo "[END]"
}

collect_global
for r in $REGIONS; do collect_region "$r"; done
collect >"$OUT"
echo "점검 완료: $OUT"
echo "이 파일을 시스템 취약점 진단 화면의 '로그 업로드' 에서 올려 주세요."
