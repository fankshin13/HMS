# =============================================================================
# 시스템 취약점 진단 - 사용자 PC 표준 점검 스크립트
#   대상: Windows 10·11 (업무용 PC, 노트북)
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (PC PC-01~PC-18)
#
# 이 스크립트는 읽기 전용입니다. 보안 정책(secedit 내보내기)·레지스트리·서비스·공유 폴더·
# 백신·방화벽 상태·설치 프로그램 이름(메신저로 보이는 것만)·부팅 항목만 읽어
# 현재 폴더에 <컴퓨터이름>_pc_<일시>.txt 로 저장합니다. 설정을 바꾸지 않으며 비밀번호 값은 수집하지 않습니다.
#
# 실행(관리자 권한 PowerShell, PC 사용자가 로그온한 상태에서):
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\kisa_check_pc.ps1
# 저장 폴더 지정(없으면 만듦, 공유 폴더 \\서버\공유 도 가능):
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\kisa_check_pc.ps1 -OutputDir C:\ProgramData\HMS
# NAC·PC 관리 도구로 SYSTEM 계정 실행도 됩니다. -OutputDir 이 없으면 SYSTEM 실행 때는 C:\ProgramData\HMS 에 저장합니다.
# 화면보호기·자동 실행·인터넷 옵션은 로그온한 사용자 설정을 읽으므로 사용자가 로그온해 있어야 정확합니다
# (로그온한 사용자가 없으면 해당 항목은 '수동 확인'으로 표시됩니다).
# 종료 코드: 0 성공, 1 관리자 권한 아님·서버 OS, 2 결과 파일 저장 실패
# 파일은 UTF-8(BOM) 로 저장되어 있어 한국어 Windows PowerShell 5.1 에서도 글자가 깨지지 않습니다.
# SCRIPT_VERSION=1.1.0
# =============================================================================
param([string]$OutputDir = '')
$ErrorActionPreference = 'Continue'
$ScriptVersion = '1.1.0'
$Computer = $env:COMPUTERNAME
$Stamp = Get-Date -Format 'yyyyMMddHHmmss'
$Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
# SYSTEM(S-1-5-18) 으로 실행되면 HKEY_CURRENT_USER 가 실제 사용자 설정이 아니다
$RunAsSystem = $Identity.User.Value -eq 'S-1-5-18'
if (-not $OutputDir) {
    $OutputDir = if ($RunAsSystem) { Join-Path $env:ProgramData 'HMS' } else { (Get-Location).Path }
}
try {
    if (-not (Test-Path -LiteralPath $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force -ErrorAction Stop | Out-Null }
} catch {
    Write-Host "결과 폴더를 만들 수 없습니다: $OutputDir"
    exit 2
}
$OutFile = Join-Path $OutputDir ("{0}_pc_{1}.txt" -f $Computer, $Stamp)

$principal = New-Object Security.Principal.WindowsPrincipal($Identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host '관리자 권한 PowerShell 에서 실행하세요.'
    exit 1
}

$CurrentVersion = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$OsInfo = Get-ItemProperty -LiteralPath $CurrentVersion -ErrorAction SilentlyContinue
if ($OsInfo.InstallationType -and $OsInfo.InstallationType -ne 'Client') {
    Write-Host 'Windows Server 입니다. 서버는 Windows 서버 점검 스크립트(kisa_check_windows.bat)를 사용하세요.'
    exit 1
}

$Lines = New-Object System.Collections.Generic.List[string]
function Out-Line([string]$Text) { $Lines.Add($Text) }
function Begin-Item([string]$Code) { Out-Line "==== $Code BEGIN ====" }
function End-Item([string]$Code) { Out-Line "==== $Code END ===="; Out-Line '' }
# 값 안의 공백은 '_' 로 바꿔 'KEY=값' 한 토큰으로 남긴다
function Clean-Text($Value) {
    if ($null -eq $Value) { return '' }
    $text = ([string]$Value).Trim() -replace '\s+', '_'
    if ($text -eq '') { return '' }
    return $text
}
function Reg-Value([string]$Path, [string]$Name) {
    try {
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    } catch {
        return $null
    }
}
# REG=<값 이름> SCOPE=<위치> VALUE=<값 또는 NOT_SET>
function Out-Reg([string]$Scope, [string]$Path, [string]$Name) {
    $v = Reg-Value $Path $Name
    if ($null -eq $v) { $shown = 'NOT_SET' } else { $shown = Clean-Text $v }
    Out-Line ('REG={0} SCOPE={1} VALUE={2}' -f $Name, $Scope, $shown)
}

# 로그온한 사용자(레지스트리 하이브가 올라온 일반 사용자)와 프로필 폴더 이름
$Users = @()
foreach ($hive in (Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
    $sid = $hive.PSChildName
    # 로컬·도메인 계정(S-1-5-21-…)과 Microsoft Entra ID 계정(S-1-12-1-…)
    if ($sid -notmatch '^S-1-(5-21|12-1)-[\d-]+$') { continue }
    $profilePath = Reg-Value "$CurrentVersion\ProfileList\$sid" 'ProfileImagePath'
    $name = if ($profilePath) { Split-Path -Leaf $profilePath } else { $sid }
    $Users += [pscustomobject]@{ Sid = $sid; Name = (Clean-Text $name); Root = "Registry::HKEY_USERS\$sid" }
}
# 하이브 목록을 못 읽으면 스크립트를 실행한 사용자 설정이라도 본다(SYSTEM 실행이면 사용자 설정이 아니므로 보지 않음)
if ($Users.Count -eq 0 -and -not $RunAsSystem) {
    $Users += [pscustomobject]@{ Sid = ''; Name = (Clean-Text $env:USERNAME); Root = 'Registry::HKEY_CURRENT_USER' }
}
# 정책 값이 있으면 정책, 없으면 사용자 설정(둘 다 없으면 $null)
function User-Value($User, [string]$PolicyKey, [string]$UserKey, [string]$Name) {
    $v = $null
    if ($PolicyKey) { $v = Reg-Value ('{0}\{1}' -f $User.Root, $PolicyKey) $Name }
    if ($null -eq $v -and $UserKey) { $v = Reg-Value ('{0}\{1}' -f $User.Root, $UserKey) $Name }
    return $v
}
function Shown($Value) { if ($null -eq $Value) { 'NOT_SET' } else { Clean-Text $Value } }

# 보안 정책(secedit 내보내기, 비밀번호 값은 들어 있지 않음)
$Policy = @{}
$cfg = Join-Path $env:TEMP ('kisa_pc_{0}.inf' -f $Stamp)
& secedit.exe /export /cfg $cfg /areas SECURITYPOLICY /quiet | Out-Null
if (Test-Path -LiteralPath $cfg) {
    foreach ($row in (Get-Content -LiteralPath $cfg)) {
        if ($row -match '^\s*(\w+)\s*=\s*(.*)$') { $Policy[$matches[1]] = $matches[2].Trim() }
    }
    Remove-Item -LiteralPath $cfg -Force -ErrorAction SilentlyContinue
}
function Out-Policy([string]$Name) {
    if ($Policy.ContainsKey($Name)) { Out-Line ('POLICY={0} VALUE={1}' -f $Name, (Clean-Text $Policy[$Name])) }
    else { Out-Line ('POLICY={0} VALUE=NOT_SET' -f $Name) }
}

# 서비스 상태(이름은 소문자 키)
$Services = @{}
foreach ($s in (Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue)) { $Services[$s.Name.ToLower()] = $s }
function Out-Service([string]$Name) {
    $s = $Services[$Name.ToLower()]
    if ($null -eq $s) { Out-Line ('SERVICE={0} STATUS=NotInstalled START=' -f $Name) }
    else { Out-Line ('SERVICE={0} STATUS={1} START={2}' -f $s.Name, (Clean-Text $s.State), (Clean-Text $s.StartMode)) }
}

# Windows 보안 센터에 등록된 백신·방화벽 제품(productState 는 상태 비트)
function Security-Products([string]$Class) {
    try { return @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName $Class -ErrorAction Stop) }
    catch { return @() }
}

$build = [string]$OsInfo.CurrentBuild
$ubr = [string]$OsInfo.UBR
$family = if ([int]$build -ge 22000) { 'Windows 11' } else { 'Windows 10' }
$display = if ($OsInfo.DisplayVersion) { $OsInfo.DisplayVersion } else { $OsInfo.ReleaseId }

Out-Line ('[START] OS=WindowsPC HOSTNAME={0} DATE={1} SCRIPT=kisa_check_pc VERSION={2}' -f $Computer, (Get-Date -Format 'yyyy-MM-ddTHH:mm:ssK'), $ScriptVersion)
Out-Line ('[INFO] DISTRO={0} {1} {2} build {3}.{4}' -f $family, $OsInfo.EditionID, $display, $build, $ubr)
Out-Line ('[INFO] LOGGED_ON_USERS={0}' -f $Users.Count)
Out-Line ('[INFO] RUN_AS={0}' -f $(if ($RunAsSystem) { 'SYSTEM' } else { 'USER' }))

# ---------------------------------------------------------------- 1. 계정 관리
$LocalUsers = $null
try { $LocalUsers = @(Get-LocalUser -ErrorAction Stop) } catch { $LocalUsers = $null }

Begin-Item 'PC-01'
Out-Line '$ secedit /export 암호 정책·Get-LocalUser 암호 만료'
Out-Policy 'MaximumPasswordAge'
Out-Policy 'MinimumPasswordAge'
Out-Policy 'PasswordHistorySize'
if ($null -eq $LocalUsers) { Out-Line 'UNAVAILABLE=Get-LocalUser' }
else {
    foreach ($u in $LocalUsers) {
        $expires = if ($null -eq $u.PasswordExpires) { 'False' } else { 'True' }
        Out-Line ('ACCOUNT={0} ENABLED={1} SOURCE={2} PASSWORD_EXPIRES={3}' -f (Clean-Text $u.Name), $u.Enabled, (Clean-Text $u.PrincipalSource), $expires)
    }
}
End-Item 'PC-01'

Begin-Item 'PC-02'
Out-Line '$ secedit /export 암호 정책(최소 길이·복잡성)'
Out-Policy 'MinimumPasswordLength'
Out-Policy 'PasswordComplexity'
End-Item 'PC-02'

Begin-Item 'PC-03'
Out-Line '$ 복구 콘솔: 자동 관리 로그온 허용(RecoveryConsole SecurityLevel)'
Out-Reg 'HKLM' "$CurrentVersion\Setup\RecoveryConsole" 'SecurityLevel'
End-Item 'PC-03'

# ---------------------------------------------------------------- 2. 서비스 관리
Begin-Item 'PC-04'
Out-Line '$ Get-SmbShare·Get-SmbShareAccess·AutoShareWks'
try {
    foreach ($share in (Get-SmbShare -ErrorAction Stop)) {
        Out-Line ('SHARE={0} SPECIAL={1} PATH={2}' -f (Clean-Text $share.Name), $share.Special, (Clean-Text $share.Path))
        if ($share.Name -eq 'IPC$') { continue }
        foreach ($a in (Get-SmbShareAccess -Name $share.Name -ErrorAction SilentlyContinue)) {
            $sid = ''
            try { $sid = (New-Object Security.Principal.NTAccount($a.AccountName)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { $sid = '' }
            Out-Line ('SHARE_ACCESS={0} ACCOUNT={1} SID={2} RIGHT={3} TYPE={4}' -f (Clean-Text $share.Name), (Clean-Text $a.AccountName), $sid, $a.AccessRight, $a.AccessControlType)
        }
    }
} catch { Out-Line 'UNAVAILABLE=Get-SmbShare' }
Out-Reg 'HKLM' 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'AutoShareWks'
End-Item 'PC-04'

Begin-Item 'PC-05'
Out-Line '$ 가이드의 일반적으로 불필요한 서비스 상태(Win32_Service)·프린터'
foreach ($name in @('Alerter', 'ClipSrv', 'Browser', 'TrkWks', 'WerSvc', 'hidserv', 'ImapiService', 'Irmon', 'Messenger', 'mnmsrvc', 'WmdmPmSN', 'Spooler', 'RemoteRegistry', 'simptcp', 'upnphost')) {
    Out-Service $name
}
foreach ($p in (Get-CimInstance -ClassName Win32_Printer -ErrorAction SilentlyContinue)) {
    Out-Line ('PRINTER={0} PORT={1}' -f (Clean-Text $p.Name), (Clean-Text $p.PortName))
}
End-Item 'PC-05'

Begin-Item 'PC-06'
Out-Line '$ 설치 프로그램(HKLM·로그온 사용자 Uninstall, 앱 패키지) 중 메신저로 보이는 이름'
$Messenger = '(?i)kakao|카카오|nate ?on|네이트온|skype|telegram|whatsapp|discord|wechat|weixin|^line( |$)|signal|viber|messenger|slack|teams|zoom|jandi|잔디|dooray|두레이|naver ?works|네이버 ?웍스|라인웍스'
$uninstall = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
$seen = @{}
foreach ($root in $uninstall) {
    foreach ($k in (Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
        $n = Reg-Value $k.PSPath 'DisplayName'
        if ($n -and $n -match $Messenger -and -not $seen.ContainsKey("m|$n")) { $seen["m|$n"] = 1; Out-Line ('APP={0} SOURCE=machine' -f (Clean-Text $n)) }
    }
}
foreach ($u in $Users) {
    foreach ($k in (Get-ChildItem -LiteralPath ('{0}\Software\Microsoft\Windows\CurrentVersion\Uninstall' -f $u.Root) -ErrorAction SilentlyContinue)) {
        $n = Reg-Value $k.PSPath 'DisplayName'
        if ($n -and $n -match $Messenger -and -not $seen.ContainsKey("u|$n")) { $seen["u|$n"] = 1; Out-Line ('APP={0} SOURCE=user' -f (Clean-Text $n)) }
    }
}
try {
    foreach ($pkg in (Get-AppxPackage -AllUsers -ErrorAction Stop)) {
        if ($pkg.Name -match $Messenger -and -not $seen.ContainsKey("a|$($pkg.Name)")) { $seen["a|$($pkg.Name)"] = 1; Out-Line ('APP={0} SOURCE=appx' -f (Clean-Text $pkg.Name)) }
    }
} catch { Out-Line 'UNAVAILABLE=Get-AppxPackage' }
Out-Reg 'HKLM_POLICY' 'HKLM:\SOFTWARE\Policies\Microsoft\Messenger\Client' 'PreventRun'
End-Item 'PC-06'

Begin-Item 'PC-07'
Out-Line '$ Win32_LogicalDisk DriveType=3(로컬 고정 디스크) 파일 시스템·Get-Disk BusType'
foreach ($d in (Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue)) {
    $fs = if ($d.FileSystem) { $d.FileSystem } else { 'UNKNOWN' }
    $bus = ''
    try { $bus = [string](Get-Partition -DriveLetter $d.DeviceID.TrimEnd(':') -ErrorAction Stop | Get-Disk -ErrorAction Stop).BusType } catch { $bus = 'UNKNOWN' }
    Out-Line ('VOLUME={0} FS={1} BUS={2} LABEL={3}' -f $d.DeviceID, $fs, (Clean-Text $bus), (Clean-Text $d.VolumeName))
}
End-Item 'PC-07'

Begin-Item 'PC-08'
Out-Line '$ bcdedit /enum osloader·bcdedit /enum firmware 설명(description)'
foreach ($row in (& bcdedit.exe /enum osloader 2>$null)) {
    if ($row -match '^(description|설명)\s+(.+)$') { Out-Line ('BOOT_LOADER={0}' -f (Clean-Text $matches[2])) }
}
foreach ($row in (& bcdedit.exe /enum firmware 2>$null)) {
    if ($row -match '^(description|설명)\s+(.+)$') { Out-Line ('FIRMWARE_APP={0}' -f (Clean-Text $matches[2])) }
}
End-Item 'PC-08'

Begin-Item 'PC-09'
Out-Line '$ 인터넷 옵션 "브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기"(Cache Persistent=0)·Edge·Chrome 정책'
Out-Reg 'HKLM_POLICY' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache' 'Persistent'
foreach ($u in $Users) {
    $v = User-Value $u 'Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache' 'Software\Microsoft\Windows\CurrentVersion\Internet Settings\Cache' 'Persistent'
    Out-Line ('IE_CACHE={0} PERSISTENT={1}' -f $u.Name, (Shown $v))
}
Out-Reg 'EDGE_POLICY' 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'ClearCachedImagesAndFilesOnExit'
Out-Reg 'EDGE_POLICY' 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'ClearBrowsingDataOnExit'
$chrome = (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe')) -or (Test-Path -LiteralPath (Join-Path ${env:ProgramFiles(x86)} 'Google\Chrome\Application\chrome.exe'))
Out-Line ('CHROME_INSTALLED={0}' -f $chrome)
$list = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Google\Chrome\ClearBrowsingDataOnExitList' -ErrorAction SilentlyContinue
if ($list) {
    $values = @($list.PSObject.Properties | Where-Object { $_.Name -match '^\d+$' } | ForEach-Object { $_.Value })
    Out-Line ('CHROME_CLEAR_ON_EXIT={0}' -f (($values | ForEach-Object { Clean-Text $_ }) -join ','))
}
End-Item 'PC-09'

# ---------------------------------------------------------------- 3. 패치 관리
Begin-Item 'PC-10'
Out-Line '$ Get-HotFix·Windows Update 기록의 마지막 누적 업데이트·자동 업데이트 정책·wuauserv'
$latest = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($latest) { Out-Line ('LATEST_HOTFIX={0} INSTALLED={1}' -f $latest.HotFixID, $latest.InstalledOn.ToString('yyyy-MM-dd')) }
try {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $total = $searcher.GetTotalHistoryCount()
    $cumulative = $null
    if ($total -gt 0) {
        # Operation 1 = 설치, ResultCode 2 = 성공. 정의·악성 소프트웨어 제거 도구·.NET 은 빼고 OS 누적 업데이트만
        $cumulative = @($searcher.QueryHistory(0, [Math]::Min($total, 300))) |
            Where-Object { $_.Operation -eq 1 -and $_.ResultCode -eq 2 -and $_.Title -match 'Cumulative Update|누적 업데이트' -and $_.Title -notmatch '\.NET' } |
            Sort-Object Date -Descending | Select-Object -First 1
    }
    if ($cumulative) {
        $kb = if ($cumulative.Title -match '(KB\d+)') { $matches[1] } else { 'UNKNOWN' }
        Out-Line ('WU_LAST_CUMULATIVE={0} INSTALLED={1}' -f $kb, $cumulative.Date.ToLocalTime().ToString('yyyy-MM-dd'))
    } else { Out-Line 'WU_LAST_CUMULATIVE=NONE' }
} catch { Out-Line 'UNAVAILABLE=Microsoft.Update.Session' }
Out-Reg 'HKLM_POLICY' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate'
Out-Reg 'HKLM_POLICY' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'AUOptions'
Out-Reg 'HKLM_POLICY' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'WUServer'
Out-Service 'wuauserv'
End-Item 'PC-10'

Begin-Item 'PC-11'
Out-Line '$ HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion 빌드·에디션'
Out-Line ('OS_BUILD={0} UBR={1} EDITION={2} DISPLAY_VERSION={3} INSTALLATION_TYPE={4}' -f $build, $ubr, (Clean-Text $OsInfo.EditionID), (Clean-Text $display), (Clean-Text $OsInfo.InstallationType))
End-Item 'PC-11'

# ---------------------------------------------------------------- 4. 보안 관리
Begin-Item 'PC-12'
Out-Line '$ Winlogon AutoAdminLogon(DefaultPassword 는 있는지만 확인, 값은 읽지 않음)'
$winlogon = "$CurrentVersion\Winlogon"
Out-Reg 'HKLM' $winlogon 'AutoAdminLogon'
Out-Line ('DEFAULT_PASSWORD_SET={0}' -f ($null -ne (Reg-Value $winlogon 'DefaultPassword')))
End-Item 'PC-12'

$Av = Security-Products 'AntiVirusProduct'
$Defender = $null
try { $Defender = Get-MpComputerStatus -ErrorAction Stop } catch { $Defender = $null }
function Out-Antivirus {
    if ($Av.Count -eq 0) { Out-Line 'AV_PRODUCTS=0' }
    foreach ($p in $Av) { Out-Line ('AV={0} STATE={1}' -f (Clean-Text $p.displayName), $p.productState) }
    if ($Defender) {
        $updated = if ($Defender.AntivirusSignatureLastUpdated) { $Defender.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd') } else { '' }
        Out-Line ('DEFENDER=Microsoft_Defender AV_ENABLED={0} RTP={1} SIGNATURE_AGE={2} SIGNATURE_UPDATED={3} MODE={4}' -f $Defender.AntivirusEnabled, $Defender.RealTimeProtectionEnabled, $Defender.AntivirusSignatureAge, $updated, (Clean-Text $Defender.AMRunningMode))
    } else { Out-Line 'UNAVAILABLE=Get-MpComputerStatus' }
}

Begin-Item 'PC-13'
Out-Line '$ root\SecurityCenter2 AntiVirusProduct·Get-MpComputerStatus 엔진 업데이트'
Out-Antivirus
End-Item 'PC-13'

Begin-Item 'PC-14'
Out-Line '$ root\SecurityCenter2 AntiVirusProduct·Get-MpComputerStatus 실시간 보호'
Out-Antivirus
End-Item 'PC-14'

Begin-Item 'PC-15'
Out-Line '$ Get-NetFirewallProfile -PolicyStore ActiveStore·SecurityCenter2 FirewallProduct'
try {
    foreach ($fw in (Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
        Out-Line ('FW_PROFILE={0} ENABLED={1}' -f $fw.Name, $fw.Enabled)
    }
} catch { Out-Line 'UNAVAILABLE=Get-NetFirewallProfile' }
foreach ($p in (Security-Products 'FirewallProduct')) { Out-Line ('FW_PRODUCT={0} STATE={1}' -f (Clean-Text $p.displayName), $p.productState) }
End-Item 'PC-15'

Begin-Item 'PC-16'
Out-Line '$ 화면보호기(로그온 사용자 정책 우선)·컴퓨터 비활성 한도(InactivityTimeoutSecs)'
Out-Reg 'HKLM_POLICY' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs'
$ssPolicy = 'Software\Policies\Microsoft\Windows\Control Panel\Desktop'
$ssUser = 'Control Panel\Desktop'
foreach ($u in $Users) {
    $active = User-Value $u $ssPolicy $ssUser 'ScreenSaveActive'
    $secure = User-Value $u $ssPolicy $ssUser 'ScreenSaverIsSecure'
    $timeout = User-Value $u $ssPolicy $ssUser 'ScreenSaveTimeOut'
    $exe = User-Value $u $ssPolicy $ssUser 'SCRNSAVE.EXE'
    Out-Line ('SCREENSAVER={0} ACTIVE={1} SECURE={2} TIMEOUT={3} EXE={4}' -f $u.Name, (Shown $active), (Shown $secure), (Shown $timeout), [bool]$exe)
}
if ($Users.Count -eq 0) { Out-Line 'NO_LOGGED_ON_USER=True' }
End-Item 'PC-16'

Begin-Item 'PC-17'
Out-Line '$ 자동 실행 끄기(NoDriveTypeAutoRun)·사용자 자동 실행 사용 여부(DisableAutoplay)'
Out-Reg 'HKLM_POLICY' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
Out-Reg 'HKLM_POLICY' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun'
foreach ($u in $Users) {
    $nodrive = Reg-Value ('{0}\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -f $u.Root) 'NoDriveTypeAutoRun'
    $disable = Reg-Value ('{0}\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers' -f $u.Root) 'DisableAutoplay'
    Out-Line ('AUTOPLAY={0} NO_DRIVE_TYPE_AUTORUN={1} DISABLE_AUTOPLAY={2}' -f $u.Name, (Shown $nodrive), (Shown $disable))
}
if ($Users.Count -eq 0) { Out-Line 'NO_LOGGED_ON_USER=True' }
End-Item 'PC-17'

Begin-Item 'PC-18'
Out-Line '$ 원격 지원(정책 우선, 없으면 시스템 속성 > 원격 설정)'
Out-Reg 'HKLM_POLICY' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fAllowToGetHelp'
Out-Reg 'HKLM_POLICY' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fAllowUnsolicited'
Out-Reg 'HKLM' 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp'
End-Item 'PC-18'

Out-Line '[END]'

$Utf8 = New-Object System.Text.UTF8Encoding($false)
try {
    [IO.File]::WriteAllLines($OutFile, $Lines, $Utf8)
} catch {
    Write-Host "결과 파일을 저장하지 못했습니다: $OutFile"
    exit 2
}
Write-Host "점검이 끝났습니다. 결과 파일: $OutFile"
Write-Host "이 파일을 웹 콘솔의 '신규 진단' 화면에 업로드하세요."
