# =============================================================================
# 시스템 취약점 진단 - IIS 표준 점검 스크립트
#   대상: Windows Server 2016 이상 IIS 10
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (웹 서비스 WEB-01~WEB-26)
#
# 이 스크립트는 읽기 전용입니다. IIS 설정 파일(applicationHost.config·사이트 web.config)과
# 파일 권한(ACL)·응용 프로그램 풀 계정·최근 보안 업데이트 날짜만 읽어
# 현재 폴더에 <컴퓨터이름>_iis_<일시>.txt 로 저장합니다. 설정을 바꾸지 않으며 비밀번호 값은 수집하지 않습니다.
#
# 실행(관리자 권한 PowerShell):
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\kisa_check_iis.ps1
# 파일은 UTF-8(BOM) 로 저장되어 있어 한국어 Windows PowerShell 5.1 에서도 글자가 깨지지 않습니다.
# SCRIPT_VERSION=1.0.0
# =============================================================================
$ErrorActionPreference = 'Continue'
$ScriptVersion = '1.0.0'
$Computer = $env:COMPUTERNAME
$Stamp = Get-Date -Format 'yyyyMMddHHmmss'
$OutFile = Join-Path (Get-Location) ("{0}_iis_{1}.txt" -f $Computer, $Stamp)

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host '관리자 권한 PowerShell 에서 실행하세요.'
    exit 1
}

$InetSrv = Join-Path $env:windir 'System32\inetsrv\config'
$AppHostPath = Join-Path $InetSrv 'applicationHost.config'
if (-not (Test-Path $AppHostPath)) {
    Write-Host "IIS 설정 파일을 찾지 못했습니다: $AppHostPath"
    exit 1
}
[xml]$AppHost = Get-Content -LiteralPath $AppHostPath -Raw

$Lines = New-Object System.Collections.Generic.List[string]
function Out-Line([string]$Text) { $Lines.Add($Text) }
function Begin-Item([string]$Code) { Out-Line "==== $Code BEGIN ====" }
function End-Item([string]$Code) { Out-Line "==== $Code END ===="; Out-Line '' }
function Not-Applicable([string]$Reason) { Out-Line "NOT_APPLICABLE=$Reason" }
function Expand([string]$Path) { [Environment]::ExpandEnvironmentVariables($Path) }
function Quote([string]$Value) { '"' + ($Value -replace '"', "'") + '"' }

# 요소를 "CONF=<파일>|<location> <요소> 속성="값" ..." 으로 남긴다(비밀번호 속성은 가림)
function Dump-Nodes($Xml, [string]$XPath, [string]$Label) {
    if ($null -eq $Xml) { return }
    foreach ($node in $Xml.SelectNodes($XPath)) {
        $location = ''
        $parent = $node.ParentNode
        while ($null -ne $parent -and $parent.NodeType -eq 'Element') {
            if ($parent.LocalName -eq 'location' -and $parent.HasAttribute('path')) { $location = $parent.GetAttribute('path'); break }
            $parent = $parent.ParentNode
        }
        $attrs = @()
        foreach ($a in $node.Attributes) {
            $value = $a.Value
            if ($a.Name -match 'password') { $value = '(가림)' }
            $attrs += ('{0}={1}' -f $a.Name, (Quote $value))
        }
        $line = 'CONF={0}|{1} {2} {3}' -f $Label, ($location -replace ' ', '_'), $node.LocalName, ($attrs -join ' ')
        Out-Line $line.TrimEnd()
    }
}

# 사이트 목록·실제 경로·바인딩
$Sites = @()
foreach ($site in $AppHost.SelectNodes('/configuration/system.applicationHost/sites/site')) {
    $vdir = $site.SelectSingleNode("application[@path='/']/virtualDirectory[@path='/']")
    $physical = if ($vdir) { Expand $vdir.GetAttribute('physicalPath') } else { '' }
    $pool = $site.SelectSingleNode("application[@path='/']")
    $Sites += [pscustomobject]@{
        Name     = $site.GetAttribute('name')
        Id       = $site.GetAttribute('id')
        Path     = $physical
        Pool     = if ($pool -and $pool.HasAttribute('applicationPool')) { $pool.GetAttribute('applicationPool') } else { '' }
        Bindings = @($site.SelectNodes('bindings/binding') | ForEach-Object { '{0}:{1}' -f $_.protocol, $_.bindingInformation })
    }
}
$WebConfigs = @{}
foreach ($s in $Sites) {
    $wc = Join-Path $s.Path 'web.config'
    if ($s.Path -and (Test-Path -LiteralPath $wc)) {
        try { [xml]$doc = Get-Content -LiteralPath $wc -Raw; $WebConfigs[$s.Name] = $doc } catch { Out-Null }
    }
}
function Dump-All([string]$XPath) {
    Dump-Nodes $AppHost "//$XPath" 'applicationHost.config'
    foreach ($name in $WebConfigs.Keys) { Dump-Nodes $WebConfigs[$name] "//$XPath" ("web.config:" + ($name -replace ' ', '_')) }
}

# 파일·폴더 ACL: "ACL=<경로> ID=<계정> RIGHTS=<권한> TYPE=<Allow|Deny>"
function Dump-Acl([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { Out-Line "MISSING=$Path"; return }
    try {
        foreach ($ace in (Get-Acl -LiteralPath $Path).Access) {
            Out-Line ('ACL={0} ID={1} RIGHTS={2} TYPE={3}' -f ($Path -replace ' ', '_'), ($ace.IdentityReference.Value -replace ' ', '_'), ($ace.FileSystemRights.ToString() -replace ' ', ''), $ace.AccessControlType)
        }
    } catch { Out-Line "ACL_ERROR=$Path" }
}

$IisVersion = ''
try { $IisVersion = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction Stop).VersionString } catch { $IisVersion = 'unknown' }
$Os = Get-CimInstance Win32_OperatingSystem

Out-Line ('[START] OS=IIS HOSTNAME=iis@{0} DATE={1} SCRIPT=kisa_check_iis VERSION={2}' -f $Computer, (Get-Date -Format 'yyyy-MM-ddTHH:mm:ssK'), $ScriptVersion)
Out-Line ('[INFO] PRODUCT_VERSION=IIS {0}' -f ($IisVersion -replace '^Version ', ''))
Out-Line ('[INFO] DISTRO={0} {1}' -f $Os.Caption, $Os.Version)
foreach ($s in $Sites) {
    Out-Line ('[INFO] SITE={0} ID={1} POOL={2} PATH={3} BINDINGS={4}' -f ($s.Name -replace ' ', '_'), $s.Id, ($s.Pool -replace ' ', '_'), (Quote $s.Path), ($s.Bindings -join ','))
}

Begin-Item 'WEB-01'; Not-Applicable '기본 관리자 계정 점검은 Tomcat·JEUS 대상(IIS 는 Windows 계정 사용)'; End-Item 'WEB-01'

Begin-Item 'WEB-02' # IIS 관리자 사용자(관리 서비스)
Out-Line '$ administration.config IIS 관리자 사용자(이름만, 비밀번호는 해시로 저장됨)'
$adminPath = Join-Path $InetSrv 'administration.config'
if (Test-Path $adminPath) {
    [xml]$admin = Get-Content -LiteralPath $adminPath -Raw
    foreach ($u in $admin.SelectNodes('//credentials/add')) { Out-Line ('IIS_MANAGER_USER={0}' -f $u.GetAttribute('name')) }
}
$wmsvc = Get-Service -Name WMSvc -ErrorAction SilentlyContinue
Out-Line ('WMSVC={0}' -f $(if ($wmsvc) { $wmsvc.Status } else { 'NotInstalled' }))
End-Item 'WEB-02'

Begin-Item 'WEB-03' # SAM 파일 권한
Out-Line '$ Get-Acl %SystemRoot%\System32\config\SAM'
Dump-Acl (Join-Path $env:windir 'System32\config\SAM')
End-Item 'WEB-03'

Begin-Item 'WEB-04'; Out-Line '$ directoryBrowse'; Dump-All 'directoryBrowse'; End-Item 'WEB-04'

Begin-Item 'WEB-05'
Out-Line '$ isapiCgiRestriction'
Dump-All 'isapiCgiRestriction'
Dump-All 'isapiCgiRestriction/add'
End-Item 'WEB-05'

Begin-Item 'WEB-06'; Out-Line '$ asp enableParentPaths'; Dump-All 'asp'; End-Item 'WEB-06'

Begin-Item 'WEB-07' # 샘플 디렉터리
Out-Line '$ IIS 샘플·관리 예제 디렉터리'
$samples = @(
    (Join-Path $env:SystemDrive 'inetpub\iissamples'),
    (Join-Path $env:windir 'help\iishelp'),
    (Join-Path $env:ProgramFiles 'Common Files\System\msadc\Samples'),
    (Join-Path $env:windir 'System32\Inetsrv\IISADMPWD')
)
foreach ($p in $samples) { if (Test-Path -LiteralPath $p) { Out-Line ('EXISTS=' + ($p -replace ' ', '_')) } }
End-Item 'WEB-07'

Begin-Item 'WEB-08'
Out-Line '$ requestLimits maxAllowedContentLength·asp limits'
Dump-All 'requestFiltering/requestLimits'
Dump-All 'asp/limits'
End-Item 'WEB-08'

Begin-Item 'WEB-09' # 응용 프로그램 풀 계정
Out-Line '$ applicationPools processModel identityType'
Dump-Nodes $AppHost '//applicationPools/applicationPoolDefaults/processModel' 'applicationHost.config'
foreach ($pool in $AppHost.SelectNodes('//applicationPools/add')) {
    $pm = $pool.SelectSingleNode('processModel')
    $type = if ($pm -and $pm.HasAttribute('identityType')) { $pm.GetAttribute('identityType') } else { 'DEFAULT' }
    $user = if ($pm -and $pm.HasAttribute('userName')) { $pm.GetAttribute('userName') } else { '' }
    Out-Line ('POOL={0} IDENTITY={1} USER={2}' -f ($pool.GetAttribute('name') -replace ' ', '_'), $type, ($user -replace ' ', '_'))
}
End-Item 'WEB-09'

Begin-Item 'WEB-10'; Out-Line '$ ARR proxy'; Dump-All 'proxy'; End-Item 'WEB-10'

Begin-Item 'WEB-11' # 사이트 실제 경로
Out-Line '$ 사이트 실제 경로'
foreach ($s in $Sites) { Out-Line ('SITE_PATH={0} PATH={1}' -f ($s.Name -replace ' ', '_'), (Quote $s.Path)) }
End-Item 'WEB-11'

Begin-Item 'WEB-12' # 바로가기 파일
Out-Line '$ 사이트 실제 경로의 바로가기(.lnk) 파일'
foreach ($s in $Sites) {
    if ($s.Path -and (Test-Path -LiteralPath $s.Path)) {
        Get-ChildItem -LiteralPath $s.Path -Recurse -Filter *.lnk -ErrorAction SilentlyContinue | Select-Object -First 20 |
            ForEach-Object { Out-Line ('SHORTCUT=' + ($_.FullName -replace ' ', '_')) }
    }
}
End-Item 'WEB-12'

Begin-Item 'WEB-13' # .asa·.asax 매핑과 요청 필터링
Out-Line '$ handlers *.asa·*.asax, requestFiltering fileExtensions .asa·.asax'
Dump-All "handlers/add[contains(@path,'.asa')]"
Dump-All "requestFiltering/fileExtensions/add[@fileExtension='.asa' or @fileExtension='.asax']"
End-Item 'WEB-13'

Begin-Item 'WEB-14' # 사이트 web.config 권한
Out-Line '$ Get-Acl <사이트 실제 경로>\web.config'
foreach ($s in $Sites) { if ($s.Path) { Dump-Acl (Join-Path $s.Path 'web.config') } }
End-Item 'WEB-14'

Begin-Item 'WEB-15' # 취약 확장자 매핑
Out-Line '$ handlers 취약 확장자(.htr .idc .stm .shtm .shtml .printer .htw .ida .idq)'
foreach ($ext in @('.htr', '.idc', '.stm', '.shtm', '.shtml', '.printer', '.htw', '.ida', '.idq')) {
    Dump-All "handlers/add[contains(@path,'$ext')]"
}
End-Item 'WEB-15'

Begin-Item 'WEB-16' # 헤더 정보
Out-Line '$ httpErrors errorMode·customHeaders·removeServerHeader'
Dump-All 'httpErrors'
Dump-All 'httpProtocol/customHeaders/add'
Dump-All 'security/requestFiltering'
End-Item 'WEB-16'

Begin-Item 'WEB-17'; Not-Applicable '가상 디렉터리 삭제 점검은 Apache·Tomcat·Nginx·WebtoB 대상'; End-Item 'WEB-17'

Begin-Item 'WEB-18' # WebDAV
Out-Line '$ WebDAV 모듈·authoring'
Dump-Nodes $AppHost "//globalModules/add[@name='WebDAVModule']" 'applicationHost.config'
Dump-All 'webdav/authoring'
End-Item 'WEB-18'

Begin-Item 'WEB-19' # SSI
Out-Line '$ handlers *.shtml·*.shtm·*.stm'
foreach ($ext in @('.shtml', '.shtm', '.stm')) { Dump-All "handlers/add[contains(@path,'$ext')]" }
End-Item 'WEB-19'

Begin-Item 'WEB-20' # SSL/TLS
Out-Line '$ 사이트 바인딩'
foreach ($s in $Sites) { Out-Line ('SITE_BINDING={0} BINDINGS={1}' -f ($s.Name -replace ' ', '_'), ($s.Bindings -join ',')) }
End-Item 'WEB-20'

Begin-Item 'WEB-21' # HTTP → HTTPS
Out-Line '$ 사이트 바인딩·httpRedirect·rewrite·sslFlags'
foreach ($s in $Sites) { Out-Line ('SITE_BINDING={0} BINDINGS={1}' -f ($s.Name -replace ' ', '_'), ($s.Bindings -join ',')) }
Dump-All 'httpRedirect'
Dump-All 'rewrite/rules/rule/action'
Dump-All 'security/access'
End-Item 'WEB-21'

Begin-Item 'WEB-22'; Out-Line '$ httpErrors errorMode'; Dump-All 'httpErrors'; End-Item 'WEB-22'

Begin-Item 'WEB-23'; Not-Applicable 'LDAP 다이제스트 알고리즘 점검은 Tomcat 대상'; End-Item 'WEB-23'

Begin-Item 'WEB-24'
Out-Line '$ 사이트 실제 경로 아래 업로드로 보이는 폴더'
foreach ($s in $Sites) {
    if ($s.Path -and (Test-Path -LiteralPath $s.Path)) {
        Get-ChildItem -LiteralPath $s.Path -Directory -Recurse -Depth 2 -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match 'upload|attach|file' } | Select-Object -First 10 |
            ForEach-Object { Out-Line ('UPLOAD_DIR=' + ($_.FullName -replace ' ', '_')) }
    }
}
End-Item 'WEB-24'

Begin-Item 'WEB-25' # 버전·보안 업데이트
Out-Line '$ InetStp VersionString·최근 보안 업데이트'
Out-Line ('IIS_VERSION={0}' -f ($IisVersion -replace ' ', '_'))
Out-Line ('OS_BUILD={0}' -f $Os.Version)
$latest = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($latest) { Out-Line ('LATEST_HOTFIX={0} INSTALLED={1}' -f $latest.HotFixID, $latest.InstalledOn.ToString('yyyy-MM-dd')) }
End-Item 'WEB-25'

Begin-Item 'WEB-26' # 로그 폴더 권한
Out-Line '$ Get-Acl IIS 로그 폴더'
$logDirs = @()
foreach ($n in $AppHost.SelectNodes('//siteDefaults/logFile | //site/logFile')) {
    if ($n.HasAttribute('directory')) { $logDirs += (Expand $n.GetAttribute('directory')) }
}
if ($logDirs.Count -eq 0) { $logDirs = @((Join-Path $env:SystemDrive 'inetpub\logs\LogFiles')) }
foreach ($d in ($logDirs | Select-Object -Unique)) { Dump-Acl $d }
End-Item 'WEB-26'

Out-Line '[END]'

$Utf8 = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllLines($OutFile, $Lines, $Utf8)
Write-Host "점검이 끝났습니다. 결과 파일: $OutFile"
Write-Host "이 파일을 웹 콘솔의 '신규 진단' 화면에 업로드하세요."
