# =============================================================================
# 시스템 취약점 진단 - Apache Tomcat 표준 점검 스크립트 (Windows)
#   대상: Windows Server 2012 R2 이상에 설치한 Apache Tomcat 9 이상
#         (서비스 설치 파일로 설치한 Tomcat9·Tomcat10 서비스, 압축만 풀어 startup.bat 으로 띄운 Tomcat)
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (웹 서비스 WEB-01~WEB-26)
#
# 이 스크립트는 읽기 전용입니다. 설정을 바꾸지 않고 판정에 필요한 근거(설정 요소·파일 권한(ACL)·서비스 실행 계정)만
# 모아 현재 폴더에 <컴퓨터이름>_tomcat_<일시>.txt 로 저장합니다.
# 비밀번호·DB 접속 정보 값은 수집하지 않습니다(관리자 비밀번호는 서버 안에서 약한지만 확인해 참·거짓으로 남김).
#
# 실행(관리자 권한 PowerShell, PowerShell 2.0 이상):
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\kisa_check_tomcat.ps1
#   Tomcat 서비스(Tomcat9 등)나 실행 중인 java(org.apache.catalina.startup.Bootstrap)에서 CATALINA_BASE·HOME 을 자동으로 찾습니다.
#   찾지 못하거나 인스턴스가 여러 개면 CATALINA_BASE 와 이름을 지정합니다:
#     powershell -NoProfile -ExecutionPolicy Bypass -File .\kisa_check_tomcat.ps1 -CatalinaBase "D:\app\tomcat" -Instance was1
# 파일은 UTF-8(BOM) 로 저장되어 있어 한국어 Windows PowerShell 에서도 글자가 깨지지 않습니다.
# SCRIPT_VERSION=1.0.0
# =============================================================================
param(
    [string]$CatalinaBase = '',
    [string]$Instance = 'tomcat'
)
$ErrorActionPreference = 'Continue'
$ScriptVersion = '1.0.0'
$Computer = $env:COMPUTERNAME
if (-not $Computer) { $Computer = [Environment]::MachineName }
$Stamp = Get-Date -Format 'yyyyMMddHHmmss'
$OutFile = Join-Path (Get-Location).Path ("{0}_tomcat_{1}.txt" -f $Computer, $Stamp)
$MaxLines = 200

# PowerShell 6 이상에서만 $IsWindows 가 있다(2.0~5.1 은 늘 Windows)
$OnWindows = ($IsWindows -ne $false)
if ($OnWindows) {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host '관리자 권한 PowerShell 에서 실행하세요.'
        exit 1
    }
}
if (-not $env:KISA_NORMAL_PRIORITY) {
    try { (Get-Process -Id $PID).PriorityClass = 'BelowNormal' } catch { Out-Null }
}

function Get-Wmi([string]$Class, [string]$Filter) {
    if (Get-Command Get-WmiObject -ErrorAction SilentlyContinue) {
        if ($Filter) { return @(Get-WmiObject -Class $Class -Filter $Filter -ErrorAction SilentlyContinue) }
        return @(Get-WmiObject -Class $Class -ErrorAction SilentlyContinue)
    }
    if ($OnWindows -and (Get-Command Get-CimInstance -ErrorAction SilentlyContinue)) {
        if ($Filter) { return @(Get-CimInstance -ClassName $Class -Filter $Filter -ErrorAction SilentlyContinue) }
        return @(Get-CimInstance -ClassName $Class -ErrorAction SilentlyContinue)
    }
    return @()
}
function Same-Path([string]$A, [string]$B) {
    if (-not $A -or -not $B) { return $false }
    $x = ($A -replace '/', '\').TrimEnd('\')
    $y = ($B -replace '/', '\').TrimEnd('\')
    return [string]::Equals($x, $y, [StringComparison]::OrdinalIgnoreCase)
}
function JavaProp([string]$Text, [string]$Name) {
    if ($Text -match ('-D' + [regex]::Escape($Name) + '=(?:"([^"]+)"|(\S+))')) {
        if ($matches[1]) { return $matches[1] } else { return $matches[2] }
    }
    return ''
}

# ---- 인스턴스 찾기 ------------------------------------------------------------
# 서비스(procrun) 설정은 레지스트리 Procrun 2.0\<서비스>\Parameters 에 있다
$Candidates = New-Object System.Collections.ArrayList
$ProcrunRoots = @('HKLM:\SOFTWARE\Apache Software Foundation\Procrun 2.0', 'HKLM:\SOFTWARE\WOW6432Node\Apache Software Foundation\Procrun 2.0')
foreach ($svc in (Get-Wmi 'Win32_Service' '')) {
    if (-not ($svc.PathName -match '//RS//' -or $svc.Name -match '^Tomcat')) { continue }
    $options = ''
    $jvm = ''
    foreach ($root in $ProcrunRoots) {
        $key = Join-Path $root ($svc.Name + '\Parameters\Java')
        if (Test-Path $key) {
            $p = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
            if ($p.Options) { $options = ($p.Options -join ' ') }
            if ($p.Jvm) { $jvm = [string]$p.Jvm }
            break
        }
    }
    $base = JavaProp $options 'catalina.base'
    $svcHome = JavaProp $options 'catalina.home'
    if (-not $base -and $svc.PathName -match '^"?([^"]+?)\\bin\\[^\\"]+\.exe') { $base = $matches[1] }
    if (-not $base) { continue }
    [void]$Candidates.Add((New-Object PSObject -Property @{
                Base = $base; Home = $svcHome; Service = $svc.Name; Account = [string]$svc.StartName
                State = [string]$svc.State; ProcessId = [string]$svc.ProcessId; Jvm = $jvm
            }))
}
# 압축 해제 설치(startup.bat): 실행 중인 java 명령줄에서 찾는다
foreach ($proc in (Get-Wmi 'Win32_Process' "Name='java.exe' OR Name='javaw.exe'")) {
    if ($proc.CommandLine -notmatch 'org\.apache\.catalina\.startup\.Bootstrap') { continue }
    $base = JavaProp $proc.CommandLine 'catalina.base'
    if (-not $base) { continue }
    $account = ''
    try { $o = $proc.GetOwner(); if ($o.User) { $account = '{0}\{1}' -f $o.Domain, $o.User } } catch { Out-Null }
    [void]$Candidates.Add((New-Object PSObject -Property @{
                Base = $base; Home = (JavaProp $proc.CommandLine 'catalina.home'); Service = ''; Account = $account
                State = 'Running'; ProcessId = [string]$proc.ProcessId; Jvm = ''
            }))
}

$Selected = $null
foreach ($c in $Candidates) {
    if (-not $CatalinaBase -or (Same-Path $c.Base $CatalinaBase)) { $Selected = $c; break }
}
if ($null -eq $Selected) {
    $base = $CatalinaBase
    if (-not $base) { $base = $env:CATALINA_BASE }
    if (-not $base) { $base = $env:CATALINA_HOME }
    if ($base) {
        $Selected = New-Object PSObject -Property @{
            Base = $base; Home = $env:CATALINA_HOME; Service = ''; Account = ''; State = 'NotRunning'; ProcessId = ''; Jvm = ''
        }
    }
}
if ($null -eq $Selected -or -not (Test-Path -LiteralPath (Join-Path $Selected.Base 'conf'))) {
    Write-Host '실행 중인 Tomcat 을 찾지 못했습니다. CATALINA_BASE 를 지정하세요:'
    Write-Host '  powershell -NoProfile -ExecutionPolicy Bypass -File .\kisa_check_tomcat.ps1 -CatalinaBase "C:\경로\tomcat"'
    exit 1
}
if (-not $CatalinaBase -and $Candidates.Count -gt 1) {
    Write-Host ('Tomcat 인스턴스가 {0}개 있어 첫 번째({1})만 점검합니다. 나머지는 -CatalinaBase 와 -Instance 로 따로 실행하세요:' -f $Candidates.Count, $Selected.Base)
    foreach ($c in $Candidates) { Write-Host ('  ' + $c.Base) }
}
$Base = $Selected.Base.TrimEnd('\', '/')
$HomeDir = $Selected.Home
if (-not $HomeDir) { $HomeDir = $Base }
$HomeDir = $HomeDir.TrimEnd('\', '/')
$Conf = Join-Path $Base 'conf'

# ---- 출력 도우미 -------------------------------------------------------------
$Lines = New-Object System.Collections.Generic.List[string]
function Out-Line([string]$Text) { $Lines.Add($Text) }
function Begin-Item([string]$Code) { Out-Line "==== $Code BEGIN ====" }
function End-Item([string]$Code) { Out-Line "==== $Code END ===="; Out-Line '' }
function Not-Applicable([string]$Reason) { Out-Line "NOT_APPLICABLE=$Reason" }
# 결과 줄의 경로는 '/' 로, 공백은 '_' 로 바꿔 한 덩어리로 남긴다(판정 규칙이 공백으로 값을 나눔)
function Norm([string]$Path) { return (($Path -replace '\\', '/') -replace ' ', '_') }

$XmlCache = @{}
function Load-Xml([string]$Path) {
    if ($XmlCache.ContainsKey($Path)) { return $XmlCache[$Path] }
    $doc = $null
    if (Test-Path -LiteralPath $Path) {
        try {
            $doc = New-Object System.Xml.XmlDocument
            $doc.XmlResolver = $null
            $doc.LoadXml([IO.File]::ReadAllText($Path))
        } catch { $doc = $null }
    }
    $XmlCache[$Path] = $doc
    return $doc
}
function Select-Local($Doc, [string]$Names) {
    if ($null -eq $Doc) { return @() }
    $parts = @()
    foreach ($n in ($Names -split '\|')) { $parts += "local-name()='$n'" }
    return @($Doc.SelectNodes("//*[" + ($parts -join ' or ') + "]"))
}
function Child-Text($Node, [string]$Name) {
    foreach ($c in $Node.ChildNodes) { if ($c.LocalName -eq $Name) { return $c.InnerText.Trim() } }
    return ''
}
# 특정 요소의 시작 태그를 "XML=<파일> <태그 속성="값" ...>" 로 남긴다(비밀번호·접속 정보 속성은 가린다)
function Tags([string]$File, [string]$Names) {
    $count = 0
    foreach ($node in (Select-Local (Load-Xml $File) $Names)) {
        if ($count -ge $MaxLines) { break }
        $attrs = @()
        foreach ($a in $node.Attributes) {
            if ($a.Name -like 'xmlns*' -or $a.Name -like 'xsi:*') { continue }
            $value = $a.Value -replace '"', "'"
            if ($a.Name -match '^(password|connectionPassword|keystorePass|truststorePass|certificateKeystorePassword|certificateKeyPassword)$') { $value = '(가림)' }
            $attrs += ('{0}="{1}"' -f $a.Name, $value)
        }
        $text = ('<{0} {1}>' -f $node.LocalName, ($attrs -join ' ')) -replace ' >$', '>'
        Out-Line ('XML={0} {1}' -f (Norm $File), $text)
        $count++
    }
}
# web.xml 의 servlet-mapping·filter-mapping 을 "MAPPING=이름 URL=패턴 FILE=파일" 로
function Mappings([string]$File) {
    $out = @()
    foreach ($m in (Select-Local (Load-Xml $File) 'servlet-mapping|filter-mapping')) {
        $name = Child-Text $m 'servlet-name'
        if (-not $name) { $name = Child-Text $m 'filter-name' }
        foreach ($c in $m.ChildNodes) {
            if ($c.LocalName -eq 'url-pattern') { $out += ('MAPPING={0} URL={1} FILE={2}' -f ($name -replace ' ', '_'), $c.InnerText.Trim(), (Norm $File)) }
        }
    }
    return $out
}
# 파일·폴더 ACL: "ACL=<경로> ID=<계정> SID=<SID> RIGHTS=<권한> TYPE=<Allow|Deny>"
function Dump-Acl([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { Out-Line ('MISSING=' + (Norm $Path)); return }
    try {
        foreach ($ace in (Get-Acl -LiteralPath $Path -ErrorAction Stop).Access) {
            $sid = ''
            try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { $sid = '' }
            Out-Line ('ACL={0} ID={1} SID={2} RIGHTS={3} TYPE={4}' -f (Norm $Path), ($ace.IdentityReference.Value -replace ' ', '_'), $sid, ($ace.FileSystemRights.ToString() -replace ' ', ''), $ace.AccessControlType)
        }
    } catch { Out-Line ('ACL_ERROR=' + (Norm $Path)) }
}

$ContextFiles = @()
if (Test-Path -LiteralPath (Join-Path $Conf 'context.xml')) { $ContextFiles += (Join-Path $Conf 'context.xml') }
$catalinaDir = Join-Path $Conf 'Catalina'
if (Test-Path -LiteralPath $catalinaDir) {
    foreach ($hostDir in (Get-ChildItem -LiteralPath $catalinaDir -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer })) {
        foreach ($f in (Get-ChildItem -LiteralPath $hostDir.FullName -Filter '*.xml' -ErrorAction SilentlyContinue)) { $ContextFiles += $f.FullName }
    }
}
$ServerXml = Join-Path $Conf 'server.xml'
$WebXml = Join-Path $Conf 'web.xml'
$UsersXml = Join-Path $Conf 'tomcat-users.xml'

# ---- 버전: catalina.jar 안 ServerInfo → 설치 레지스트리 → java 실행 → RELEASE-NOTES ------------
function Get-TomcatVersion {
    $jar = Join-Path $HomeDir 'lib\catalina.jar'
    if (-not (Test-Path -LiteralPath $jar)) { $jar = Join-Path $HomeDir 'lib/catalina.jar' }
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
        $zip = [IO.Compression.ZipFile]::OpenRead($jar)
        try {
            $entry = $zip.GetEntry('org/apache/catalina/util/ServerInfo.properties')
            if ($entry) {
                $reader = New-Object IO.StreamReader($entry.Open())
                $text = $reader.ReadToEnd()
                $reader.Close()
                if ($text -match 'server\.info=([^\r\n]+)') { return $matches[1].Trim() }
            }
        } finally { $zip.Dispose() }
    } catch { Out-Null }
    foreach ($root in @('HKLM:\SOFTWARE\Apache Software Foundation\Tomcat', 'HKLM:\SOFTWARE\WOW6432Node\Apache Software Foundation\Tomcat')) {
        if (-not (Test-Path $root)) { continue }
        foreach ($major in (Get-ChildItem -Path $root -ErrorAction SilentlyContinue)) {
            foreach ($inst in (Get-ChildItem -Path $major.PSPath -ErrorAction SilentlyContinue)) {
                $p = Get-ItemProperty -Path $inst.PSPath -ErrorAction SilentlyContinue
                if ($p.Version -and (Same-Path ([string]$p.InstallPath) $HomeDir)) { return 'Apache Tomcat/' + $p.Version }
            }
        }
    }
    $java = ''
    if ($Selected.Jvm -and $Selected.Jvm -match '^(.+)\\bin\\') { $java = Join-Path $matches[1] 'bin\java.exe' }
    if (-not ($java -and (Test-Path -LiteralPath $java))) {
        foreach ($h in @($env:JRE_HOME, $env:JAVA_HOME)) {
            if ($h -and (Test-Path -LiteralPath (Join-Path $h 'bin\java.exe'))) { $java = Join-Path $h 'bin\java.exe'; break }
        }
    }
    if ($java -and (Test-Path -LiteralPath $java) -and (Test-Path -LiteralPath $jar)) {
        try {
            foreach ($line in (& $java -cp $jar org.apache.catalina.util.ServerInfo 2>$null)) {
                if ($line -match '^Server version:\s*(.+)$') { return $matches[1].Trim() }
            }
        } catch { Out-Null }
    }
    $notes = Join-Path $HomeDir 'RELEASE-NOTES'
    if (Test-Path -LiteralPath $notes) {
        foreach ($line in [IO.File]::ReadAllLines($notes)) {
            if ($line -match 'Apache Tomcat Version ([0-9.]+)') { return 'Apache Tomcat/' + $matches[1] }
        }
    }
    return 'unknown'
}

# tomcat-users.xml 관리자 계정: 이름·역할만 남기고, 비밀번호는 약한지만 판단한다
$WeakPasswords = @('', 'tomcat', 'admin', 'manager', 'password', 'changeme', 's3cret', '<must-be-changed>')
function Users {
    $out = @()
    foreach ($u in (Select-Local (Load-Xml $UsersXml) 'user')) {
        $name = $u.GetAttribute('username')
        if (-not $name) { $name = $u.GetAttribute('name') }
        $roles = ($u.GetAttribute('roles') -replace ' ', '')
        if (-not $roles) { $roles = 'none' }
        $pw = $u.GetAttribute('password')
        $weak = 0
        if ($WeakPasswords -contains $pw -or $pw -like '1234*' -or $pw -like 'qwer*' -or $pw -eq $name -or $pw.Length -lt 8) { $weak = 1 }
        # 해시(16진 32자 이상)로 저장된 값은 복잡도를 볼 수 없어 '해시'로만 표시한다
        $hashed = 0
        if ($pw -match '^([0-9a-fA-F]{32,}|[0-9a-fA-F]+\$[0-9]+\$[0-9a-fA-F]+)$') { $hashed = 1; $weak = 0 }
        $out += ('TOMCAT_USER={0} ROLES={1} PASSWORD_WEAK={2} PASSWORD_HASHED={3}' -f ($name -replace ' ', '_'), $roles, $weak, $hashed)
    }
    return $out
}

$Version = Get-TomcatVersion
$OsCaption = ''
foreach ($os in (Get-Wmi 'Win32_OperatingSystem' '')) { $OsCaption = '{0} {1}' -f $os.Caption, $os.Version }

Out-Line ('[START] OS=Tomcat HOSTNAME={0}@{1} DATE={2} SCRIPT=kisa_check_tomcat_win VERSION={3}' -f $Instance, $Computer, (Get-Date -Format 'yyyy-MM-ddTHH:mm:sszzz'), $ScriptVersion)
Out-Line ('[INFO] PRODUCT_VERSION={0}' -f $Version)
Out-Line '[INFO] PLATFORM=Windows'
Out-Line ('[INFO] CATALINA_BASE={0}' -f (Norm $Base))
Out-Line ('[INFO] CATALINA_HOME={0}' -f (Norm $HomeDir))
if ($Selected.Service) { Out-Line ('[INFO] SERVICE={0}' -f $Selected.Service) }
if ($OsCaption) { Out-Line ('[INFO] DISTRO={0}' -f $OsCaption.Trim()) }

Begin-Item 'WEB-01' # 기본 관리자 계정명
Out-Line '$ tomcat-users.xml <user> (이름·역할만)'
foreach ($l in (Users)) { Out-Line $l }
End-Item 'WEB-01'

Begin-Item 'WEB-02' # 관리자 비밀번호
Out-Line '$ tomcat-users.xml 비밀번호 약함·해시 여부(값은 수집하지 않음)'
foreach ($l in (Users)) { Out-Line $l }
Tags $ServerXml 'Realm|CredentialHandler'
End-Item 'WEB-02'

Begin-Item 'WEB-03' # 비밀번호 파일 권한
Out-Line '$ Get-Acl tomcat-users.xml'
Dump-Acl $UsersXml
End-Item 'WEB-03'

Begin-Item 'WEB-04' # 디렉터리 리스팅
Out-Line '$ conf/web.xml DefaultServlet listings'
foreach ($p in (Select-Local (Load-Xml $WebXml) 'init-param')) {
    if ((Child-Text $p 'param-name') -eq 'listings') { Out-Line ('LISTINGS=' + (Child-Text $p 'param-value')) }
}
End-Item 'WEB-04'

Begin-Item 'WEB-05' # CGI
Out-Line '$ conf/web.xml CGI 서블릿 매핑'
foreach ($l in (Mappings $WebXml)) { if ($l -match '^MAPPING=cgi') { Out-Line $l } }
End-Item 'WEB-05'

function Linking {
    foreach ($f in (@($ServerXml) + $ContextFiles)) {
        foreach ($node in (Select-Local (Load-Xml $f) 'Context|Resources')) {
            if ($node.HasAttribute('allowLinking')) { Tags $f $node.LocalName; break }
        }
    }
}
Begin-Item 'WEB-06' # 상위 디렉터리 접근(allowLinking)
Out-Line '$ Context·Resources allowLinking'
Linking
End-Item 'WEB-06'

Begin-Item 'WEB-07' # 기본 샘플·매뉴얼 웹앱
Out-Line '$ 기본 웹앱(docs·examples·manager·host-manager) 존재·배포 여부'
$seen = @{}
foreach ($app in @('docs', 'examples', 'manager', 'host-manager')) {
    foreach ($d in @((Join-Path $Base "webapps\$app"), (Join-Path $HomeDir "webapps\$app"))) {
        $key = (Norm $d).ToLower()
        if (-not $seen.ContainsKey($key) -and (Test-Path -LiteralPath $d)) { $seen[$key] = 1; Out-Line ('EXISTS=' + (Norm $d)) }
    }
    foreach ($x in $ContextFiles) { if ([IO.Path]::GetFileName($x) -eq "$app.xml") { Out-Line ('DEPLOYED=' + (Norm $x)) } }
}
foreach ($f in @('RELEASE-NOTES', 'BUILDING.txt', 'RUNNING.txt')) {
    $p = Join-Path $HomeDir $f
    if (Test-Path -LiteralPath $p) { Out-Line ('EXISTS=' + (Norm $p)) }
}
End-Item 'WEB-07'

Begin-Item 'WEB-08' # 업로드 용량
Out-Line '$ Connector maxPostSize·web.xml multipart-config'
Tags $ServerXml 'Connector'
foreach ($n in (Select-Local (Load-Xml $WebXml) 'max-file-size|max-request-size')) { Out-Line ('MULTIPART={0} {1}' -f $n.LocalName, $n.InnerText.Trim()) }
End-Item 'WEB-08'

Begin-Item 'WEB-09' # 프로세스 권한
Out-Line '$ Tomcat 서비스 실행 계정(Win32_Service StartName) 또는 java 프로세스 소유자'
if ($Selected.Account -and $Selected.State -eq 'Running') {
    Out-Line ('PROCESS_USER={0} PID={1} SERVICE={2}' -f ($Selected.Account -replace ' ', '_'), $Selected.ProcessId, $Selected.Service)
} elseif ($Selected.Account) {
    Out-Line ('PROCESS_USER={0} SERVICE={1} STATE={2}' -f ($Selected.Account -replace ' ', '_'), $Selected.Service, $Selected.State)
} else {
    Out-Line 'PROCESS=NOT_RUNNING'
}
End-Item 'WEB-09'

Begin-Item 'WEB-10' # 프록시 설정
Out-Line '$ Connector proxyName·proxyPort'
foreach ($c in (Select-Local (Load-Xml $ServerXml) 'Connector')) {
    if ($c.HasAttribute('proxyName') -or $c.HasAttribute('proxyPort')) { Tags $ServerXml 'Connector'; break }
}
End-Item 'WEB-10'

Begin-Item 'WEB-11' # 웹 서비스 경로
Out-Line '$ Host appBase·Context docBase'
Tags $ServerXml 'Host|Context'
foreach ($f in $ContextFiles) { Tags $f 'Context' }
End-Item 'WEB-11'

Begin-Item 'WEB-12' # 링크 사용 금지(allowLinking)
Out-Line '$ Context·Resources allowLinking (설정 없음은 기본값 false)'
Linking
End-Item 'WEB-12'

Begin-Item 'WEB-13' # DB 연결 정보가 있는 설정 파일
Out-Line '$ DB 연결 Resource(비밀번호 속성 포함) 가 있는 설정 파일과 권한'
foreach ($f in (@($ServerXml) + $ContextFiles)) {
    foreach ($r in (Select-Local (Load-Xml $f) 'Resource')) {
        if ($r.HasAttribute('password')) { Out-Line ('DB_RESOURCE_FILE=' + (Norm $f)); Dump-Acl $f; break }
    }
}
End-Item 'WEB-13'

Begin-Item 'WEB-14' # 주요 설정 파일 권한
Out-Line '$ Get-Acl conf\*'
foreach ($f in @('server.xml', 'web.xml', 'context.xml', 'tomcat-users.xml', 'catalina.properties', 'logging.properties', 'catalina.policy')) {
    $p = Join-Path $Conf $f
    if (Test-Path -LiteralPath $p) { Dump-Acl $p }
}
End-Item 'WEB-14'

Begin-Item 'WEB-15' # 스크립트 매핑
Out-Line '$ conf/web.xml servlet·filter mapping'
foreach ($l in (Mappings $WebXml)) { Out-Line $l }
End-Item 'WEB-15'

Begin-Item 'WEB-16' # 헤더·오류 페이지 서버 정보
Out-Line '$ Connector server 속성·ErrorReportValve (Valve 없으면 showServerInfo 기본값 true)'
Tags $ServerXml 'Connector'
foreach ($v in (Select-Local (Load-Xml $ServerXml) 'Valve')) {
    if ($v.GetAttribute('className') -like '*ErrorReportValve') { Tags $ServerXml 'Valve'; break }
}
End-Item 'WEB-16'

Begin-Item 'WEB-17' # 가상 디렉터리(Context path)
Out-Line '$ Context path·docBase'
foreach ($f in (@($ServerXml) + $ContextFiles)) { Tags $f 'Context' }
End-Item 'WEB-17'

Begin-Item 'WEB-18'; Not-Applicable 'WebDAV 점검은 Apache·Nginx·IIS·WebtoB 대상'; End-Item 'WEB-18'

Begin-Item 'WEB-19' # SSI
Out-Line '$ conf/web.xml SSI 서블릿·필터 매핑'
foreach ($l in (Mappings $WebXml)) { if ($l -match '^MAPPING=ssi') { Out-Line $l } }
End-Item 'WEB-19'

Begin-Item 'WEB-20'; Not-Applicable 'SSL/TLS 활성화 점검은 Apache·Nginx·IIS·WebtoB 대상(Tomcat 앞단 웹서버에서 점검)'; End-Item 'WEB-20'
Begin-Item 'WEB-21'; Not-Applicable 'HTTP 리디렉션 점검은 Apache·Nginx·IIS·WebtoB 대상'; End-Item 'WEB-21'

Begin-Item 'WEB-22' # 에러 페이지
Out-Line '$ conf/web.xml error-page'
foreach ($n in (Select-Local (Load-Xml $WebXml) 'error-code')) { Out-Line ('ERROR_CODE=' + $n.InnerText.Trim()) }
foreach ($n in (Select-Local (Load-Xml $WebXml) 'exception-type')) { Out-Line ('EXCEPTION_TYPE=' + $n.InnerText.Trim()) }
foreach ($v in (Select-Local (Load-Xml $ServerXml) 'Valve')) {
    if ($v.GetAttribute('className') -like '*ErrorReportValve') { Tags $ServerXml 'Valve'; break }
}
End-Item 'WEB-22'

Begin-Item 'WEB-23' # LDAP 다이제스트
Out-Line '$ JNDIRealm digest·CredentialHandler'
foreach ($n in (Select-Local (Load-Xml $ServerXml) 'Realm')) {
    if ($n.GetAttribute('className') -like '*JNDIRealm') { Tags $ServerXml 'Realm|CredentialHandler'; break }
}
End-Item 'WEB-23'

Begin-Item 'WEB-24' # 업로드 경로
Out-Line '$ 업로드 경로로 보이는 Context·설정'
foreach ($f in (@($ServerXml) + $ContextFiles)) {
    foreach ($n in (Select-Local (Load-Xml $f) 'Context|Resources|PreResources|PostResources')) {
        if ($n.OuterXml -match 'upload|attach|file') { Tags $f $n.LocalName; break }
    }
}
End-Item 'WEB-24'

Begin-Item 'WEB-25' # 버전
Out-Line ('VERSION={0}' -f $Version)
End-Item 'WEB-25'

Begin-Item 'WEB-26' # 로그 폴더·파일 권한
Out-Line '$ Get-Acl logs 폴더·파일'
$logs = Join-Path $Base 'logs'
Dump-Acl $logs
if (Test-Path -LiteralPath $logs) {
    foreach ($f in (Get-ChildItem -LiteralPath $logs -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer } | Sort-Object LastWriteTime -Descending | Select-Object -First 10)) { Dump-Acl $f.FullName }
}
End-Item 'WEB-26'

Out-Line '[END]'

$Utf8 = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllLines($OutFile, $Lines.ToArray(), $Utf8)
Write-Host "점검이 끝났습니다. 결과 파일: $OutFile"
Write-Host "이 파일을 웹 콘솔의 '신규 진단' 화면에 업로드하세요."
