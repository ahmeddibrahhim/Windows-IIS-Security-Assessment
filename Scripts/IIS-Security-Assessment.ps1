#requires -Version 5.1
#requires -RunAsAdministrator
<# 
Read-only local configuration and event inventory. Writes only report files.
Use on systems you are authorized to assess. No automatic CVE or patch verdicts.
#>
[CmdletBinding()]
param([string]$OutputRoot = (Join-Path $env:USERPROFILE 'IIS-Assessment-Reports'),
      [ValidateRange(1,90)][int]$Days = 14,
      [ValidateRange(1,10000)][int]$MaxEventsPerId = 500)
$ErrorActionPreference = 'Stop'
$out = Join-Path $OutputRoot ("{0}-{1}-{2}" -f $env:COMPUTERNAME,(Get-Date -Format 'yyyyMMdd-HHmmss'),([guid]::NewGuid().ToString('N').Substring(0,8)))
New-Item -ItemType Directory -Path $out -Force | Out-Null
$notes = New-Object 'System.Collections.Generic.List[string]'
function Save-Check([string]$Name,[scriptblock]$Work) {
    Write-Host "Collecting $Name"
    try {
        $rows = @(& $Work)
        if ($rows.Count) { $rows | Export-Csv (Join-Path $out "$Name.csv") -NoTypeInformation -Encoding UTF8 }
        else { 'No records returned; verify coverage.' | Set-Content (Join-Path $out "$Name.empty.txt") }
    } catch { $notes.Add("${Name}: $($_.Exception.Message)") }
}
function Read-Reg($Path,$Name) {
    try { (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name }
    catch { 'Not set / unavailable' }
}
function Read-IIS($Location,$Filter,$Name) {
    try {
        $p = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $Location -Filter $Filter -Name $Name -ErrorAction Stop
        if ($null -ne $p.Value) { return [string]$p.Value }
        if ($null -ne $p) { return [string]$p }
        return 'Unavailable'
    } catch { $notes.Add("IIS $Location $Filter/$Name : $($_.Exception.Message)"); return 'Unavailable' }
}
Save-Check 'OS-Inventory' {
    $r = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $os = Get-CimInstance Win32_OperatingSystem
    [pscustomobject]@{Host=$env:COMPUTERNAME; OS=$os.Caption; Build=$r.CurrentBuild; UBR=$r.UBR; CollectedUTC=(Get-Date).ToUniversalTime().ToString('o'); PendingReboot=((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')); DataType='Collected'}
}
Save-Check 'Installed-Patches' { Get-HotFix | Select-Object HotFixID,Description,InstalledOn }
Save-Check 'Servicing-Packages' { Get-WindowsPackage -Online | Select-Object PackageName,PackageState,ReleaseType,InstallTime }
Save-Check 'DotNet' {
    $p = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
    if (Test-Path $p) { Get-ItemProperty $p | Select-Object Version,Release }
}
Save-Check 'HTTPsys' {
    $p='HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    [pscustomobject]@{DriverVersion=(Get-Item "$env:windir\System32\drivers\http.sys").VersionInfo.FileVersion; HTTP2TLS=(Read-Reg $p 'EnableHttp2Tls'); HTTP2Cleartext=(Read-Reg $p 'EnableHttp2Cleartext'); HTTP3=(Read-Reg $p 'EnableHttp3')}
}
$locations = @(); $iisReady=$false
try {
    Import-Module WebAdministration -ErrorAction Stop
    foreach ($s in @(Get-Website)) {
        $locations += [pscustomobject]@{Location=$s.Name; Pool=$s.ApplicationPool; Path=$s.PhysicalPath}
        foreach ($a in @(Get-WebApplication -Site $s.Name)) {
            $locations += [pscustomobject]@{Location=($s.Name+$a.Path); Pool=$a.ApplicationPool; Path=$a.PhysicalPath}
        }
    }
    $iisReady=$true
} catch { $notes.Add("IIS inventory: $($_.Exception.Message)") }
if ($iisReady) {
    Save-Check 'Sites' { $locations | Select-Object Location,Pool,Path }
    Save-Check 'Application-Pools' {
        Get-ChildItem IIS:\AppPools | ForEach-Object { [pscustomobject]@{Pool=$_.Name; IdentityType=[string]$_.processModel.identityType; State=[string]$_.State} }
    }
    Save-Check 'IIS-Hardening' {
        foreach ($a in $locations) {
            $l=$a.Location
            [pscustomobject]@{Location=$l; DirectoryBrowsing=(Read-IIS $l 'system.webServer/directoryBrowse' 'enabled'); AnonymousAuth=(Read-IIS $l 'system.webServer/security/authentication/anonymousAuthentication' 'enabled'); BasicAuth=(Read-IIS $l 'system.webServer/security/authentication/basicAuthentication' 'enabled'); CustomErrors=(Read-IIS $l 'system.web/customErrors' 'mode'); HttpErrorMode=(Read-IIS $l 'system.webServer/httpErrors' 'errorMode'); AllowUnlistedVerbs=(Read-IIS $l 'system.webServer/security/requestFiltering/verbs' 'allowUnlisted')}
        }
    }
    Save-Check 'Access-Control' {
        foreach ($a in $locations) {
            try {
                $root=[Environment]::ExpandEnvironmentVariables([string]$a.Path)
                if ($root -notmatch '^[A-Za-z]:\\') { $notes.Add("ACL skipped non-local root: $($a.Location)"); continue }
                $f=Join-Path $root 'web.config'
                if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { $notes.Add("ACL no local web.config: $($a.Location)"); continue }
                $acl=Get-Acl -LiteralPath $f
                foreach ($ace in $acl.Access) {
                    $sid='Unavailable'
                    try { $sid=$ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { }
                    [pscustomobject]@{Location=$a.Location; Principal=[string]$ace.IdentityReference; SID=$sid; Rights=[string]$ace.FileSystemRights; Type=[string]$ace.AccessControlType; Inherited=$ace.IsInherited}
                }
            } catch { $notes.Add("ACL $($a.Location): $($_.Exception.Message)") }
        }
    }
    Save-Check 'IIS-Modules' { Get-WebGlobalModule | Select-Object Name,Image,PreCondition }
}
Save-Check 'TLS' {
    foreach ($v in @('TLS 1.0','TLS 1.1','TLS 1.2','TLS 1.3')) {
        $p="HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$v\Server"
        [pscustomobject]@{Protocol=$v; Enabled=(Read-Reg $p 'Enabled'); DisabledByDefault=(Read-Reg $p 'DisabledByDefault')}
    }
}
$queries=@(@{Log='Microsoft-Windows-Windows Defender/Operational';IDs=@(1116,1117,1118,1119,5007)},@{Log='System';IDs=@(7045)},@{Log='Security';IDs=@(1102,4697)})
Save-Check 'Log-Coverage' {
    foreach ($q in $queries) { try { Get-WinEvent -ListLog $q.Log | Select-Object LogName,IsEnabled,RecordCount,LogMode,MaximumSizeInBytes } catch { $notes.Add("Log coverage $($q.Log): $($_.Exception.Message)") } }
}
Save-Check 'Security-Events' {
    foreach ($q in $queries) {
        foreach ($id in $q.IDs) {
            try {
                $events=@(Get-WinEvent -FilterHashtable @{LogName=$q.Log;Id=$id;StartTime=(Get-Date).AddDays(-$Days)} -MaxEvents $MaxEventsPerId -ErrorAction Stop)
                if ($events.Count -ge $MaxEventsPerId) { $notes.Add("Event cap reached: $($q.Log) / $id") }
                $events | Select-Object LogName,Id,RecordId,TimeCreated,ProviderName
            } catch { $notes.Add("Event query $($q.Log) / $id : $($_.Exception.Message)") }
        }
    }
}
@("Collection window: $Days days; max $MaxEventsPerId events per ID.", 'Missing registry values can mean defaults. Event counts are not infection counts.', 'No config contents, passwords, event messages or raw logs exported.', 'Review collection notes, effective access, TLS negotiation and official patch applicability separately.', 'Treat output as confidential. Do not upload production output to a public repository.') | Set-Content (Join-Path $out 'READ-ME.txt') -Encoding UTF8
if ($notes.Count) { $notes | Set-Content (Join-Path $out 'Collection-notes.txt') -Encoding UTF8 } else { 'No collection exceptions recorded.' | Set-Content (Join-Path $out 'Collection-notes.txt') -Encoding UTF8 }
Write-Host "Reports saved to $out"
