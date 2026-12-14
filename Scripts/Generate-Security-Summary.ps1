#requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$InputRoot,
      [string]$OutputRoot=(Join-Path $PWD 'Summary-Output'))
$ErrorActionPreference='Stop'
$results=New-Object 'System.Collections.Generic.List[object]'
$assets=New-Object 'System.Collections.Generic.List[object]'
function Add-Finding($Asset,$Category,$Severity,$Location,$Observation,$Action) {
    $results.Add([pscustomobject]@{Asset=$Asset;Category=$Category;Severity=$Severity;Location=$Location;Observation=$Observation;Action=$Action;Status='Open'})
}
function Read-CSV($Folder,$Name,$RequiredColumns=@()) {
    $p=Join-Path $Folder "$Name.csv"
    if (-not (Test-Path -LiteralPath $p)) { return }
    $rows=@(Import-Csv -LiteralPath $p)
    if ($RequiredColumns.Count -and -not $rows.Count) { throw "$p contains no data rows." }
    foreach ($column in $RequiredColumns) {
        if ($rows[0].PSObject.Properties.Name -notcontains $column) { throw "$p is missing required column '$column'." }
        foreach ($row in $rows) {
            if ([string]::IsNullOrWhiteSpace([string]$row.$column)) { throw "$p requires a non-empty '$column' value." }
        }
    }
    $rows
}
$dirs=@(Get-ChildItem -LiteralPath $InputRoot -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'OS-Inventory.csv') })
if (-not $dirs.Count) { throw 'No immediate child report folders with OS-Inventory.csv found.' }
$seen=@{}
foreach ($dir in $dirs) {
    # A collection represents one host; accepting extra rows would discard evidence.
    $inventory=@(Read-CSV $dir.FullName 'OS-Inventory' @('Host'))
    if ($inventory.Count -ne 1) { throw "$($dir.FullName)/OS-Inventory.csv must contain exactly one data row; found $($inventory.Count)." }
    $os=$inventory[0]; $asset=$os.Host
    if ($seen.ContainsKey($asset)) { throw "Duplicate asset $asset; use one collection per asset." }; $seen[$asset]=$true
    $assets.Add([pscustomobject]@{Asset=$asset;OS=$os.OS;Build=($os.Build+'.'+$os.UBR);DataType=$os.DataType;PatchStatus='Needs review'})
    Add-Finding $asset 'Patching' 'Review' 'OS / .NET' 'Patch inventory requires vendor-baseline comparison' 'Validate applicability and supersedence using official advisories'
    foreach ($a in @(Read-CSV $dir.FullName 'Access-Control')) {
        if (($a.SID -eq 'S-1-1-0' -or $a.Principal -eq 'Everyone') -and $a.Type -eq 'Allow' -and $a.Rights -match 'FullControl') {
            Add-Finding $asset 'Access control' 'High' $a.Location 'Everyone FullControl grant; effective access not tested' 'Review inherited ACL and approved application permissions'
        }
    }
    foreach ($r in @(Read-CSV $dir.FullName 'IIS-Hardening')) {
        if ($r.CustomErrors -eq 'Off') { Add-Finding $asset 'IIS' 'Medium' $r.Location 'ASP.NET CustomErrors Off' 'Verify external error exposure and configure approved error handling' }
        elseif ($r.CustomErrors -eq 'Unavailable') { Add-Finding $asset 'IIS' 'Review' $r.Location 'CustomErrors unavailable' 'Confirm application type and effective configuration' }
        $unavailable=@('DirectoryBrowsing','BasicAuth','AnonymousAuth','AllowUnlistedVerbs' | Where-Object { $r.$_ -eq 'Unavailable' -or [string]::IsNullOrWhiteSpace([string]$r.$_) })
        if ($unavailable.Count) { Add-Finding $asset 'Coverage' 'Review' $r.Location ("IIS settings unavailable: " + ($unavailable -join ', ')) 'Review collection notes and verify effective IIS configuration' }
        if ($r.DirectoryBrowsing -eq 'True') { Add-Finding $asset 'IIS' 'Medium' $r.Location 'Directory browsing enabled' 'Review business need and disable where unnecessary' }
        if ($r.BasicAuth -eq 'True') { Add-Finding $asset 'Authentication' 'Review' $r.Location 'Basic authentication enabled' 'Verify HTTPS enforcement and approved authentication' }
        if ($r.AnonymousAuth -eq 'True') { Add-Finding $asset 'Authentication' 'Review' $r.Location 'Anonymous authentication enabled' 'Verify actual application authorization' }
        if ($r.AllowUnlistedVerbs -eq 'True') { Add-Finding $asset 'IIS' 'Review' $r.Location 'Unlisted HTTP methods allowed' 'Review handler and application method requirements' }
    }
    foreach ($p in @(Read-CSV $dir.FullName 'Application-Pools')) {
        if ($p.IdentityType -eq 'NetworkService') { Add-Finding $asset 'Access control' 'Review' $p.Pool 'NetworkService identity' 'Review application isolation and access dependencies' }
    }
    foreach ($t in @(Read-CSV $dir.FullName 'TLS' @('Protocol','Enabled'))) {
        if ($t.Protocol -in @('TLS 1.0','TLS 1.1') -and $t.Enabled -eq '1') { Add-Finding $asset 'TLS' 'Medium' $t.Protocol 'Legacy TLS explicitly enabled' 'Validate effective protocol support and compatibility' }
        elseif ($t.Enabled -eq 'Not set / unavailable') { Add-Finding $asset 'TLS' 'Review' $t.Protocol 'Registry state unknown or default' 'Verify effective TLS negotiation' }
    }
    $events=@(Read-CSV $dir.FullName 'Security-Events'); $det=@($events | Where-Object {$_.LogName -eq 'Microsoft-Windows-Windows Defender/Operational' -and $_.Id -eq '1116'}).Count
    if ($det -gt 0) { Add-Finding $asset 'Monitoring' 'High' 'Defender' "$det detection events; not distinct infections" 'Correlate full event details and remediation outcomes' }
    foreach ($name in @('IIS-Hardening','Access-Control','Application-Pools','TLS','Security-Events')) {
        if (-not (Test-Path (Join-Path $dir.FullName "$name.csv"))) { Add-Finding $asset 'Coverage' 'Review' $name 'No CSV available; empty or failed collection possible' 'Review collection notes and verify coverage' }
    }
}
New-Item -ItemType Directory -Path $OutputRoot -Force | Out-Null
$assets | Export-Csv (Join-Path $OutputRoot 'Assets.csv') -NoTypeInformation -Encoding UTF8
$results | Export-Csv (Join-Path $OutputRoot 'Findings.csv') -NoTypeInformation -Encoding UTF8
Write-Host "Wrote $($assets.Count) assets and $($results.Count) findings to $OutputRoot"
