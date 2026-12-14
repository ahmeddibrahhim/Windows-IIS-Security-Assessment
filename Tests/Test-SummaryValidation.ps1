#requires -Version 5.1
param([string]$EvidenceRoot=(Join-Path ([System.IO.Path]::GetTempPath()) ('IIS-Validation-Test-'+[guid]::NewGuid().ToString('N'))))
$ErrorActionPreference='Stop'
$repo=Split-Path $PSScriptRoot -Parent
$runRoot=$EvidenceRoot
New-Item -ItemType Directory -Path $runRoot -Force | Out-Null
$results=New-Object 'System.Collections.Generic.List[object]'
function Assert-True($Condition,$Message) { if (-not $Condition) { throw $Message } }
function Write-Rows($Name,$Rows) { $Rows | Export-Csv (Join-Path $script:hostFolder "$Name.csv") -NoTypeInformation -Encoding UTF8 }
function New-CleanFixture {
    $script:hostFolder=Join-Path $script:inputRoot 'host-a'
    New-Item -ItemType Directory -Path $script:hostFolder -Force | Out-Null
    Write-Rows 'OS-Inventory' @([pscustomobject]@{Host='FIXTURE-A';OS='Synthetic OS';Build='123';UBR='4';DataType='Synthetic'})
    Write-Rows 'Access-Control' @([pscustomobject]@{Location='Demo';Principal='Everyone';SID='S-1-1-0';Rights='ReadAndExecute';Type='Allow'})
    Write-Rows 'IIS-Hardening' @([pscustomobject]@{Location='Demo';DirectoryBrowsing='False';AnonymousAuth='False';BasicAuth='False';CustomErrors='RemoteOnly';AllowUnlistedVerbs='False'})
    Write-Rows 'Application-Pools' @([pscustomobject]@{Pool='DemoPool';IdentityType='ApplicationPoolIdentity'})
    Write-Rows 'TLS' @([pscustomobject]@{Protocol='TLS 1.0';Enabled='0';DisabledByDefault='1'})
    'LogName,Id,RecordId' | Set-Content (Join-Path $script:hostFolder 'Security-Events.csv') -Encoding UTF8
}
function Invoke-Generator {
    & (Join-Path $repo 'Scripts/Generate-Security-Summary.ps1') -InputRoot $script:inputRoot -OutputRoot $script:outputRoot 6>&1 | Out-String | Add-Content (Join-Path $script:caseRoot 'generator.log')
    $script:actualAssets=@(Import-Csv (Join-Path $script:outputRoot 'Assets.csv'))
    $script:actualFindings=@(Import-Csv (Join-Path $script:outputRoot 'Findings.csv'))
}
function Run-Case($Name,$Kind,[scriptblock]$Body) {
    $script:caseRoot=Join-Path $runRoot $Name
    $script:inputRoot=Join-Path $script:caseRoot 'input'
    $script:outputRoot=Join-Path $script:caseRoot 'output'
    New-Item -ItemType Directory -Path $script:inputRoot -Force | Out-Null
    New-CleanFixture
    try {
        & $Body
        $results.Add([pscustomobject]@{Case=$Name;Kind=$Kind;Passed=$true;Detail='Expected behavior observed'})
    } catch {
        $results.Add([pscustomobject]@{Case=$Name;Kind=$Kind;Passed=$false;Detail=$_.Exception.Message})
    }
}
function Expect-Rejection($Pattern) {
    $caught=$null
    try { Invoke-Generator } catch { $caught=$_.Exception.Message }
    Assert-True ($null -ne $caught) 'Input was accepted and summary CSVs were written; expected rejection.'
    Assert-True ($caught -match $Pattern) "Unexpected rejection message: $caught"
    $caught | Set-Content (Join-Path $script:caseRoot 'expected-error.txt') -Encoding UTF8
    Assert-True (-not (Test-Path (Join-Path $script:outputRoot 'Assets.csv'))) 'Invalid input wrote an asset report'
    Assert-True (-not (Test-Path (Join-Path $script:outputRoot 'Findings.csv'))) 'Invalid input wrote a findings report'
}
Run-Case 'clean-retains-patch-review' 'Behavior' {
    Invoke-Generator
    Assert-True ($actualAssets.Count -eq 1 -and $actualAssets[0].Build -eq '123.4' -and $actualAssets[0].PatchStatus -eq 'Needs review') 'Asset or patch status mismatch'
    Assert-True ($actualFindings.Count -eq 1 -and $actualFindings[0].Category -eq 'Patching') 'Clean fixture must retain only patch review'
}
Run-Case 'all-positive-rules' 'Behavior' {
    Write-Rows 'Access-Control' @([pscustomobject]@{Location='Demo';Principal='Everyone';SID='S-1-1-0';Rights='FullControl';Type='Allow'})
    Write-Rows 'IIS-Hardening' @([pscustomobject]@{Location='Demo';DirectoryBrowsing='True';AnonymousAuth='True';BasicAuth='True';CustomErrors='Off';AllowUnlistedVerbs='True'})
    Write-Rows 'Application-Pools' @([pscustomobject]@{Pool='DemoPool';IdentityType='NetworkService'})
    Write-Rows 'TLS' @([pscustomobject]@{Protocol='TLS 1.0';Enabled='1'},[pscustomobject]@{Protocol='TLS 1.1';Enabled='1'},[pscustomobject]@{Protocol='TLS 1.2';Enabled='Not set / unavailable'})
    Write-Rows 'Security-Events' @([pscustomobject]@{LogName='Microsoft-Windows-Windows Defender/Operational';Id='1116';RecordId='1'})
    Invoke-Generator
    $expected=@('Patch inventory requires vendor-baseline comparison','Everyone FullControl grant; effective access not tested','ASP.NET CustomErrors Off','Directory browsing enabled','Basic authentication enabled','Anonymous authentication enabled','Unlisted HTTP methods allowed','NetworkService identity','Legacy TLS explicitly enabled','Legacy TLS explicitly enabled','Registry state unknown or default','1 detection events; not distinct infections')
    Assert-True (-not (Compare-Object ($expected | Sort-Object) ($actualFindings.Observation | Sort-Object))) 'Positive rule observations differ'
    Assert-True (@($actualFindings | Where-Object Severity -eq High).Count -eq 2 -and @($actualFindings | Where-Object Severity -eq Medium).Count -eq 4 -and @($actualFindings | Where-Object Severity -eq Review).Count -eq 6) 'Positive severity totals differ'
}
Run-Case 'missing-five-optional-files' 'Behavior' {
    foreach($name in @('Access-Control','IIS-Hardening','Application-Pools','TLS','Security-Events')) { Remove-Item -LiteralPath (Join-Path $hostFolder "$name.csv") }
    Invoke-Generator
    Assert-True ($actualFindings.Count -eq 6 -and @($actualFindings | Where-Object Category -eq Coverage).Count -eq 5) 'Expected five coverage reviews plus patch review'
}
Run-Case 'localized-everyone-sid' 'Behavior' {
    Write-Rows 'Access-Control' @([pscustomobject]@{Location='Demo';Principal='Tout le monde';SID='S-1-1-0';Rights='FullControl';Type='Allow'})
    Invoke-Generator
    Assert-True ($actualFindings.Count -eq 2 -and @($actualFindings | Where-Object Severity -eq High).Count -eq 1) 'Localized Everyone grant was not recognized by SID'
}
Run-Case 'deny-fullcontrol-not-allow' 'Behavior' {
    Write-Rows 'Access-Control' @([pscustomobject]@{Location='Demo';Principal='Everyone';SID='S-1-1-0';Rights='FullControl';Type='Deny'})
    Invoke-Generator
    Assert-True ($actualFindings.Count -eq 1) 'Deny ACE incorrectly flagged as Allow'
}
Run-Case 'defender-log-and-id-filter' 'Behavior' {
    Write-Rows 'Security-Events' @([pscustomobject]@{LogName='System';Id='1116';RecordId='1'},[pscustomobject]@{LogName='Microsoft-Windows-Windows Defender/Operational';Id='1117';RecordId='2'},[pscustomobject]@{LogName='Microsoft-Windows-Windows Defender/Operational';Id='1116';RecordId='3'},[pscustomobject]@{LogName='Microsoft-Windows-Windows Defender/Operational';Id='1116';RecordId='4'})
    Invoke-Generator
    Assert-True ($actualFindings.Count -eq 2 -and $actualFindings[1].Observation -eq '2 detection events; not distinct infections') 'Defender event filter or count mismatch'
}
Run-Case 'customerrors-unavailable-review' 'Behavior' {
    $r=Import-Csv (Join-Path $hostFolder 'IIS-Hardening.csv'); $r.CustomErrors='Unavailable'; Write-Rows 'IIS-Hardening' $r
    Invoke-Generator
    Assert-True ($actualFindings.Count -eq 2 -and $actualFindings[1].Observation -eq 'CustomErrors unavailable' -and $actualFindings[1].Severity -eq 'Review') 'Missing CustomErrors review'
}
Run-Case 'duplicate-host-rejected' 'Behavior' {
    Copy-Item -LiteralPath $hostFolder -Destination (Join-Path $inputRoot 'host-b') -Recurse
    Expect-Rejection 'Duplicate asset FIXTURE-A'
}
Run-Case 'no-inventory-folder-rejected' 'Behavior' {
    Remove-Item -LiteralPath (Join-Path $hostFolder 'OS-Inventory.csv')
    Expect-Rejection 'No immediate child report folders'
}
Run-Case 'missing-input-root-rejected' 'Behavior' {
    $script:inputRoot=Join-Path $caseRoot 'does-not-exist'
    Expect-Rejection 'does not exist|Cannot find path'
}
Run-Case 'csv-special-characters-roundtrip' 'Behavior' {
    $assetName='LAB, "Unicode '+[char]0x00e9+'"'
    $os=Import-Csv (Join-Path $hostFolder 'OS-Inventory.csv'); $os.Host=$assetName; Write-Rows 'OS-Inventory' $os
    Invoke-Generator
    Assert-True ($actualAssets[0].Asset -eq $assetName -and $actualFindings[0].Asset -eq $actualAssets[0].Asset) 'CSV escaping or Unicode roundtrip failed'
}
Run-Case 'same-output-rerun-overwrites' 'Behavior' {
    Invoke-Generator
    $beforeAssets=Get-Content (Join-Path $outputRoot 'Assets.csv') -Raw
    $beforeFindings=Get-Content (Join-Path $outputRoot 'Findings.csv') -Raw
    Invoke-Generator
    Assert-True ($beforeAssets -ceq (Get-Content (Join-Path $outputRoot 'Assets.csv') -Raw) -and $beforeFindings -ceq (Get-Content (Join-Path $outputRoot 'Findings.csv') -Raw)) 'Repeated invocation changed or duplicated output'
}
# Regression cases for malformed inventory and unavailable IIS evidence.
Run-Case 'blank-host-should-be-rejected' 'Regression' {
    $os=Import-Csv (Join-Path $hostFolder 'OS-Inventory.csv'); $os.Host=''; Write-Rows 'OS-Inventory' $os
    Expect-Rejection "OS-Inventory.csv requires a non-empty 'Host' value"
}
Run-Case 'multiple-inventory-rows-should-be-rejected' 'Regression' {
    $os=Import-Csv (Join-Path $hostFolder 'OS-Inventory.csv'); $other=$os.PSObject.Copy(); $other.Host='FIXTURE-B'; Write-Rows 'OS-Inventory' @($os,$other)
    Expect-Rejection 'OS-Inventory.csv must contain exactly one data row; found 2'
}
Run-Case 'missing-tls-column-should-be-rejected' 'Regression' {
    Write-Rows 'TLS' @([pscustomobject]@{Protocol='TLS 1.0';TypoEnabled='1'})
    Expect-Rejection "TLS.csv is missing required column 'Enabled'"
}
foreach ($invalid in @(
    @{Name='whitespace-host';File='OS-Inventory';CSV="Host,OS`n   ,Synthetic";Pattern="requires a non-empty 'Host' value"},
    @{Name='empty-inventory';File='OS-Inventory';CSV='Host,OS';Pattern='contains no data rows'},
    @{Name='missing-host-column';File='OS-Inventory';CSV="TypoHost,OS`nFIXTURE-A,Synthetic";Pattern="missing required column 'Host'"},
    @{Name='missing-tls-protocol';File='TLS';CSV="TypoProtocol,Enabled`nTLS 1.0,1";Pattern="missing required column 'Protocol'"},
    @{Name='blank-tls-enabled';File='TLS';CSV="Protocol,Enabled`nTLS 1.0,";Pattern="requires a non-empty 'Enabled' value"},
    @{Name='empty-tls';File='TLS';CSV='Protocol,Enabled';Pattern='contains no data rows'}
)) {
    Run-Case "$($invalid.Name)-rejected" 'Regression' {
        $invalid.CSV | Set-Content (Join-Path $hostFolder "$($invalid.File).csv") -Encoding UTF8
        Expect-Rejection $invalid.Pattern
    }
}
foreach ($field in @('DirectoryBrowsing','AnonymousAuth','BasicAuth','AllowUnlistedVerbs')) {
    Run-Case "unavailable-$field-needs-review" 'Regression' {
        $r=Import-Csv (Join-Path $hostFolder 'IIS-Hardening.csv'); $r.$field='Unavailable'; Write-Rows 'IIS-Hardening' $r
        Invoke-Generator
        $coverage=@($actualFindings | Where-Object Category -eq 'Coverage')
        Assert-True ($actualFindings.Count -eq 2 -and $coverage.Count -eq 1 -and $coverage[0].Severity -eq 'Review' -and $coverage[0].Location -eq 'Demo' -and $coverage[0].Observation -eq "IIS settings unavailable: $field") 'Unavailable field was not reported correctly'
    }
}
Run-Case 'unavailable-iis-values-need-review' 'Regression' {
    $r=Import-Csv (Join-Path $hostFolder 'IIS-Hardening.csv')
    foreach($p in @('DirectoryBrowsing','AnonymousAuth','BasicAuth','AllowUnlistedVerbs')) { $r.$p='Unavailable' }
    Write-Rows 'IIS-Hardening' $r
    'IIS Demo: synthetic query failure' | Set-Content (Join-Path $hostFolder 'Collection-notes.txt')
    Invoke-Generator
    $coverage=@($actualFindings | Where-Object Category -eq 'Coverage')
    Assert-True ($actualFindings.Count -eq 2 -and $coverage.Count -eq 1 -and $coverage[0].Observation -eq 'IIS settings unavailable: DirectoryBrowsing, BasicAuth, AnonymousAuth, AllowUnlistedVerbs') 'Combined unavailable IIS fields were not all reported'
}
$results | Export-Csv (Join-Path $runRoot 'results.csv') -NoTypeInformation -Encoding UTF8
$results | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $runRoot 'results.json') -Encoding UTF8
$results | Format-Table Case,Kind,Passed,Detail -AutoSize | Out-String -Width 220 | Write-Output
[pscustomobject]@{Version=$PSVersionTable.PSVersion.ToString();Passed=@($results | Where-Object Passed).Count;Total=$results.Count;Evidence=$runRoot} | ConvertTo-Json | Tee-Object -FilePath (Join-Path $runRoot 'summary.json')
if (@($results | Where-Object { -not $_.Passed }).Count) { throw 'Summary validation tests failed; see results.json.' }
