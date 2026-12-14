#requires -Version 5.1
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$out=Join-Path ([System.IO.Path]::GetTempPath()) ('IIS-Summary-Test-'+[guid]::NewGuid().ToString('N'))
& (Join-Path $root 'Scripts\Generate-Security-Summary.ps1') -InputRoot (Join-Path $root 'Sample-Results') -OutputRoot $out
foreach ($name in @('Assets','Findings')) {
    $expected=@(Import-Csv (Join-Path $root "Sample-Results\Expected-Summary\$name.csv") | ConvertTo-Csv -NoTypeInformation | Sort-Object)
    $actual=@(Import-Csv (Join-Path $out "$name.csv") | ConvertTo-Csv -NoTypeInformation | Sort-Object)
    if (Compare-Object $expected $actual) { throw "$name differs from expected synthetic results. Output: $out" }
}
Write-Host "PASS: synthetic summary matches expected fixtures. Output: $out"
