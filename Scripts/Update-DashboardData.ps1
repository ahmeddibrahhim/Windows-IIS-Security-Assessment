#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$source=Join-Path $root 'Sample-Results/Expected-Summary'
$assets=@(Import-Csv -LiteralPath (Join-Path $source 'Assets.csv'))
$findings=@(Import-Csv -LiteralPath (Join-Path $source 'Findings.csv'))
if (-not $assets.Count -or -not $findings.Count) { throw 'Expected synthetic summary CSVs must contain data.' }
if (@($assets | Where-Object { $_.DataType -ne 'Synthetic' }).Count) { throw 'Dashboard examples must use synthetic assets only.' }
if (@($findings | Where-Object { $_.Asset -notin $assets.Asset -or $_.Severity -notin @('High','Medium','Review') }).Count) { throw 'Finding assets or severities do not match the sample contract.' }
$json=[ordered]@{assets=$assets;findings=$findings} | ConvertTo-Json -Depth 6
$javascript="(function () {`n  'use strict';`n  const data = $json;`n  if (typeof module !== 'undefined' && module.exports) module.exports = data;`n  else window.IIS_SAMPLE_DATA = data;`n}());`n"
$utf8=New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText((Join-Path $root 'Dashboard/sample-data.js'),$javascript,$utf8)
$colors=@{High='#f27a8c';Medium='#efb860';Review='#72b0e0'}
$totals=@{}
foreach($severity in @('High','Medium','Review')) { $totals[$severity]=@($findings | Where-Object Severity -eq $severity).Count }
$maximum=($findings | Group-Object Asset | Measure-Object Count -Maximum).Maximum
$bars=New-Object 'System.Collections.Generic.List[string]'
$index=0
foreach($asset in $assets) {
    $name=[System.Security.SecurityElement]::Escape($asset.Asset)
    $rows=@($findings | Where-Object Asset -eq $asset.Asset)
    $y=161+$index*65; $labelY=$y-12; $valueY=$y+17; $x=686
    $bars.Add("<text x='686' y='$labelY' fill='#d9e7ef' font-size='18'>$name</text><rect x='686' y='$y' width='350' height='22' rx='4' fill='#294958'/><text x='1060' y='$valueY' fill='#ffffff' font-size='20'>$($rows.Count)</text>")
    foreach($severity in @('High','Medium','Review')) {
        $count=@($rows | Where-Object Severity -eq $severity).Count
        if ($count) {
            $width=[Math]::Round(350*$count/$maximum,2).ToString([Globalization.CultureInfo]::InvariantCulture)
            $position=$x.ToString([Globalization.CultureInfo]::InvariantCulture)
            $bars.Add("<rect x='$position' y='$y' width='$width' height='22' fill='$($colors[$severity])'/>")
            $x+=[double]::Parse($width,[Globalization.CultureInfo]::InvariantCulture)
        }
    }
    $index++
}
$barMarkup=$bars -join "`n"
$svg=@"
<svg xmlns="http://www.w3.org/2000/svg" width="1120" height="410" viewBox="0 0 1120 410" role="img" aria-labelledby="title description">
  <title id="title">Windows Server and IIS assessment overview</title>
  <desc id="description">Synthetic sample: $($assets.Count) assets, $($findings.Count) findings. High $($totals.High), Medium $($totals.Medium), Review $($totals.Review). Findings by host are shown as stacked bars.</desc>
  <rect width="1120" height="410" rx="18" fill="#102b3b"/>
  <g font-family="Segoe UI,Arial,sans-serif">
    <text x="40" y="48" fill="#94e0db" font-size="17" letter-spacing="2">WINDOWS SERVER + IIS</text>
    <text x="40" y="111" fill="#ffffff" font-size="44" font-weight="600">Evidence into action.</text>
    <text x="40" y="151" fill="#c2d8e5" font-size="21">Security assessment, clearly explained.</text>
    <text x="40" y="235" fill="#ffffff" font-size="46" font-weight="600">$($assets.Count)</text>
    <text x="190" y="235" fill="#ffffff" font-size="46" font-weight="600">$($findings.Count)</text>
    <text x="375" y="235" fill="#ffffff" font-size="46" font-weight="600">$($totals.Review)</text>
    <text x="40" y="269" fill="#c2d8e5" font-size="19">Assets</text>
    <text x="190" y="269" fill="#c2d8e5" font-size="19">Findings</text>
    <text x="375" y="269" fill="#c2d8e5" font-size="19">Need review</text>
    <rect x="40" y="322" width="510" height="42" rx="8" fill="#204454"/>
    <text x="59" y="349" fill="#e3f3fa" font-size="18">Collect reports  /  Review findings  /  Plan action</text>
    <rect x="646" y="30" width="434" height="51" rx="8" fill="#204454"/>
    <text x="668" y="63" fill="#b5efe7" font-size="20">SYNTHETIC EXAMPLE DATA</text>
    <text x="686" y="116" fill="#ffffff" font-size="21" font-weight="600">Findings by asset</text>
    $barMarkup
    <rect x="686" y="350" width="13" height="13" rx="2" fill="$($colors.High)"/><text x="707" y="363" fill="#d9e7ef" font-size="18">High $($totals.High)</text>
    <rect x="795" y="350" width="13" height="13" rx="2" fill="$($colors.Medium)"/><text x="816" y="363" fill="#d9e7ef" font-size="18">Medium $($totals.Medium)</text>
    <rect x="942" y="350" width="13" height="13" rx="2" fill="$($colors.Review)"/><text x="963" y="363" fill="#d9e7ef" font-size="18">Review $($totals.Review)</text>
  </g>
</svg>
"@
[System.IO.File]::WriteAllText((Join-Path $root 'Screenshots/assessment-overview.svg'),$svg,$utf8)
Write-Host "Updated visualization assets from $($assets.Count) synthetic assets and $($findings.Count) findings."
