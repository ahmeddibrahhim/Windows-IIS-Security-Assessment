# Windows Server & IIS Security Assessment Toolkit

A Windows Server and Microsoft IIS security assessment toolkit based on assessment work I carried out in my current professional role. It brings together PowerShell-based evidence collection, configuration review, risk triage and remediation guidance.

**Status:** tested security assessment project. Script parsing, sample-output comparison and all 26 summary validation tests pass in Windows PowerShell 5.1 and PowerShell 7. These checks cover script syntax and summary generation using synthetic data. All included sample data is synthetic, not production evidence or a lab execution result. No employer infrastructure or incident information is included.

## Project background
I used PowerShell scripts as part of a Windows Server and IIS security assessment at work. This repository documents that assessment approach and provides reusable scripts, reporting examples and remediation guidance. The summary generator has since received input-validation fixes and automated regression tests.

The included server records, findings, dashboard and sample report use synthetic data to demonstrate the workflow. They are examples, not workplace evidence or measured outcomes from that assessment.

## Features
- Windows build, hotfixes, servicing packages, .NET Framework and reboot indicators
- IIS applications, pool identities, error handling, authentication and request filtering
- NTFS ACL review of local web.config files (no contents exported)
- HTTP.sys, TLS registry indicators, global module inventory and selected event metadata
- CSV output, rule-based review leads and an Excel dashboard

## Requirements and quick start
Use a personal Windows Server VM with IIS and Windows PowerShell 5.1. Take a VM checkpoint first. Open an elevated PowerShell in the extracted repository directory. Follow local execution policies; do not bypass an organization's controls.

```powershell
# Actual local inventory (writes reports to a private location)
.\Scripts\IIS-Security-Assessment.ps1 -OutputRoot "$env:USERPROFILE\IIS-Assessment-Reports"

# Summarize the synthetic fixtures without IIS or administrator privileges
.\Scripts\Generate-Security-Summary.ps1 -InputRoot .\Sample-Results -OutputRoot .\Summary-Output

# Validate the synthetic fixture results
.\Tests\Test-SyntheticSummary.ps1

# Validate summary rules, input rejection and unavailable IIS settings
.\Tests\Test-SummaryValidation.ps1
```

For actual collected reports, set `-InputRoot` to the private report parent folder, with one collection folder per host. Do not mix collection dates for the same host. Missing or failed checks are documented in Collection-notes.txt; empty files do not mean a clean system.

Each OS-Inventory.csv must contain exactly one data row with a nonblank Host. A present TLS.csv must contain data rows with nonblank Protocol and Enabled columns. These validation failures stop summary generation before CSV reports are written; reports from an earlier run in the output folder are not removed. Missing IIS-Hardening, Access-Control, Application-Pools, TLS or Security-Events CSVs produce coverage review findings. Unavailable or blank DirectoryBrowsing, BasicAuth, AnonymousAuth and AllowUnlistedVerbs values produce a coverage review finding at the affected IIS location. Review Collection-notes.txt separately; the summary does not import those notes.

## Repository guide
- `Scripts/`: collector and summary generator
- `Sample-Results/`: fictional fixtures plus independently prepared expected outputs
- `Dashboard/`: Excel workbook populated from expected synthetic results; edit asset and findings tables manually or replace their contents with authorized sanitized results. It is not a live CSV connector.
- `Documentation/`: assessment methodology, remediation guide and sample report
- `Tests/`: synthetic fixture test to run in PowerShell
- `Screenshots/`: instructions to capture genuine lab screenshots; dashboard preview is a workbook render, not a terminal capture

## Interpretation and limitations
The collector does not modify IIS, change ACLs, patch, restart, scan for malware or perform exploit tests. It creates files and generates normal read/audit activity. Event queries are capped per ID. ACL review is not an effective access calculation; IIS configuration is not proof of external access; missing TLS registry settings may represent OS defaults. The summary is a triage aid, not a vulnerability scanner or authoritative compliance engine. Patch status stays Needs review until vendor applicability, supersedence and installed packages are independently verified. Counts are findings, not unique vulnerabilities or infections. No full event messages or raw configuration contents are collected. Review actual output locally because hostnames, paths and account names may still be sensitive.

## References
- Microsoft Security Response Center: https://msrc.microsoft.com/update-guide
- Microsoft lifecycle: https://learn.microsoft.com/lifecycle/
- IIS configuration reference: https://learn.microsoft.com/iis/configuration/
- Windows PowerShell documentation: https://learn.microsoft.com/powershell/

## Publication
Keep workplace reports, hostnames, account details and incident evidence out of this public repository. Use synthetic examples when demonstrating the workflow. See LICENSE-NOTE.md for ownership and licensing information. Project code and documentation were prepared with AI assistance.
