# Windows Server & IIS Security Assessment Toolkit

A Windows Server and Microsoft IIS security assessment toolkit based on assessment work I carried out in my current professional role. It brings together PowerShell-based evidence collection, configuration review, risk triage and remediation guidance.

![Synthetic assessment overview: 3 assets, 15 findings, including 2 High, 3 Medium and 10 Review](Screenshots/assessment-overview.svg)

[Explore the dashboard](#interactive-dashboard) · [Follow the workflow](#how-it-works) · [Inspect sample findings](#sample-findings) · [Run the scripts](#requirements-and-quick-start)

**Status:** tested security assessment project. Script parsing, sample-output comparison and all 26 summary validation tests pass in Windows PowerShell 5.1 and PowerShell 7. These checks cover script syntax and summary generation using synthetic data. All included sample data is synthetic, not production evidence or a lab execution result. No employer infrastructure or incident information is included.

## Project background
I used PowerShell scripts as part of a Windows Server and IIS security assessment at work. This repository documents that assessment approach and provides reusable scripts, reporting examples and remediation guidance. The summary generator has since received input-validation fixes and automated regression tests.

The included server records, findings, dashboard and sample report use synthetic data to demonstrate the workflow. They are examples, not workplace evidence or measured outcomes from that assessment.

## Interactive dashboard
Explore the included findings using clickable charts, asset and severity filters, text search, expandable recommended actions and filtered CSV export.

1. [Download the repository ZIP](https://github.com/ahmeddibrahhim/Windows-IIS-Security-Assessment/archive/refs/heads/main.zip) and extract it.
2. Open [Dashboard/interactive-dashboard.html](Dashboard/interactive-dashboard.html) in your browser from the extracted folder.
3. Click an asset or severity in either chart, search the findings, and expand a recommended action.

The explorer works offline with the bundled synthetic data. GitHub displays the HTML source; download the project to use its controls. It does not connect to servers or import workplace reports.

| Explore | What changes |
|---|---|
| Click an asset or severity | Filters the metrics, both charts and the findings table; click again to clear that selection |
| Search a phrase | Searches the finding, location, category, asset and suggested action |
| Expand an action | Shows the recommended investigation or remediation step |
| Export visible CSV | Downloads only the findings matching the current filters |

## How it works
```mermaid
flowchart LR
    A[Authorized Windows Server and IIS] --> B[Collect local evidence]
    B --> C[CSV reports and collection notes]
    C --> D[Generate summary]
    D --> E[Assets and findings]
    E --> F[Human review and remediation planning]
    F --> G[Verify effective controls]
```

The browser explorer is a separate view of the bundled sample summary. The Excel dashboard is populated manually; neither dashboard is a live connection to the collector.

## Sample findings
These counts come from [the expected sample summary](Sample-Results/Expected-Summary/Findings.csv). They count findings, not unique vulnerabilities or infections.

| Example asset | High | Medium | Review | Total |
|---|---:|---:|---:|---:|
| DEMO-WEB-01 | 2 | 2 | 4 | 8 |
| DEMO-WEB-02 | 0 | 1 | 2 | 3 |
| DEMO-WEB-03 | 0 | 0 | 4 | 4 |
| **All samples** | **2** | **3** | **10** | **15** |

<details>
<summary><strong>DEMO-WEB-01 · Inspect the main review leads</strong></summary>

- **High:** an Everyone FullControl grant and three Defender detection events. Confirm effective permissions and correlate event details; the event count is not a count of distinct infections.
- **Medium:** CustomErrors is Off and TLS 1.0 is explicitly enabled. Check actual error exposure and effective TLS negotiation.
- **Review:** patch applicability, anonymous authentication, unlisted HTTP methods and the NetworkService pool identity need context before a verdict.

</details>

<details>
<summary><strong>DEMO-WEB-02 · Inspect the configuration finding</strong></summary>

- **Medium:** directory browsing is enabled. Verify whether directory listing is reachable and whether there is a business need.
- **Review:** patch applicability and anonymous authentication require additional evidence.

</details>

<details>
<summary><strong>DEMO-WEB-03 · Understand why “Review” is not “Safe”</strong></summary>

- All four findings require review: patch applicability, an unavailable CustomErrors setting, Basic authentication and unlisted HTTP methods.
- An unavailable setting means a check needs follow-up. It does not establish that the application is secure or vulnerable.

</details>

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
- `Dashboard/`: offline interactive explorer and Excel workbook, both based on expected synthetic results. The browser explorer uses bundled sample data. Edit the Excel asset and findings tables manually or replace their contents with authorized sanitized results. Neither is a live CSV connector.
- `Documentation/`: assessment methodology, remediation guide and sample report
- `Tests/`: PowerShell sample and validation tests, plus browser-dashboard logic tests
- `Screenshots/`: generated sample-overview SVG, dashboard workbook render and instructions to capture genuine lab screenshots

## Maintain the visualizations
After intentionally updating the expected synthetic summary CSVs, regenerate the browser data and README overview:

```powershell
.\Scripts\Update-DashboardData.ps1
```

This uses the repository's expected synthetic summary only. Keep the source CSVs, generated `Dashboard/sample-data.js` and `Screenshots/assessment-overview.svg` together in the same change.

Dashboard logic tests were verified with Node.js 22.18.0; Node.js is not needed to open the dashboard:

```text
node --test Tests/dashboard.test.cjs
```

## Interpretation and limitations
The collector does not modify IIS, change ACLs, patch, restart, scan for malware or perform exploit tests. It creates files and generates normal read/audit activity. Event queries are capped per ID. ACL review is not an effective access calculation; IIS configuration is not proof of external access; missing TLS registry settings may represent OS defaults. The summary is a triage aid, not a vulnerability scanner or authoritative compliance engine. Patch status stays Needs review until vendor applicability, supersedence and installed packages are independently verified. Counts are findings, not unique vulnerabilities or infections. No full event messages or raw configuration contents are collected. Review actual output locally because hostnames, paths and account names may still be sensitive.

## References
- Microsoft Security Response Center: https://msrc.microsoft.com/update-guide
- Microsoft lifecycle: https://learn.microsoft.com/lifecycle/
- IIS configuration reference: https://learn.microsoft.com/iis/configuration/
- Windows PowerShell documentation: https://learn.microsoft.com/powershell/

## Publication
Keep workplace reports, hostnames, account details and incident evidence out of this public repository. Use synthetic examples when demonstrating the workflow. See LICENSE-NOTE.md for ownership and licensing information. Project code and documentation were prepared with AI assistance.
