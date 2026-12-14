# Assessment methodology
1. Establish authorization, asset scope and application ownership. Collect only necessary data.
2. Collect Windows build, servicing packages, framework versions and reboot indicators. Compare against the applicable Microsoft advisory and supported lifecycle. Do not infer CVE status solely from age or a missing KB; consider supersedence and configuration prerequisites.
3. Review effective IIS settings, application identities and NTFS grants. Validate actual access, inherited permissions and business requirements. Registry settings are not a TLS handshake test.
4. Collect selected event metadata; preserve full logs separately when authorized. Correlate detection and action events by threat and resource. A count is not a count of distinct infections.
5. Triage findings using impact, likelihood, exposure and confidence. High and Medium are illustrative initial classifications; Review means more evidence is required.
6. Assign owners and change windows, test in a non-production environment, preserve evidence, patch and harden via approved procedures.
7. Re-run collection, verify effective security controls and functionality, document residual risk. Track completion only after evidence is reviewed.
