# Remediation guide
| Observation | Action | Validation |
|---|---|---|
| Patch inventory | Compare OS/.NET builds and packages with applicable advisories, prerequisites and supersedence; agree on backups and a staged rollout | Verify updates after reboot; application smoke tests |
| Everyone FullControl | Identify inheritance source, effective access and necessary service identities; preserve ACLs and test least privilege | Recheck ACL and approved app access |
| CustomErrors Off | Review ASP.NET configuration with developer; use approved generic error handling | Confirm remote clients do not receive stack traces |
| Directory browsing | Disable when not a business requirement | Verify directory listing is inaccessible |
| Basic / anonymous authentication | Confirm HTTPS and actual application authorization; do not disable globally | Test login, service integration and unauthorized access |
| NetworkService | Review isolation and resource dependencies before changing identity | Verify service and database connectivity |
| Unlisted verbs | Restrict methods according to application requirements | Test supported APIs and blocked methods |
| Legacy or unknown TLS | Test effective protocol support including any reverse proxy; plan compatible hardened configuration | Verify handshake results |
| Defender events | Preserve full events and correlate detection, remediation and activity; escalate confirmed compromise | Document disposition and containment/recovery evidence |

No automatic remediation is provided. Every change requires authorization, impact assessment and rollback arrangements.
