(function () {
  'use strict';
  const data = {
  "assets": [
    {
      "Asset": "DEMO-WEB-01",
      "OS": "Windows Server (illustrative)",
      "Build": "DEMO.0",
      "DataType": "Synthetic",
      "PatchStatus": "Needs review"
    },
    {
      "Asset": "DEMO-WEB-02",
      "OS": "Windows Server (illustrative)",
      "Build": "DEMO.0",
      "DataType": "Synthetic",
      "PatchStatus": "Needs review"
    },
    {
      "Asset": "DEMO-WEB-03",
      "OS": "Windows Server (illustrative)",
      "Build": "DEMO.0",
      "DataType": "Synthetic",
      "PatchStatus": "Needs review"
    }
  ],
  "findings": [
    {
      "Asset": "DEMO-WEB-01",
      "Category": "Patching",
      "Severity": "Review",
      "Location": "OS / .NET",
      "Observation": "Patch inventory requires vendor-baseline comparison",
      "Action": "Validate applicability and supersedence using official advisories",
      "Status": "Open"
    },
    {
      "Asset": "DEMO-WEB-01",
      "Category": "Access control",
      "Severity": "High",
      "Location": "Demo Site",
      "Observation": "Everyone FullControl grant; effective access not tested",
      "Action": "Review inherited ACL and approved application permissions",
      "Status": "Open"
    },
    {
      "Asset": "DEMO-WEB-01",
      "Category": "IIS",
      "Severity": "Medium",
      "Location": "Demo Site",
      "Observation": "ASP.NET CustomErrors Off",
      "Action": "Verify external error exposure and configure approved error handling",
      "Status": "Open"
    },
    {
      "Asset": "DEMO-WEB-01",
      "Category": "Authentication",
      "Severity": "Review",
      "Location": "Demo Site",
      "Observation": "Anonymous authentication enabled",
      "Action": "Verify actual application authorization",
      "Status": "Open"
    },
    {
      "Asset": "DEMO-WEB-01",
      "Category": "IIS",
      "Severity": "Review",
      "Location": "Demo Site",
      "Observation": "Unlisted HTTP methods allowed",
      "Action": "Review handler and application method requirements",
      "Status": "Open"
    },
    {
      "Asset": "DEMO-WEB-01",
      "Category": "Access control",
      "Severity": "Review",
      "Location": "DemoPool",
      "Observation": "NetworkService identity",
      "Action": "Review application isolation and access dependencies",
      "Status": "Open"
    },
    {
      "Asset": "DEMO-WEB-01",
      "Category": "TLS",
      "Severity": "Medium",
      "Location": "TLS 1.0",
      "Observation": "Legacy TLS explicitly enabled",
      "Action": "Validate effective protocol support and compatibility",
      "Status": "Open"
    },
    {
      "Asset": "DEMO-WEB-01",
      "Category": "Monitoring",
      "Severity": "High",
      "Location": "Defender",
      "Observation": "3 detection events; not distinct infections",
      "Action": "Correlate full event details and remediation outcomes",
      "Status": "Open"
    },
    {
      "Asset": "DEMO-WEB-02",
      "Category": "Patching",
      "Severity": "Review",
      "Location": "OS / .NET",
      "Observation": "Patch inventory requires vendor-baseline comparison",
      "Action": "Validate applicability and supersedence using official advisories",
      "Status": "Open"
    },
    {
      "Asset": "DEMO-WEB-02",
      "Category": "IIS",
      "Severity": "Medium",
      "Location": "Demo Site",
      "Observation": "Directory browsing enabled",
      "Action": "Review business need and disable where unnecessary",
      "Status": "Open"
    },
    {
      "Asset": "DEMO-WEB-02",
      "Category": "Authentication",
      "Severity": "Review",
      "Location": "Demo Site",
      "Observation": "Anonymous authentication enabled",
      "Action": "Verify actual application authorization",
      "Status": "Open"
    },
    {
      "Asset": "DEMO-WEB-03",
      "Category": "Patching",
      "Severity": "Review",
      "Location": "OS / .NET",
      "Observation": "Patch inventory requires vendor-baseline comparison",
      "Action": "Validate applicability and supersedence using official advisories",
      "Status": "Open"
    },
    {
      "Asset": "DEMO-WEB-03",
      "Category": "IIS",
      "Severity": "Review",
      "Location": "Demo Site/Service",
      "Observation": "CustomErrors unavailable",
      "Action": "Confirm application type and effective configuration",
      "Status": "Open"
    },
    {
      "Asset": "DEMO-WEB-03",
      "Category": "Authentication",
      "Severity": "Review",
      "Location": "Demo Site/Service",
      "Observation": "Basic authentication enabled",
      "Action": "Verify HTTPS enforcement and approved authentication",
      "Status": "Open"
    },
    {
      "Asset": "DEMO-WEB-03",
      "Category": "IIS",
      "Severity": "Review",
      "Location": "Demo Site/Service",
      "Observation": "Unlisted HTTP methods allowed",
      "Action": "Review handler and application method requirements",
      "Status": "Open"
    }
  ]
};
  if (typeof module !== 'undefined' && module.exports) module.exports = data;
  else window.IIS_SAMPLE_DATA = data;
}());
