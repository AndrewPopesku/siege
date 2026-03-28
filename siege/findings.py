"""Structured finding model with CVSS 3.1, CWE, and MITRE ATT&CK mappings."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Optional
import json


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


# Common CWE mappings for web vulnerabilities
CWE_MAP = {
    "sqli": {"id": "CWE-89", "name": "SQL Injection"},
    "xss": {"id": "CWE-79", "name": "Cross-site Scripting (XSS)"},
    "cmdi": {"id": "CWE-78", "name": "OS Command Injection"},
    "ssrf": {"id": "CWE-918", "name": "Server-Side Request Forgery (SSRF)"},
    "open_redirect": {"id": "CWE-601", "name": "URL Redirection to Untrusted Site"},
    "auth_bypass": {"id": "CWE-287", "name": "Improper Authentication"},
    "idor": {"id": "CWE-639", "name": "Authorization Bypass Through User-Controlled Key"},
    "csrf": {"id": "CWE-352", "name": "Cross-Site Request Forgery (CSRF)"},
    "path_traversal": {"id": "CWE-22", "name": "Path Traversal"},
    "info_disclosure": {"id": "CWE-200", "name": "Exposure of Sensitive Information"},
    "missing_headers": {"id": "CWE-693", "name": "Protection Mechanism Failure"},
    "weak_cookie": {"id": "CWE-614", "name": "Sensitive Cookie Without 'Secure' Flag"},
    "username_enum": {"id": "CWE-204", "name": "Observable Response Discrepancy"},
    "default_creds": {"id": "CWE-1392", "name": "Use of Default Credentials"},
    "sensitive_file": {"id": "CWE-538", "name": "Insertion of Sensitive Information into Externally-Accessible File"},
}

# MITRE ATT&CK technique mappings
MITRE_MAP = {
    "sqli": {"id": "T1190", "name": "Exploit Public-Facing Application"},
    "xss": {"id": "T1189", "name": "Drive-by Compromise"},
    "cmdi": {"id": "T1059", "name": "Command and Scripting Interpreter"},
    "ssrf": {"id": "T1190", "name": "Exploit Public-Facing Application"},
    "auth_bypass": {"id": "T1078", "name": "Valid Accounts"},
    "csrf": {"id": "T1185", "name": "Browser Session Hijacking"},
    "path_traversal": {"id": "T1083", "name": "File and Directory Discovery"},
    "info_disclosure": {"id": "T1592", "name": "Gather Victim Host Information"},
    "default_creds": {"id": "T1078.001", "name": "Valid Accounts: Default Accounts"},
    "sensitive_file": {"id": "T1552.001", "name": "Unsecured Credentials: Credentials In Files"},
}

# CVSS 3.1 base score ranges per vuln type (approximate defaults)
CVSS_DEFAULTS = {
    "sqli": {"score": 8.6, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"},
    "xss": {"score": 6.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
    "cmdi": {"score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "ssrf": {"score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "open_redirect": {"score": 4.7, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N"},
    "auth_bypass": {"score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "csrf": {"score": 4.3, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"},
    "path_traversal": {"score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "info_disclosure": {"score": 5.3, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
    "missing_headers": {"score": 4.3, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"},
    "weak_cookie": {"score": 4.3, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"},
    "username_enum": {"score": 5.3, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
    "default_creds": {"score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "sensitive_file": {"score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
}


@dataclass
class Finding:
    """A single security finding with professional metadata."""
    title: str
    severity: Severity
    vuln_type: str  # key into CWE_MAP, MITRE_MAP, CVSS_DEFAULTS
    description: str
    evidence: str
    remediation: str
    endpoint: str = ""
    parameter: str = ""
    payload: str = ""
    agent_id: str = ""

    @property
    def cwe(self) -> dict:
        return CWE_MAP.get(self.vuln_type, {"id": "CWE-Unknown", "name": "Unknown"})

    @property
    def mitre(self) -> Optional[dict]:
        return MITRE_MAP.get(self.vuln_type)

    @property
    def cvss(self) -> dict:
        return CVSS_DEFAULTS.get(self.vuln_type, {"score": 0.0, "vector": "N/A"})

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["cwe"] = self.cwe
        d["mitre"] = self.mitre
        d["cvss"] = self.cvss
        return d


@dataclass
class ScanReport:
    """Complete scan report with all findings."""
    target_url: str
    findings: list[Finding] = field(default_factory=list)
    validated_findings: list[Finding] = field(default_factory=list)
    rejected_findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        """Security score 0-100 (100 = no vulns found)."""
        if not self.validated_findings:
            return 100
        penalty = 0
        for f in self.validated_findings:
            penalty += f.cvss["score"] * 2
        return max(0, int(100 - penalty))

    def severity_counts(self) -> dict[str, int]:
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in self.validated_findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "target_url": self.target_url,
            "score": self.score,
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.validated_findings],
            "rejected_findings": [f.to_dict() for f in self.rejected_findings],
            "total_tested": len(self.findings),
            "total_validated": len(self.validated_findings),
            "total_rejected": len(self.rejected_findings),
        }

    def to_markdown(self) -> str:
        """Generate a professional markdown report."""
        lines = [
            f"# Security Assessment Report",
            f"**Target:** {self.target_url}",
            f"**Security Score:** {self.score}/100",
            f"**Findings:** {len(self.validated_findings)} validated "
            f"({len(self.rejected_findings)} rejected during validation)",
            "",
            "## Summary",
            "",
        ]
        counts = self.severity_counts()
        for sev in ["Critical", "High", "Medium", "Low", "Info"]:
            if counts[sev]:
                lines.append(f"- **{sev}:** {counts[sev]}")
        lines.append("")

        for i, f in enumerate(self.validated_findings, 1):
            cvss = f.cvss
            cwe = f.cwe
            mitre = f.mitre
            lines.extend([
                f"---",
                f"### [{f.severity.value}] {f.title}",
                f"",
                f"- **CVSS 3.1:** {cvss['score']} ({cvss['vector']})",
                f"- **CWE:** {cwe['id']} - {cwe['name']}",
            ])
            if mitre:
                lines.append(f"- **MITRE ATT&CK:** {mitre['id']} - {mitre['name']}")
            if f.endpoint:
                lines.append(f"- **Endpoint:** `{f.endpoint}`")
            if f.parameter:
                lines.append(f"- **Parameter:** `{f.parameter}`")
            if f.payload:
                lines.append(f"- **Payload:** `{f.payload}`")
            lines.extend([
                f"",
                f"**Description:** {f.description}",
                f"",
                f"**Evidence:** {f.evidence}",
                f"",
                f"**Remediation:** {f.remediation}",
                f"",
            ])

        return "\n".join(lines)
