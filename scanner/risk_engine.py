
from datetime import datetime, timezone
import math
from collections import Counter

ENGINE_VERSION = "1.3.0"

SEVERITY_POINTS = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}

SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
}

RISKY_PORTS = {
    21: ("FTP", "HIGH", "Disable FTP and use SFTP/FTPS."),
    22: ("SSH", "HIGH", "Restrict SSH to trusted IPs and enforce MFA."),
    23: ("Telnet", "CRITICAL", "Disable Telnet immediately."),
    445: ("SMB", "CRITICAL", "Block public SMB exposure."),
    3306: ("MySQL", "CRITICAL", "Move databases to private networks."),
    3389: ("RDP", "CRITICAL", "Restrict RDP behind VPN or Zero Trust."),
    5432: ("PostgreSQL", "CRITICAL", "Remove public database access."),
    6379: ("Redis", "HIGH", "Restrict Redis to private interfaces."),
    27017: ("MongoDB", "CRITICAL", "Disable public MongoDB exposure."),
}


def validate_number(value, field_name, minimum=0):
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be numeric.")

    if not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be numeric.")

    if not math.isfinite(value):
        raise ValueError(f"{field_name} must be finite.")

    if value < minimum:
        raise ValueError(f"{field_name} cannot be negative.")

    return value


def create_finding(
    rule_id,
    title,
    severity,
    evidence,
    recommendation,
):
    if severity not in SEVERITY_POINTS:
        raise ValueError("Unsupported severity level.")

    fields = {
        "rule_id": rule_id,
        "title": title,
        "evidence": evidence,
        "recommendation": recommendation,
    }

    for name, value in fields.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-empty string.")

    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "points": SEVERITY_POINTS[severity],
        "evidence": evidence,
        "recommendation": recommendation,
        "detected_at_utc": datetime.now(timezone.utc).isoformat(),
    }


def analyze_security(data):
    if not isinstance(data, dict):
        raise ValueError("Configuration must be a dictionary.")

    findings = []

    # IAM SECURITY
    mfa = data.get("admin_mfa_enabled", False)

    if not isinstance(mfa, bool):
        raise ValueError("admin_mfa_enabled must be boolean.")

    if not mfa:
        findings.append(create_finding(
            "IAM-001",
            "Administrative MFA is disabled",
            "CRITICAL",
            "Administrative MFA protection is disabled.",
            "Enable phishing-resistant MFA for administrators.",
        ))

    # ENCRYPTION
    encryption = data.get("encryption_at_rest", False)

    if not isinstance(encryption, bool):
        raise ValueError("encryption_at_rest must be boolean.")

    if not encryption:
        findings.append(create_finding(
            "DATA-001",
            "Storage encryption is disabled",
            "HIGH",
            "Encryption at rest is not enabled.",
            "Enable encryption using managed or customer-managed keys.",
        ))

    # BACKUP SECURITY
    backup = data.get("backup_enabled", False)

    if not isinstance(backup, bool):
        raise ValueError("backup_enabled must be boolean.")

    backup_freq = validate_number(
        data.get("backup_frequency_hours", 0),
        "backup_frequency_hours",
    )

    if not backup:
        findings.append(create_finding(
            "BCDR-001",
            "Backup protection disabled",
            "CRITICAL",
            "Automated backups are disabled.",
            "Enable backups and test restoration procedures.",
        ))
    elif backup_freq > 24:
        findings.append(create_finding(
            "BCDR-002",
            "Backup interval is too long",
            "MEDIUM",
            f"Backup interval: {backup_freq} hours.",
            "Reduce backup intervals according to RPO requirements.",
        ))

    # NETWORK SECURITY
    ports = data.get("public_ports_open", [])

    if not isinstance(ports, list):
        raise ValueError("public_ports_open must be a list.")

    for port in sorted(set(ports)) if all(
        isinstance(p, int) and not isinstance(p, bool)
        for p in ports
    ) else ports:

        if isinstance(port, bool) or not isinstance(port, int):
            raise ValueError(f"Invalid port: {port}")

        if not 1 <= port <= 65535:
            raise ValueError(f"Invalid port range: {port}")

        if port in RISKY_PORTS:
            service, severity, recommendation = RISKY_PORTS[port]

            findings.append(create_finding(
                f"NET-{port}",
                f"Public exposure of {service}",
                severity,
                f"Port {port} ({service}) is publicly exposed.",
                recommendation,
            ))

    # AUTHENTICATION MONITORING
    failed = data.get("failed_logins_last_24h", 0)

    if isinstance(failed, bool) or not isinstance(failed, int):
        raise ValueError("failed_logins_last_24h must be an integer.")

    validate_number(failed, "failed_logins_last_24h")

    if failed > 500:
        findings.append(create_finding(
            "AUTH-001",
            "Critical authentication attack activity",
            "CRITICAL",
            f"{failed} failed login attempts in 24 hours.",
            "Investigate source IPs and enforce rate limiting.",
        ))
    elif failed > 100:
        findings.append(create_finding(
            "AUTH-001",
            "Elevated failed login activity",
            "HIGH",
            f"{failed} failed login attempts in 24 hours.",
            "Investigate authentication logs and suspicious sources.",
        ))

    # CORRELATED RISK INTELLIGENCE
    if failed > 100 and not mfa:
        findings.append(create_finding(
            "INTEL-001",
            "Authentication risks are correlated",
            "CRITICAL",
            "Elevated failed logins detected while administrative MFA is disabled.",
            "Enable MFA immediately and investigate possible account compromise.",
        ))

    if not backup and not encryption:
        findings.append(create_finding(
            "INTEL-002",
            "Combined data protection failure",
            "CRITICAL",
            "Backups and storage encryption are both disabled.",
            "Enable encryption and establish tested backup protection.",
        ))

    # DUPLICATE RULE DETECTION
    counts = Counter(item["rule_id"] for item in findings)

    for item in findings:
        item["occurrences"] = counts[item["rule_id"]]

    # PRIORITIZATION
    findings.sort(key=lambda item: (
        SEVERITY_ORDER[item["severity"]],
        item["rule_id"],
    ))

    return findings


def calculate_risk(findings):
    if not isinstance(findings, list):
        raise ValueError("Findings must be a list.")

    raw_score = 0
    critical_count = 0
    high_count = 0

    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("Every finding must be a dictionary.")

        severity = finding.get("severity")

        if severity not in SEVERITY_POINTS:
            raise ValueError(f"Invalid severity: {severity}")

        raw_score += SEVERITY_POINTS[severity]

        if severity == "CRITICAL":
            critical_count += 1
        elif severity == "HIGH":
            high_count += 1

    score = min(raw_score, 100)

    if score >= 80:
        level = "CRITICAL"
    elif score >= 60:
        level = "HIGH"
    elif score >= 30:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "raw_score": raw_score,
        "score": score,
        "level": level,
        "finding_count": len(findings),
        "critical_count": critical_count,
        "high_count": high_count,
        "engine_version": ENGINE_VERSION,
        "calculated_at_utc": datetime.now(timezone.utc).isoformat(),
    }
