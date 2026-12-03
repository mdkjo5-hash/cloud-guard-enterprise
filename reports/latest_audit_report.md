# Cloud Guard Enterprise Audit

Environment: cloud-guard-lab
Engine Version: 1.3.0
Scan Mode: SIMULATION
Generated: 2026-12-02T03:32:36.751162+00:00

## Risk Assessment
- Score: 100/100
- Level: CRITICAL
- Total Findings: 8
- Critical: 4
- High: 3

## Cost Analysis
- Monthly Spend: $850.00
- Idle Cost: $120.50
- Waste: 14.18%

## Security Findings

### [CRITICAL] Administrative MFA is disabled
- Rule: IAM-001
- Evidence: Administrative MFA protection is disabled.
- Recommendation: Enable phishing-resistant MFA for administrators.

### [CRITICAL] Authentication risks are correlated
- Rule: INTEL-001
- Evidence: Elevated failed logins detected while administrative MFA is disabled.
- Recommendation: Enable MFA immediately and investigate possible account compromise.

### [CRITICAL] Public exposure of RDP
- Rule: NET-3389
- Evidence: Port 3389 (RDP) is publicly exposed.
- Recommendation: Restrict RDP behind VPN or Zero Trust.

### [CRITICAL] Public exposure of PostgreSQL
- Rule: NET-5432
- Evidence: Port 5432 (PostgreSQL) is publicly exposed.
- Recommendation: Remove public database access.

### [HIGH] Elevated failed login activity
- Rule: AUTH-001
- Evidence: 145 failed login attempts in 24 hours.
- Recommendation: Investigate authentication logs and suspicious sources.

### [HIGH] Storage encryption is disabled
- Rule: DATA-001
- Evidence: Encryption at rest is not enabled.
- Recommendation: Enable encryption using managed or customer-managed keys.

### [HIGH] Public exposure of SSH
- Rule: NET-22
- Evidence: Port 22 (SSH) is publicly exposed.
- Recommendation: Restrict SSH to trusted IPs and enforce MFA.

### [MEDIUM] Backup interval is too long
- Rule: BCDR-002
- Evidence: Backup interval: 48 hours.
- Recommendation: Reduce backup intervals according to RPO requirements.