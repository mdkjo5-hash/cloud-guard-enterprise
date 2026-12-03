import pytest
from scanner.risk_engine import analyze_security, calculate_risk


def test_secure_configuration_returns_low_risk():
    secure_config = {
        "admin_mfa_enabled": True,
        "encryption_at_rest": True,
        "backup_enabled": True,
        "backup_frequency_hours": 12,
        "public_ports_open": [443],
        "failed_logins_last_24h": 5,
    }
    findings = analyze_security(secure_config)
    risk = calculate_risk(findings)

    assert findings == []
    assert risk["score"] == 0
    assert risk["level"] == "LOW"


def test_insecure_configuration_detects_critical_findings():
    insecure_config = {
        "admin_mfa_enabled": False,
        "encryption_at_rest": False,
        "backup_enabled": False,
        "public_ports_open": [22, 3389],
        "failed_logins_last_24h": 600,
    }
    findings = analyze_security(insecure_config)
    risk = calculate_risk(findings)

    rule_ids = {f["rule_id"] for f in findings}
    assert "IAM-001" in rule_ids
    assert "DATA-001" in rule_ids
    assert "BCDR-001" in rule_ids
    assert "NET-22" in rule_ids
    assert "NET-3389" in rule_ids
    assert "AUTH-001" in rule_ids
    assert risk["level"] == "CRITICAL"
    assert risk["score"] == 100


def test_invalid_port_raises_value_error():
    bad_config = {"public_ports_open": [70000]}
    with pytest.raises(ValueError):
        analyze_security(bad_config)