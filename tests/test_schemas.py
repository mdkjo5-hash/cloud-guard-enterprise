from scanner.schemas import validate_config


def valid_payload():
    return {
        "environment_name": "prod-aws-01",
        "public_ports_open": [443],
        "admin_mfa_enabled": True,
        "encryption_at_rest": True,
        "backup_enabled": True,
        "backup_frequency_hours": 12,
        "failed_logins_last_24h": 4,
        "idle_resources_cost_usd": 20.0,
        "monthly_cloud_spend_usd": 250.0,
    }


def test_valid_config_returns_no_errors():
    assert validate_config(valid_payload()) == []


def test_missing_fields_are_reported():
    data = valid_payload()
    del data["admin_mfa_enabled"]
    errors = validate_config(data)
    assert "Missing field: admin_mfa_enabled" in errors


def test_idle_cost_exceeding_monthly_spend_is_rejected():
    data = valid_payload()
    data["idle_resources_cost_usd"] = 300.0
    data["monthly_cloud_spend_usd"] = 150.0
    errors = validate_config(data)
    assert "Idle cost exceeds monthly spend." in errors