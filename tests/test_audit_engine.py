import json
import pytest
from scanner.audit_engine import run_audit


def test_run_audit_generates_json_and_md_reports(tmp_path):
    config_data = {
        "environment_name": "staging-aws-01",
        "public_ports_open": [443, 22],
        "admin_mfa_enabled": True,
        "encryption_at_rest": True,
        "backup_enabled": True,
        "backup_frequency_hours": 12,
        "failed_logins_last_24h": 3,
        "idle_resources_cost_usd": 50.0,
        "monthly_cloud_spend_usd": 200.0,
    }
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(json.dumps(config_data), encoding="utf-8")

    reports_dir = tmp_path / "reports"
    report = run_audit(config_path=str(cfg_file), reports_dir=str(reports_dir))

    json_report = reports_dir / "latest_audit_report.json"
    md_report = reports_dir / "latest_audit_report.md"

    assert json_report.is_file()
    assert md_report.is_file()
    assert report["cost"]["waste_percentage"] == 25.0
    assert "NET-22" in {f["rule_id"] for f in report["findings"]}


def test_run_audit_missing_config_raises_file_not_found(tmp_path):
    with pytest.raises(FileNotFoundError):
        run_audit(config_path=str(tmp_path / "missing.json"), reports_dir=str(tmp_path / "reports"))