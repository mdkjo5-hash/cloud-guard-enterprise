import json

from datetime import datetime, timezone
from pathlib import Path

from scanner.schemas import validate_config
from scanner.risk_engine import (
    analyze_security,
    calculate_risk,
    ENGINE_VERSION,
)


def run_audit(
    config_path="config/sample_config.json",
    reports_dir="reports",
):
    config_file = Path(config_path)
    output_dir = Path(reports_dir)

    if not config_file.is_file():
        raise FileNotFoundError(
            f"Configuration not found: {config_file}"
        )

    data = json.loads(
        config_file.read_text(encoding="utf-8")
    )

    errors = validate_config(data)

    if errors:
        raise ValueError(
            "Invalid configuration:\n- "
            + "\n- ".join(errors)
        )

    findings = analyze_security(data)
    risk = calculate_risk(findings)

    monthly_spend = data["monthly_cloud_spend_usd"]
    idle_cost = data["idle_resources_cost_usd"]

    waste_percentage = (
        idle_cost / monthly_spend * 100
        if monthly_spend > 0 else 0
    )

    report = {
        "schema_version": "1.0",
        "engine_version": ENGINE_VERSION,
        "scan_mode": "SIMULATION",
        "generated_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "environment_name": data["environment_name"],
        "risk": risk,
        "cost": {
            "monthly_spend_usd": monthly_spend,
            "idle_resources_cost_usd": idle_cost,
            "waste_percentage": round(
                waste_percentage, 2
            ),
        },
        "findings": findings,
    }

    output_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    json_path = output_dir / "latest_audit_report.json"
    md_path = output_dir / "latest_audit_report.md"

    json_temp = output_dir / "report.tmp"

    json_temp.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    json_temp.replace(json_path)

    lines = [
        "# Cloud Guard Enterprise Audit",
        "",
        f"Environment: {report['environment_name']}",
        f"Engine Version: {ENGINE_VERSION}",
        "Scan Mode: SIMULATION",
        f"Generated: {report['generated_at_utc']}",
        "",
        "## Risk Assessment",
        f"- Score: {risk['score']}/100",
        f"- Level: {risk['level']}",
        f"- Total Findings: {risk['finding_count']}",
        f"- Critical: {risk['critical_count']}",
        f"- High: {risk['high_count']}",
        "",
        "## Cost Analysis",
        f"- Monthly Spend: ${monthly_spend:,.2f}",
        f"- Idle Cost: ${idle_cost:,.2f}",
        f"- Waste: {waste_percentage:.2f}%",
        "",
        "## Security Findings",
    ]

    for item in findings:
        lines.extend([
            "",
            f"### [{item['severity']}] {item['title']}",
            f"- Rule: {item['rule_id']}",
            f"- Evidence: {item['evidence']}",
            f"- Recommendation: {item['recommendation']}",
        ])

    if not findings:
        lines.append("- No issues detected.")

    md_path.write_text(
        "\n".join(lines),
        encoding="utf-8"
    )

    return report