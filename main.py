import argparse
import sys
from pathlib import Path

from scanner.audit_engine import run_audit


def main():
    parser = argparse.ArgumentParser(
        description="Cloud Guard Enterprise"
    )
    parser.add_argument(
        "--config",
        default="config/sample_config.json",
    )
    parser.add_argument(
        "--reports",
        default="reports",
    )

    args = parser.parse_args()
    reports_path = Path(args.reports)

    try:
        report = run_audit(
            config_path=args.config,
            reports_dir=str(reports_path),
        )

        print("\nCLOUD GUARD ENTERPRISE")
        print("=" * 40)
        print("Environment:", report["environment_name"])
        print("Mode:", report["scan_mode"])
        print("Risk:", report["risk"]["score"], "/100")
        print("Level:", report["risk"]["level"])
        print("Findings:", report["risk"]["finding_count"])

        print("\nReports generated:")
        print(reports_path / "latest_audit_report.json")
        print(reports_path / "latest_audit_report.md")

    except (ValueError, FileNotFoundError) as exc:
        print("AUDIT ERROR:", exc)
        sys.exit(1)

    except Exception as exc:
        print("UNEXPECTED ERROR:", exc)
        sys.exit(2)


if __name__ == "__main__":
    main()