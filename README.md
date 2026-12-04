# Cloud Guard Enterprise

A Python-based cloud security auditing, risk assessment, and monthly cloud spend analysis toolkit with a Command-Line Interface (CLI) and `pytest` test suite.

## Project Structure

- `main.py` — Entry point and CLI orchestration for running security and cost checks.
- `scanner/` — Core auditing, risk evaluation, and schema validation engines.
- `config/` — Configuration profiles and rule definitions.
- `data(monthly_cloud_spend_usd)/` — Monthly cloud spend datasets for cost and anomaly analysis.
- `reports/` — Generated audit and assessment reports.
- `tests/` — Automated unit and integration tests powered by `pytest`.

## Getting Started

### Run the Application
```bash
python main.py
