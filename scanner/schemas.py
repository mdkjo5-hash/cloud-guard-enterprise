import math


REQUIRED_FIELDS = {
    "environment_name",
    "public_ports_open",
    "admin_mfa_enabled",
    "encryption_at_rest",
    "backup_enabled",
    "backup_frequency_hours",
    "failed_logins_last_24h",
    "idle_resources_cost_usd",
    "monthly_cloud_spend_usd",
}


def validate_config(data):
    errors = []

    if not isinstance(data, dict):
        return ["Configuration must be a JSON object."]

    missing = REQUIRED_FIELDS - data.keys()

    for field in sorted(missing):
        errors.append(f"Missing field: {field}")

    if missing:
        return errors

    if not isinstance(data["environment_name"], str) or not data["environment_name"].strip():
        errors.append("Invalid environment name.")

    for field in [
        "admin_mfa_enabled",
        "encryption_at_rest",
        "backup_enabled"
    ]:
        if type(data[field]) is not bool:
            errors.append(f"{field} must be boolean.")

    ports = data["public_ports_open"]

    if not isinstance(ports, list):
        errors.append("public_ports_open must be a list.")
    else:
        for port in ports:
            if type(port) is not int or not 1 <= port <= 65535:
                errors.append(f"Invalid port: {port}")

        if len(ports) != len(set(ports)):
            errors.append("Duplicate ports detected.")

    for field in [
        "backup_frequency_hours",
        "failed_logins_last_24h"
    ]:
        if type(data[field]) is not int or data[field] < 0:
            errors.append(f"Invalid value: {field}")

    for field in [
        "idle_resources_cost_usd",
        "monthly_cloud_spend_usd"
    ]:
        value = data[field]

        if (
            type(value) not in (int, float)
            or not math.isfinite(value)
            or value < 0
        ):
            errors.append(f"Invalid value: {field}")

    if not errors:
        if data["idle_resources_cost_usd"] > data["monthly_cloud_spend_usd"]:
            errors.append("Idle cost exceeds monthly spend.")

    return errors