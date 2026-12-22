
import json
import re

ALLOWED_TYPES = {
    "Failed Authentication",
    "Suspicious PowerShell",
    "Phishing",
    "Malware Detection"
}

ALLOWED_SEVERITIES = {
    "Low", "Medium", "High", "Critical"
}

def sanitize_alert(alert):
    alert_id = alert.get("alert_id")

    if not isinstance(alert_id, str) or not re.fullmatch(
        r"ALERT-\d{4}", alert_id
    ):
        raise ValueError("Invalid alert ID")

    alert_type = alert.get("alert_type")
    severity = alert.get("severity")
    event_count = alert.get("event_count")

    if alert_type not in ALLOWED_TYPES:
        raise ValueError("Unsupported alert type")

    if severity not in ALLOWED_SEVERITIES:
        raise ValueError("Invalid severity")

    if type(event_count) is not int or event_count < 0:
        raise ValueError("Invalid event count")

    return {
        "alert_id": alert_id,
        "alert_type": alert_type,
        "severity": severity,
        "event_count": event_count
    }

if __name__ == "__main__":
    with open("sample_alert.json", encoding="utf-8") as file:
        alert = json.load(file)

    sanitized = sanitize_alert(alert)

    with open("sanitized_alert.json", "w") as file:
        json.dump(sanitized, file, indent=4)

    print(json.dumps(sanitized, indent=4))
    print("Sanitized alert created for analyst review.")
