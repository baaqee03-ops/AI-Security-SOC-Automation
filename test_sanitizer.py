
import unittest
from sanitize_alert import sanitize_alert

class TestSanitizer(unittest.TestCase):

    def setUp(self):
        self.alert = {
            "alert_id": "ALERT-0001",
            "alert_type": "Failed Authentication",
            "severity": "High",
            "event_count": 25,
            "username": "test@example.test",
            "password": "FICTIONAL-TEST-VALUE",
            "hostname": "LAB-PC"
        }

    def test_sensitive_fields_removed(self):
        result = sanitize_alert(self.alert)

        self.assertNotIn("username", result)
        self.assertNotIn("password", result)
        self.assertNotIn("hostname", result)

    def test_approved_fields_preserved(self):
        result = sanitize_alert(self.alert)

        self.assertEqual(result["alert_id"], "ALERT-0001")
        self.assertEqual(result["severity"], "High")
        self.assertEqual(result["event_count"], 25)

    def test_invalid_severity(self):
        self.alert["severity"] = "Invalid"

        with self.assertRaises(ValueError):
            sanitize_alert(self.alert)

    def test_invalid_event_count(self):
        self.alert["event_count"] = -1

        with self.assertRaises(ValueError):
            sanitize_alert(self.alert)

if __name__ == "__main__":
    unittest.main()
