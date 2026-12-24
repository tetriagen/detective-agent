"""Run with python -m unittest test_xs_lab in the lab checkout."""
import unittest
from unittest.mock import patch
from detective import wazuh


def sample(run, slot, ticket):
    return {"timestamp": "2026-12-24T10:00:00.123+0000", "agent": {"name": "lab-web-01"},
            "rule": {"groups": ["xs_lab"], "level": 8 if ticket else 3,
                     "id": str(110090 + slot) if ticket else "110081"},
            "data": {"xs_source": "xs_lab_v1", "xs_run": run, "xs_case": f"C{slot}",
                     "xs_kind": "ticket" if ticket else "context", "xs_message": "observation"}}


class LabTests(unittest.TestCase):
    @patch.object(wazuh, "_IDS", {})
    def test_separate_runs(self):
        records = [sample(run, i, flag) for run in ("12345678", "abcdef01")
                   for i in range(1, 7) for flag in (False, True)]
        tickets = wazuh.to_tickets(records)
        self.assertEqual(len(tickets), 12)
        self.assertEqual(len({t["host"] for t in tickets}), 12)
        events = [wazuh.to_event(w, n) for n, w in enumerate(records)]
        for t in tickets:
            linked = [e for e in events if e["host"] == t["host"]]
            self.assertEqual(len(linked), 2)
            self.assertEqual(linked[0]["detail"]["log"], "observation")
            self.assertNotEqual(t["host"], "lab-web-01")

    def test_unrelated_rule(self):
        w = sample("12345678", 1, True)
        w["rule"]["groups"] = ["other"]
        self.assertEqual(wazuh.to_event(w, 1)["host"], "lab-web-01")
