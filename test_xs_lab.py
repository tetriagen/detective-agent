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

    @patch.object(wazuh, "_IDS", {})
    def test_attack_after_close_opens_new_ticket(self):
        def hit(minute):
            return {"timestamp": f"2026-12-24T10:{minute:02d}:00.000+0000", "agent": {"name": "lab-web-01"},
                    "rule": {"groups": ["sshd"], "level": 10, "id": "5763", "description": "brute force"},
                    "data": {"srcip": "172.30.66.47"}}
        first = wazuh.to_tickets([hit(0), hit(5)])
        self.assertEqual(len(first), 1)
        closed = [{"alert": {"id": first[0]["id"]}, "closed_at": wazuh._local(hit(6))}]
        with patch.object(wazuh.cases, "all_cases", return_value=closed):
            after = wazuh.to_tickets([hit(0), hit(5), hit(10), hit(12)])
        self.assertEqual([t["wazuh"]["count"] for t in after], [2, 2])
        self.assertEqual(after[0]["id"], first[0]["id"])
        self.assertNotEqual(after[1]["id"], first[0]["id"])


class SixCaseReplay(unittest.TestCase):
    @patch.object(wazuh, "_IDS", {})
    def test_replay_to_tickets(self):
        import json
        import tempfile
        from pathlib import Path
        from detective import training, actions
        with tempfile.TemporaryDirectory() as tmp, patch.object(training, "_next", 0):
            path = Path(tmp) / "events.jsonl"
            path.write_text("previous\n")
            with patch.object(training, "LOG", path):
                result, status = training.send()
                self.assertEqual(status, 200)
                self.assertEqual(training.send()[1], 429)
            first, *lines = path.read_text().splitlines()
        self.assertEqual(first, "previous")
        self.assertEqual(len(lines), 18)
        records = []
        for line in lines:
            self.assertNotRegex(line, r"true_positive|false_positive|needs_review")
            data = json.loads(line)
            self.assertEqual(data["xs_run"], result["run"])
            w = sample(result["run"], int(data["xs_case"][1]), data["xs_kind"] == "ticket")
            w["data"] = data
            records.append(w)
        tickets = wazuh.to_tickets(records)
        self.assertEqual(len(tickets), 6)
        events = [wazuh.to_event(w, n) for n, w in enumerate(records)]
        self.assertEqual(sorted(sum(e["host"] == t["host"] for e in events) for t in tickets), [2,2,3,3,4,4])
        for t in tickets:
            self.assertEqual(t["badge"], "Wazuh LAB")
            self.assertEqual(actions.propose({"alert": t, "verdict":{"verdict":"true_positive"}}, {}), [])

    def test_operator(self):
        from detective import training
        with patch.dict(training.os.environ, {"XS_TRAINING_USER":"demo"}):
            self.assertTrue(training.allowed({"user":"demo"}))
            self.assertFalse(training.allowed({"user":"other"}))
            self.assertFalse(training.allowed(None))
