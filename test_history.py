"""Regression tests for restart recovery and independent run history."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detective import history, training, wazuh


class ArchiveTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.feed = self.root / "events.jsonl"
        db = patch.object(history, "DB", self.root / "storage" / "history.sqlite3")
        db.start()
        self.addCleanup(db.stop)
        history.init([], self.feed)

    def test_restore_and_confirm(self):
        records = training.build("abcd1234")
        self.feed.write_text("\n".join(map(json.dumps, records)) + "\n{", encoding="utf-8")
        history.init([], self.feed)
        self.assertEqual(history.page()["total"], 6)
        self.assertFalse(any(r["confirmed"] for r in history.page()["items"]))
        ws = [{"timestamp":d["xs_time"], "data":d, "agent":{"name":"lab-web-01"},
               "rule":{"id":"110081" if d["xs_kind"]=="context" else "11009"+d["xs_case"][1],
                       "groups":["xs_lab"],"level":3 if d["xs_kind"]=="context" else 8}} for d in records]
        with patch.object(wazuh,"_IDS",{}):
            tickets = wazuh.to_tickets(ws)
            events = [wazuh.to_event(w,i) for i,w in enumerate(ws)]
            history.save_wazuh(tickets, events, wazuh._IDS)
            ids = history.init([], self.feed)
            self.assertEqual(ids, wazuh._IDS)
            history.save_wazuh(tickets, events, ids)
            history.save_wazuh([], [], ids)
        self.feed.unlink()
        history.init([], self.feed)
        found = history.page("ABCD1234")
        self.assertEqual(found["total"],6)
        self.assertTrue(all(r["confirmed"] for r in found["items"]))
        self.assertEqual(sum(len(history.detail(r["n"])["events"]) for r in found["items"]),18)

    def test_attempts_and_case(self):
        a = {"id":"C-101","host":"test-node","ts":"2026-12-24T00:00:01"}
        history.save_job({"id":"j1","alert":a,"status":"done","result":{"verdict":{"verdict":"false_positive"}}})
        history.save_job({"id":"j2","alert":a,"status":"running","steps":[{"id":"E1"}]})
        history.init([],self.feed)
        row = history.page()["items"][0]
        self.assertEqual(row["state"],"interrupted")
        jobs = history.detail(row["n"])["jobs"]
        self.assertEqual([j["status"] for j in jobs],["interrupted","done"])
        self.assertEqual(jobs[0]["steps"][0]["id"],"E1")
        self.assertEqual(jobs[1]["result"]["verdict"]["verdict"],"false_positive")
        case = {"id":"INC-012","alert":a,"final_verdict":"true_positive"}
        history.init([case],self.feed)
        history.init([case],self.feed)
        self.assertEqual(history.page("inc-012")["total"],1)
        self.assertEqual(history.page()["items"][0]["state"],"closed")
        self.assertEqual(history.detail(row["n"])["case"],case)

    def test_no_loss_when_listing(self):
        history.save_wazuh([{"id":str(i),"ts":str(i)} for i in range(55)],[],{})
        self.assertEqual(len(history.page()["items"]),50)
        self.assertEqual(len(history.page(offset=50)["items"]),5)
        self.assertIsNone(history.detail(12345))

    def test_regular_alert_group(self):
        ws = [{"timestamp":f"2026-12-24T12:00:0{i}.123+0000", "agent":{"name":"demo-host"},
               "rule":{"level":8,"groups":[],"id":"88888","description":"Test"},
               "full_log":"Sample "+str(i)} for i in range(2)]
        from detective import data
        with patch.object(wazuh,"_IDS",{}), patch.object(wazuh,"fetch",return_value=ws), \
                patch.object(data,"ALERTS",[]), patch.object(data,"EVENTS",[]), patch.object(wazuh,"STATUS",{}):
            wazuh.sync()
            wazuh.sync()
            self.assertTrue(wazuh.STATUS["ok"])
        records = history.page("demo-host")
        self.assertEqual(records["total"],1)
        self.assertEqual(len(history.detail(records["items"][0]["n"])["events"]),2)
