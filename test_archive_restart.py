"""End-to-end archive restart test. Uses loopback, temporary data and the offline backend."""
import http.client
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parent
SERVER = """
import os
from pathlib import Path
import run

root = Path(os.environ["XS_TEST_DIR"])
run.training.LOG = root / "events.jsonl"
run.cases.PATH = root / "cases.json"
run.check_health = lambda: None
if not run.auth.has_users():
    run.auth.add_user("test", os.environ["XS_TEST_PASS"], "analyst")

class LocalServer(run.ThreadingHTTPServer):
    def serve_forever(self):
        (root / "port").write_text(str(self.server_port), encoding="ascii")
        super().serve_forever()

run.ThreadingHTTPServer = LocalServer
run.serve(0, "mock")
"""


class ArchiveRestart(unittest.TestCase):
    def request(self, path, data=None, status=200):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET" if data is None else "POST", path,
                         None if data is None else json.dumps(data),
                         {"Cookie": self.cookie, "Content-Type": "application/json",
                          "X-XS-Action": "replay-six"})
            response = conn.getresponse()
            if response.getheader("Set-Cookie"):
                self.cookie = response.getheader("Set-Cookie").split(";")[0]
            raw = response.read()
            self.assertEqual(response.status, status)
            return json.loads(raw) if "json" in response.getheader("Content-Type", "") else raw
        finally:
            conn.close()

    def test_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "events.jsonl").touch()
            password = secrets.token_hex()
            env = dict(os.environ, XS_TEST_DIR=folder, XS_TEST_PASS=password,
                       XSS_HISTORY=str(root / "history.db"), XSS_WAZUH="0",
                       XSS_USERS=str(root / "users.json"), XSS_SERVICE_KEY=secrets.token_hex(),
                       XSS_AUDIT=str(root / "audit.log"), XS_TRAINING_USER="test")
            port_file = root / "port"
            for attempt in range(2):
                port_file.unlink(missing_ok=True)
                proc = subprocess.Popen([sys.executable, "-c", SERVER], cwd=ROOT, env=env)
                try:
                    for _ in range(300):
                        if proc.poll() is not None:
                            self.fail("Test server exited during startup")
                        if port_file.exists() and port_file.read_text().strip():
                            break
                        time.sleep(0.05)
                    self.port = int(port_file.read_text())
                    self.cookie = ""
                    self.request("/api/history", status=401)
                    self.request("/api/login", {"user": "test", "password": password})
                    self.assertIn(b"/api/history", self.request("/history"))
                    if attempt == 0:
                        run_id = self.request("/api/training/six", {})["run"]
                        job_id = self.request("/api/investigate", {
                            "alert_id": "A-1002", "backend": "mock"})["job_id"]
                        for _ in range(200):
                            page = self.request("/api/history?q=A-1002")
                            if page["items"] and page["items"][0]["state"] == "done":
                                break
                            time.sleep(0.05)
                    row = self.request("/api/history?q=A-1002")["items"][0]
                    job = self.request("/api/history/" + str(row["n"]))["jobs"][0]
                    self.assertEqual(job["id"], job_id)
                    self.assertEqual(job["status"], "done")
                    self.assertTrue(job["steps"])
                    if attempt == 0:
                        original = job
                    else:
                        self.assertEqual(job, original)
                    self.assertEqual(self.request("/api/history?q=" + run_id)["total"], 6)
                    self.assertEqual(self.request("/api/history")["total"], 7)
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                    proc.wait(timeout=10)


if __name__ == "__main__":
    unittest.main()
