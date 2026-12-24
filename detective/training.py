"""Opt-in, fixed training replay. No remote commands or user-supplied event data."""
import json
import os
import secrets
import stat
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOG = ROOT / "lab" / "training-feed" / "events.jsonl"
_lock = threading.Lock()
_next = 0.0


def allowed(session):
    name = os.environ.get("XS_TRAINING_USER", "").strip()
    return bool(name and session and session.get("user") == name)


def build(run):
    cases = json.loads((ROOT / "AIAttackBot" / "fixtures.json").read_text(encoding="utf-8"))
    if sorted(c[0] for c in cases) != ["false_positive"] * 3 + ["true_positive"] * 3:
        raise ValueError("Ожидаются три пары сценариев")
    secrets.SystemRandom().shuffle(cases)
    records = []
    now = int(time.time() * 1000)
    for i, (_, title, trace) in enumerate(cases, 1):
        start = now - (6-i)*30000 - trace[-1][0]
        for j, (offset, message) in enumerate(trace):
            ticket = j == len(trace)-1
            ts = datetime.fromtimestamp((start + offset)/1000, timezone.utc)
            records.append(dict(xs_source="xs_lab_v1", xs_run=run, xs_case=f"C{i}",
                xs_message=message, xs_kind="ticket" if ticket else "context",
                xs_seq=str(len(records)+1), xs_title=title if ticket else "Related observation",
                xs_time=ts.isoformat(timespec="milliseconds").replace("+00:00", "+0000"),
                xs_host=f"sim-{run}-{i}"))
    if len(records) != 18 or sum(r["xs_kind"] == "ticket" for r in records) != 6:
        raise ValueError("Неверное число событий")
    return records


def send():
    global _next
    with _lock:
        if time.monotonic() < _next:
            return {"error": "Повторный запуск доступен через минуту после предыдущего."}, 429
        run = secrets.token_hex(4)
        records = build(run)
        batch = b"".join((json.dumps(row) + "\n").encode() for row in records)
        try:
            flags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(LOG, flags)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise OSError()
                _next = time.monotonic() + 60
                if os.write(fd, batch) != len(batch):
                    raise OSError()
            finally:
                os.close(fd)
        except OSError:
            return {"error": "Проверьте файл журнала и права записи перед повтором.", "run": run}, 503
        from . import history
        if history.DB.exists():
            try:
                history.save_feed(records)
            except Exception:
                import logging
                logging.exception("Archive write failed for %s. Recover from feed on restart.", run)
        return {"run": run, "written": 18, "expected": 6}, 200
