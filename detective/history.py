"""Local read-only incident history. Never enqueue a response on recovery."""
import json
import os
import re
import sqlite3
from contextlib import contextmanager, closing
from datetime import datetime
from pathlib import Path

DB = Path(os.environ.get("XSS_HISTORY") or Path(__file__).resolve().parents[1] / "archive-data" / "history.sqlite3")


def dump(x):
    return json.dumps(x, ensure_ascii=False, separators=(",", ":"))


def now():
    return datetime.now().astimezone().isoformat(timespec="seconds")


@contextmanager
def connection():
    with closing(sqlite3.connect(DB, timeout=10)) as db:
        db.row_factory = sqlite3.Row
        with db:
            yield db


def key(a):
    host = str(a.get("host") or "")
    if a.get("badge") == "Wazuh LAB" and re.fullmatch(r"sim-[0-9a-f]{8}-[1-6]", host):
        return "lab:" + host
    return dump([a["id"], a.get("ts"), host])


def init(closed, feed):
    DB.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    DB.touch(mode=0o600, exist_ok=True)
    with connection() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS incidents (
          n INTEGER PRIMARY KEY, k TEXT UNIQUE, ts TEXT, alert TEXT, confirmed INTEGER DEFAULT 0,
          closed TEXT, verdict TEXT, state TEXT DEFAULT 'pending');
        CREATE INDEX IF NOT EXISTS bytime ON incidents(ts DESC,n DESC);
        CREATE TABLE IF NOT EXISTS jobs (
          id TEXT PRIMARY KEY, k TEXT, started TEXT, data TEXT);
        CREATE INDEX IF NOT EXISTS byincident ON jobs(k);
        CREATE TABLE IF NOT EXISTS evidence (
          k TEXT, seq TEXT, data TEXT, PRIMARY KEY(k,seq));
        CREATE TABLE IF NOT EXISTS mapping (grouping TEXT PRIMARY KEY, ticket TEXT UNIQUE);
        """)
        for row in db.execute("SELECT id,data FROM jobs WHERE json_extract(data,'$.status')='running'").fetchall():
            job = json.loads(row["data"])
            job.update(status="interrupted", error="Сервер перезапущен до завершения расследования")
            db.execute("UPDATE jobs SET data=? WHERE id=?", (dump(job), row["id"]))
        db.execute("UPDATE incidents SET state='interrupted' WHERE state='running'")
        for case in closed:
            save_case(case, db)
        ids = {tuple(json.loads(r[0])): r[1] for r in db.execute("SELECT * FROM mapping")}
    if feed.is_file():
        with feed.open(encoding="utf-8",errors="replace") as f:
            def parsed():
                for line in f:
                    try:
                        yield json.loads(line)
                    except ValueError:
                        continue
            save_feed(parsed())
    return ids


def upsert(db, alert, confirmed=False):
    k = key(alert)
    db.execute("""INSERT INTO incidents(k,ts,alert,confirmed) VALUES(?,?,?,?)
        ON CONFLICT(k) DO UPDATE SET alert=excluded.alert,ts=excluded.ts,confirmed=excluded.confirmed
        WHERE excluded.confirmed=1 AND (incidents.confirmed=0 OR incidents.alert<>excluded.alert)""",
        (k, str(alert.get("ts") or now()), dump(alert), int(confirmed)))
    return k


def save_feed(records):
    with connection() as db:
        for r in records:
            if not isinstance(r,dict) or r.get("xs_source") != "xs_lab_v1":
                continue
            run, slot = str(r.get("xs_run")), str(r.get("xs_case"))
            if not re.fullmatch("[a-f0-9]{8}", run) or not re.fullmatch("C[1-6]", slot):
                continue
            host = f"sim-{run}-{slot[1]}"
            if r.get("xs_kind") == "ticket":
                upsert(db, {"id":run + "/" + slot, "host":host, "badge":"Wazuh LAB",
                            "ts":r.get("xs_time"), "rule":r.get("xs_title")})
            db.execute("INSERT OR IGNORE INTO evidence VALUES(?,?,?)",
                       ("lab:"+host, str(r.get("xs_seq")), dump(r)))


def save_wazuh(tickets, events, ids, linked=None):
    with connection() as db:
        db.executemany("INSERT OR IGNORE INTO mapping VALUES(?,?)",
                       ((dump(group), value) for group,value in ids.items()))
        for a in tickets:
            k = upsert(db, a, True)
            for seq, event in (linked or {}).get(a["id"], []):
                db.execute("INSERT OR IGNORE INTO evidence VALUES(?,?,?)", (k, seq, dump(event)))
        for event in events:
            detail = event["detail"]
            if detail.get("source") == "xs_lab":
                db.execute("INSERT OR IGNORE INTO evidence VALUES(?,?,?)",
                           ("lab:"+event["host"],str(detail.get("sequence")),dump(event)))


def save_job(job):
    with connection() as db:
        k = upsert(db, job["alert"])
        db.execute("""INSERT INTO jobs(id,k,started,data) VALUES(?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET data=excluded.data""", (job["id"], k, now(), dump(job)))
        verdict = ((job.get("result") or {}).get("verdict") or {}).get("verdict")
        db.execute("""UPDATE incidents SET state=?,verdict=? WHERE k=? AND closed IS NULL
            AND ?=(SELECT id FROM jobs WHERE k=? ORDER BY rowid DESC LIMIT 1)""",
            (job["status"],verdict,k,job["id"],k))


def save_case(case, db=None):
    if db is None:
        with connection() as conn:
            return save_case(case, conn)
    k = upsert(db, case["alert"])
    db.execute("UPDATE incidents SET closed=?,state='closed',verdict=? WHERE k=?",
               (dump(case),case["final_verdict"],k))


def page(query="", offset=0):
    with connection() as db:
        db.create_function("fold",1,lambda s: str(s or "").casefold())
        where = """ WHERE instr(fold(alert),?) OR instr(fold(verdict),?)
                  OR instr(fold(json_extract(closed,'$.id')),?)"""
        args = (query.casefold(),)*3
        count = db.execute("SELECT count(*) FROM incidents"+where,args).fetchone()[0]
        rows = db.execute("SELECT n,ts,alert,confirmed,state,verdict FROM incidents"+where+
                          " ORDER BY ts DESC,n DESC LIMIT 50 OFFSET ?",(*args,offset))
        return {"total":count,"items":[{**dict(r),"alert":json.loads(r["alert"])} for r in rows]}


def detail(n):
    with connection() as db:
        r = db.execute("SELECT * FROM incidents WHERE n=?", (n,)).fetchone()
        if not r:
            return None
        return {"alert":json.loads(r["alert"]), "status":r["state"], "wazuh_confirmed":bool(r["confirmed"]),
                "case":json.loads(r["closed"] or "null"),
                "events":[json.loads(x[0]) for x in db.execute(
                  "SELECT data FROM evidence WHERE k=? ORDER BY CAST(seq AS INTEGER),seq",(r["k"],))],
                "jobs":[{"started":j[0],**json.loads(j[1])} for j in db.execute(
                  "SELECT started,data FROM jobs WHERE k=? ORDER BY rowid DESC",(r["k"],))]}
