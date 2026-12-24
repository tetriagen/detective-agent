"""Сбор сведений прямо с затронутого узла: процессы, сетевые соединения, входы, изменения файлов.

Вход по SSH отдельной учёткой xsscollect. Её ключ на узле запускает ровно один скрипт (lab/victim/xss-collect):
он только читает и не принимает параметров, поэтому ни модель, ни текст из логов не могут выполнить на узле свою команду.
Адрес берётся из реестра активов, а не из запроса модели; отпечаток узла проверяется.
Данные узла — это ДАННЫЕ: на захваченном узле атакующий мог их подделать или скрыть.
"""
import os
import pathlib
import re
import subprocess
from datetime import datetime

from . import data

CONFIG = pathlib.Path(__file__).resolve().parent.parent / "config"
KEY = pathlib.Path(os.environ.get("XSS_COLLECT_KEY") or CONFIG / "collector_key")
KNOWN = pathlib.Path(os.environ.get("XSS_COLLECT_KNOWN_HOSTS") or CONFIG / "collector_known_hosts")
USER = "xsscollect"
TIMEOUT = 10
# свои процессы: сам сборщик и агент Wazuh. Сверяем весь путь, чтобы под них нельзя было легко замаскироваться
OWN = re.compile(r"^(/var/ossec/bin/wazuh-\w+|tail -F /var/ossec/logs/ossec\.log|/sbin/docker-init -- /entrypoint\.sh)$")
COLLECTOR = re.compile(r"xsscollect|/usr/local/sbin/xss-collect")
ACCEPTED = re.compile(r"^(\S+) .*Accepted (\w+) for (\S+) from (\S+) port")
SOCK = re.compile(r'\("([^"]+)",pid=(\d+)')


def supported(host: str | None) -> bool:
    return bool(host) and data.ASSETS.get(host, {}).get("env") == "lab" and KEY.is_file() and KNOWN.is_file()


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch).isoformat(timespec="seconds")


def _ssh(ip: str) -> str:
    p = subprocess.run(["ssh", "-F", "none", "-T", "-i", str(KEY), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                        "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={KNOWN}",
                        "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "ConnectTimeout=4", "-o", "LogLevel=ERROR", f"{USER}@{ip}"],
                       capture_output=True, timeout=TIMEOUT, stdin=subprocess.DEVNULL)
    out = p.stdout.decode("utf-8", "replace")
    if "\n#end" not in out:
        raise RuntimeError(f"узел не отдал данные: {p.stderr.decode('utf-8', 'replace').strip()[:160] or 'ответ неполный'}")
    return out


def parse(text: str) -> dict:
    sec: dict[str, list[str]] = {}
    cur = None
    for line in text.splitlines():
        if re.fullmatch(r"#[a-z_]+", line):
            cur = sec.setdefault(line[1:], [])
        elif cur is not None and line.strip():
            cur.append(line)
    now, boot, since = map(int, sec["meta"][0].split())

    procs, hidden = [], set()
    for line in sec.get("processes", []):
        pid, ppid, user, age, *cmd = line.split(None, 4)
        cmd = cmd[0].strip() if cmd else ""
        if COLLECTOR.search(cmd) or ppid in hidden:   # сборщик и всё, что он запустил
            hidden.add(pid)
        elif not OWN.match(cmd):
            procs.append({"pid": int(pid), "ppid": int(ppid), "user": user, "started": _iso(now - int(age)), "cmdline": cmd})
    procs.sort(key=lambda p: p["started"], reverse=True)

    listening, active = [], []
    for line in sec.get("connections", []):
        f = line.split(None, 6)
        if len(f) < 6:
            continue
        m = SOCK.search(f[6]) if len(f) > 6 else None
        if (m and m.group(2) in hidden) or (USER in line):
            continue
        row = {"proto": f[0], "local": f[4], "process": m.group(1) if m else None, "pid": int(m.group(2)) if m else None}
        if f[1] in ("LISTEN", "UNCONN"):
            listening.append(row)
        elif not f[5].endswith((":1514", ":1515")):   # связь агента Wazuh с менеджером
            active.append({**row, "state": f[1], "remote": f[5]})

    logins = []
    for line in sec.get("logins", []):
        if m := ACCEPTED.match(line):
            ts = datetime.fromisoformat(m.group(1)).astimezone().replace(tzinfo=None).isoformat(timespec="seconds")
            logins.append({"ts": ts, "user": m.group(3), "ip": m.group(4), "method": m.group(2)})
    failed = [{"ip": ip, "count": int(n)} for n, ip in (x.split(None, 1) for x in sec.get("failed", []))]

    files = []
    for line in sec.get("files", []):
        ts, owner, mode, size, path = line.split("|", 4)
        files.append({"file": path, "modified": _iso(float(ts)), "owner": owner, "mode": mode, "size": int(size)})
    accounts = [dict(zip(("user", "uid", "shell"), x.split("|"))) for x in sec.get("accounts", [])]
    return {"available": True, "collected_at": _iso(now), "node_started": _iso(boot), "files_changed_since": _iso(since),
            "processes": procs[:60], "listening": listening[:30], "connections": active[:30],
            "recent_logins": logins[::-1][:15], "failed_logins_by_ip": failed,
            "changed_files": files, "uid0_accounts": [a["user"] for a in accounts if a["uid"] == "0"],
            "login_accounts": [a["user"] for a in accounts],
            "cron": [{"file": f, "entry": e} for f, _, e in (x.partition(":") for x in sec.get("cron", []))],
            "ssh_keys": [dict(zip(("file", "type", "comment"), x.split("|"))) for x in sec.get("ssh_keys", [])]}


def collect(host: str, alert_ts: str | None = None) -> dict:
    if not supported(host):
        return {"available": False, "note": "к этому узлу нет доступа для сбора: используй события"}
    try:
        out = parse(_ssh(data.ASSETS[host]["ip"]))
    except (subprocess.TimeoutExpired, OSError, RuntimeError, ValueError, KeyError) as exc:
        reason = "узел не ответил вовремя" if isinstance(exc, subprocess.TimeoutExpired) else str(exc)[:200]
        return {"available": False, "note": f"сбор с узла не удался: {reason}"}
    if alert_ts and out["node_started"] > alert_ts[:19]:
        out["note"] = ("узел перезапущен или пересоздан после срабатывания: следы могли исчезнуть, "
                       "их отсутствие ничего не доказывает")
    return out


def lab_hosts() -> list[str]:
    return [h for h in data.ASSETS if supported(h)]


def _mentions(text: str, needle: str | None) -> bool:
    return bool(needle) and re.search(rf"(?<![\w.-]){re.escape(needle)}(?![\w-]|\.\d)", text or "") is not None


def sweep(states: dict[str, dict], ip: str | None = None, user: str | None = None) -> dict:
    """Одна цепочка по всем узлам. Связь считает код, а не модель: узел «затронут», если на нём есть след
    указанного адреса или учётки либо лишняя учётка с uid 0. Неответивший узел не считается чистым."""
    out, chain = {}, []
    for host, s in states.items():
        if not s.get("available"):
            out[host] = {"status": "нет данных", "note": s.get("note")}
            continue
        found = []

        def hit(ts, what, **kw):
            found.append(what)
            chain.append({"ts": ts, "host": host, "what": what, **kw})
        for x in s["recent_logins"]:
            if (ip and x["ip"] == ip) or (user and x["user"] == user):
                hit(x["ts"], "успешный вход", user=x["user"], ip=x["ip"], method=x["method"])
        for x in s["failed_logins_by_ip"]:
            if ip and x["ip"] == ip:
                found.append(f"неудачных входов с этого адреса: {x['count']}")
        for x in s["connections"]:
            if _mentions(x["remote"].rsplit(":", 1)[0], ip):
                hit(s["collected_at"], "открытое соединение", remote=x["remote"], process=x["process"])
        for x in s["processes"]:
            if x["started"] > s["files_changed_since"] and (_mentions(x["cmdline"], ip) or (user and x["user"] == user)):
                hit(x["started"], "процесс", user=x["user"], cmdline=x["cmdline"])
        for x in s["cron"]:
            if _mentions(x["entry"], ip):
                ts = next((f["modified"] for f in s["changed_files"] if f["file"] == x["file"]), None)
                hit(ts or s["collected_at"], "задание cron", file=x["file"], entry=x["entry"])
        extra = [u for u in s["uid0_accounts"] if u != "root"]
        if extra:
            ts = next((f["modified"] for f in s["changed_files"] if f["file"] == "/etc/passwd"), None)
            hit(ts or s["collected_at"], "лишняя учётка с uid 0", accounts=extra)
        if found:   # остальные изменения файлов показываем только на затронутых узлах — как контекст
            shown = {c.get("file") for c in chain if c["host"] == host}
            chain += [{"ts": f["modified"], "host": host, "what": "изменён файл", "file": f["file"], "owner": f["owner"]}
                      for f in s["changed_files"] if f["file"] not in shown][:12]
        out[host] = {"status": "есть следы" if found else "следов не найдено", "found": found,
                     **({"note": s["note"]} if s.get("note") else {})}
    chain.sort(key=lambda c: c["ts"])
    return {"searched": {k: v for k, v in (("ip", ip), ("user", user)) if v}, "hosts_checked": len(states),
            "nodes": [{"host": h, **v} for h, v in out.items()], "chain": chain[:50]}
