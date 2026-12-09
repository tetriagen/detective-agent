"""Настоящие логи атак из открытых наборов -> события агента + тикеты по простым правилам обнаружения.

Источники (скачаны в datasets/raw/, читаются только как данные):
  - Loghub OpenSSH (logpai/loghub): журнал реального SSH-сервера LabSZ с подбором паролей из интернета;
  - OTRF Security-Datasets: записанные атаки на Windows (журналы Sysmon и Security в JSON).
"""
import json
import pathlib
import re
from collections import Counter, defaultdict

RAW = pathlib.Path(__file__).resolve().parent.parent / "datasets" / "raw"
SSH_YEAR = 2017  # в исходном журнале OpenSSH нет года — год условный, дата и время настоящие
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
LSASS_FULL = {"0x1fffff", "0x1010", "0x1410", "0x143a", "0x1438"}  # права, достаточные для чтения памяти lsass

SOURCES = {
    "ssh": "Loghub OpenSSH — журнал реального SSH-сервера",
    "comsvcs": "OTRF Security-Datasets: psh_lsass_memory_dump_comsvcs",
    "rdp": "OTRF Security-Datasets: rdp_interactive_taskmanager_lsass_dump",
    "httplistener": "OTRF Security-Datasets: psh_powershell_httplistener",
}


class Builder:
    def __init__(self):
        self.events: list[dict] = []

    def add(self, ts, type_, host=None, user=None, ip=None, **detail):
        ev = {"id": f"ev-{10001 + len(self.events)}", "ts": ts, "type": type_, "host": host, "user": user, "ip": ip,
              "detail": {k: v for k, v in detail.items() if v not in (None, "", "-")}}
        self.events.append(ev)
        return ev


# ---------------- OpenSSH ----------------
SSH_LINE = re.compile(r"^(\w{3})\s+(\d+)\s+(\d\d:\d\d:\d\d)\s+(\S+)\s+sshd\[(\d+)\]:\s+(.*)$")
FAILED = re.compile(r"Failed password for (invalid user )?(\S+) from (\S+) port (\d+)")
ACCEPTED = re.compile(r"Accepted (\w+) for (\S+) from (\S+) port (\d+)")
INVALID = re.compile(r"^Invalid user (\S*) from (\S+)")
BREAKIN = re.compile(r"reverse mapping checking getaddrinfo for (\S+) \[(\S+)\] failed - POSSIBLE BREAK-IN ATTEMPT")


def load_ssh(b: Builder, path: pathlib.Path) -> list[dict]:
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = SSH_LINE.match(line.strip())
        if not m:
            continue
        mon, day, hms, host, pid, msg = m.groups()
        ts = f"{SSH_YEAR}-{MONTHS[mon]:02d}-{int(day):02d}T{hms}"
        if f := FAILED.search(msg):
            b.add(ts, "auth_fail", host, f.group(2), f.group(3), method="password", port=int(f.group(4)),
                  invalid_user=bool(f.group(1)), service="sshd", source="ssh")
        elif a := ACCEPTED.search(msg):
            b.add(ts, "auth_success", host, a.group(2), a.group(3), method=a.group(1), port=int(a.group(4)), service="sshd", source="ssh")
        elif i := INVALID.search(msg):
            b.add(ts, "invalid_user", host, i.group(1) or "(пусто)", i.group(2), service="sshd", source="ssh")
        elif r := BREAKIN.search(msg):
            b.add(ts, "reverse_dns_mismatch", host, None, r.group(2), ptr=r.group(1), service="sshd", source="ssh")

    alerts = []
    ssh = [e for e in b.events if e["detail"].get("source") == "ssh"]
    fails = Counter(e["ip"] for e in ssh if e["type"] == "auth_fail")
    # правило 1: подбор пароля — 20+ неудачных входов с одного адреса; берём двух самых активных
    for n, (ip, cnt) in enumerate(fails.most_common(2), 1):
        evs = [e for e in ssh if e["ip"] == ip and e["type"] == "auth_fail"]
        users = Counter(e["user"] for e in evs)
        alerts.append({"id": f"R-SSH-0{n}", "ts": evs[19]["ts"], "rule": f"SSH: подбор пароля — {cnt} неудачных входов с одного адреса",
                       "host": evs[0]["host"], "user": users.most_common(1)[0][0], "src_ip": ip, "severity_hint": "medium",
                       "source": SOURCES["ssh"], "note": "в исходном журнале нет года: год условный"})
    # правило 2: успешный вход по паролю извне
    for e in ssh:
        if e["type"] == "auth_success" and e["detail"].get("method") == "password":
            alerts.append({"id": "R-SSH-03", "ts": e["ts"], "rule": "SSH: успешный вход по паролю с внешнего адреса",
                           "host": e["host"], "user": e["user"], "src_ip": e["ip"], "severity_hint": "medium",
                           "source": SOURCES["ssh"], "note": "в исходном журнале нет года: год условный"})
            break
    return alerts


# ---------------- OTRF (Windows: Sysmon + Security) ----------------
def _ts(r: dict) -> str | None:
    t = r.get("@timestamp") or r.get("TimeCreated") or r.get("EventTime")
    return str(t).replace(" ", "T")[:19] if t else None


def _user(v) -> str | None:
    if not v or v in ("-", "N/A"):
        return None
    return str(v).split("\\")[-1]


def _host(r: dict) -> str | None:
    h = r.get("Hostname") or r.get("host") or r.get("Computer")
    return str(h).split(".")[0].upper() if h else None


def load_otrf(b: Builder, path: pathlib.Path, key: str):
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        ts, host, eid = _ts(r), _host(r), r.get("EventID")
        chan = str(r.get("Channel") or "").lower()
        if not ts:
            continue
        if "sysmon" in chan:
            if eid == 1:
                b.add(ts, "process_start", host, _user(r.get("User")), None, image=r.get("Image"), cmdline=r.get("CommandLine"),
                      parent=r.get("ParentImage"), parent_cmdline=r.get("ParentCommandLine"), source=key)
            elif eid == 10 and "lsass" in str(r.get("TargetImage")).lower() and str(r.get("GrantedAccess")).lower() in LSASS_FULL:
                b.add(ts, "process_access", host, _user(r.get("SourceUser")), None, source_image=r.get("SourceImage"),
                      target_image=r.get("TargetImage"), granted_access=r.get("GrantedAccess"), source=key)
            elif eid == 11 and str(r.get("TargetFilename", "")).lower().endswith(".dmp"):
                b.add(ts, "file_create", host, _user(r.get("User")), None, image=r.get("Image"),
                      file=r.get("TargetFilename"), source=key)
            elif eid == 3:
                b.add(ts, "net_conn", host, _user(r.get("User")), r.get("DestinationIp"), process=r.get("Image"),
                      dst_port=r.get("DestinationPort"), direction="outbound" if r.get("Initiated") in (True, "true") else "inbound", source=key)
            elif eid == 22:
                b.add(ts, "dns_query", host, _user(r.get("User")), None, process=r.get("Image"), query=r.get("QueryName"), source=key)
        elif "security" in chan:
            if eid == 4624 and str(r.get("LogonType")) in ("2", "7", "10") and _user(r.get("TargetUserName")) not in (None, "SYSTEM"):
                b.add(ts, "auth_success", host, _user(r.get("TargetUserName")), r.get("IpAddress"),
                      logon_type=str(r.get("LogonType")), method="windows_logon", source=key)
            elif eid in (4778, 4779):
                b.add(ts, "rdp_session", host, _user(r.get("AccountName")), r.get("ClientAddress"),
                      action="reconnect" if eid == 4778 else "disconnect", client_name=r.get("ClientName"), source=key)
            elif eid == 1102:
                b.add(ts, "log_cleared", host, _user(r.get("SubjectUserName")), None, log="Security", source=key)
            elif eid == 5154:
                b.add(ts, "net_listen", host, None, None, application=r.get("Application"), port=r.get("SourcePort"), source=key)


def windows_alerts(b: Builder) -> list[dict]:
    alerts = []
    by_key = defaultdict(list)
    for e in b.events:
        by_key[e["detail"].get("source")].append(e)
    for key in ("comsvcs", "rdp"):
        acc = [e for e in by_key[key] if e["type"] == "process_access"]
        dump = [e for e in by_key[key] if e["type"] == "file_create"]
        hit = (dump or acc)
        if hit:
            e = dump[0] if dump else acc[0]
            user = e["user"] or next((x["user"] for x in by_key[key] if x["type"] == "process_start" and x["user"]), None)
            ip = next((x["ip"] for x in by_key[key] if x["type"] in ("rdp_session", "auth_success") and x["ip"]), None)
            alerts.append({"id": "R-WIN-01" if key == "comsvcs" else "R-WIN-02", "ts": e["ts"],
                           "rule": "Доступ к памяти LSASS и создание дампа (.dmp)", "host": e["host"], "user": user,
                           "src_ip": ip, "severity_hint": "high", "source": SOURCES[key]})
    cleared = [e for e in by_key["httplistener"] if e["type"] == "log_cleared"]
    if cleared:
        e = cleared[0]
        alerts.append({"id": "R-WIN-03", "ts": e["ts"], "rule": "Очищен журнал безопасности Windows (событие 1102)",
                       "host": e["host"], "user": e["user"], "src_ip": None, "severity_hint": "high", "source": SOURCES["httplistener"]})
    return alerts


def load() -> tuple[list[dict], list[dict]]:
    """Вернуть (события, тикеты). Если наборы не скачаны — пустые списки."""
    b = Builder()
    alerts = []
    ssh = RAW / "OpenSSH_2k.log"
    if ssh.exists():
        alerts += load_ssh(b, ssh)
    for key in ("comsvcs", "rdp", "httplistener"):
        files = sorted(RAW.glob(f"*{SOURCES[key].split(': ')[-1]}*/*.json"))
        for f in files:
            load_otrf(b, f, key)
    alerts += windows_alerts(b)
    return b.events, alerts
