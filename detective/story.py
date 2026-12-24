"""История атаки — кодом, без ИИ и без токенов.

Из связанных событий тикета собирается: этапы атаки (полоса тактик), граф «источник → учётка → процесс → цель»
и пронумерованные шаги со временем. Повторяющиеся события сворачиваются в один шаг («47 неудачных входов»).
Рутина (вход по ключу из внутренней сети, обычные процессы) в историю не попадает — она остаётся в ленте событий.
Картина показывает, что произошло, а не вердикт: решение по-прежнему за агентом и аналитиком.
"""
import ipaddress
import re
from collections import Counter

from . import data

TACTICS = [("recon", "Разведка"), ("access", "Доступ"), ("exec", "Выполнение"), ("persist", "Закрепление"), ("privesc", "Повышение прав"),
           ("creds", "Учётные данные"),
           ("lateral", "Перемещение"), ("evasion", "Сокрытие"), ("c2", "Управление"), ("collect", "Сбор и вывод")]
SUSPICIOUS_CMD = re.compile(r"curl |wget |\|\s*(ba)?sh\b|-enc\b|-encodedcommand|\biex\b|downloadstring|invoke-|"
                            r"rundll32|comsvcs|certutil|mshta|regsvr32|bitsadmin|nc -e|/dev/tcp|minidump", re.I)
OFFICE = re.compile(r"winword|excel|powerpnt|outlook", re.I)
RISKY_FILE = re.compile(r"\.(dmp|ps1|bat|vbs|hta|docm|xlsm)$", re.I)
C2_PORTS = {"4444", "1337", "31337", "6666", "8443"}
MAX_STEPS = 10
# файлы, правка которых даёт атакующему постоянный доступ или права (Linux)
PERSIST_FILE = re.compile(r"^/etc/(cron|sudoers|passwd|shadow|group|gshadow|systemd/|rc\.local|ld\.so\.preload)|/\.ssh/authorized_keys|^/var/spool/cron")
ACCOUNT_FILE = re.compile(r"^/etc/(passwd|shadow|group|gshadow|subuid|subgid)-?$")   # с резервными копиями passwd-


def _valid(ip) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def _private(ip: str | None) -> bool:
    return _valid(ip) and ipaddress.ip_address(ip).is_private


def _base(path: str) -> str:
    return re.split(r"[\\/]", str(path))[-1] or str(path)


def _hostile_owned(alert: dict, events: list[dict]) -> tuple[set, set]:
    """Враждебные адреса и захваченные учётки — по тем же правилам, что строит историю атаки."""
    fails = Counter(e["ip"] for e in events if e["type"] == "auth_fail" and e.get("ip"))
    ips = {e["ip"] for e in events if e.get("ip")} | ({alert["src_ip"]} if alert.get("src_ip") else set())
    hostile = {ip for ip in ips if data.IP_INTEL.get(ip, {}).get("reputation") in ("malicious", "suspicious") or fails[ip] >= 5}
    owned = {e.get("user") for e in events if e["type"] == "auth_success" and e.get("ip") in hostile and e.get("user")}
    return hostile, owned


def attribution(alert: dict, events: list[dict]) -> dict | None:
    """Кто внёс само изменение из тикета. Инцидент и чужая атака в том же окне — разные вещи:
    правку в sshd_config мог сделать администратор, пока на хосте шла отдельная компрометация.
    Возвращает инициатора триггерного изменения и его роль (захвачен атакой / доверенный админ / неизвестно)."""
    events = sorted(events, key=lambda e: e["ts"])
    hostile, owned = _hostile_owned(alert, events)
    # файлы, на которые среагировало правило (из тикета Wazuh или из его названия)
    files = list((alert.get("wazuh") or {}).get("files") or [])
    files += re.findall(r"/[\w./-]+", alert.get("rule", "")) if not files else []
    actor = alert.get("user")
    if files:   # FIM-тикет: у записи FIM пользователя нет — инициатора ищем по sudo, менявшему тот же файл рядом по времени
        fim = [e for e in events if e["type"] == "file_change" and e.get("host") == alert.get("host")
               and any(str((e.get("detail") or {}).get("file", "")).startswith(f.rstrip("-")) for f in files)]
        if fim:
            t0 = fim[0]["ts"]
            cand = [e for e in events if e["type"] == "sudo" and e.get("host") == alert.get("host")
                    and abs((_secs(e["ts"]) or 0) - (_secs(t0) or 0)) <= 180]
            bases = {_base(f) for f in files}
            match = [e for e in cand if any(b in str((e.get("detail") or {}).get("command", "")) for b in bases)] or cand
            if match:
                actor = match[0].get("user") or actor
    if not actor:
        return None
    prof = data.USERS.get(actor, {})
    # с каких адресов эта учётка входила в окне
    actor_ips = {e.get("ip") for e in events if e["type"] == "auth_success" and e.get("user") == actor and e.get("ip")}
    compromised = actor in owned
    trusted_admin = bool(prof.get("admin")) and not compromised and not (actor_ips & hostile)
    # есть ли в окне отдельная атака (враждебные шаги) — не самим инициатором тикета
    st = build(alert, events)
    other_attack = bool(st) and any(s["hostile"] for s in st["steps"])
    return {"actor": actor, "compromised": compromised, "trusted_admin": trusted_admin,
            "from_ips": sorted(actor_ips), "other_attack": other_attack}


def _secs(ts: str):
    try:
        from datetime import datetime
        return datetime.fromisoformat(ts).timestamp()
    except (ValueError, TypeError):
        return None


def build(alert: dict, events: list[dict]) -> dict | None:
    events = sorted(events, key=lambda e: e["ts"])
    host_of = {e["id"]: e.get("host") for e in events}
    fails = Counter(e["ip"] for e in events if e["type"] == "auth_fail" and e.get("ip"))
    hostile, owned = _hostile_owned(alert, events)

    # узлы "priv" (root) и "newuser" стоят правее учёток: граф читается слева направо
    # учётки, под которыми вошли с враждебного адреса: их sudo и правки файлов — продолжение атаки
    nodes: dict[str, dict] = {}
    steps: list[dict] = []
    groups: dict[tuple, dict] = {}

    def node(nid, kind, label, sub="", bad=False):
        n = nodes.setdefault(nid, {"id": nid, "kind": kind, "label": label, "sub": sub, "hostile": False})
        n["hostile"] = n["hostile"] or bad
        return nid

    def ext(ip, sub=""):
        intel = data.IP_INTEL.get(ip, {})
        cats = ", ".join(intel.get("categories", [])[:2])
        return node("ext:" + ip, "ext", ip, sub or cats or ("внутренний" if _private(ip) else "внешний"), ip in hostile)

    def who(e):  # учётка (одна на все хосты), иначе сам хост
        if e.get("user"):
            return node("user:" + e["user"], "user", e["user"], "учётная запись")
        return node("host:" + e["host"], "host", e["host"], "хост")

    def proc(host, image, sub=""):
        return node(f"proc:{host}:{_base(image).lower()}", "proc", _base(image), sub, True)

    def add(key, e, tactic, src, dst, text, bad=True, extra=None):
        if key and key in groups:
            g = groups[key]
            g["events"].append(e["id"]); g["count"] += 1; g["to"] = e["ts"]
            if extra:
                g["extra"].add(extra)
            return
        s = {"from": e["ts"], "to": e["ts"], "events": [e["id"]], "count": 1, "tactic": tactic,
             "src": src, "dst": dst, "text": text, "hostile": bad, "extra": {extra} if extra else set()}
        steps.append(s)
        if key:
            groups[key] = s

    for e in events:
        t, d, ip = e["type"], e.get("detail") or {}, e.get("ip")
        ip = ip if _valid(ip) else None
        if t == "auth_fail" and ip and fails[ip] >= 3:
            add(("fail", ip, e["host"]), e, "access", ext(ip), node("host:" + e["host"], "host", e["host"], "хост"),
                "{n} неудачных входов", extra=e.get("user"))
            groups[("fail", ip, e["host"])]["kind"] = "fail"
        elif t == "auth_success" and ip and (ip in hostile or not _private(ip)):
            how = {"password": "по паролю", "key": "по ключу", "windows_logon": "в Windows", "rdp": "по RDP"}.get(d.get("method"), d.get("method") or "")
            add(("ok", ip, e.get("user")), e, "access", ext(ip), who(e),
                f"вход под {e.get('user') or '?'} {how}".strip() + (f", {d['geo']}" if d.get("geo") not in (None, "internal") else ""),
                bad=ip in hostile)
        elif t == "sudo" and e.get("user") in owned:
            add(("sudo", e["host"], e["user"]), e, "privesc", who(e),
                node(f"user:root@{e['host']}", "priv", "root", "права администратора", True),
                f"sudo под {e['user']}: {str(d.get('command') or '')[:70]}")
        elif t == "user_created" and owned and (d.get("new_user") or e.get("user")):
            src = f"user:root@{e['host']}" if f"user:root@{e['host']}" in nodes else node("host:" + e["host"], "host", e["host"], "хост")
            uid0 = str(d.get("uid")) == "0"
            add(("newuser", e["host"], d.get("new_user") or e.get("user")), e, "persist", src, node("user:" + str(d.get("new_user") or e.get("user")), "newuser", str(d.get("new_user") or e.get("user")),
                "скрытый root (uid 0)" if uid0 else "новая учётка", True),
                f"создана учётка {d.get('new_user') or e.get('user')}" + (" с uid 0 — второй root" if uid0 else ""))
        elif t == "file_change" and owned and PERSIST_FILE.search(str(d.get("file", ""))):
            f = str(d.get("file"))
            acc = bool(ACCOUNT_FILE.match(f))
            src = f"user:root@{e['host']}" if f"user:root@{e['host']}" in nodes else node("host:" + e["host"], "host", e["host"], "хост")
            add(("fim", e["host"], "accounts" if acc else f), e, "persist", src,
                node(f"target:{e['host']}:{'accounts' if acc else f}", "target", "учётные записи" if acc else _base(f),
                     "passwd, shadow, group" if acc else f, True),
                "изменены файлы учётных записей ({n})" if acc else f"{d.get('change', 'изменён')} {f}")
        elif t == "mfa_result" and e.get("user"):
            denied = d.get("result") == "denied"
            add(("mfa", ip, e["user"], denied), e, "access", ext(ip) if ip else who(e), who(e),
                "{n} отклонённых запросов MFA" if denied else "MFA подтверждён", bad=denied)
        elif t == "vpn_session":
            add(("vpn", ip, e.get("user")), e, None, ext(ip, "VPN") if ip else who(e), who(e),
                f"VPN-сессия, выход {d.get('egress', '?')}", bad=False)
        elif t == "email_delivery" and e.get("user"):
            att = d.get("attachment") or ""
            bad = d.get("spf") == "fail" or bool(RISKY_FILE.search(att))
            snd = node("ext:" + str(d.get("sender")), "ext", str(d.get("sender")), "отправитель", bad)
            add(None, e, "access" if bad else None, snd, who(e), f"письмо с вложением {att}" if att else "письмо", bad)
        elif t == "process_start":
            cmd, parent = d.get("cmdline") or "", d.get("parent") or ""
            archive = re.search(r"\b(7z|rar|zip)(\.exe)?\s+a\b.*\s-p", cmd, re.I)
            if SUSPICIOUS_CMD.search(cmd) or OFFICE.search(_base(parent)) or "lsass" in cmd.lower() or archive:
                par = f"proc:{e['host']}:{_base(parent).lower()}"
                src = par if par in nodes else who(e)  # родитель уже в истории — цепочка процессов
                tactic = "creds" if "lsass" in cmd.lower() else "collect" if archive else "exec"
                text = (f"дамп памяти lsass: {cmd[:90]}" if tactic == "creds" else f"архив с паролем: {cmd[:90]}" if archive
                        else f"{_base(parent) or '?'} запускает: {cmd[:90]}")
                add(None, e, tactic, src, proc(e["host"], d.get("image", "?"), cmd[:60]), text)
        elif t == "process_access" and "lsass" in str(d.get("target_image", "")).lower():
            p = proc(e["host"], d.get("source_image", "?"), "доступ к lsass")
            add(("lsass", p), e, "creds", p, node(f"target:{e['host']}:lsass", "target", "lsass.exe", "память учётных данных", True),
                "чтение памяти lsass.exe")
        elif t == "file_create" and RISKY_FILE.search(str(d.get("file", ""))):
            f = str(d.get("file"))
            p = proc(e["host"], d.get("image", "?"))
            add(None, e, "creds" if f.lower().endswith(".dmp") else "exec", p,
                node(f"target:{e['host']}:{_base(f)}", "target", _base(f), "файл", True), f"создан файл {f}")
        elif t == "net_conn":
            port = str(d.get("dst_port", ""))
            big = int(d.get("bytes_out") or 0) >= 10_000_000
            if d.get("direction") == "outbound" and ip and (ip in hostile or port in C2_PORTS or big):
                # процесс соединения — тот, что уже в истории запускал эту программу (bash -c "… | sh" → sh)
                run = next((n["id"] for n in nodes.values() if n["kind"] == "proc" and n["id"].startswith(f"proc:{e['host']}:")
                            and d.get("process") and re.search(r"\b" + re.escape(_base(d["process"])) + r"\b", n["sub"])), None)
                src = run or (proc(e["host"], d["process"]) if d.get("process") else who(e))
                if big:
                    add(None, e, "collect", src, ext(ip), f"отправлено {int(d['bytes_out']) // 1_000_000} МБ на {ip}:{port}")
                else:
                    add(("c2", e["host"], ip, port), e, "c2", src, ext(ip), f"исходящее соединение на {ip}:{port}")
            elif d.get("direction") == "inbound" and port == "3389" and ip:
                add(("rdp_in", ip), e, "lateral", ext(ip), node("host:" + e["host"], "host", e["host"], "хост"),
                    f"входящее RDP-подключение с {ip}", bad=ip in hostile)
        elif t == "rdp_session":
            add(("rdp", ip, e.get("user")), e, "lateral", ext(ip, d.get("client_name") or "RDP") if ip else who(e), who(e),
                f"RDP-сессия ({d.get('action', '')}) с {d.get('client_name') or ip}", bad=ip in hostile)
        elif t == "conn_attempt" and ip:
            add(("scan", ip), e, "recon", ext(ip), node("target:scan:" + ip, "target", "хосты сети", "попытки подключения", False),
                "попытки подключения к {hosts} хостам", bad=ip in hostile, extra=e["host"])
        elif t == "log_cleared":
            add(("clr", e["host"], d.get("log")), e, "evasion", who(e),
                node(f"target:{e['host']}:log", "target", f"журнал {d.get('log', '')}".strip(), "очищен", True), f"очищен журнал {d.get('log', '')}")
        elif t == "net_listen":
            add(("listen", e["host"], d.get("port")), e, "c2", who(e),
                node(f"target:{e['host']}:port{d.get('port')}", "target", f"порт {d.get('port')}", "ждёт подключений", True),
                f"открыт порт {d.get('port')} для входящих подключений")
        elif t == "mail_access" and e.get("user"):
            add(("mail", ip, e["user"]), e, "collect", ext(ip) if ip else who(e),
                node(f"target:mail:{e['user']}", "target", f"почта {e['user']}", "ящик", True), "чтение почты ({n} раз)", bad=ip in hostile)
        elif t == "file_download" and e.get("user"):
            add(None, e, "collect", who(e), node(f"target:file:{d.get('file')}", "target", str(d.get("file")), "файл", False),
                f"скачан файл {d.get('file')} ({d.get('size_kb', '?')} КБ)", bad=ip in hostile)

    if not steps:
        return None
    # много чужих источников подбора — один общий шаг, чтобы граф не превращался в веер
    mine_ip = "ext:" + str(alert.get("src_ip"))
    others = [s for s in steps if s.get("kind") == "fail" and s["src"] != mine_ip]
    if len(others) >= 3:
        agg = {"from": min(s["from"] for s in others), "to": max(s["to"] for s in others), "events": others[0]["events"][:1],
               "count": sum(s["count"] for s in others), "tactic": "access", "dst": others[0]["dst"], "hostile": True, "extra": set(),
               "src": node("ext:others", "ext", f"ещё {len(others)} адресов", "подбор пароля", True)}
        agg["text"] = f"подбор пароля ещё с {len(others)} адресов: {agg['count']} неудачных входов"
        steps = [agg if s is others[0] else s for s in steps if s is others[0] or s not in others]
    # слишком длинную историю сокращаем: сначала шаги, не связанные с IP и учёткой тикета, затем безобидные
    mine = {"ext:" + str(alert.get("src_ip")), "user:" + str(alert.get("user"))}
    rank = lambda s: (bool({s["src"], s["dst"]} & mine), s["hostile"])
    omitted = 0
    while len(steps) > MAX_STEPS:
        steps.remove(min(reversed(steps), key=rank)); omitted += 1
    for i, s in enumerate(steps, 1):
        s["n"] = i
        extra = sorted(x for x in s.pop("extra") if x)
        s["text"] = s["text"].replace("{n}", str(s["count"])).replace("{hosts}", str(len(extra)))
        if s["tactic"] == "access" and extra and "неудачных" in s["text"]:
            s["text"] += ": " + ", ".join(extra[:4]) + (f" и ещё {len(extra) - 4}" if len(extra) > 4 else "")
    used = {s["src"] for s in steps} | {s["dst"] for s in steps}
    reached = {s["tactic"] for s in steps if s["tactic"] and s["hostile"]}
    return {"tactics": [{"key": k, "label": lbl, "reached": k in reached} for k, lbl in TACTICS],
            "nodes": [n for n in nodes.values() if n["id"] in used], "steps": steps, "omitted": omitted,
            "hosts": sorted({host_of[i] for s in steps for i in s["events"] if host_of.get(i)})}
