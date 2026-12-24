"""Срабатывания Wazuh -> тикеты и события XSSecured.

Сервер раз в 15 секунд читает индексатор Wazuh (OpenSearch, https://127.0.0.1:9200, индексы wazuh-alerts-*):
  - каждое срабатывание агента становится событием в ленте (неудачный вход, sudo, изменён файл…);
  - срабатывания уровня 7 и выше, а также любые изменения cron, sudoers, authorized_keys и учётных записей
    становятся тикетами. Повторы одного правила с того же адреса
    (или по тому же файлу) в пределах 30 минут сворачиваются в один тикет.
Шумные группы (SCA, rootcheck, инвентаризация, служебные сообщения агента) пропускаются.
Номера тикетов W-001… стабильны, пока данные лежат в индексаторе.

Подключение: XSS_WAZUH_URL, XSS_WAZUH_USER, XSS_WAZUH_PASSWORD, XSS_WAZUH_CA (по умолчанию — стенд из lab/,
учётка wazuh-docker по умолчанию, индексатор слушает только localhost). XSS_WAZUH=0 — выключить.
"""
import base64
import json
import os
import pathlib
import posixpath
import ssl
import threading
import urllib.request
from datetime import datetime, timedelta

from . import cases, data, history
from .story import PERSIST_FILE

URL = os.environ.get("XSS_WAZUH_URL", "https://127.0.0.1:9200")
USER = os.environ.get("XSS_WAZUH_USER", "admin")
PASSWORD = os.environ.get("XSS_WAZUH_PASSWORD", "SecretPassword")
CA = pathlib.Path(os.environ.get("XSS_WAZUH_CA") or
                  pathlib.Path.home() / "wazuh-runtime/root-ca.pem")   # копию кладёт lab/lab.sh up
PERIOD = 15
DAYS = 7
TICKET_LEVEL = 7
GROUP_GAP = timedelta(minutes=30)
NOISE = {"sca", "rootcheck", "syscollector", "vulnerability-detector", "agent_upgrade", "dpkg", "config_changed"}
ACCOUNT_FILES = {"passwd", "shadow", "group", "gshadow", "subuid", "subgid"}
# Wazuh присваивает строке журнала одно, самое сильное правило. Поэтому строка «Accepted password» после перебора
# приходит как 40112 («перебор, затем успех»), а восьмая неудачная попытка — как 5712/5763 «перебор».
# В ленту они идут по исходной строке: успешный вход и неудачный вход.
# одна атака на вход — один тикет: все эти правила с одного адреса сворачиваются вместе
SSH_ATTACK = {"5712", "5720", "5763", "5758", "40111", "40112", "5551"}
# PAM пишет о каждом входе то же, что и sshd: в ленте это были бы дубли
PAM_DUP = {"5501", "5502", "5503"}

RULE_RU = {
    "5712": "SSH: перебор паролей — входы под несуществующими пользователями",
    "5720": "SSH: много неудачных входов с одного адреса",
    "5763": "SSH: перебор паролей",
    "5758": "SSH: превышено число попыток входа",
    "40111": "Много неудачных входов",
    "40112": "Много неудачных входов, а затем успешный",
    "40501": "После атаки создана новая учётная запись",
    "5902": "Создана новая учётная запись",
    "5904": "Изменён пароль учётной записи",
    "5401": "sudo: три неверных пароля",
    "550": "Изменён контролируемый файл",
    "553": "Удалён контролируемый файл",
    "554": "Добавлен файл в контролируемый каталог",
}
LAB = {  # профиль стенда из lab/: что известно о хосте и людях без Wazuh (как CMDB и справочник сотрудников)
    "assets": {"lab-web-01": {"ip": "172.30.66.10", "role": "внутренний веб-сервер (стенд Wazuh)", "env": "lab",
                              "internet_exposed": False, "owner": "webadmin"},
               "lab-db-01": {"ip": "172.30.66.11", "role": "сервер базы данных PostgreSQL (стенд Wazuh)", "env": "lab",
                             "internet_exposed": False, "owner": "webadmin",
                             "note": "по сети к базе обращается только веб-сервер 172.30.66.10"},
               "lab-ws-01": {"ip": "172.30.66.12", "role": "компьютер сотрудника (стенд Wazuh)", "env": "lab",
                             "internet_exposed": False, "owner": "webadmin"}},
    "users": {
        "webadmin": {"title": "системный администратор", "admin": True, "usual_ips": ["172.30.66.20"],
                     "interactive_ssh_expected": True, "note": "администрирует машины стенда со своей рабочей станции"},
        "backup": {"kind": "service_account", "purpose": "ночное резервное копирование", "interactive_ssh_expected": False,
                   "note": "в норме входит только по расписанию из системы бэкапов"},
    },
    "ips": {"172.30.66.20": {"reputation": "internal", "categories": ["admin_workstation"], "geo": "internal",
                             "note": "рабочая станция администратора webadmin"}},
}

STATUS = {"enabled": False, "ok": None, "error": None, "alerts": 0, "tickets": 0, "synced_at": None}
_BASE_ALERTS = list(data.ALERTS)
_BASE_EVENTS = list(data.EVENTS)
_IDS: dict = {}       # ключ группы -> W-номер, чтобы номера не прыгали между опросами
_started = False


def enabled() -> bool:
    return os.environ.get("XSS_WAZUH", "1") != "0" and CA.is_file()


def _ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(CA))
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT   # Python 3.13+: в корневом сертификате wazuh-docker нет поля keyUsage
    ctx.check_hostname = False   # сертификат выписан на имя wazuh.indexer, а ходим на 127.0.0.1; цепочка проверяется
    return ctx


def fetch(size: int = 5000) -> list[dict]:
    since = (datetime.utcnow() - timedelta(days=DAYS)).strftime("%Y-%m-%dT%H:%M:%S")
    body = {"size": size, "sort": [{"timestamp": "desc"}],
            "query": {"bool": {"filter": [{"range": {"rule.level": {"gte": 3}}}, {"range": {"timestamp": {"gte": since}}}],
                               "must_not": [{"term": {"agent.id": "000"}}]}}}
    req = urllib.request.Request(f"{URL}/wazuh-alerts-*/_search", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json",
                                          "Authorization": "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()})
    with urllib.request.urlopen(req, timeout=10, context=_ctx()) as r:
        return [h["_source"] for h in json.load(r)["hits"]["hits"]]


def _when(w: dict) -> datetime:
    """Время самой записи журнала (predecoder), а не время обработки в Wazuh: иначе sudo useradd
    оказывается позже изменения /etc/passwd, которое он вызвал."""
    pre = (w.get("predecoder") or {}).get("timestamp") or ""
    if "T" in pre:
        try:
            return datetime.fromisoformat(pre)
        except ValueError:
            pass
    ts = w["timestamp"]
    return datetime.strptime(ts[:23] + ts[-5:], "%Y-%m-%dT%H:%M:%S.%f%z")


def _local(w: dict) -> str:
    """Местное время без пояса, как в остальных данных."""
    return _when(w).astimezone().replace(tzinfo=None).isoformat(timespec="seconds")


def _noise(w: dict) -> bool:
    groups = set(w["rule"].get("groups", []))
    # группа ossec — служебные сообщения агента (запуск, остановка), но у контроля файлов она тоже есть
    if (w.get("syscheck") or {}).get("path", "").endswith(".lock"):   # служебные блокировки useradd/passwd
        return True
    # вход нашего сборщика (nodes.py): именно он, по ключу и только с хоста; любой другой вход под этой учёткой виден
    if " Accepted publickey for xsscollect from 172.30.66.1 " in w.get("full_log", ""):
        return True
    return bool(NOISE & groups) or ("ossec" in groups and "syscheck" not in groups)


def _training_host(w: dict) -> str | None:
    """Separate replay evidence from the physical collector and other lab runs."""
    import re
    d, rule = w.get("data") or {}, w["rule"]
    if d.get("xs_source") != "xs_lab_v1" or "xs_lab" not in (rule.get("groups") or []):
        return None
    run, slot = str(d.get("xs_run", "")), str(d.get("xs_case", ""))
    if not re.fullmatch("[a-f0-9]{8}", run) or not re.fullmatch("C[1-6]", slot):
        return None
    expected = {"context": "110081", "ticket": "11009" + slot[1]}
    if str(rule["id"]) != expected.get(str(d.get("xs_kind"))):
        return None
    return f"sim-{run}-{slot[1]}"


def to_event(w: dict, n: int) -> dict | None:
    rule, d, fim = w["rule"], w.get("data") or {}, w.get("syscheck")
    rid, groups = str(rule["id"]), set(rule.get("groups", []))
    if rid in PAM_DUP:
        return None
    lab_host = _training_host(w)
    if lab_host:
        return {"id": f"ev-w{n:05d}", "ts": _local(w), "type": "wazuh_alert",
                "host": lab_host, "user": None, "ip": None,
                "detail": {"source": "xs_lab", "level": rule["level"], "rule": rid,
                           "log": str(d.get("xs_message", ""))[:500],
                           "case": d["xs_case"], "run": d["xs_run"],
                           "simulated_time": d.get("xs_time"), "sequence": d.get("xs_seq")}}
    host, ip = w["agent"]["name"], d.get("srcip")
    user = d.get("dstuser") or d.get("srcuser")
    detail = {"rule": f"{rid} · {rule.get('description', '')}", "level": rule["level"], "source": "wazuh"}
    if fim:
        type_ = "file_change"
        user = fim.get("uname_after") if fim.get("uname_after") not in (None, "root") else None
        detail.update(file=fim.get("path"), change={"added": "добавлен", "modified": "изменён", "deleted": "удалён"}.get(fim.get("event"), fim.get("event")))
        if fim.get("diff"):
            detail["diff"] = fim["diff"][:300]
    elif "sudo" in groups or w.get("decoder", {}).get("name") == "sudo":
        type_ = "sudo"
        user = d.get("srcuser") or user
        detail.update(command=d.get("command"), as_user=d.get("dstuser"))
    elif "adduser" in groups or rid in ("5902", "40501"):
        type_ = "user_created"
        detail.update(new_user=d.get("dstuser"), uid=d.get("uid"))
        user = d.get("dstuser")
    elif rid == "40112":
        type_ = "auth_success"
        detail.update(service="sshd", method="key" if "publickey" in w.get("full_log", "") else "password", after_bruteforce=True)
    elif rid in SSH_ATTACK:
        type_ = "auth_fail"
        detail.update(service="sshd", method="password", invalid_user="invalid user" in w.get("full_log", "") or None)
    elif "invalid_login" in groups or rid == "5710":   # вход под несуществующим пользователем — тоже неудачный вход
        type_ = "auth_fail"
        detail.update(service="sshd", method="password", invalid_user=True)
    elif "authentication_failed" in groups:
        type_ = "auth_fail"
        detail.update(service=w.get("decoder", {}).get("name") or "sshd", method="password")
    elif "authentication_success" in groups:
        type_ = "auth_success"
        method = "key" if "publickey" in w.get("full_log", "") else "password"
        detail.update(service=w.get("decoder", {}).get("name") or "sshd", method=method)
    else:
        type_ = "wazuh_alert"
        detail["log"] = (w.get("full_log") or "")[:200]
    return {"id": f"ev-w{n:05d}", "ts": _local(w), "type": type_, "host": host, "user": user,
            "ip": ip if ip and ip != "unknown" else None,
            "detail": {k: v for k, v in detail.items() if v not in (None, "", "-")}}


def _is_account_file(path: str) -> bool:
    """/etc/passwd, а также резервные копии, которые пишут useradd и passwd (/etc/passwd-, /etc/shadow-)."""
    return path.startswith("/etc/") and posixpath.basename(path).rstrip("-") in ACCOUNT_FILES


def _group_key(w: dict) -> tuple:
    if lab_host := _training_host(w):
        return ("xs_lab", lab_host, str(w["rule"]["id"]))
    rid, fim = str(w["rule"]["id"]), w.get("syscheck")
    if fim:
        path = fim.get("path", "")
        return ("fim", w["agent"]["name"], "accounts" if _is_account_file(path) else path)
    srcip = (w.get("data") or {}).get("srcip")
    if rid in SSH_ATTACK:
        return ("ssh-attack", w["agent"]["name"], srcip)
    return (rid, w["agent"]["name"], srcip)


def to_tickets(ws: list[dict], members=None) -> list[dict]:
    groups: list[dict] = []
    last: dict = {}
    closed = {c["alert"]["id"]: c["closed_at"] for c in cases.all_cases()}
    for w in ws:
        # закрепление (cron, sudoers, authorized_keys, учётные записи) — тикет при любом уровне: у Wazuh «добавлен файл» всего 5
        persist = bool(PERSIST_FILE.search((w.get("syscheck") or {}).get("path", "")))
        if w["rule"]["level"] < TICKET_LEVEL and not persist:
            continue
        key, ts = _group_key(w), _local(w)
        g = last.get(key)
        # тикет уже закрыт аналитиком, а активность продолжилась — это новый тикет, иначе её никто не увидит
        done = g and ts > closed.get(_IDS.get(g["key"]), "9999")
        if g and not done and datetime.fromisoformat(ts) - datetime.fromisoformat(g["last"]) <= GROUP_GAP:
            g["items"].append(w); g["last"] = ts
            continue
        g = {"key": key + (ts,), "first": ts, "last": ts, "items": [w]}
        groups.append(g); last[key] = g
    out = []
    for g in groups:
        w0 = g["items"][0]
        rule, d, rid = w0["rule"], w0.get("data") or {}, str(w0["rule"]["id"])
        if g["key"] not in _IDS:
            _IDS[g["key"]] = f"W-{len(_IDS) + 1:03d}"
        if members is not None:
            members[_IDS[g["key"]]] = g["items"]
        files = sorted({w["syscheck"]["path"] for w in g["items"] if w.get("syscheck")})
        title = RULE_RU.get(rid, f"Wazuh: {rule.get('description', 'правило ' + rid)}")
        lab_host = _training_host(w0)
        if lab_host:
            title = f"Учебный {d['xs_run']} / {d['xs_case']} · {str(d.get('xs_title', 'Wazuh'))[:120]}"
        elif g["key"][0] == "ssh-attack":
            won = next((w for w in g["items"] if str(w["rule"]["id"]) == "40112"), None)
            if won:   # в тикете — самое важное: подбор удался
                w0, d = won, won.get("data") or {}
                title = f"SSH: перебор паролей с {d.get('srcip')}, затем успешный вход под {d.get('dstuser') or '?'}"
            else:
                title = f"SSH: перебор паролей с {d.get('srcip')}"
        elif files:
            title = ("Изменены файлы учётных записей: " if g["key"][2] == "accounts" else title + ": ") + ", ".join(
                f for f in files if not f.endswith("-"))[:120]
        level = max(w["rule"]["level"] for w in g["items"])
        persist = any(PERSIST_FILE.search(f) for f in files)
        user = d.get("dstuser") or d.get("srcuser")
        if w0.get("syscheck"):
            user = None
        out.append({"id": _IDS[g["key"]], "ts": g["first"], "rule": title, "host": lab_host or w0["agent"]["name"], "user": None if lab_host else user,
                    "src_ip": None if lab_host else d.get("srcip"), "ts_last": g["last"],
                    "severity_hint": "high" if level >= 10 else "medium" if level >= 7 or persist else "low",
                    "source": f"Wazuh 4.14 · агент {w0['agent']['name']} · правило {rid}, уровень {level}",
                    "badge": "Wazuh LAB" if lab_host else "Wazuh",
                    "wazuh": {"rule_id": rid, "rules": sorted({str(w["rule"]["id"]) for w in g["items"]}), "level": level, "description": rule.get("description"), "count": len(g["items"]),
                              "first": g["first"], "last": g["last"], "groups": rule.get("groups", []),
                              "mitre": (rule.get("mitre") or {}).get("id", []), "files": files or None,
                              "sample": (str(d.get("xs_message", "")) if lab_host else (w0.get("full_log") or ""))[:300] or None}})
    return out


def sync() -> None:
    try:
        ws = sorted((w for w in fetch() if not _noise(w)), key=_when)
    except Exception as exc:  # стенд не поднят, индексатор ещё стартует, неверный пароль
        STATUS.update(ok=False, error=str(exc)[:200])
        return
    events = [e for n, w in enumerate(ws, 1) if (e := to_event(w, n))]
    members = {}
    tickets = to_tickets(ws, members)
    # при живом стенде доска показывает только реальные тикеты; демо-набор A-… вернуть через XSS_DEMO_ALERTS=1
    demo = os.environ.get("XSS_DEMO_ALERTS") == "1"
    data.EVENTS = sorted((_BASE_EVENTS if demo else []) + events, key=lambda e: e["ts"])
    data.ALERTS = (_BASE_ALERTS if demo else []) + tickets
    try:
        linked = {}
        for ticket in tickets:
            if ticket["badge"] != "Wazuh LAB":
                linked[ticket["id"]] = [
                    (str(w["timestamp"]) + ":" + str(w.get("id", i)), ev)
                    for i, w in enumerate(members[ticket["id"]])
                    if (ev := to_event(w, i+1)) is not None]
        history.save_wazuh(tickets, events, _IDS, linked)
    except Exception as exc:
        STATUS.update(ok=False, error=f"Архив Wazuh: {exc}")
        return
    STATUS.update(ok=True, error=None, alerts=len(ws), tickets=len(tickets), synced_at=datetime.now().isoformat(timespec="seconds"))


def start() -> None:
    """Фоновый опрос. Без стенда (нет сертификата Wazuh) ничего не делает."""
    global _started
    if _started or not enabled():
        return
    _started = True
    STATUS["enabled"] = True
    data.ASSETS.update(LAB["assets"])
    data.USERS.update(LAB["users"])
    data.IP_INTEL.update(LAB["ips"])

    def loop():
        while True:
            sync()
            threading.Event().wait(PERIOD)
    threading.Thread(target=loop, daemon=True, name="wazuh-sync").start()
