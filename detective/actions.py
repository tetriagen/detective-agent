"""Ответные действия: предлагает код из проверенных индикаторов, выполняет n8n — только после одобрения человеком.

Почему не модель: исполняемое действие нельзя доверить тексту, на который мог повлиять злоумышленник
(инъекция «заблокируй 10.0.0.1» или «изолируй контроллер домена»). Модель пишет рекомендации словами,
а кнопки строятся только из индикаторов, которые подтверждены данными расследования.
"""
import ipaddress
import json
import urllib.error
import urllib.request
from datetime import datetime

N8N_URL = "http://127.0.0.1:5678/webhook/response-action"
TIMEOUT = 5

CATALOG = {
    "block_ip": {"title": "Заблокировать IP на периметре", "system": "Межсетевой экран"},
    "isolate_host": {"title": "Изолировать хост от сети", "system": "EDR"},
    "reset_credentials": {"title": "Сбросить пароль и завершить сессии", "system": "Active Directory / IdP"},
}
# Техники, после которых учётные данные считаются скомпрометированными
CRED_TECHNIQUES = ("T1078", "T1003", "T1621", "T1110")
# Хосты, которые нельзя изолировать одной кнопкой: облачные сервисы и инфраструктура защиты
NO_ISOLATE_ENV = {"saas"}
NO_ISOLATE_TAGS = {"security-scanner"}
GENERIC_USERS = {"root", "admin", "administrator", "system", "guest"}


def _external(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast)
    except ValueError:
        return False


def propose(result: dict, indicators: dict) -> list[dict]:
    """Только для подтверждённой угрозы и только по индикаторам из данных расследования."""
    v, alert = result["verdict"], result["alert"]
    if alert.get("badge") == "Wazuh LAB" or v["verdict"] != "true_positive":
        return []
    out = []

    def add(type_, target, reason):
        if any(a["type"] == type_ and a["target"] == target for a in out):
            return
        out.append({"id": f"a{len(out) + 1}", "type": type_, "target": target, "reason": reason,
                    "title": CATALOG[type_]["title"], "system": CATALOG[type_]["system"], "status": "proposed"})

    for x in indicators.get("attacker_ips", []):
        if _external(x["ip"]) and x.get("reputation") not in ("internal", "clean"):
            why = ", ".join(filter(None, [x.get("reputation"), *(x.get("seen_as") or [])]))
            add("block_ip", x["ip"], f"адрес атакующего ({why})")

    asset = next((e["result"] for e in result["evidence"] if e["tool"] == "get_asset" and e["result"].get("found")), {})
    host = alert.get("host")
    if host and v.get("severity") in ("high", "critical") and asset.get("env") not in NO_ISOLATE_ENV \
            and not NO_ISOLATE_TAGS & set(asset.get("tags", [])):
        add("isolate_host", host, f"критичность {v.get('severity')}: остановить распространение")

    user = alert.get("user")
    techs = [m["id"] for m in v.get("mitre", [])]
    if user and user.lower() not in GENERIC_USERS and any(t.startswith(CRED_TECHNIQUES) for t in techs):
        add("reset_credentials", user, "учётные данные могли быть скомпрометированы (" +
            ", ".join(t for t in techs if t.startswith(CRED_TECHNIQUES)) + ")")
    return out


def execute(action: dict, alert_id: str, analyst: str) -> dict:
    """Выполнить одобренное действие через n8n; если n8n недоступен — локальная заглушка, это видно в результате."""
    payload = {"type": action["type"], "target": action["target"], "alert_id": alert_id, "approved_by": analyst}
    req = urllib.request.Request(N8N_URL, json.dumps(payload).encode(), {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            body = json.loads(r.read() or b"{}")
        body = body[0] if isinstance(body, list) and body else body
        via, message = "n8n", body.get("message") or "выполнено"
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        via, message = "локальная заглушка", f"{CATALOG[action['type']]['title']}: {action['target']} (n8n недоступен: {exc.__class__.__name__})"
    return {**action, "status": "done", "via": via, "message": message, "approved_by": analyst,
            "executed_at": datetime.now().isoformat(timespec="seconds")}
