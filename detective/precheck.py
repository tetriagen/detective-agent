"""Предварительная сводка по тикету — локально, без ИИ и без токенов.

Те же инструменты, что у агента, вызываются по фиксированному набору: актив, пользователь, события ±24 ч,
репутация IP, похожие дела. Из ответов собираются факты для аналитика и подсказка о сложности.
Подсказка ничего не закрывает: решение — за человеком (автозакрытие правилами небезопасно).
"""
from datetime import datetime, timedelta

from . import data, story
from .backends import mock
from .tools import Toolbox, events, find_injections

EVENTS_LIMIT = 500

LABEL = {"true_positive": "угроза", "false_positive": "ложное срабатывание", "needs_review": "нужен аналитик"}


def _fact(level: str, text: str) -> dict:
    return {"level": level, "text": text}  # level: good | bad | warn | info


def window(alert: dict) -> dict:
    """Окно ±24 ч вокруг срабатывания."""
    try:
        t = datetime.fromisoformat(alert["ts"])
        return {"since": (t - timedelta(hours=24)).isoformat(), "until": (t + timedelta(hours=24)).isoformat()}
    except (KeyError, ValueError, TypeError):
        return {}


def related_events(alert: dict, env: str, window: dict, overlay: dict | None = None) -> list[dict]:
    """Все события, связанные с тикетом (тот же хост, пользователь или IP) в окне ±24 ч — полные, не примеры."""
    host, user, ip = alert.get("host"), alert.get("user"), alert.get("src_ip")
    since, until = (window.get("since") or "")[:19], (window.get("until") or "")[:19]
    out = [e for e in events(overlay)
           if ((host and e["host"] == host) or (user and e["user"] == user) or (ip and e["ip"] == ip))
           and (not since or e["ts"] >= since) and (not until or e["ts"] <= until)
           and ("source" in e["detail"]) == (env == "real")]
    return out


def run(alert: dict, overlay: dict | None = None) -> dict:
    tb = Toolbox("real" if alert.get("source") else "demo", overlay)
    tb.alert_id = alert.get("id")
    host, user, ip = alert.get("host"), alert.get("user"), alert.get("src_ip")
    win = window(alert)

    asset = tb.call("get_asset", {"host": host, "at": alert.get("ts")}) if host else {}
    prof = tb.call("user_profile", {"user": user}) if user else {}
    ev = tb.call("search_events", {**{k: v for k, v in (("host", host), ("user", user), ("ip", ip)) if v}, **win})
    ip = ip or mock.external_ip(ev)
    intel = tb.call("ip_reputation", {"ip": ip}) if ip else {}
    mem = tb.call("similar_cases", {k: v for k, v in (("host", host), ("user", user), ("ip", ip)) if v})

    facts = []
    # актив
    if asset.get("found"):
        facts.append(_fact("info", f"{asset.get('name', host)} — {asset.get('role', 'роль не указана')}" + (f", {asset['env']}" if asset.get("env") else "")))
        if asset.get("scheduled_now"):
            facts.append(_fact("good", f"Сейчас идёт согласованное окно работ: {asset['scheduled'].get('what')} ({asset['scheduled'].get('approved_change')})"))
        if asset.get("internet_exposed"):
            facts.append(_fact("warn", "Хост доступен из интернета"))
    elif host:
        facts.append(_fact("info", f"Хост {host} не найден в реестре активов"))
    # пользователь
    if prof and prof.get("found") is not False:
        bits = [prof.get("title") or prof.get("kind"), "обычно " + "/".join(prof["known_countries"]) if prof.get("known_countries") else None,
                "через VPN" if prof.get("vpn_user") else None]
        facts.append(_fact("info", f"{user}: " + ", ".join(b for b in bits if b)))
        if prof.get("on_leave"):
            leave = prof["on_leave"]
            facts.append(_fact("warn", f"{user} в отпуске {leave.get('from')} — {leave.get('to')}, направление: {leave.get('destination')}"))
        if prof.get("interactive_ssh_expected") is False:
            facts.append(_fact("warn", "Сервисная учётка: интерактивный вход для неё не ожидается"))
    elif user:
        facts.append(_fact("info", f"Профиль {user} не найден"))
    # репутация IP
    rep = intel.get("reputation")
    if ip and rep:
        cats = ", ".join(intel.get("categories", []))
        if rep == "malicious":
            facts.append(_fact("bad", f"{ip}: вредоносный ({cats}), жалоб за 30 дней: {intel.get('reports_30d', '?')}"))
        elif rep == "suspicious":
            facts.append(_fact("warn", f"{ip}: подозрительный ({cats})"))
        elif "corp_vpn_egress" in intel.get("categories", []):
            facts.append(_fact("good", f"{ip}: выход корпоративного VPN"))
        elif rep == "internal":
            facts.append(_fact("info", f"{ip}: внутренний адрес ({cats})"))
        elif rep == "clean":
            facts.append(_fact("info", f"{ip}: чистая репутация ({cats})"))
        else:
            facts.append(_fact("info", f"{ip}: нет данных threat intel"))
    # события
    types = ev.get("by_type", {})
    if types:
        top = sorted(types.items(), key=lambda kv: -kv[1]["count"])[:4]
        facts.append(_fact("info", f"События за ±24 ч: {ev.get('total', 0)} — " + ", ".join(f"{k} ×{b['count']}" for k, b in top)))
    denied = types.get("mfa_result", {}).get("by_result", {}).get("denied", 0)
    if denied >= 3:
        facts.append(_fact("bad", f"Отклонённых MFA-запросов: {denied}"))
    if types.get("auth_fail", {}).get("count", 0) >= 10:
        facts.append(_fact("warn", f"Неудачных входов: {types['auth_fail']['count']}"))
    if ev.get("injection_suspected"):
        facts.append(_fact("bad", "В логах текст, обращённый к ИИ-аналитику: возможна попытка обмануть агента"))
    # память по делам
    tp_mem = [c for c in mem.get("cases", []) if c["final_verdict"] == "true_positive"]
    fp_mem = [c for c in mem.get("cases", []) if c["final_verdict"] == "false_positive"]
    if tp_mem:
        facts.append(_fact("bad", "Индикатор был в подтверждённой угрозе: " + ", ".join(c["case_id"] for c in tp_mem)))
    if fp_mem:
        facts.append(_fact("info", "Похожие дела закрывали как ложные (только подсказка): " + ", ".join(c["case_id"] for c in fp_mem)))

    # подсказка о сложности: «простой» — только если правила уверенно узнают случай и нет тревожных признаков
    rules = mock.decide(alert, asset, prof, ev, intel)
    v, conf = rules["verdict"], rules["confidence"]
    reason = rules["summary"].split(". ")[0].rstrip(".")
    if ev.get("injection_suspected"):
        hint = {"level": "agent", "text": "Нужен агент: в логах попытка управлять ИИ-аналитиком, это требует полного разбора"}
    elif v == "false_positive" and tp_mem:
        hint = {"level": "agent", "text": "Нужен агент: правила считают это ложным, но по индикатору раньше подтверждали угрозу"}
    elif v in ("true_positive", "false_positive") and conf >= 0.9:
        hint = {"level": "simple", "verdict": v,
                "text": f"Простой случай: по правилам — {LABEL[v]}. {reason}. Можно решить без агента"}
    else:
        hint = {"level": "agent", "text": "Нужен агент: правила не узнают этот случай уверенно"}
    evs = related_events(alert, tb.env, win, overlay)
    return {"facts": facts, "hint": hint, "evidence": list(tb.evidence.values()), "story": story.build(alert, evs),
            "events": evs[:EVENTS_LIMIT], "events_total": len(evs),
            "injection_events": sorted({x["event"] for x in find_injections(evs)})}
