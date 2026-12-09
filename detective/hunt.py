"""Охота по индикаторам: атака подтверждена — ищем те же IP, адреса отправителей, домены и учётки на других хостах.

Без ИИ и без токенов: индикаторы берутся из истории атаки (story.py), поиск идёт по всем событиям той же среды.
Находит то, на что правила SIEM не сработали: попытки на соседний сервер, вторую заражённую машину.
"""
import re

from . import data, precheck, story
from .tools import events

MAX_EVENTS_PER_HOST = 5


def indicators(alert: dict, st: dict | None, evs: list[dict]) -> list[dict]:
    if not st:
        return []
    out, seen = [], set()

    def add(kind, value, why):
        if value and value not in seen:
            seen.add(value)
            out.append({"kind": kind, "value": value, "why": why})

    bad_steps = [s for s in st["steps"] if s["hostile"]]
    nodes = {n["id"]: n for n in st["nodes"]}
    for s in bad_steps:
        for nid in (s["src"], s["dst"]):
            n = nodes.get(nid, {})
            # внешний участник опасного шага: атакующий адрес, отправитель, адрес C2 или куда ушли данные
            if n.get("kind") == "ext" and nid != "ext:others" and (n.get("hostile") or s["tactic"] in ("c2", "collect")):
                add("email" if "@" in n["label"] else "ip", n["label"], s["text"][:60])
        if s["tactic"] == "access" and nodes.get(s["dst"], {}).get("kind") == "user" and s["text"].startswith("вход"):
            add("user", nodes[s["dst"]]["label"], "учётка, под которой вошёл атакующий")
    by_id = {e["id"]: e for e in evs}
    for s in bad_steps:
        for eid in s["events"]:
            d = (by_id.get(eid) or {}).get("detail") or {}
            add("domain", d.get("domain"), "домен соединения: " + s["text"][:40])
            if d.get("sender") and "@" in d["sender"]:
                add("domain", d["sender"].split("@", 1)[1], "домен отправителя")
    return out


def _matches(e: dict, ind: dict) -> bool:
    v, k = ind["value"], ind["kind"]
    if k == "user":
        return e.get("user") == v
    if k == "ip" and e.get("ip") == v:
        return True
    return any(isinstance(x, str) and re.search(r"(?<![\w.-])" + re.escape(v) + r"(?![\w-])", x) for x in (e.get("detail") or {}).values())


def run(alert: dict, overlay: dict | None = None) -> dict:
    env = "real" if alert.get("source") else "demo"
    evs = precheck.related_events(alert, env, precheck.window(alert), overlay)
    st = story.build(alert, evs)
    inds = indicators(alert, st, evs)
    own = {alert.get("host")}  # ищем везде, кроме хоста самого тикета
    pool = [e for e in events(overlay) if ("source" in e["detail"]) == (env == "real") and e["host"] not in own]
    hits: dict[str, dict] = {}
    for e in pool:
        for ind in inds:
            if _matches(e, ind):
                h = hits.setdefault(e["host"], {"host": e["host"], "role": data.ASSETS.get(e["host"], {}).get("role"),
                                                "matches": {}, "events": [], "users": set(),
                                                "alerts": [a["id"] for a in data.ALERTS if a.get("host") == e["host"]]})
                m = h["matches"].setdefault(ind["value"], {"indicator": ind["value"], "kind": ind["kind"], "count": 0,
                                                           "first": e["ts"], "last": e["ts"], "types": {}})
                m["count"] += 1; m["last"] = e["ts"]; m["types"][e["type"]] = m["types"].get(e["type"], 0) + 1
                if e.get("user"):
                    h["users"].add(e["user"])
                if len(h["events"]) < MAX_EVENTS_PER_HOST and e not in h["events"]:
                    h["events"].append(e)
    out = []
    for h in hits.values():
        out.append({**h, "matches": list(h["matches"].values()), "users": sorted(h["users"])})
    serious = lambda h: any(t in m["types"] for m in h["matches"] for t in ("net_conn", "process_start", "auth_success"))
    # сначала хосты без алертов и с признаками компрометации (соединение, запуск, успешный вход)
    out.sort(key=lambda h: (bool(h["alerts"]), not serious(h), -sum(m["count"] for m in h["matches"])))
    return {"indicators": inds, "hits": out, "searched": len(pool), "own_hosts": sorted(h for h in own if h)}
