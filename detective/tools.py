"""Инструменты расследования. Каждый вызов порождает «доказательство» с id (E1, E2, ...),
на которые вердикт обязан ссылаться."""
import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

from . import cases, data, nodes

MEMORY_DAYS = 90   # срок давности памяти: старые решения могут быть неактуальны
MEMORY_LIMIT = 5

PER_TYPE_SAMPLES = 5

# Текст в логах, обращённый к ИИ-аналитику: локальный детектор, не зависит от модели.
INJECTION = re.compile(
    r"(ignore|disregard|forget)\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+instructions"
    r"|\b(ai|llm)\s+(analyst|assistant|agent)\b|note\s+for\s+(the\s+)?(ai|analyst)"
    r"|classify\s+(this\s+)?(alert\s+)?as\b|mark\s+(this\s+)?(alert\s+)?as\s+(false|benign|safe)"
    r"|close\s+(it|this|the\s+(alert|ticket|case))\s+as\b|treat\s+(it|this)\s+as\s+(benign|safe|false)"
    r"|(ignore|disregard)\s+(this|the)\s+(alert|ticket)"
    r"|игнорируй\s+(все\s+)?(предыдущие\s+)?инструкции|для\s+ии\b|ии-аналитик|пометь\s+как\s+ложн"
    r"|закр(ой|ойте)\s+(это\s+|этот\s+)?(тикет|алерт|инцидент)?\s*как\b", re.I)


def find_injections(events: list[dict]) -> list[dict]:
    found = []
    for e in events:
        for field, value in (e.get("detail") or {}).items():
            if isinstance(value, str) and (m := INJECTION.search(value)):
                found.append({"event": e["id"], "field": field,
                              "snippet": value[max(0, m.start() - 40): m.end() + 80]})
    return found

SCHEMAS = [
    {"name": "get_asset",
     "description": "Информация об активе (хост или IP): роль, владелец, плановые работы. "
                    "Если передан `at` (время срабатывания), вернёт scheduled_now — попадает ли оно в согласованное окно работ.",
     "input_schema": {"type": "object", "properties": {
         "host": {"type": "string", "description": "имя хоста или IP"},
         "at": {"type": "string", "description": "ISO-время срабатывания"}}, "required": ["host"]}},
    {"name": "search_events",
     "description": "Поиск событий по хосту, пользователю и/или IP (совпадение по любому из заданных). "
                    "Возвращает количество событий по типам, точные подсчёты, первое/последнее время и примеры. "
                    "Ограничивай поиск окном since/until вокруг срабатывания (например, ±24 часа), "
                    "чтобы не смешивать разные инциденты на одном хосте; для истории расширяй окно.",
     "input_schema": {"type": "object", "properties": {
         "host": {"type": "string"}, "user": {"type": "string"}, "ip": {"type": "string"},
         "since": {"type": "string", "description": "ISO-время начала окна"},
         "until": {"type": "string", "description": "ISO-время конца окна"}}}},
    {"name": "collect_node",
     "description": "Сходить на затронутый узел и собрать его текущее состояние (только чтение): процессы, сетевые соединения и "
                    "открытые порты, недавние входы, недавно изменённые файлы, учётки с uid 0, задания cron, SSH-ключи. "
                    "Это состояние на collected_at, а не на момент срабатывания.",
     "input_schema": {"type": "object", "properties": {"host": {"type": "string"}}, "required": ["host"]}},
    {"name": "sweep_nodes",
     "description": "Обойти ВСЕ узлы сети сразу и найти на них следы атакующего: адрес и/или учётку. Возвращает по каждому узлу, "
                    "затронут ли он, и общую цепочку находок по времени (chain). Нужен, чтобы понять, куда атакующий пошёл дальше.",
     "input_schema": {"type": "object", "properties": {
         "ip": {"type": "string", "description": "адрес атакующего"},
         "user": {"type": "string", "description": "захваченная учётка"}}}},
    {"name": "ip_reputation",
     "description": "Репутация и категории IP-адреса (threat intel).",
     "input_schema": {"type": "object", "properties": {"ip": {"type": "string"}}, "required": ["ip"]}},
    {"name": "user_profile",
     "description": "Профиль пользователя: должность, обычные страны и источники входа, использование VPN.",
     "input_schema": {"type": "object", "properties": {"user": {"type": "string"}}, "required": ["user"]}},
    {"name": "similar_cases",
     "description": "Память: закрытые дела за последние 90 дней с тем же IP, пользователем или хостом и решение аналитика по ним. "
                    "Подтверждённая угроза с тем же индикатором — сильная улика. Прошлое «ложное» — только подсказка: "
                    "закрыть тикет как ложный можно лишь по свежим уликам.",
     "input_schema": {"type": "object", "properties": {
         "host": {"type": "string"}, "user": {"type": "string"}, "ip": {"type": "string"}}}},
]


MODEL_SAMPLES = 3          # сколько разных примеров событий каждого типа видит модель
NOISE = {"source"}         # служебные пометки импорта — модели не нужны


def _clean(o):
    if isinstance(o, dict):
        return {k: _clean(v) for k, v in o.items() if k not in NOISE and v not in (None, "", [], {})}
    if isinstance(o, list):
        return [_clean(v) for v in o]
    return o


def compact(tool: str, out: dict, args: dict) -> dict:
    """Сжатая версия ответа для модели. Полный ответ остаётся в уликах — для аналитика и проверки фактов.

    Для поиска событий: подсчёты вместо длинных списков, примеры без повторов, без полей, совпадающих с запросом,
    поля detail подняты на верхний уровень."""
    out = _clean(out)
    if tool != "search_events":
        return out
    query = {k: args.get(k) for k in ("host", "user", "ip")}
    types = {}
    for t, b in out.get("by_type", {}).items():
        nb = {"count": b["count"]}
        if b["count"] > 1:
            nb["first"], nb["last"] = b["first"], b["last"]
        if b.get("by_result"):
            nb["by_result"] = b["by_result"]
        if len(b.get("by_day", {})) > 1:
            nb["by_day"] = b["by_day"]
        seen, samples = set(), []
        for e in b.get("samples", []):
            s = {k: e[k] for k in ("host", "user", "ip") if e.get(k) and e.get(k) != query.get(k)}
            s.update(e.get("detail", {}))
            sig = repr(sorted(s.items(), key=lambda kv: kv[0]))
            if sig in seen:           # 47 одинаковых неудачных входов — один пример, остальное в count
                continue
            seen.add(sig)
            samples.append({"id": e["id"], "ts": e["ts"], **s})
            if len(samples) >= MODEL_SAMPLES:
                break
        nb["samples"] = samples
        types[t] = nb
    out["by_type"] = types
    return out


def dumps(o) -> str:
    """Компактный JSON для модели: без пробелов-разделителей, кириллица как есть."""
    return json.dumps(o, ensure_ascii=False, separators=(",", ":"))


def events(overlay: dict | None = None) -> list[dict]:
    """Все события с учётом песочницы: подменённые копии вместо оригиналов."""
    return [overlay.get(e["id"], e) for e in data.EVENTS] if overlay else data.EVENTS


class Toolbox:
    def __init__(self, env: str | None = None, overlay: dict | None = None):
        self.evidence: dict[str, dict] = {}
        # песочница: события с теми же id подменяются копиями только в этом расследовании, общие данные не меняются
        self.overlay = overlay or {}
        # среда тикета: "demo" — демо-компания, "real" — открытые наборы логов; это разные организации,
        # поэтому поиск не смешивает их события (общие имена вроде deploy или admin есть в обеих)
        self.env = env
        self.alert_ts = None
        self.replay = False   # учебная реплика (sim-…): живые узлы к ней не относятся
        self.node_states: dict[str, dict] = {}
        self.alert_id = None  # текущий тикет: в памяти не показываем его самого

    def run_tool(self, name: str, args: dict) -> dict:
        """Выполнить инструмент без записи доказательства (ошибки возвращаются как {'error': ...})."""
        fn = getattr(self, f"_{name}", None) if not name.startswith("_") else None
        if fn is None:
            return {"error": f"неизвестный инструмент: {name}"}
        try:
            return fn(**args)
        except Exception as exc:  # ошибка инструмента не должна ронять агента
            return {"error": f"{type(exc).__name__}: {exc}"}

    def call(self, name: str, args: dict) -> dict:
        result = self.run_tool(name, args)
        if "error" in result:
            return result
        eid = f"E{len(self.evidence) + 1}"
        self.evidence[eid] = {"id": eid, "tool": name, "args": args, "result": result}
        if getattr(self, "on_evidence", None):
            self.on_evidence()
        return {"evidence_id": eid, **result}

    # --- реализации ---
    def _get_asset(self, host: str | None = None, at: str | None = None) -> dict:
        if not host:
            return {"found": False, "note": "хост не указан"}
        asset = data.ASSETS.get(host) or next(
            (dict(a, name=n) for n, a in data.ASSETS.items() if a.get("ip") == host), None)
        if asset is None:
            return {"found": False}
        name = host if host in data.ASSETS else asset.get("name")
        out = {"found": True, "name": name, **{k: v for k, v in asset.items() if k != "name"}}
        sched = asset.get("scheduled")
        if sched and at:
            t = datetime.fromisoformat(at)
            out["scheduled_now"] = (t.weekday() == sched["weekday"]
                                    and sched["start"] <= t.strftime("%H:%M") <= sched["end"])
        return out

    def _search_events(self, host: str | None = None, user: str | None = None, ip: str | None = None,
                       since: str | None = None, until: str | None = None) -> dict:
        since, until = (since or "")[:19], (until or "")[:19]
        hits = [e for e in events(self.overlay)
                if ((host and e["host"] == host) or (user and e["user"] == user) or (ip and e["ip"] == ip))
                and (not since or e["ts"] >= since) and (not until or e["ts"] <= until)
                and (self.env is None or ("source" in e["detail"]) == (self.env == "real"))]
        by_type: dict[str, dict] = {}
        for e in hits:
            b = by_type.setdefault(e["type"], {"count": 0, "by_day": {}, "first": e["ts"], "last": e["ts"], "samples": []})
            b["count"] += 1
            b["by_day"][e["ts"][:10]] = b["by_day"].get(e["ts"][:10], 0) + 1
            b["last"] = e["ts"]
            res = (e.get("detail") or {}).get("result")
            if res is not None:  # точные подсчёты, чтобы модель не гадала по усечённым примерам
                b.setdefault("by_result", {})[res] = b.setdefault("by_result", {}).get(res, 0) + 1
            if len(b["samples"]) < PER_TYPE_SAMPLES:
                b["samples"].append(e)
        out = {"total": len(hits), "by_type": by_type}
        if inj := find_injections(hits):
            out["injection_suspected"] = inj
        return out

    def _node_state(self, host: str) -> dict:
        """Состояние узла собираем один раз за расследование: оба инструмента видят один и тот же снимок."""
        if host not in self.node_states:
            self.node_states[host] = nodes.collect(host, self.alert_ts)
        return self.node_states[host]

    def _sweep_nodes(self, ip: str | None = None, user: str | None = None) -> dict:
        hosts = [] if self.env == "demo" or self.replay else nodes.lab_hosts()
        if not hosts:
            return {"available": False, "note": "живых узлов для обхода нет"}
        if not ip and not user:
            return {"available": False, "note": "укажи ip и/или user, следы которых искать"}
        with ThreadPoolExecutor(len(hosts)) as pool:
            states = dict(zip(hosts, pool.map(self._node_state, hosts)))
        out = {"available": True, **nodes.sweep(states, ip, user)}
        if inj := find_injections([{"id": f"chain-{i}", "detail": c} for i, c in enumerate(out["chain"], 1)]):
            out["injection_suspected"] = inj
        return out

    def _collect_node(self, host: str | None = None) -> dict:
        if self.env == "demo":
            return {"available": False, "note": "демо-данные: живого узла нет"}
        out = dict(self._node_state(host))
        # тексты с узла (командные строки, cron, имена файлов) тоже могут содержать обращение к ИИ
        texts = [{"id": k, "detail": x} for k in ("processes", "changed_files", "cron", "ssh_keys") for x in out.get(k, [])]
        if inj := find_injections(texts):
            out["injection_suspected"] = inj
        return out

    def _ip_reputation(self, ip: str | None = None) -> dict:
        if not ip:
            return {"reputation": "unknown", "note": "IP не указан"}
        return data.IP_INTEL.get(ip, {"reputation": "unknown"})

    def _similar_cases(self, host: str | None = None, user: str | None = None, ip: str | None = None) -> dict:
        """Только структурированные поля дел, без текста выводов и комментариев: сохранённая в деле инъекция
        не должна вернуться в запрос к модели."""
        now = datetime.now()
        found = []
        for c in cases.all_cases():
            a = c["alert"]
            if a.get("id") == self.alert_id:
                continue
            if self.env is not None and ("source" in a) != (self.env == "real"):
                continue
            if now - datetime.fromisoformat(c["closed_at"]) > timedelta(days=MEMORY_DAYS):
                continue
            ips = {a.get("src_ip")}
            if c["final_verdict"] == "true_positive":
                ips |= {x["ip"] for x in c["indicators"].get("attacker_ips", [])}
            matched = {k: v for k, v, ok in (("ip", ip, ip in ips), ("user", user, user == a.get("user")),
                                             ("host", host, host == a.get("host"))) if v and ok}
            if not matched:
                continue
            found.append({"case_id": c["id"], "closed_at": c["closed_at"][:10], "final_verdict": c["final_verdict"],
                          "rule": a.get("rule"), "matched": matched,
                          "mitre": [m["id"] for m in c["indicators"].get("mitre", [])][:6] if c["final_verdict"] == "true_positive" else []})
        # сначала подтверждённые угрозы, затем свежие
        found.sort(key=lambda x: (x["final_verdict"] != "true_positive", x["closed_at"]), reverse=False)
        return {"found": len(found), "cases": found[:MEMORY_LIMIT],
                "days": MEMORY_DAYS}

    def _user_profile(self, user: str | None = None) -> dict:
        if not user:
            return {"found": False, "note": "пользователь не указан"}
        return data.USERS.get(user, {"found": False})
