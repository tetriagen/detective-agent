"""Дела: закрытые тикеты с решением аналитика и автоматическим отчётом.

Хранятся в cases/cases.json рядом с проектом, поэтому переживают перезапуск сервера.
Номер дела задаёт аналитик (свой ID) или он выдаётся автоматически: XS-2026-0001."""
import ipaddress
import json
import pathlib
import re
import threading
from datetime import datetime

PATH = pathlib.Path(__file__).resolve().parent.parent / "cases" / "cases.json"
LOCK = threading.Lock()
CASE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,39}$")
FINAL = {"true_positive": "Угроза подтверждена", "false_positive": "Ложное срабатывание"}
VERDICT_RU = {"true_positive": "угроза", "false_positive": "ложное срабатывание", "needs_review": "нужен аналитик"}
TOOL_RU = {"get_asset": "Актив", "user_profile": "Профиль пользователя", "search_events": "Поиск событий",
           "ip_reputation": "Репутация IP", "similar_cases": "Похожие дела",
           "collect_node": "Данные с узла", "sweep_nodes": "Обход всех узлов"}


def _load() -> list[dict]:
    try:
        return json.loads(PATH.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return []


def _save(items: list[dict]):
    PATH.parent.mkdir(exist_ok=True)
    tmp = PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(items, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(PATH)  # атомарно: файл не останется наполовину записанным


def _next_id(items: list[dict]) -> str:
    year = datetime.now().year
    taken = {c["id"] for c in items}
    n = 1
    while f"XS-{year}-{n:04d}" in taken:
        n += 1
    return f"XS-{year}-{n:04d}"


def _external(ip: str) -> bool:
    try:
        return not ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


# Какие события указывают на адрес атакующего: откуда подбирали пароль и куда уходили данные.
HOSTILE_EVENTS = {"auth_fail": "источник неудачных входов", "net_conn": "исходящее соединение"}


def indicators(result: dict) -> dict:
    """Кто и как атаковал — из улик расследования: проверенные по репутации IP и внешние адреса из событий."""
    alert, v = result["alert"], result["verdict"]
    seen: dict[str, dict] = {}
    for e in result["evidence"]:
        if e["tool"] == "ip_reputation" and e["args"].get("ip"):
            r = e["result"]
            seen[e["args"]["ip"]] = {"ip": e["args"]["ip"], "reputation": r.get("reputation"), "categories": r.get("categories", []),
                                     "geo": r.get("geo"), "reports_30d": r.get("reports_30d"), "seen_as": []}
    for e in result["evidence"]:
        if e["tool"] != "search_events":
            continue
        for etype, role in HOSTILE_EVENTS.items():
            for ev in e["result"].get("by_type", {}).get(etype, {}).get("samples", []):
                ip = ev.get("ip")
                if ip and _external(ip):
                    item = seen.setdefault(ip, {"ip": ip, "reputation": "не проверялся", "categories": [], "geo": None,
                                                "reports_30d": None, "seen_as": []})
                    if role not in item["seen_as"]:
                        item["seen_as"].append(role)
    attackers = [x for x in seen.values() if x["reputation"] not in ("internal", "clean")]
    return {"attacker_ips": attackers, "checked_ips": list(seen.values()), "host": alert.get("host"), "user": alert.get("user"),
            "mitre": v.get("mitre", []), "rule": alert.get("rule")}


def create(result: dict, case_id: str, analyst: str, decision: str, comment: str) -> dict:
    agent_verdict = result["verdict"]["verdict"]
    if decision == "agree":
        if agent_verdict == "needs_review":
            raise ValueError("агент не вынес окончательного вердикта: выберите «угроза» или «ложное срабатывание»")
        final = agent_verdict
    elif decision in FINAL:
        final = decision
    else:
        raise ValueError("решение: agree, true_positive или false_positive")
    case_id = (case_id or "").strip()
    if case_id and not CASE_ID.match(case_id):
        raise ValueError("номер дела: 2–40 символов, латиница, цифры, точка, дефис или подчёркивание")
    with LOCK:
        items = _load()
        if case_id and any(c["id"].lower() == case_id.lower() for c in items):
            raise ValueError(f"дело {case_id} уже есть")
        case = {
            "id": case_id or _next_id(items),
            "closed_at": datetime.now().isoformat(timespec="seconds"),
            "analyst": (analyst or "").strip()[:80] or "не указан",
            "final_verdict": final,
            "agreed_with_agent": final == agent_verdict,
            "comment": (comment or "").strip()[:2000],
            "alert": result["alert"],
            "agent": {"backend": result["backend"], "verdict": result["verdict"], "duration_s": result.get("duration_s")},
            "evidence": result["evidence"],
            "policy": result.get("policy", []),
            "injections": result.get("injections", []),
            "actions": [a for a in result.get("actions", []) if a["status"] != "proposed"],
            "verification": result.get("verification"),
            "indicators": indicators(result),
        }
        items.append(case)
        _save(items)
    return case


def list_cases() -> list[dict]:
    with LOCK:
        items = _load()
    return [{"id": c["id"], "closed_at": c["closed_at"], "analyst": c["analyst"], "final_verdict": c["final_verdict"],
             "agreed_with_agent": c["agreed_with_agent"], "alert": c["alert"], "severity": c["agent"]["verdict"].get("severity"),
             "attacker_ips": [] if c["final_verdict"] == "false_positive" else [x["ip"] for x in c["indicators"]["attacker_ips"]],
             "mitre": [m["id"] for m in c["indicators"]["mitre"]]} for c in reversed(items)]


def get(case_id: str) -> dict | None:
    with LOCK:
        return next((c for c in _load() if c["id"].lower() == case_id.lower()), None)


def all_cases() -> list[dict]:
    with LOCK:
        return _load()


def closed_alert_ids() -> list[str]:
    with LOCK:
        return [c["alert"]["id"] for c in _load()]


def markdown(c: dict) -> str:
    a, v, ind = c["alert"], c["agent"]["verdict"], c["indicators"]
    L = [f"# Дело {c['id']}: {a['rule']}", "",
         f"- **Итог:** {FINAL[c['final_verdict']]}" + ("" if c["agreed_with_agent"] else f" (агент: {VERDICT_RU[v['verdict']]}, решение изменено аналитиком)"),
         f"- **Критичность:** {v.get('severity')} · **уверенность агента:** {round(v.get('confidence', 0) * 100)}%",
         f"- **Срабатывание:** {a['id']} от {a.get('ts', '').replace('T', ' ')}",
         f"- **Закрыто:** {c['closed_at'].replace('T', ' ')} · **аналитик:** {c['analyst']}", "",
         "## Что произошло", "", v["summary"], "",
         "## Кто атаковал", ""]
    if c["final_verdict"] == "false_positive":
        L.append("- Атаки не было: срабатывание признано ложным.")
    elif ind["attacker_ips"]:
        for x in ind["attacker_ips"]:
            extra = ", ".join(filter(None, [", ".join(x["categories"]), x.get("geo"),
                                            f"{x['reports_30d']} жалоб за 30 дней" if x.get("reports_30d") else None,
                                            *x.get("seen_as", [])]))
            L.append(f"- IP `{x['ip']}` — {x['reputation']}" + (f" ({extra})" if extra else ""))
    else:
        L.append("- Внешний источник атаки не выявлен.")
    L += [f"- Затронутый хост: `{ind['host']}`" if ind["host"] else "", f"- Учётная запись: `{ind['user']}`" if ind["user"] else "", ""]
    L += ["## Как атаковали (MITRE ATT&CK)", ""]
    L += [f"- {m['id']} — {m['name']}" for m in ind["mitre"]] or ["- Техники не выявлены."]
    L += ["", "## Как ответила защита", "",
          f"1. Сработало правило «{a['rule']}».",
          (f"2. Агент не запускался: аналитик закрыл тикет по предварительной сводке ("
           + ", ".join(TOOL_RU.get(e['tool'], e['tool']) for e in c["evidence"]) + ")."
           if c["agent"]["backend"] == "manual" else
           f"2. ИИ-аналитик ({c['agent']['backend']}) за {c['agent'].get('duration_s')} с проверил: "
           + ", ".join(f"{e['id']} {TOOL_RU.get(e['tool'], e['tool'])}" for e in c["evidence"]) + ".")]
    n = 3
    if c["injections"]:
        L.append(f"{n}. В логах найдена попытка управлять ИИ-аналитиком; автоматическое закрытие было запрещено политикой.")
        n += 1
    L.append(f"{n}. Решение аналитика без агента: {FINAL[c['final_verdict']].lower()}." if c["agent"]["backend"] == "manual" else
             f"{n}. Вердикт агента: {VERDICT_RU[v['verdict']]}. Решение аналитика: {FINAL[c['final_verdict']].lower()}.")
    for a in c.get("actions", []):
        n += 1
        if a["status"] == "done":
            L.append(f"{n}. Выполнено ({a['via']}, одобрил {a['approved_by']}, {a['executed_at'].replace('T', ' ')}): {a['message']}")
        else:
            L.append(f"{n}. Отклонено аналитиком {a['approved_by']}: {a['title'].lower()} — {a['target']}")
    if v["recommended_actions"]:
        L += ["", "### Рекомендованные действия", ""] + [f"- {x}" for x in v["recommended_actions"]]
    if c["comment"]:
        L += ["", "### Комментарий аналитика", "", c["comment"]]
    mark = {"ok": " ✓", "other": " ≈ (факт в другой улике)", "unsupported": " ✗ (не подтверждено данными)"}
    vr = c.get("verification")
    L += ["", "## Доказательства", ""]
    if vr:
        L += [f"Проверка фактов: подтверждено данными {vr['total'] - vr['unsupported']} из {vr['total']} утверждений.", ""]
    L += [f"- **{x['id']}** {x['claim']}{mark.get((x.get('check') or {}).get('status'), '')}" for x in v["evidence"]]
    return "\n".join(line for line in L if line is not None) + "\n"
