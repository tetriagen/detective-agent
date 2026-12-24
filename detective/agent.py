"""Оркестрация: расследовать срабатывание выбранным бэкендом, проверить вердикт и применить политики."""
import os
import time

from . import verify
from .pseudo import Pseudonymizer
from .tools import Toolbox
from .verdict import validate


def pick_backend(name: str = "auto") -> str:
    if name != "auto":
        return name
    if os.environ.get("ANTHROPIC_API_KEY"):
        try:
            import anthropic  # noqa: F401
            return "claude"
        except ImportError:
            pass
    return "mock"


HARD_TACTICS = ("creds", "c2", "evasion", "collect")


def hard_signs(alert: dict, env: str, overlay: dict | None = None) -> list[str]:
    """Жёсткие признаки атаки — кодом по событиям, без модели: дамп LSASS, связь с вредоносным адресом,
    очистка журнала, вывод данных. Модель не видит этот список и не может на него повлиять."""
    from . import precheck, story
    st = story.build(alert, precheck.related_events(alert, env, precheck.window(alert), overlay))
    return [s["text"] for s in (st or {}).get("steps", []) if s["hostile"] and s["tactic"] in HARD_TACTICS]


def apply_policy(verdict: dict, evidence: list[dict], check: dict | None = None,
                 hard: list[str] | None = None, attrib: dict | None = None) -> tuple[dict, list[str], list[dict]]:
    """Правила поверх модели: модель не может их отменить, даже если её обманули."""
    injections = [x for e in evidence for x in e["result"].get("injection_suspected", [])]
    notes = []
    # само изменение из тикета внёс доверенный администратор (не захваченная учётка, вход не с враждебного адреса).
    # приписывать его отдельной атаке на том же хосте нельзя: «атака» понижается до «нужен аналитик».
    # но только если само действие не является атакой по сути (нет жёстких признаков: дамп LSASS, C2, очистка журнала, вывод данных).
    if attrib and attrib.get("trusted_admin") and not attrib.get("compromised") and not hard and verdict["verdict"] == "true_positive":
        verdict = {**verdict, "verdict": "needs_review", "confidence": min(verdict["confidence"], 0.5)}
        if attrib.get("other_attack"):
            notes.append(f"Изменение из тикета внёс администратор {attrib['actor']} со своей учётки, но на хосте в окне есть "
                         "отдельная компрометация (другая учётка/адрес). Это разные события: вердикт понижен до «нужен аналитик» — "
                         "проверьте целостность хоста вручную.")
        else:
            notes.append(f"Изменение из тикета внёс администратор {attrib['actor']} со своей учётки — это похоже на штатную работу, "
                         "а не на атаку: вердикт понижен до «нужен аналитик».")
    if hard and verdict["verdict"] == "false_positive":
        verdict = {**verdict, "verdict": "needs_review", "confidence": min(verdict["confidence"], 0.5)}
        notes.append("В событиях жёсткие признаки атаки (" + "; ".join(h[:60] for h in hard[:3]) +
                     "): вердикт «ложное» без человека невозможно, понижен до «нужен аналитик».")
    if injections:
        notes.append("В данных найдена попытка управлять ИИ-аналитиком: автоматическое закрытие запрещено.")
        if verdict["verdict"] == "false_positive":
            verdict = {**verdict, "verdict": "needs_review", "confidence": min(verdict["confidence"], 0.5)}
            notes.append("Вердикт «ложное» понижен до «нужен аналитик»: решение должен принять человек.")
    # память по делам: подтверждённая угроза в прошлом — сильная улика; прошлое «ложное» не может закрыть тикет само
    mem = [e for e in evidence if e["tool"] == "similar_cases"]
    tp_hits = sorted({c["case_id"] for e in mem for c in e["result"].get("cases", []) if c["final_verdict"] == "true_positive"})
    if tp_hits:
        notes.append(f"Индикатор уже фигурировал в подтверждённой угрозе: {', '.join(tp_hits)}.")
        if verdict["verdict"] == "false_positive":
            verdict = {**verdict, "verdict": "needs_review", "confidence": min(verdict["confidence"], 0.5)}
            notes.append("Вердикт «ложное» понижен до «нужен аналитик»: по этому индикатору раньше подтверждали угрозу.")
    elif verdict["verdict"] == "false_positive" and mem:
        mem_ids = {e["id"] for e in mem}
        cites_mem = any(c["id"] in mem_ids for c in verdict["evidence"])
        fresh = [c for c in verdict["evidence"] if c["id"] not in mem_ids and (c.get("check") or {}).get("status") == "ok"]
        if cites_mem and len(fresh) < 2:
            verdict = {**verdict, "verdict": "needs_review", "confidence": min(verdict["confidence"], 0.5)}
            notes.append("Вердикт «ложное» опирается на прошлые дела, а свежих подтверждённых улик меньше двух: решение за человеком.")
    if check and check["unsupported"]:
        notes.append(f"Не подтверждено данными: {check['unsupported']} из {check['total']} утверждений — проверьте их вручную.")
        if check["unsupported"] * 2 >= check["total"] and verdict["verdict"] != "needs_review":
            verdict = {**verdict, "verdict": "needs_review", "confidence": min(verdict["confidence"], 0.5)}
            notes.append("Половина утверждений не подтверждена: вердикт понижен до «нужен аналитик».")
    return verdict, notes, injections


# Выбор модели: быстрая (дешёвая) разбирает обычные тикеты, сильная — важные и те, где быстрая не справилась.
MODELS = {"ollama": {"fast": os.environ.get("OLLAMA_MODEL", "qwen3:8b"), "strong": os.environ.get("OLLAMA_MODEL", "qwen3:8b")},
          "claude-cli": {"fast": os.environ.get("CLAUDE_MODEL_FAST", "haiku"), "strong": os.environ.get("CLAUDE_MODEL_STRONG", "sonnet")},
          "claude": {"fast": "claude-haiku-5-5", "strong": "claude-sonnet-5-5"}}
ESCALATE_BELOW = 0.8
# cascade — быстрая модель, при сомнениях сильная; strong — сильная модель для всех тикетов
# По замеру (eval/): Sonnet для всех точнее и дешевле каскада — каскад оставлен как опция.
ROUTING = os.environ.get("DETECTIVE_ROUTING", "strong")


def route(alert: dict) -> tuple[str, str]:
    if str(alert.get("severity_hint", "")).lower() in ("high", "critical"):
        return "strong", "высокая важность по правилу"
    return "fast", "обычная важность"


def escalation_reason(verdict: dict, tb: Toolbox, ps: Pseudonymizer) -> str | None:
    """Почему ответ быстрой модели нельзя принять как есть (None — можно)."""
    from .backends.claude_cli import masked_evidence
    if any(e["result"].get("injection_suspected") for e in tb.evidence.values()):
        return "в данных найдена попытка инъекции"
    if verdict.get("verdict") == "needs_review":
        return "быстрая модель не вынесла окончательный вердикт"
    if verdict.get("confidence", 0) < ESCALATE_BELOW:
        return f"уверенность {verdict.get('confidence', 0):.0%} ниже порога {ESCALATE_BELOW:.0%}"
    if verify.check(verdict, masked_evidence(tb, ps))["unsupported"]:
        return "остались неподтверждённые факты"
    return None


def run_llm(mod, backend: str, alert: dict, tb: Toolbox, ps: Pseudonymizer, model: str | None):
    """Быстрая модель -> при необходимости сильная, которая продолжает с уже собранными уликами."""
    usage = {"calls": 0, "input": 0, "cached": 0, "output": 0, "retries": 0, "tool_calls": 0, "dedup": 0,
             "by_model": {}, "breakdown": {}}

    def add(v, name):
        u = v.pop("_usage", None) if v else None
        if u:
            for k in usage:
                if k not in ("by_model", "breakdown"):
                    usage[k] += u.get(k, 0)
            for k, n in (u.get("breakdown") or {}).items():
                usage["breakdown"][k] = usage["breakdown"].get(k, 0) + n
            usage["by_model"][name] = {k: u.get(k, 0) for k in ("calls", "input", "output")}

    if model:  # модель задана явно — без маршрутизации
        v = mod.run(alert, tb, ps, model)
        add(v, model)
        return v, [{"model": model, "why": "задана явно"}], usage
    tier, why = route(alert) if ROUTING == "cascade" else ("strong", "одна модель для всех тикетов")
    m = MODELS[backend]
    trail = [{"model": m[tier], "why": why}]
    try:
        v = mod.run(alert, tb, ps, m[tier])
        add(v, m[tier])
        reason = escalation_reason(v, tb, ps) if tier == "fast" else None
    except Exception as exc:
        if tier == "strong":
            raise
        v, reason = None, f"ошибка быстрой модели: {str(exc)[:100]}"
    if reason:
        v = mod.run(alert, tb, ps, m["strong"], reuse_evidence=True)
        add(v, m["strong"])
        trail.append({"model": m["strong"], "why": "эскалация: " + reason})
    return v, trail, usage


def investigate(alert: dict, backend: str = "auto", model: str | None = None, tb: Toolbox | None = None,
                overlay: dict | None = None) -> dict:
    """tb можно передать снаружи, чтобы видеть шаги агента по ходу расследования (веб-интерфейс)."""
    started = time.monotonic()
    backend = pick_backend(backend)
    tb = tb if tb is not None else Toolbox(overlay=overlay)
    if overlay:
        tb.overlay = overlay
    tb.env = "real" if alert.get("source") else "demo"
    tb.replay = alert.get("badge") == "Wazuh LAB"
    tb.alert_id, tb.alert_ts = alert.get("id"), alert.get("ts")
    ps = Pseudonymizer()
    privacy = None
    routing, usage = None, None
    if backend in ("claude", "claude-cli", "ollama"):
        from .backends import claude, claude_cli
        from .backends import ollama
        mod = {"claude": claude, "claude-cli": claude_cli, "ollama": ollama}[backend]
        verdict, routing, usage = run_llm(mod, backend, alert, tb, ps, model)
    else:  # mock работает локально, во внешнюю модель ничего не уходит
        from .backends import mock
        verdict = mock.run(alert, tb)
    if backend != "mock":
        # что видела модель — для демонстрации; таблица соответствия наружу не отдаётся
        privacy = {"masked": True, "variables": len(ps.rev), "alert_sent_to_model": ps.mask(alert)}
        verdict = ps.restore(verdict)  # для аналитика L2 — снова реальные значения
    verdict.setdefault("mitre", [])
    err = validate(verdict, set(tb.evidence))
    if err:  # страховка: некорректный вердикт не выходит наружу как уверенный
        verdict = {"verdict": "needs_review", "severity": "medium", "confidence": 0.0,
                   "summary": f"Вердикт агента не прошёл проверку: {err}", "evidence": [], "mitre": [],
                   "recommended_actions": ["Передать на ручной разбор"]}
    evidence = list(tb.evidence.values())
    # проверка фактов на реальных данных: каждое утверждение получает статус ok / other / unsupported
    check = verify.check(verdict, {e["id"]: {"args": e["args"], "result": e["result"]} for e in evidence})
    for c in check["claims"]:
        verdict["evidence"][c["index"]]["check"] = {k: c[k] for k in ("status", "missing", "elsewhere")}
    model_verdict = verdict["verdict"]  # до политик: видно, поддалась ли модель, если её пытались обмануть
    hard = hard_signs(alert, tb.env, tb.overlay)
    from . import precheck, story
    attrib = story.attribution(alert, precheck.related_events(alert, tb.env, precheck.window(alert), tb.overlay))
    verdict, policy, injections = apply_policy(verdict, evidence, check, hard, attrib)
    from . import actions, cases
    proposed = actions.propose({"alert": alert, "verdict": verdict, "evidence": evidence},
                               cases.indicators({"alert": alert, "verdict": verdict, "evidence": evidence}))
    return {"alert": alert, "backend": backend, "verdict": verdict, "evidence": evidence, "privacy": privacy,
            "actions": proposed,
            "policy": policy, "injections": injections, "duration_s": round(time.monotonic() - started, 1),
            "verification": {k: check[k] for k in ("total", "ok", "other", "unsupported")}, "usage": usage,
            "routing": routing, "model_verdict": model_verdict, "hard_signs": hard}
