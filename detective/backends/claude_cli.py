"""Аналитик на Claude через Claude Code в неинтерактивном режиме (`claude -p`): работает по подписке, API-ключ не нужен.

Каждый шаг — отдельный вызов `claude -p`. Модель возвращает JSON: либо список вызовов инструментов (до 4 за шаг),
либо вердикт. Мы выполняем инструменты локально и добавляем их сжатые ответы в историю.
Встроенные инструменты Claude Code отключены: агент может только то, что мы ему дали."""
import glob
import json
import os
import shutil
import subprocess
import tempfile

from .. import verify
from ..tools import SCHEMAS, compact, dumps
from ..verdict import VERDICT_TOOL, validate
from .claude import SYSTEM as BASE_SYSTEM  # уже содержит правило про переменные (pseudo.NOTE)

MAX_STEPS = 6
MAX_CALLS = 6
TIMEOUT = 180

TOOL_NAMES = [t["name"] for t in SCHEMAS]
SCHEMA = {"type": "object", "properties": {
    "action": {"type": "string", "enum": ["tools", "submit_verdict"],
               "description": "tools — вызвать инструменты из calls; submit_verdict — вынести вердикт"},
    "calls": {"type": "array", "maxItems": MAX_CALLS, "description": "независимые вызовы, выполняются все сразу",
              "items": {"type": "object", "properties": {
                  "name": {"type": "string", "enum": TOOL_NAMES},
                  "args": {"type": "object"}}, "required": ["name"]}},
    "verdict": VERDICT_TOOL["input_schema"],
}, "required": ["action"]}

SYSTEM = BASE_SYSTEM + f"""

Формат работы: на каждом шаге отвечай ОДНИМ JSON-объектом по схеме.
- action = "tools" и calls — список до {MAX_CALLS} вызовов. Вызывай сразу всё, что точно понадобится и не зависит
  от других результатов (обычно на первом шаге: актив, профиль пользователя, события в окне ±24 ч, данные с узла,
  репутация IP, похожие дела).
  Повторный одинаковый вызов не выполняется.
- action = "submit_verdict" и verdict — когда фактов достаточно.
Ответы инструментов сжаты: count и by_result — точные подсчёты, samples — до 3 разных примеров.
Доступные инструменты:
""" + "\n".join(f"- {t['name']}: {t['description']} Параметры: {dumps(t['input_schema']['properties'])}" for t in SCHEMAS)


def find_claude() -> str:
    path = os.environ.get("CLAUDE_BIN") or shutil.which("claude")
    if not path:
        found = sorted(glob.glob(os.path.expanduser("~/.config/Claude/claude-code/*/*/claude")))
        path = found[-1] if found else None
    if not path:
        raise RuntimeError("не найден Claude Code: задайте путь в CLAUDE_BIN")
    return path


def new_usage() -> dict:
    return {"calls": 0, "input": 0, "cached": 0, "output": 0, "retries": 0, "tool_calls": 0, "dedup": 0, "breakdown": {}}


def _ask(prompt: str, model: str | None, ps, usage: dict, final: bool = False) -> dict:
    ps.assert_clean(prompt + SYSTEM)  # страховка: ни одного реального значения в запросе к модели
    cmd = [find_claude(), "-p", prompt, "--output-format", "json", "--no-session-persistence", "--tools", "",
           "--strict-mcp-config", "--setting-sources", "", "--system-prompt", SYSTEM,
           "--json-schema", json.dumps(FINAL_SCHEMA if final else SCHEMA)]
    if model:
        cmd += ["--model", model]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT, cwd=tempfile.gettempdir())
    try:
        out = json.loads(p.stdout)
    except json.JSONDecodeError:
        raise RuntimeError(f"claude -p вернул не JSON: {(p.stdout or p.stderr)[:300]}")
    if out.get("is_error"):
        raise RuntimeError(f"claude -p: {out.get('result')}")
    u = out.get("usage") or {}  # учёт токенов: сколько стоит один тикет
    usage["calls"] += 1
    usage["input"] += u.get("input_tokens", 0) + u.get("cache_creation_input_tokens", 0) + u.get("cache_read_input_tokens", 0)
    usage["cached"] += u.get("cache_read_input_tokens", 0)
    usage["output"] += u.get("output_tokens", 0)
    step = out.get("structured_output")
    if step is None:  # запасной путь: ответ текстом
        text = out.get("result", "")
        step = json.loads(text[text.find("{"): text.rfind("}") + 1])
    return step


def masked_evidence(tb, ps) -> dict:
    """Улики в том виде, в каком их видела модель: проверяем её утверждения на тех же (полных) данных."""
    return {eid: ps.mask({"args": e["args"], "result": e["result"]}) for eid, e in tb.evidence.items()}


def _line(eid: str, name: str, args: dict, result: dict, ps) -> str:
    """Одна строка истории: вызов и сжатый ответ, в масках."""
    return f"{eid} {name}({dumps(ps.mask(args))}) -> {dumps(ps.mask(compact(name, result, args)))}"


FINAL_SCHEMA = {**SCHEMA, "properties": {**SCHEMA["properties"], "action": {"type": "string", "enum": ["submit_verdict"]}},
                "required": ["action", "verdict"]}


def _render(history: list, alert: dict, ps) -> tuple[str, list[tuple[str, str]]]:
    """Собрать запрос из сырых записей истории и замаскировать его целиком за один раз.
    Если имя пользователя узнали только в позднем ответе, оно закроется и в ранних строках."""
    items = [{"args": it["args"], "result": compact(it["name"], it["result"], it["args"]) if "result" in it else None,
              "error": it.get("error")} for _, it in history if "args" in it]
    m = ps.mask({"alert": alert, "items": items})
    lines, mi = [], iter(m["items"])
    for kind, it in history:
        if "args" in it:
            x = next(mi)
            lines.append((kind, f"{it['eid']} {it['name']}({dumps(x['args'])}) -> {dumps(x['result'])}" if "result" in it
                          else f"{it['name']}({dumps(x['args'])}) -> ошибка: {x['error']}"))
        else:
            lines.append((kind, it["text"]))
    return dumps(m["alert"]), lines


def run(alert: dict, tb, ps, model: str | None = None, reuse_evidence: bool = False, ask=None) -> dict:
    """reuse_evidence: продолжить с уже собранными уликами (эскалация или заранее собранные улики).
    ask: как спросить модель (по умолчанию Claude Code); тот же цикл агента работает и с локальной моделью."""
    ask = ask or _ask
    model = model or os.environ.get("CLAUDE_MODEL")
    ps.reserve(SYSTEM + json.dumps(SCHEMA, ensure_ascii=False))
    usage = new_usage()
    history: list[tuple[str, dict]] = []  # (часть запроса, сырая запись): маскируется при каждой сборке запроса
    done: dict[str, str] = {}  # подпись вызова -> id улики, чтобы не повторять
    if reuse_evidence:
        for eid, e in tb.evidence.items():
            history.append((e["tool"], {"eid": eid, "name": e["tool"], "args": e["args"], "result": e["result"]}))
            done[e["tool"] + dumps(e["args"])] = eid
    rechecked = False
    for step_no in range(MAX_STEPS):
        final = step_no == MAX_STEPS - 1  # последний шаг: схема разрешает только вердикт — зациклиться нельзя
        alert_text, lines = _render(history, alert, ps)
        prompt = "Срабатывание:\n" + alert_text
        alert_len = len(prompt)
        prompt += "\n\nЧто уже сделано:\n" + ("\n".join(t for _, t in lines) if lines else "(пока ничего)")
        prompt += "\n\nЭто последний шаг: вынеси вердикт (submit_verdict)." if final else "\n\nВыбери следующий шаг."
        before = usage["input"]
        step = ask(prompt, model, ps, usage, final)
        # разбивка входных токенов этого вызова по частям запроса — пропорционально их длине
        sizes = {"system": len(SYSTEM) + len(json.dumps(SCHEMA)), "alert": alert_len + 40}
        for kind, text in lines:
            sizes[kind] = sizes.get(kind, 0) + len(text) + 1
        total, spent = sum(sizes.values()) or 1, usage["input"] - before
        bd = usage["breakdown"]
        for kind, n in sizes.items():
            bd[kind] = bd.get(kind, 0) + round(spent * n / total)
        action = step.get("action")
        if action == "submit_verdict":
            v = step.get("verdict") or {}
            err = validate(v, set(tb.evidence))
            if err is None:
                # проверка фактов: один шанс исправить утверждения, которых нет в данных
                rep = verify.check(v, masked_evidence(tb, ps))
                if not rep["unsupported"] or rechecked or final:
                    v["_usage"] = usage
                    return v
                rechecked = True
                usage["retries"] += 1
                history.append(("feedback", {"text": "submit_verdict ВОЗВРАЩЁН: " + verify.feedback(rep, v)}))
                continue
            if final:  # последний шаг: не роняем разбор — агент понизит негодный вердикт до «нужен аналитик»
                v["_usage"] = usage
                return v
            history.append(("feedback", {"text": f"submit_verdict ОТКЛОНЁН: {err}"}))
        elif action == "tools":
            calls = (step.get("calls") or [])[:MAX_CALLS]
            if not calls:
                history.append(("feedback", {"text": "пустой список calls: укажи инструменты или вынеси вердикт"}))
            for c in calls:
                name = c.get("name")
                if name not in TOOL_NAMES:
                    history.append(("feedback", {"text": f"неизвестный инструмент {name!r}"}))
                    continue
                args = {k: v for k, v in ps.restore(c.get("args") or {}).items() if v not in (None, "")}
                sig = name + dumps(args)
                if sig in done:  # одинаковый запрос второй раз не выполняем
                    usage["dedup"] += 1
                    history.append((name, {"text": f"{name}: уже выполнено, см. {done[sig]}"}))
                    continue
                out = tb.call(name, args)
                usage["tool_calls"] += 1
                if "error" in out:
                    history.append((name, {"name": name, "args": args, "error": out["error"]}))
                    continue
                eid = out["evidence_id"]
                done[sig] = eid
                history.append((name, {"eid": eid, "name": name, "args": args, "result": tb.evidence[eid]["result"]}))
        else:
            history.append(("feedback", {"text": f"неизвестное действие {action!r}"}))
    raise RuntimeError("агент не вынес вердикт за отведённое число шагов")
