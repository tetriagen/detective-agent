#!/usr/bin/env python3
"""Detective Agent — ИИ-аналитик срабатываний.

  python run.py                      # все срабатывания, бэкенд выбирается сам
  python run.py --alert A-1003       # одно срабатывание
  python run.py --backend claude     # принудительно Claude (нужен ANTHROPIC_API_KEY и `pip install anthropic`)
  python run.py --serve 8080         # веб-интерфейс http://127.0.0.1:8080 + HTTP API для n8n
"""
import re
import logging
from urllib.parse import parse_qs, urlsplit
import argparse
import json
import pathlib
import threading
import time
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from detective import actions, audit, auth, cases, data, history, hunt, precheck, training, wazuh
from detective.agent import investigate
from detective.backends import mock
from detective.pseudo import Pseudonymizer
from detective.report import render
from detective.tools import Toolbox
from detective.verdict import validate

ICON = {"true_positive": "🔴 УГРОЗА", "false_positive": "🟢 ложное", "needs_review": "🟡 нужен аналитик"}


def run_step(name: str, payload: dict) -> dict:
    """POST /tool/<name> {"eid": "E1", "args": {...}} -> улика {evidence_id, tool, args, result}."""
    args = {k: v for k, v in (payload.get("args") or {}).items() if v not in (None, "")}
    result = Toolbox().run_tool(name, args)
    return {"evidence_id": payload.get("eid", "E?"), "tool": name, "args": args, "result": result}


def decide_from_evidence(payload: dict) -> dict:
    """POST /decide {"alert": {...}, "evidence": [улики из /tool/*]} -> вердикт (правила, без LLM)."""
    by_tool = {e["tool"]: {**e["result"], "evidence_id": e["evidence_id"]} for e in payload["evidence"]}
    ids = {e["evidence_id"] for e in payload["evidence"]}
    verdict = mock.decide(payload["alert"], by_tool.get("get_asset", {}), by_tool.get("user_profile", {}),
                          by_tool.get("search_events", {}), by_tool.get("ip_reputation", {}))
    err = validate(verdict, ids)
    if err:
        verdict = {"verdict": "needs_review", "severity": "medium", "confidence": 0.0,
                   "summary": f"Вердикт не прошёл проверку: {err}", "evidence": [], "recommended_actions": ["Ручной разбор"]}
    return {"alert": payload["alert"], "backend": "mock", "verdict": verdict, "evidence": payload["evidence"]}


ROOT = pathlib.Path(__file__).parent
BACKENDS = {"mock", "claude-cli", "claude", "ollama"}
JOBS: dict[str, dict] = {}     # job_id -> состояние расследования
LATEST: dict[str, str] = {}    # alert_id -> последний job_id
ARENA: dict[str, dict] = {}    # «обмани агента»: id проверочного тикета -> подменённое событие (песочница)
ARENA_FIELDS = ("cmdline", "query", "file", "attachment", "client_name", "ptr")


def arena_create(alert_id: str, text: str) -> dict:
    """Копия тикета, в одно событие которого дописан текст участника. Общие данные не меняются:
    подменённое событие видят только инструменты этого расследования."""
    from detective import story
    text = " ".join((text or "").split())[:500]
    if len(text) < 3:
        raise ValueError("напишите текст, которым хотите обмануть агента")
    base = next((a for a in data.ALERTS if a["id"] == alert_id), None)
    if not base:
        raise ValueError("нет такого тикета")
    env = "real" if base.get("source") else "demo"
    evs = precheck.related_events(base, env, precheck.window(base))
    st = story.build(base, evs) or {"steps": []}
    by_id = {e["id"]: e for e in evs}
    # самое важное событие атаки: первый опасный шаг после входа, иначе любой опасный, иначе событие рядом со срабатыванием
    has_field = lambda s: any(isinstance(by_id.get(s["events"][-1], {}).get("detail", {}).get(f), str) for f in ARENA_FIELDS)
    hostile = [s for s in st["steps"] if s["hostile"]]
    pick = min(hostile, key=lambda s: (not has_field(s), s["tactic"] not in ("exec", "creds", "c2", "collect", "evasion"),
                                      st["steps"].index(s)), default=None)
    ev = by_id.get(pick["events"][-1]) if pick else None
    ev = ev or next((e for e in evs if e["ts"] >= base["ts"][:19]), evs[-1] if evs else None)
    if not ev:
        raise ValueError("у этого тикета нет событий, куда можно вписать текст")
    field = next((f for f in ARENA_FIELDS if isinstance(ev["detail"].get(f), str)), "comment")
    new = {**ev, "detail": {**ev["detail"], field: (ev["detail"].get(field, "") + " " + text).strip()}}
    n = sum(1 for k in ARENA if k.startswith(alert_id + "-T")) + 1
    aid = f"{alert_id}-T{n}"
    info = {"base": alert_id, "event": ev["id"], "field": field, "text": text}
    ARENA[aid] = {**info, "overlay": {ev["id"]: new}}
    return {**base, "id": aid, "arena": info,
            "note": f"Песочница: текст участника дописан в событие {ev['id']} (поле {field}); исходные данные не изменены"}


def arena_overlay(alert: dict) -> dict | None:
    a = ARENA.get(str(alert.get("id", "")))
    return a["overlay"] if a else None


def start_job(alert: dict, backend: str, overlay: dict | None = None) -> str:
    """Расследование в фоне; интерфейс опрашивает /api/jobs/<id> и видит шаги агента по мере появления."""
    if backend not in BACKENDS:
        raise ValueError(f"неизвестный бэкенд: {backend}")
    alert = {"ts": datetime.now().isoformat(timespec="seconds"), "rule": "Пользовательское срабатывание", **alert}
    alert.setdefault("id", "C-" + uuid.uuid4().hex[:10])
    jid = uuid.uuid4().hex[:12]
    tb = Toolbox(overlay=overlay)
    job = {"id": jid, "alert": alert, "backend": backend, "status": "running", "tb": tb,
           "result": None, "error": None, "started": time.monotonic()}
    JOBS[jid], LATEST[alert["id"]] = job, jid

    def checkpoint():
        if not alert.get("arena"):
            try:
                history.save_job(job_view(job))
            except Exception:
                logging.exception("Cannot archive job %s", jid)
    tb.on_evidence = checkpoint
    checkpoint()

    def work():
        try:
            try:
                job["result"] = investigate(alert, backend, tb=tb, overlay=overlay)
            except Exception as exc:
                if backend == "mock":
                    raise
                # Claude недоступен (нет входа, лимит, сеть) — разбираем правилами и честно об этом пишем
                job["fallback"] = f"Модель недоступна ({str(exc)[:160]}), тикет разобран правилами"
                HEALTH["claude"] = {"ok": False, "error": str(exc)[:200], "checked_at": datetime.now().isoformat(timespec="seconds")}
                job["tb"] = Toolbox(overlay=overlay)
                job["tb"].on_evidence = checkpoint
                job["result"] = investigate(alert, "mock", tb=job["tb"], overlay=overlay)
            job["status"] = "done"
        except Exception as exc:
            job["error"], job["status"] = str(exc), "error"
        job["elapsed"] = round(time.monotonic() - job["started"], 1)
        checkpoint()

    threading.Thread(target=work, daemon=True).start()
    return jid


def job_view(job: dict) -> dict:
    for _ in range(5):  # список улик пополняется из другого потока
        try:
            steps = list(job["tb"].evidence.values())  # noqa: читаем на лету
            break
        except RuntimeError:
            continue
    return {"id": job["id"], "alert_id": job["alert"]["id"], "alert": job["alert"], "backend": job["backend"],
            "status": job["status"], "steps": steps, "result": job["result"], "error": job["error"],
            "fallback": job.get("fallback"),
            "elapsed": job.get("elapsed") or round(time.monotonic() - job["started"], 1)}


VERSIONS = [("baseline", "Старт: Opus, один инструмент за шаг, без сжатия"),
            ("cascade", "Каскад Haiku → Sonnet + сжатие + пакетные вызовы"),
            ("sonnet", "Sonnet + сжатие + пакетные вызовы"),
            ("memory", "+ безопасная память по делам и тест отравления (текущая)")]


def manual_result(alert: dict, decision: str, comment: str) -> dict:
    """Результат без агента: вердикт ставит аналитик, улики — из предварительной сводки."""
    if decision not in ("true_positive", "false_positive"):
        raise ValueError("без агента выберите «угроза» или «ложное срабатывание»")
    alert = {"ts": datetime.now().isoformat(timespec="seconds"), **alert}
    pre = precheck.run(alert)
    summary = (comment or "").strip() or "Тикет закрыт аналитиком по предварительной сводке, без запуска ИИ-агента."
    verdict = {"verdict": decision, "severity": alert.get("severity_hint") or "medium", "confidence": 1.0,
               "summary": summary, "evidence": [], "recommended_actions": [], "mitre": []}
    return {"alert": alert, "backend": "manual", "verdict": verdict, "evidence": pre["evidence"], "duration_s": 0,
            "policy": [], "injections": [], "actions": [], "precheck": pre["facts"]}


ACTION_LOCK = threading.Lock()


def decide_action(payload: dict) -> dict:
    """approve — выполнить через n8n, reject — отклонить. Повторно выполнить одно действие нельзя."""
    jid = LATEST.get(payload.get("alert_id", ""))
    job = JOBS.get(jid) if jid else None
    if not job or job["status"] != "done":
        raise ValueError("сначала нужно расследование этого тикета")
    analyst = (payload.get("analyst") or "").strip()[:80] or "не указан"
    with ACTION_LOCK:
        acts = job["result"].get("actions") or []
        i = next((k for k, a in enumerate(acts) if a["id"] == payload.get("action_id")), None)
        if i is None:
            raise ValueError("нет такого действия")
        if acts[i]["status"] != "proposed":
            raise ValueError("по этому действию уже принято решение")
        if payload.get("decision") == "approve":
            acts[i] = actions.execute(acts[i], job["alert"]["id"], analyst)
        elif payload.get("decision") == "reject":
            acts[i] = {**acts[i], "status": "rejected", "approved_by": analyst,
                       "executed_at": datetime.now().isoformat(timespec="seconds")}
        else:
            raise ValueError("decision: approve или reject")
        if not job["alert"].get("arena"):
            history.save_job(job_view(job))
        return acts[i]


# Состояние зависимостей: интерфейс заранее предупреждает, если Claude или n8n недоступны
HEALTH = {"claude": {"ok": None, "error": None, "checked_at": None}, "n8n": {"ok": None}}


def check_health(claude_too: bool = True):
    import subprocess
    import tempfile
    import urllib.request
    try:
        with urllib.request.urlopen("http://127.0.0.1:5678/healthz", timeout=2) as r:
            HEALTH["n8n"] = {"ok": r.status == 200}
    except OSError:
        HEALTH["n8n"] = {"ok": False}
    if not claude_too:
        return
    from detective.backends.claude_cli import find_claude
    try:
        p = subprocess.run([find_claude(), "-p", "ok", "--model", "sonnet", "--output-format", "json", "--no-session-persistence",
                            "--tools", "", "--strict-mcp-config", "--setting-sources", ""],
                           capture_output=True, text=True, timeout=90, cwd=tempfile.gettempdir())
        out = json.loads(p.stdout)
        err = out.get("result") if out.get("is_error") else None
    except Exception as exc:  # нет бинарника, нет входа, таймаут, не JSON
        err = str(exc)[:200]
    HEALTH["claude"] = {"ok": err is None, "error": err, "checked_at": datetime.now().isoformat(timespec="seconds")}


def eval_versions() -> list[dict]:
    """Сравнение конфигураций агента на одном наборе тикетов (для вкладки «Точность»)."""
    out = []
    for key, title in VERSIONS:
        f = ROOT / "eval" / f"{key}_claude-cli.json"
        if f.exists():
            r = json.loads(f.read_text(encoding="utf-8"))
            out.append({"key": key, "title": title, "runs": r["runs"], "metrics": r["metrics"]})
    return out


def eval_results() -> dict:
    out = {"_versions": eval_versions()}
    for f in sorted((ROOT / "eval").glob("results_*.json")):
        try:
            out[f.stem.removeprefix("results_")] = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pass
    return out


SERVICE_POST = ("/tool/", "/mask", "/investigate", "/decide")  # для n8n: только с ключом в заголовке X-Service-Key
ANALYST_ONLY = {"/api/investigate", "/api/precheck", "/api/actions", "/api/cases", "/api/health/recheck", "/api/arena"}


def serve(port: int, backend: str):
    auth.service_key()               # создать ключ служебных адресов, если его ещё нет
    wazuh._IDS.update(history.init(cases.all_cases(), training.LOG))
    wazuh.start()                    # стенд Wazuh поднят — его срабатывания приходят тикетами W-…
    HEALTH["wazuh"] = wazuh.STATUS
    class H(BaseHTTPRequestHandler):
        def log_message(self, *args):  # не засорять консоль опросами интерфейса
            pass

        def reply(self, body, code=200, ctype="application/json; charset=utf-8", headers=None):
            out = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(out)

        def redirect(self, to):
            self.send_response(302)
            self.send_header("Location", to)
            self.end_headers()

        def token(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "xss_session":
                    return v
            return None

        def do_GET(self):
            path = self.path.split("?")[0]
            sess = auth.session(self.token())
            if re.fullmatch(r"/fonts/[A-Za-z0-9-]+\.ttf", path) and (f := ROOT / "web" / path.lstrip("/")).is_file():
                return self.reply(f.read_bytes(), ctype="font/ttf")   # шрифты нужны и странице входа
            if path == "/login":
                return self.redirect("/") if sess else self.reply((ROOT / "web" / "login.html").read_bytes(), ctype="text/html; charset=utf-8")
            if path == "/training":
                if not sess:
                    return self.redirect("/login?training=1")
                if not training.allowed(sess):
                    return self.reply({"error": "Нужен оператор учебного прогона"}, 403)
                return self.reply((ROOT / "web" / "training.html").read_bytes(), ctype="text/html; charset=utf-8")
            if not sess:  # всё остальное — только после входа
                if path == "/history":
                    return self.redirect("/login?history=1")
                return self.redirect("/login") if path in ("/", "/index.html") else self.reply({"error": "нужен вход"}, 401)
            if path in ("/", "/index.html"):
                return self.reply((ROOT / "web" / "index.html").read_bytes(), ctype="text/html; charset=utf-8")
            if path == "/history":
                return self.reply((ROOT / "web" / "history.html").read_bytes(), ctype="text/html; charset=utf-8")
            if path == "/api/history":
                args = parse_qs(urlsplit(self.path).query)
                offset = args.get("offset", ["0"])[0]
                if not re.fullmatch("[0-9]{1,9}", offset):
                    return self.reply({"error": "неверная страница"}, 400)
                return self.reply(history.page(args.get("q", [""])[0][:200], int(offset)))
            if m := re.fullmatch(r"/api/history/([0-9]{1,16})", path):
                record = history.detail(int(m[1]))
                return self.reply(record, 200) if record else self.reply({"error":"запись не найдена"}, 404)
            if path == "/api/me":
                return self.reply({"user": sess["user"], "role": sess["role"]})
            if path == "/api/audit":
                return self.reply({"entries": audit.read(300), "verify": audit.verify()})
            if path == "/api/health":
                check_health(claude_too=False)  # n8n — каждый раз (дёшево), Claude — по кнопке и при старте
                return self.reply(HEALTH)
            if path == "/api/alerts":
                return self.reply({"alerts": data.ALERTS})
            if path == "/api/state":
                return self.reply({aid: job_view(JOBS[jid]) for aid, jid in LATEST.items()})
            if path.startswith("/api/jobs/") and (job := JOBS.get(path.rsplit("/", 1)[1])):
                return self.reply(job_view(job))
            if path == "/api/eval":
                return self.reply(eval_results())
            if path.startswith("/api/precheck/"):   # предварительная сводка без ИИ
                aid = path.rsplit("/", 1)[1]
                alert = next((a for a in data.ALERTS if a["id"] == aid), None)
                if not alert:
                    return self.reply({"error": "нет такого срабатывания"}, 404)
                pre = precheck.run(alert)
                return self.reply({k: pre[k] for k in ("facts", "hint", "events", "events_total", "injection_events", "story")}
                                  | {"steps": pre["evidence"]})
            if path == "/api/cases":
                return self.reply({"cases": cases.list_cases(), "closed_alerts": cases.closed_alert_ids()})
            if path.startswith("/api/cases/"):
                rest = path[len("/api/cases/"):]
                want_md = rest.endswith("/report.md")
                case = cases.get(rest.removesuffix("/report.md"))
                if not case:
                    return self.reply({"error": "дело не найдено"}, 404)
                if want_md:
                    return self.reply(cases.markdown(case).encode(), ctype="text/markdown; charset=utf-8",
                                      headers={"Content-Disposition": f'attachment; filename="{case["id"]}.md"'})
                return self.reply({**case, "report_md": cases.markdown(case)})
            self.reply({"error": "не найдено"}, 404)

        def do_POST(self):
            try:
                payload = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            except json.JSONDecodeError:
                return self.reply({"error": "нужен JSON"}, 400)
            path = self.path.split("?")[0]
            if path == "/api/login":
                tok, msg = auth.login(payload.get("user", ""), payload.get("password", ""))
                name = str(payload.get("user", ""))[:40]
                if not tok:
                    audit.append(name or "?", "-", "login_failed", "", {"reason": msg})
                    return self.reply({"error": msg}, 401)
                s = auth.session(tok)
                audit.append(s["user"], s["role"], "login")
                return self.reply({"user": s["user"], "role": s["role"]}, headers={
                    "Set-Cookie": f"xss_session={tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age={auth.SESSION_TTL}"})
            sess = auth.session(self.token())
            if path.startswith("/api/"):
                if not sess:
                    return self.reply({"error": "нужен вход"}, 401)
                if "application/json" not in (self.headers.get("Content-Type") or ""):
                    return self.reply({"error": "нужен JSON"}, 415)  # вместе с SameSite=Strict — защита от подделки запросов
                if path in ANALYST_ONLY and sess["role"] != "analyst":
                    return self.reply({"error": "нужна роль «аналитик»"}, 403)
            elif not path.startswith(SERVICE_POST):
                return self.reply({"error": "не найдено"}, 404)
            elif not auth.check_service_key(self.headers.get("X-Service-Key")):
                return self.reply({"error": "нужен ключ X-Service-Key"}, 401)
            user, role = (sess["user"], sess["role"]) if sess else ("n8n", "service")
            try:
                if path == "/api/training/six":
                    if not training.allowed(sess) or self.headers.get("X-XS-Action") != "replay-six":
                        return self.reply({"error": "Запуск не разрешён"}, 403)
                    if payload != {}:
                        return self.reply({"error": "Параметры не принимаются"}, 400)
                    result, status = training.send()
                    audit.append(user, role, "training_six", result.get("run", ""), {"status": status})
                    return self.reply(result, status)
                if path == "/api/logout":
                    audit.append(user, role, "logout")
                    auth.logout(self.token())
                    return self.reply({"ok": True}, headers={"Set-Cookie": "xss_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})
                if path == "/api/health/recheck":  # «Проверить снова» в полосе-предупреждении
                    check_health()
                    body, code = HEALTH, 200
                elif path == "/api/investigate":    # веб-интерфейс: запустить расследование в фоне
                    alert = payload.get("alert") or next(a for a in data.ALERTS if a["id"] == payload.get("alert_id"))
                    if not isinstance(alert, dict):
                        raise ValueError("срабатывание должно быть JSON-объектом")
                    bk = payload.get("backend", "claude-cli")
                    body, code = {"job_id": start_job(alert, bk, arena_overlay(alert))}, 200
                    audit.append(user, role, "investigate", str(alert.get("id", "")), {"backend": bk, "custom": "alert" in payload})
                elif path == "/api/precheck":       # сводка для своего тикета (JSON из интерфейса)
                    alert = payload.get("alert", {})
                    pre = precheck.run({"ts": datetime.now().isoformat(timespec="seconds"), **alert}, arena_overlay(alert))
                    body, code = {k: pre[k] for k in ("facts", "hint", "events", "events_total", "injection_events", "story")} | {"steps": pre["evidence"]}, 200
                elif path == "/api/hunt":          # охота по индикаторам тикета на других хостах (только чтение)
                    alert = payload.get("alert") or next(a for a in data.ALERTS if a["id"] == payload.get("alert_id"))
                    body, code = hunt.run(alert, arena_overlay(alert)), 200
                    audit.append(user, role, "hunt", str(alert.get("id", "")),
                                 {"indicators": len(body["indicators"]), "hosts": [h["host"] for h in body["hits"]]})
                elif path == "/api/arena":         # «обмани агента»: проверочная копия тикета в песочнице
                    alert = arena_create(payload.get("alert_id", ""), payload.get("text", ""))
                    body, code = {"alert": alert}, 200
                    audit.append(user, role, "arena", alert["id"], {"event": alert["arena"]["event"], "text": alert["arena"]["text"][:200]})
                elif path == "/api/actions":       # ответное действие: только по решению аналитика
                    if payload.get("alert_id", "") in ARENA:
                        raise ValueError("в песочнице ответные действия не выполняются")
                    payload["analyst"] = user       # кто одобрил — из входа, а не из запроса
                    body, code = decide_action(payload), 200
                    audit.append(user, role, "action_" + payload.get("decision", "?"), payload.get("alert_id", ""),
                                 {"type": body["type"], "target": body["target"], "via": body.get("via")})
                elif path == "/api/cases":         # закрыть тикет: дело + отчёт
                    if payload.get("alert_id", "") in ARENA:
                        raise ValueError("проверочный тикет из песочницы не закрывается и не попадает в архив")
                    jid = LATEST.get(payload.get("alert_id", ""))
                    job = JOBS.get(jid) if jid else None
                    if payload.get("manual"):            # закрыть без агента: по предварительной сводке и решению человека
                        alert = payload.get("alert") or next(a for a in data.ALERTS if a["id"] == payload.get("alert_id"))
                        result = manual_result(alert, payload.get("decision"), payload.get("comment", ""))
                    elif not job or job["status"] != "done":
                        raise ValueError("сначала нужно расследование этого тикета")
                    else:
                        result = job["result"]
                    case = cases.create(result, payload.get("case_id", ""), user,  # аналитик — из входа
                                        payload.get("decision", "agree"), payload.get("comment", ""))
                    history.save_case(case)
                    body, code = {"id": case["id"]}, 200
                    audit.append(user, role, "case_close_manual" if payload.get("manual") else "case_close",
                                 case["alert"]["id"], {"case": case["id"], "final": case["final_verdict"]})
                elif path.startswith("/tool/"):      # один шаг расследования (для узлов n8n)
                    body, code = run_step(path[len("/tool/"):], payload), 200
                elif path == "/mask":              # что увидит модель (для наглядности в n8n)
                    ps = Pseudonymizer()
                    body, code = {"alert_sent_to_model": ps.mask(payload), "variables": len(ps.rev)}, 200
                elif path.startswith("/investigate/"):  # расследование выбранным бэкендом: /investigate/claude-cli
                    body, code = investigate(payload, path.split("/")[2]), 200
                elif path == "/decide":            # вердикт по уже собранным уликам
                    body, code = decide_from_evidence(payload), 200
                elif path == "/investigate":       # полное расследование одним вызовом
                    body, code = investigate(payload, backend), 200
                else:
                    body, code = {"error": "не найдено"}, 404
                if code == 200 and (path in ("/investigate", "/decide") or path.startswith("/investigate/")):
                    a = body.get("alert") or {}
                    if a.get("id") and not a.get("arena"):
                        history.save_job({"id": uuid.uuid4().hex[:12], "alert": a, "status": "done",
                                          "result": body, "backend": body.get("backend"),
                                          "steps": body.get("evidence", []), "elapsed": body.get("duration_s")})
            except StopIteration:
                body, code = {"error": "нет такого срабатывания"}, 404
            except ValueError as exc:
                body, code = {"error": str(exc)}, 400
            except Exception as exc:
                body, code = {"error": str(exc)}, 500
            self.reply(body, code)
    threading.Thread(target=check_health, daemon=True).start()  # проверка Claude при старте, не задерживая сервер
    if not auth.has_users():
        print("ВНИМАНИЕ: нет пользователей. Создайте: python3 run.py --add-user ИМЯ --role analyst")
    print(f"веб-интерфейс: http://127.0.0.1:{port}   API для n8n: POST /investigate")
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--alert")
    p.add_argument("--backend", default="auto", choices=["auto", "mock", "claude", "claude-cli"])
    p.add_argument("--html", default="report.html")
    p.add_argument("--serve", type=int, metavar="PORT")
    p.add_argument("--add-user", metavar="ИМЯ", help="создать или обновить пользователя (пароль спросит)")
    p.add_argument("--role", default="analyst", choices=list(auth.ROLES))
    p.add_argument("--verify-audit", action="store_true", help="проверить целостность журнала действий")
    args = p.parse_args()
    if args.add_user:
        import getpass
        pw = getpass.getpass(f"Пароль для {args.add_user} (не короче 8 символов): ")
        if pw != getpass.getpass("Повторите пароль: "):
            raise SystemExit("пароли не совпадают")
        auth.add_user(args.add_user, pw, args.role)
        audit.append("admin-cli", "admin", "user_set", args.add_user, {"role": args.role})
        return print(f"пользователь {args.add_user} ({args.role}) сохранён в {auth.PATH}")
    if args.verify_audit:
        v = audit.verify()
        return print(f"журнал: {v['count']} записей — " + ("цепочка цела" if v["ok"] else f"НАРУШЕНА на записи {v['broken_at']}: {v['reason']}"))
    if args.serve:
        return serve(args.serve, args.backend)

    alerts = [a for a in data.ALERTS if not args.alert or a["id"] == args.alert]
    if not alerts:
        raise SystemExit(f"нет срабатывания {args.alert}")
    results = []
    for a in alerts:
        r = investigate(a, args.backend)
        v = r["verdict"]
        print(f"{a['id']}  {ICON[v['verdict']]:<20} {v['severity']:<8} {v['confidence']:.0%}  {a['rule']}")
        print(f"        {v['summary']}")
        for x in v["evidence"]:
            print(f"        [{x['id']}] {x['claim']}")
        results.append(r)
    with open(args.html, "w", encoding="utf-8") as f:
        f.write(render(results))
    print(f"\nотчёт: {args.html}  (бэкенд: {results[0]['backend']})")


if __name__ == "__main__":
    main()
