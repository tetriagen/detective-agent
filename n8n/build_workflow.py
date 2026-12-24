#!/usr/bin/env python3
"""Генерирует n8n/workflow.json: каждый шаг расследования — отдельный узел, чтобы было видно, что делает агент."""
import json
import pathlib

AGENT = "http://127.0.0.1:8080"
KEY = {"sendHeaders": True, "headerParameters": {"parameters": [{"name": "X-Service-Key", "value": "={{ $env.XSS_SERVICE_KEY }}"}]}}   # ключ передаёт start.sh
WH = "Срабатывание"
nodes, conns = [], {}


def add(name, type_, params, x, y, ver=1, **extra):
    nodes.append({"id": f"n{len(nodes) + 1}", "name": name, "type": type_, "typeVersion": ver,
                  "position": [x, y], "parameters": params, **extra})


def link(a, b, out=0):
    conns.setdefault(a, {"main": []})
    while len(conns[a]["main"]) <= out:
        conns[a]["main"].append([])
    conns[a]["main"][out].append({"node": b, "type": "main", "index": 0})


def step(name, tool, eid, args_js, x):
    add(name, "n8n-nodes-base.httpRequest", {
        **KEY, "method": "POST", "url": f"{AGENT}/tool/{tool}", "sendBody": True, "specifyBody": "json",
        "jsonBody": "={{ JSON.stringify({eid: '%s', args: %s }) }}" % (eid, args_js), "options": {}}, x, 200, 4.2)


def note(text, x, y, w, h, color=7):
    add("Заметка " + str(len(nodes)), "n8n-nodes-base.stickyNote", {"content": text, "width": w, "height": h, "color": color}, x, y)


body = f"$('{WH}').item.json.body"
add(WH, "n8n-nodes-base.webhook", {"httpMethod": "POST", "path": "alert", "responseMode": "lastNode", "options": {}},
    0, 200, 2, webhookId="detective-alert")
step("1. Актив", "get_asset", "E1", f"{{host: {body}.host, at: {body}.ts}}", 260)
step("2. Пользователь", "user_profile", "E2", f"{{user: {body}.user}}", 520)
step("3. События", "search_events", "E3", f"{{host: {body}.host, user: {body}.user, ip: {body}.src_ip}}", 780)
ip_js = f"{body}.src_ip || $('3. События').item.json.result.by_type.net_conn?.samples?.[0]?.ip || ''"
step("4. Репутация IP", "ip_reputation", "E4", f"{{ip: {ip_js}}}", 1040)
add("5. Вердикт (аналитик)", "n8n-nodes-base.httpRequest", {
    **KEY, "method": "POST", "url": f"{AGENT}/decide", "sendBody": True, "specifyBody": "json",
    "jsonBody": "={{ JSON.stringify({alert: %s, evidence: [$('1. Актив').item.json, $('2. Пользователь').item.json, "
                "$('3. События').item.json, $('4. Репутация IP').item.json]}) }}" % body, "options": {}}, 1300, 200, 4.2)


def rule(key, value, i):
    return {"outputKey": key, "renameOutput": True, "conditions": {
        "options": {"caseSensitive": True, "leftValue": "", "typeValidation": "strict"}, "combinator": "and",
        "conditions": [{"id": f"c{i}", "leftValue": "={{ $json.verdict.verdict }}", "rightValue": value,
                        "operator": {"type": "string", "operation": "equals"}}]}}


add("Вердикт?", "n8n-nodes-base.switch", {"rules": {"values": [
    rule("угроза", "true_positive", 1), rule("ложное", "false_positive", 2), rule("нужен аналитик", "needs_review", 3)]},
    "options": {}}, 1560, 200, 3)


def out(name, action, text, y):
    add(name, "n8n-nodes-base.set", {"includeOtherFields": True, "assignments": {"assignments": [
        {"id": "a1", "name": "action", "value": action, "type": "string"},
        {"id": "a2", "name": "message", "value": text, "type": "string"}]}, "options": {}}, 1840, y, 3.4)


out("Эскалация (сюда Telegram/Slack)", "ESCALATE",
    "=🔴 УГРОЗА [{{ $json.alert.id }}] {{ $json.alert.rule }}\n{{ $json.verdict.summary }}\n"
    "Действия: {{ $json.verdict.recommended_actions.join('; ') }}", 60)
out("Автозакрытие", "AUTO_CLOSE", "=🟢 Закрыто автоматически [{{ $json.alert.id }}]: {{ $json.verdict.summary }}", 200)
out("Очередь аналитика", "HUMAN_REVIEW",
    "=🟡 Нужен аналитик [{{ $json.alert.id }}] {{ $json.alert.rule }}\n{{ $json.verdict.summary }}", 340)
for i, t in enumerate(["Эскалация (сюда Telegram/Slack)", "Автозакрытие", "Очередь аналитика"]):
    link("Вердикт?", t, i)

chain = [WH, "1. Актив", "2. Пользователь", "3. События", "4. Репутация IP", "5. Вердикт (аналитик)", "Вердикт?"]
for a, b in zip(chain, chain[1:]):
    link(a, b)

note("## Как читать\nСлева направо — расследование. Каждая улика получает id (E1…E4); "
     "вердикт обязан ссылаться на них, иначе отклоняется. Кликните на узел → вкладка Output.", 0, 0, 480, 140, 4)
note("## Шаги 1–4: сбор улик\nКаждый шаг — вызов инструмента агента. Смотрите, что именно вернул каждый.", 260, 340, 1020, 110, 5)
note("## Шаг 5: решение\nСейчас правила (mock). Здесь же может стоять LLM — тогда агент сам выбирает шаги.", 1300, 340, 480, 110, 6)

pathlib.Path(__file__).with_name("workflow.json").write_text(json.dumps(
    {"id": "5Bnrx8UQ0q79nvO4", "name": "Detective Agent — разбор срабатываний", "nodes": nodes, "connections": conns,
     "settings": {"executionOrder": "v1"}}, ensure_ascii=False, indent=2), encoding="utf-8")
print("workflow.json:", len(nodes), "узлов")
