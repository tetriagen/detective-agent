#!/usr/bin/env python3
"""Генерирует n8n/workflow_claude.json: Claude сам выбирает шаги расследования, данные маскируются перед отправкой в модель."""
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


def note(text, x, y, w, h, color=7):
    add("Заметка " + str(len(nodes)), "n8n-nodes-base.stickyNote", {"content": text, "width": w, "height": h, "color": color}, x, y)


body = f"$('{WH}').item.json.body"
add(WH, "n8n-nodes-base.webhook", {"httpMethod": "POST", "path": "alert-claude", "responseMode": "lastNode", "options": {}},
    0, 240, 2, webhookId="detective-claude")

add("1. Маскирование (что увидит модель)", "n8n-nodes-base.httpRequest", {
    **KEY, "method": "POST", "url": f"{AGENT}/mask", "sendBody": True, "specifyBody": "json",
    "jsonBody": "={{ JSON.stringify(%s) }}" % body, "options": {}}, 280, 240, 4.2)

add("2. ИИ-агент (Claude)", "n8n-nodes-base.httpRequest", {
    **KEY, "method": "POST", "url": f"{AGENT}/investigate/claude-cli", "sendBody": True, "specifyBody": "json",
    "jsonBody": "={{ JSON.stringify(%s) }}" % body, "options": {"timeout": 240000}}, 580, 240, 4.2)

add("3. Ход расследования", "n8n-nodes-base.set", {"includeOtherFields": True, "assignments": {"assignments": [
    {"id": "s1", "name": "steps", "type": "string",
     "value": "={{ $json.evidence.map(e => e.id + ' ' + e.tool).join(' → ') }}"},
    {"id": "s2", "name": "model_saw", "type": "string",
     "value": "={{ JSON.stringify($json.privacy.alert_sent_to_model) }}"}]}, "options": {}}, 880, 240, 3.4)


def rule(key, value, i):
    return {"outputKey": key, "renameOutput": True, "conditions": {
        "options": {"caseSensitive": True, "leftValue": "", "typeValidation": "strict"}, "combinator": "and",
        "conditions": [{"id": f"c{i}", "leftValue": "={{ $json.verdict.verdict }}", "rightValue": value,
                        "operator": {"type": "string", "operation": "equals"}}]}}


add("4. Вердикт?", "n8n-nodes-base.switch", {"rules": {"values": [
    rule("угроза", "true_positive", 1), rule("ложное", "false_positive", 2), rule("нужен аналитик", "needs_review", 3)]},
    "options": {}}, 1160, 240, 3)


def out(name, action, text, y):
    add(name, "n8n-nodes-base.set", {"includeOtherFields": True, "assignments": {"assignments": [
        {"id": "a1", "name": "action", "value": action, "type": "string"},
        {"id": "a2", "name": "message", "value": text, "type": "string"}]}, "options": {}}, 1440, y, 3.4)


out("Эскалация (сюда Telegram/Slack)", "ESCALATE",
    "=🔴 УГРОЗА [{{ $json.alert.id }}] {{ $json.alert.rule }}\n{{ $json.verdict.summary }}\n"
    "Действия: {{ $json.verdict.recommended_actions.join('; ') }}", 100)
out("Автозакрытие", "AUTO_CLOSE", "=🟢 Закрыто автоматически [{{ $json.alert.id }}]: {{ $json.verdict.summary }}", 240)
out("Очередь аналитика", "HUMAN_REVIEW",
    "=🟡 Нужен аналитик [{{ $json.alert.id }}] {{ $json.alert.rule }}\n{{ $json.verdict.summary }}", 380)
for i, t in enumerate(["Эскалация (сюда Telegram/Slack)", "Автозакрытие", "Очередь аналитика"]):
    link("4. Вердикт?", t, i)

chain = [WH, "1. Маскирование (что увидит модель)", "2. ИИ-агент (Claude)", "3. Ход расследования", "4. Вердикт?"]
for a, b in zip(chain, chain[1:]):
    link(a, b)

note("## Как читать\nСлева направо. Узел 1 показывает алерт так, как его увидит модель: хосты, пользователи и IP заменены "
     "переменными (HOST_1, USER_1, IP_EXT_1). Узел 2 — сам агент: Claude выбирает, какие инструменты вызвать. "
     "Вердикт возвращается уже с настоящими именами для аналитика.", 0, 20, 560, 170, 4)
note("## Узел 2 — один вызов, много шагов\nВнутри Claude 3–4 раза обращается к инструментам. "
     "Узел 3 раскладывает его путь в поле steps, например «E1 get_asset → E2 ip_reputation → …».", 580, 380, 560, 130, 5)

pathlib.Path(__file__).with_name("workflow_claude.json").write_text(json.dumps(
    {"id": "ClaudeDetective1", "name": "Detective Agent — Claude (с маскированием)", "nodes": nodes, "connections": conns,
     "settings": {"executionOrder": "v1"}}, ensure_ascii=False, indent=2), encoding="utf-8")
print("workflow_claude.json:", len(nodes), "узлов")
