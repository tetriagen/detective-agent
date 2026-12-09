#!/usr/bin/env python3
"""Генерирует n8n/workflow_actions.json: исполнитель ответных действий (демо-заглушки межсетевого экрана, EDR и AD).

Агент вызывает POST /webhook/response-action только после одобрения аналитиком.
В настоящем SOC на месте узлов Set стоят HTTP-запросы к API межсетевого экрана, EDR и каталога пользователей."""
import json
import pathlib

nodes, conns = [], {}


def add(name, type_, params, x, y, ver=1, **extra):
    nodes.append({"id": f"n{len(nodes) + 1}", "name": name, "type": type_, "typeVersion": ver,
                  "position": [x, y], "parameters": params, **extra})


def link(a, b, out=0):
    conns.setdefault(a, {"main": []})
    while len(conns[a]["main"]) <= out:
        conns[a]["main"].append([])
    conns[a]["main"][out].append({"node": b, "type": "main", "index": 0})


WH = "Одобренное действие"
add(WH, "n8n-nodes-base.webhook", {"httpMethod": "POST", "path": "response-action", "responseMode": "lastNode", "options": {}},
    0, 240, 2, webhookId="detective-response-action")


def rule(key, value, i):
    return {"outputKey": key, "renameOutput": True, "conditions": {
        "options": {"caseSensitive": True, "leftValue": "", "typeValidation": "strict"}, "combinator": "and",
        "conditions": [{"id": f"c{i}", "leftValue": "={{ $json.body.type }}", "rightValue": value,
                        "operator": {"type": "string", "operation": "equals"}}]}}


add("Тип действия?", "n8n-nodes-base.switch", {"rules": {"values": [
    rule("блокировка IP", "block_ip", 1), rule("изоляция хоста", "isolate_host", 2), rule("сброс учётки", "reset_credentials", 3)]},
    "options": {}}, 260, 240, 3)
link(WH, "Тип действия?")

ACTIONS = [
    ("Межсетевой экран (заглушка)", "Межсетевой экран", "=IP {{ $json.body.target }} заблокирован на периметре (тикет {{ $json.body.alert_id }}, одобрил {{ $json.body.approved_by }})", 80),
    ("EDR: изоляция (заглушка)", "EDR", "=Хост {{ $json.body.target }} изолирован от сети, канал EDR сохранён (тикет {{ $json.body.alert_id }})", 240),
    ("AD: сброс учётки (заглушка)", "Active Directory", "=Учётка {{ $json.body.target }}: пароль сброшен, все сессии завершены (тикет {{ $json.body.alert_id }})", 400),
]
for i, (name, system, msg, y) in enumerate(ACTIONS):
    add(name, "n8n-nodes-base.set", {"assignments": {"assignments": [
        {"id": "s1", "name": "status", "value": "done", "type": "string"},
        {"id": "s2", "name": "system", "value": system, "type": "string"},
        {"id": "s3", "name": "message", "value": msg, "type": "string"}]}, "options": {}}, 540, y, 3.4)
    link("Тип действия?", name, i)

add("Заметка", "n8n-nodes-base.stickyNote", {"content": "## Ответные действия\nВызывается агентом только после одобрения аналитиком. "
    "Здесь заглушки: в проде — HTTP-запросы к API межсетевого экрана, EDR и AD.", "width": 520, "height": 120, "color": 4}, 0, 20)

pathlib.Path(__file__).with_name("workflow_actions.json").write_text(json.dumps(
    {"id": "DetectiveActions", "name": "Detective Agent — ответные действия", "nodes": nodes, "connections": conns,
     "settings": {"executionOrder": "v1"}}, ensure_ascii=False, indent=2), encoding="utf-8")
print("workflow_actions.json:", len(nodes), "узлов")
