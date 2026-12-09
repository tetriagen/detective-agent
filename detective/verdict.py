"""Схема вердикта и валидация: вердикт без реальных доказательств отклоняется."""
import re

VERDICTS = ("true_positive", "false_positive", "needs_review")
SEVERITIES = ("low", "medium", "high", "critical")

VERDICT_TOOL = {
    "name": "submit_verdict",
    "description": "Вынести итоговый вердикт по срабатыванию. Вызывать один раз, после сбора доказательств.",
    "input_schema": {"type": "object", "properties": {
        "verdict": {"type": "string", "enum": list(VERDICTS),
                    "description": "true_positive — реальная угроза; false_positive — безобидная активность; "
                                   "needs_review — данных недостаточно, нужен аналитик-человек"},
        "severity": {"type": "string", "enum": list(SEVERITIES)},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "summary": {"type": "string", "description": "2–3 предложения по-русски: что произошло и почему такой вывод"},
        "evidence": {"type": "array", "description": "Утверждения с привязкой к id доказательств (E1, E2, ...)",
                     "items": {"type": "object", "properties": {
                         "id": {"type": "string"}, "claim": {"type": "string"}}, "required": ["id", "claim"]}},
        "recommended_actions": {"type": "array", "items": {"type": "string"}},
        "mitre": {"type": "array", "description": "Техники MITRE ATT&CK, которые видны в данных (для false_positive — пусто)",
                  "items": {"type": "object", "properties": {
                      "id": {"type": "string", "description": "например T1059.001"},
                      "name": {"type": "string", "description": "название техники по-английски, как в ATT&CK"}},
                      "required": ["id", "name"]}},
    }, "required": ["verdict", "severity", "confidence", "summary", "evidence", "recommended_actions"]},
}

MITRE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


def validate(v: dict, evidence_ids: set[str]) -> str | None:
    """Вернуть текст ошибки или None, если вердикт корректен."""
    if v.get("verdict") not in VERDICTS:
        return f"verdict должен быть одним из {VERDICTS}"
    if v.get("severity") not in SEVERITIES:
        return f"severity должен быть одним из {SEVERITIES}"
    c = v.get("confidence")
    if not isinstance(c, (int, float)) or not 0 <= c <= 1:
        return "confidence должен быть числом от 0 до 1"
    ev = v.get("evidence") or []
    cited = {x.get("id") for x in ev}
    unknown = cited - evidence_ids
    if unknown:
        return f"ссылки на несуществующие доказательства: {sorted(unknown)}. Доступные: {sorted(evidence_ids)}"
    need = 1 if v["verdict"] == "needs_review" else 2
    if len(cited) < need:
        return f"для вердикта {v['verdict']} нужно минимум {need} разных доказательств"
    if not v.get("summary") or not v.get("recommended_actions"):
        return "нужны summary и recommended_actions"
    bad = [t.get("id") for t in v.get("mitre") or [] if not MITRE_ID.match(str(t.get("id", "")))]
    if bad:
        return f"неверный формат id техник MITRE ATT&CK: {bad} (ожидается T1234 или T1234.001)"
    return None
