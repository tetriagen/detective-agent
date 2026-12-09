"""Журнал действий — цепочка хешей.

Каждая запись — строка JSON в audit/audit.log (путь можно задать XSS_AUDIT). В записи хранится хеш предыдущей,
а её собственный хеш считается от содержимого вместе с этим полем. Правка, удаление или перестановка записи
задним числом ломает цепочку, и verify() показывает, с какой записи. Ограничение: обрезку журнала с конца
цепочка сама не заметит — для этого последний хеш стоит периодически сохранять вне сервера.
"""
import hashlib
import json
import os
import pathlib
import threading
from datetime import datetime

PATH = pathlib.Path(os.environ.get("XSS_AUDIT") or pathlib.Path(__file__).resolve().parent.parent / "audit" / "audit.log")
GENESIS = "0" * 64
_lock = threading.Lock()


def _digest(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _last_hash() -> tuple[str, int]:
    try:
        lines = PATH.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return GENESIS, 0
    lines = [ln for ln in lines if ln.strip()]
    if not lines:
        return GENESIS, 0
    last = json.loads(lines[-1])
    return last["hash"], last["n"]


def append(user: str, role: str, action: str, target: str = "", details: dict | None = None) -> dict:
    with _lock:
        prev, n = _last_hash()
        entry = {"n": n + 1, "ts": datetime.now().isoformat(timespec="seconds"), "user": user, "role": role,
                 "action": action, "target": target, "details": details or {}, "prev": prev}
        entry["hash"] = _digest(entry)
        PATH.parent.mkdir(parents=True, exist_ok=True)
        with PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry


def read(limit: int = 300) -> list[dict]:
    try:
        lines = [ln for ln in PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    except FileNotFoundError:
        return []
    return [json.loads(ln) for ln in lines[-limit:]][::-1]


def verify() -> dict:
    """{"ok": bool, "count": N, "broken_at": номер первой испорченной записи или None, "reason": текст}"""
    try:
        lines = [ln for ln in PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    except FileNotFoundError:
        return {"ok": True, "count": 0, "broken_at": None, "reason": None}
    prev = GENESIS
    for i, ln in enumerate(lines, 1):
        try:
            e = json.loads(ln)
        except json.JSONDecodeError:
            return {"ok": False, "count": len(lines), "broken_at": i, "reason": "запись повреждена"}
        if e.get("n") != i:
            return {"ok": False, "count": len(lines), "broken_at": i, "reason": "нарушен порядок или удалена запись"}
        if e.get("prev") != prev:
            return {"ok": False, "count": len(lines), "broken_at": i, "reason": "не совпадает ссылка на предыдущую запись"}
        if e.get("hash") != _digest(e):
            return {"ok": False, "count": len(lines), "broken_at": i, "reason": "содержимое записи изменено"}
        prev = e["hash"]
    return {"ok": True, "count": len(lines), "broken_at": None, "reason": None}
