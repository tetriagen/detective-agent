"""Вход и роли.

Пользователи — в config/users.json (путь можно задать XSS_USERS). Пароль хранится только как хеш scrypt с солью.
Сессии — в памяти сервера (перезапуск = выход для всех), токен в cookie HttpOnly + SameSite=Strict.
Защита от подбора: 5 неудачных попыток для одного имени — блокировка на 5 минут.

Роли:
  analyst — запускает агента, решает по ответным действиям, закрывает тикеты;
  viewer  — только смотрит тикеты, архив, точность и журнал.
"""
import hashlib
import hmac
import json
import os
import pathlib
import secrets
import threading
import time

KEY_PATH = pathlib.Path(__file__).resolve().parent.parent / "config" / "service.key"
PATH = pathlib.Path(os.environ.get("XSS_USERS") or pathlib.Path(__file__).resolve().parent.parent / "config" / "users.json")
ROLES = ("analyst", "viewer")
SESSION_TTL = 12 * 3600
MAX_FAILS, LOCK_SECONDS, FAIL_WINDOW = 5, 300, 600
SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1, "dklen": 32}

_lock = threading.Lock()
_sessions: dict[str, dict] = {}         # токен -> {user, role, expires}
_fails: dict[str, list[float]] = {}     # имя -> времена неудачных попыток
_locked_until: dict[str, float] = {}


def _load() -> dict:
    try:
        return json.loads(PATH.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _hash(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)


def service_key() -> str:
    """Ключ для служебных адресов (n8n): XSS_SERVICE_KEY или config/service.key, при первом запуске создаётся сам."""
    if key := os.environ.get("XSS_SERVICE_KEY", "").strip():
        return key
    KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_urlsafe(32))
    except FileExistsError:
        pass
    key = KEY_PATH.read_text(encoding="utf-8").strip()
    if not key:
        raise RuntimeError(f"пустой ключ в {KEY_PATH} — удалите файл, он создастся заново")
    return key


def check_service_key(value: str | None) -> bool:
    return hmac.compare_digest((value or "").encode(), service_key().encode())


def has_users() -> bool:
    return bool(_load())


def add_user(name: str, password: str, role: str):
    name = name.strip()
    if not name or not name.replace(".", "").replace("-", "").replace("_", "").isalnum() or len(name) > 40:
        raise ValueError("имя: 1–40 символов, буквы, цифры, точка, дефис, подчёркивание")
    if role not in ROLES:
        raise ValueError(f"роль: {', '.join(ROLES)}")
    if len(password) < 8:
        raise ValueError("пароль: не короче 8 символов")
    salt = secrets.token_bytes(16)
    with _lock:
        users = _load()
        users[name] = {"role": role, "salt": salt.hex(), "hash": _hash(password, salt).hex()}
        PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(users, ensure_ascii=False, indent=1), encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(PATH)


def login(name: str, password: str) -> tuple[str | None, str]:
    """Вернуть (токен сессии, сообщение). Токен None — вход не удался."""
    now = time.time()
    name = (name or "").strip()
    with _lock:
        if _locked_until.get(name, 0) > now:
            return None, f"слишком много попыток, подождите {int(_locked_until[name] - now) // 60 + 1} мин"
        user = _load().get(name)
        # хеш считаем и для несуществующего имени — время ответа не выдаёт, есть ли такой пользователь
        salt = bytes.fromhex(user["salt"]) if user else b"\0" * 16
        ok = hmac.compare_digest(_hash(password or "", salt), bytes.fromhex(user["hash"]) if user else b"\1" * 32)
        if not (user and ok):
            fails = [t for t in _fails.get(name, []) if now - t < FAIL_WINDOW] + [now]
            _fails[name] = fails
            if len(fails) >= MAX_FAILS:
                _locked_until[name] = now + LOCK_SECONDS
                _fails[name] = []
            return None, "неверное имя или пароль"
        _fails.pop(name, None)
        token = secrets.token_urlsafe(32)
        _sessions[token] = {"user": name, "role": user["role"], "expires": now + SESSION_TTL}
        return token, "ok"


def session(token: str | None) -> dict | None:
    if not token:
        return None
    with _lock:
        s = _sessions.get(token)
        if not s or s["expires"] < time.time():
            _sessions.pop(token, None)
            return None
        return s


def logout(token: str | None):
    with _lock:
        _sessions.pop(token or "", None)
