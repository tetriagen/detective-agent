"""Маскирование чувствительных данных перед отправкой в LLM и обратная подстановка для аналитика.

Хосты, пользователи, IP, почта, домены и устройства заменяются переменными вида HOST_1, USER_2, IP_EXT_1.
Таблица соответствия живёт только в памяти одного расследования и никуда не отправляется.

    модель видит:      alert / результаты инструментов  -> mask()
    инструменты берут: аргументы от модели              -> restore()  (реальные значения)
    аналитик L2 видит: вердикт и улики                  -> restore()
"""
import ipaddress
import re

# Поле -> тип переменной. Значения других полей маскируются только если совпали с уже найденными.
KEYS = {"host": "HOST", "name": "HOST", "user": "USER", "device": "DEVICE", "domain": "DOMAIN", "sender": "EMAIL",
        "ip": "IP", "src_ip": "IP", "client_ip": "IP",
        "client_name": "DEVICE", "ptr": "DOMAIN", "query": "DOMAIN", "hostname": "HOST"}
# Общие имена учёток несут смысл («перебор root») и не идентифицируют человека — оставляем как есть.
GENERIC_USERS = {"root", "admin", "administrator", "ubuntu", "guest", "system", "test",
                 # словарные и служебные имена из перебора паролей: не идентифицируют человека, а для анализа полезны
                 "user", "support", "oracle", "postgres", "mysql", "ftp", "ftpuser", "pi", "git", "ubnt", "www", "nagios",
                 "default", "operator", "anonymous", "uucp", "vnc", "cisco", "monitor", "api", "boot", "sshd", "redhat",
                 "webmaster", "test1", "test2", "local service", "network service", "deploy",
                 # системные учётки Linux: владельцы процессов на узле
                 "syslog", "daemon", "nobody", "www-data", "messagebus", "wazuh"}
# Служебные значения вместо идентификатора — маскировать нечего.
PLACEHOLDERS = {"unknown", "none", "n/a", "-", "null", "undefined", "nil", "nan", "true", "false", "empty", "(пусто)"}

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
PATH_USER = re.compile(r"(?:[A-Za-z]:\\{1,2}Users\\{1,2}|/home/)([^\\/\s\"']+)", re.I)
PATH_GENERIC = {"public", "default", "all users", "default user"}
TOKEN = re.compile(r"\b(?:HOST|USER|DEVICE|DOMAIN|EMAIL|IP_INT|IP_EXT)_\d+\b")

NOTE = ("Идентификаторы (хосты, пользователи, IP, домены, почта, устройства) заменены переменными вида HOST_1, USER_1, "
        "IP_EXT_1 (IP_INT — внутренний адрес, IP_EXT — внешний). Используй их как есть в ответах и в аргументах инструментов; "
        "не пытайся угадать исходные значения.")


class Pseudonymizer:
    def __init__(self):
        self.fwd: dict[str, str] = {}   # реальное значение -> переменная
        self.rev: dict[str, str] = {}   # переменная -> реальное значение
        self._counts: dict[str, int] = {}
        self._rx = None
        self.reserved: set[str] = set()  # слова из инструкции модели: общие слова, не данные — не маскируются

    def reserve(self, text: str):
        """Слова из инструкции и схемы (VPN, secops, user…) не считаются чувствительными: иначе модель, передав
        такое слово как имя пользователя, «превратит» его в данные, и защита от утечек сработает ложно."""
        self.reserved |= {w.lower() for w in re.findall(r"[\w.-]+", text)}

    # ---------- регистрация ----------
    def _reg(self, value: str, kind: str):
        value = value.strip()
        if not value or value in self.fwd or value.lower() in PLACEHOLDERS or value.lower() in self.reserved:
            return
        if TOKEN.fullmatch(value):  # уже переменная (например, модель сослалась на несуществующую USER_1) — не реальные данные
            return
        if kind == "USER" and value.lower() in GENERIC_USERS:
            return
        if kind in ("USER", "HOST", "DEVICE") and (len(value) < 3 or value.isdigit()):
            return  # «0», «123» не идентифицируют и совпадают с числами в запросе
        if IPV4.fullmatch(value):
            kind = "IP"
        if kind == "IP":
            try:
                kind = "IP_INT" if ipaddress.ip_address(value).is_private else "IP_EXT"
            except ValueError:
                return
        if kind == "EMAIL":
            self._reg(value.split("@", 1)[1], "DOMAIN")
        n = self._counts[kind] = self._counts.get(kind, 0) + 1
        tok = f"{kind}_{n}"
        self.fwd[value], self.rev[tok] = tok, value
        self._rx = None

    def _scan(self, obj, key=None):
        if isinstance(obj, dict):
            for k, v in obj.items():
                self._scan(v, k)
        elif isinstance(obj, list):
            for v in obj:
                self._scan(v, key)
        elif isinstance(obj, str):
            if key in KEYS:
                self._reg(obj, KEYS[key])
            for m in EMAIL.findall(obj):
                self._reg(m, "EMAIL")
            for m in IPV4.findall(obj):
                self._reg(m, "IP")
            for m in PATH_USER.findall(obj):  # C:\\Users\\<имя>\\… и /home/<имя>/… — имя пользователя внутри пути
                if m.lower() not in PATH_GENERIC:
                    self._reg(m, "USER")

    # ---------- замена ----------
    def _regex(self):
        if self._rx is None:
            vals = sorted(self.fwd, key=len, reverse=True)  # длинные первыми: почта раньше домена
            self._rx = re.compile(r"(?<![\w.-])(?:%s)(?![\w-])" % "|".join(map(re.escape, vals))) if vals else False
        return self._rx

    def _mask_str(self, s: str) -> str:
        rx = self._regex()
        return rx.sub(lambda m: self.fwd[m.group(0)], s) if rx else s

    def _walk(self, obj, fn):
        if isinstance(obj, dict):
            return {k: self._walk(v, fn) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._walk(v, fn) for v in obj]
        return fn(obj) if isinstance(obj, str) else obj

    def mask(self, obj):
        """Реальные значения -> переменные (всё, что уходит в модель)."""
        self._scan(obj)
        return self._walk(obj, self._mask_str)

    def restore(self, obj):
        """Переменные -> реальные значения (аргументы инструментов, вердикт для аналитика)."""
        return self._walk(obj, lambda s: TOKEN.sub(lambda m: self.rev.get(m.group(0), m.group(0)), s))

    # ---------- страховка ----------
    def assert_clean(self, text: str):
        """Закрытая по умолчанию проверка: исходящий текст не содержит ни одного известного реального значения."""
        rx = self._regex()
        m = rx and rx.search(text)
        if m:
            raise RuntimeError(f"утечка чувствительных данных в запросе к модели: {self.fwd[m.group(0)]}")
