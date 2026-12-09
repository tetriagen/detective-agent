"""Проверка утверждений вердикта по сырым данным улик (без LLM).

Из каждого утверждения извлекаются проверяемые факты: IP, время, даты, номера событий, имена
(хосты, учётки, файлы, домены) и числа. Каждый факт ищется в результате той улики, на которую ссылается
утверждение. Итог по утверждению:
  ok          — все факты есть в указанной улике;
  other       — факт есть в данных, но в другой улике (неточная ссылка);
  unsupported — факта нет ни в одной улике: модель его придумала или посчитала неверно.
"""
import itertools
import re
from datetime import datetime

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ISO_TS = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2}))?)?\b")
TIME = re.compile(r"(?<![\d:])([01]?\d|2[0-3]):([0-5]\d)(?::([0-5]\d))?(?![\d:])")
DAY_MONTH_NUM = re.compile(r"(?<![\d.])([0-3]?\d)\.([01]\d)(?![\d.])")
MONTHS = ["январ", "феврал", "март", "апрел", "ма", "июн", "июл", "август", "сентябр", "октябр", "ноябр", "декабр"]
DAY_MONTH_WORD = re.compile(r"\b([0-3]?\d)(?:\s*[–-]\s*([0-3]?\d))?\s+(январ|феврал|март|апрел|ма[яй]|июн|июл|август|сентябр|октябр|ноябр|декабр)\w*", re.I)
EVENT_ID = re.compile(r"\bev-\d{3,}\b")
IDENT = re.compile(r"(?<![\w.\-\\/])[A-Za-z0-9_]+(?:[.\-_\\/][A-Za-z0-9_]+)+(?![\w\-])")
TOKEN = re.compile(r"\b(?:HOST|USER|DEVICE|DOMAIN|EMAIL|IP_INT|IP_EXT)_\d+\b")
NUMBER = re.compile(r"(?<![\w.,:%])(\d+(?:[.,]\d+)?)(?![\w%]|[.,]\d)")
UNIT = re.compile(r"\s*(сек|с\b|минут|мин|час|дн|день|дня|недел|мб|mb|кб|kb|гб|gb|байт|%)", re.I)
DURATION = {"сек": 1, "с": 1, "минут": 60, "мин": 60, "час": 3600, "дн": 86400, "день": 86400, "дня": 86400, "недел": 604800}
SIZE = {"кб": 1e3, "kb": 1e3, "мб": 1e6, "mb": 1e6, "гб": 1e9, "gb": 1e9}
TRIVIAL = {0, 1}


class Corpus:
    """Всё, что можно проверить в одной улике: текст, числа, время, даты, моменты времени."""

    def __init__(self, obj):
        self.strings: list[str] = []
        self.numbers: set[float] = set()
        self._walk(obj)
        text = "\n".join(self.strings)
        self.text = text.lower()
        self.times, self.dates, self.moments = set(), set(), []
        for m in ISO_TS.finditer(text):
            y, mo, d, hh, mm, ss = m.groups()
            self.dates.add((int(d), int(mo)))
            if hh:
                self.times.add(f"{hh}:{mm}")
                self.times.add(f"{hh}:{mm}:{ss or '00'}")
                self.moments.append(datetime(int(y), int(mo), int(d), int(hh), int(mm), int(ss or 0)))
        for m in TIME.finditer(ISO_TS.sub(" ", text)):  # время вне меток: «usual_hours: 09:00–19:00»
            self.times.add(f"{int(m.group(1)):02d}:{m.group(2)}" + (f":{m.group(3)}" if m.group(3) else ""))
        # числа из текста, кроме частей дат и времени (иначе «5» совпадёт с минутой 04:35)
        for n in NUMBER.findall(ISO_TS.sub(" ", IPV4.sub(" ", text))):
            self.numbers.add(float(n.replace(",", ".")))
        derived = set()
        for v in self.numbers:
            for div in (1e3, 1e6, 1e9, 1024, 1048576):
                derived.add(round(v / div))
        self.numbers |= derived

    def _walk(self, o, key=""):
        if isinstance(o, dict):
            sums = [v for v in o.values() if isinstance(v, (int, float)) and not isinstance(v, bool)]
            if key in ("by_result", "by_day") and sums:  # сумма подсчётов: «7 запросов» = 6 отказов + 1 подтверждение
                self.numbers.add(float(sum(sums)))
            for k, v in o.items():
                self.strings.append(str(k))
                for n in re.findall(r"\d+", str(k)):  # reports_30d -> «за 30 дней»
                    self.numbers.add(float(n))
                self._walk(v, k)
        elif isinstance(o, list):
            for v in o:
                self._walk(v, key)
        elif isinstance(o, bool) or o is None:
            return
        elif isinstance(o, (int, float)):
            self.numbers.add(float(o))
            self.strings.append(str(o))
        else:
            self.strings.append(str(o))

    def durations(self) -> set[int]:
        moms = sorted(set(self.moments))[:200]
        return {abs(int((b - a).total_seconds())) for a, b in itertools.combinations(moms, 2)}


def facts(claim: str) -> list[tuple[str, str, object]]:
    """Список (вид, исходный текст, значение) проверяемых фактов из утверждения."""
    out, rest = [], claim

    def take(rx, kind, conv=lambda m: m.group(0)):
        nonlocal rest
        for m in rx.finditer(rest):
            out.append((kind, m.group(0), conv(m)))
        rest = rx.sub(" ", rest)

    take(TOKEN, "ident")
    take(IPV4, "ip")
    take(ISO_TS, "iso", lambda m: m.groups())
    take(EVENT_ID, "ident")
    take(TIME, "time", lambda m: f"{int(m.group(1)):02d}:{m.group(2)}" + (f":{m.group(3)}" if m.group(3) else ""))
    take(DAY_MONTH_WORD, "daymonth", lambda m: (m.group(1), m.group(2), m.group(3)))
    take(DAY_MONTH_NUM, "date", lambda m: (int(m.group(1)), int(m.group(2))))
    take(IDENT, "ident")
    for m in NUMBER.finditer(rest):
        unit = UNIT.match(rest, m.end())
        out.append(("number", m.group(0), (float(m.group(1).replace(",", ".")), unit.group(1).lower() if unit else "")))
    return out


def _month(word: str) -> int:
    w = word.lower()
    return next(i + 1 for i, p in enumerate(MONTHS) if w.startswith(p))


def found(kind: str, value, c: Corpus) -> bool | None:
    """True/False — найден ли факт; None — факт не проверяется (тривиальный или процент)."""
    if kind == "ident":
        return value.lower().replace("\\\\", "\\") in c.text
    if kind == "ip":
        return value in c.text
    if kind == "time":
        return value in c.times
    if kind == "iso":
        y, mo, d, hh, mm, ss = value
        ok = (int(d), int(mo)) in c.dates
        return ok and (not hh or f"{hh}:{mm}" in c.times)
    if kind == "date":
        return value in c.dates
    if kind == "daymonth":
        d1, d2, word = value
        mo = _month(word)
        return all((int(d), mo) in c.dates for d in (d1, d2) if d)
    if kind == "number":
        num, unit = value
        if unit == "%" or num in TRIVIAL:
            return None
        if num in c.numbers:
            return True
        if unit in SIZE:
            return any(abs(v / SIZE[unit] - num) <= max(1, num * .05) for v in c.numbers if v >= SIZE[unit] / 2)
        mult = next((s for u, s in DURATION.items() if unit.startswith(u)), None)
        if mult:  # «через 20 секунд»: разница между моментами в данных
            return any(abs(d - num * mult) <= mult for d in c.durations())
        return False
    return None


def check(verdict: dict, evidence: dict[str, dict]) -> dict:
    """evidence: id улики -> {"args": запрос, "result": ответ}. Возвращает сводку и статус каждого утверждения."""
    corpora = {eid: Corpus(res) for eid, res in evidence.items()}
    everything = Corpus(list(evidence.values()))
    claims = []
    for i, c in enumerate(verdict.get("evidence", [])):
        own = corpora.get(c.get("id"))
        missing, elsewhere, checked = [], [], 0
        for kind, text, value in facts(c.get("claim", "")):
            here = found(kind, value, own) if own else False
            if here is None:
                continue
            checked += 1
            if here:
                continue
            if found(kind, value, everything):
                elsewhere.append(text)
            else:
                missing.append(text)
        status = "unsupported" if missing else "other" if elsewhere else "ok"
        claims.append({"index": i, "id": c.get("id"), "status": status, "facts": checked,
                       "missing": missing, "elsewhere": elsewhere})
    n = len(claims)
    return {"claims": claims, "total": n,
            "ok": sum(x["status"] == "ok" for x in claims),
            "other": sum(x["status"] == "other" for x in claims),
            "unsupported": sum(x["status"] == "unsupported" for x in claims)}


def feedback(report: dict, verdict: dict) -> str:
    """Текст для модели: что исправить, чтобы каждое утверждение опиралось на данные."""
    lines = []
    for x in report["claims"]:
        if x["status"] == "unsupported":
            claim = verdict["evidence"][x["index"]]["claim"]
            lines.append(f"- утверждение {x['index'] + 1} ({x['id']}) «{claim[:120]}»: нет в данных: {', '.join(x['missing'])}")
    return ("Проверка фактов нашла утверждения, которых нет в результатах инструментов:\n" + "\n".join(lines) +
            "\nИсправь их: каждое число, время, IP, имя и номер события бери дословно из результатов "
            "(by_result и count дают точные подсчёты, samples — только примеры). Затем снова вызови submit_verdict.")
