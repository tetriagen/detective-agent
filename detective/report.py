"""HTML-отчёт по результатам расследований."""
import html
import json

COLORS = {"true_positive": "#ef4444", "false_positive": "#22c55e", "needs_review": "#f59e0b"}
LABELS = {"true_positive": "УГРОЗА", "false_positive": "ЛОЖНОЕ СРАБАТЫВАНИЕ", "needs_review": "НУЖЕН АНАЛИТИК"}

CSS = """body{background:#0b0b0d;color:#e8e8ea;font:15px/1.5 system-ui,sans-serif;max-width:900px;margin:32px auto;padding:0 16px}
h1{font-size:24px}.card{background:#141418;border:1px solid #26262c;border-radius:10px;padding:18px;margin:16px 0}
.badge{display:inline-block;padding:2px 10px;border-radius:99px;font-size:12px;font-weight:700;color:#000}
.muted{color:#8b8b94;font-size:13px}code,pre{background:#0b0b0d;border-radius:6px;padding:2px 6px;font-size:12px}
details{margin-top:8px}pre{padding:10px;overflow:auto}li{margin:4px 0}"""


def render(results: list[dict]) -> str:
    esc = html.escape
    cards = []
    for r in results:
        a, v = r["alert"], r["verdict"]
        ev = {e["id"]: e for e in r["evidence"]}
        claims = "".join(
            f"<li><code>{esc(x['id'])}</code> {esc(x['claim'])}"
            f"<details><summary class='muted'>сырые данные: {esc(ev[x['id']]['tool'])}</summary>"
            f"<pre>{esc(json.dumps(ev[x['id']]['result'], ensure_ascii=False, indent=1))}</pre></details></li>"
            for x in v["evidence"] if x["id"] in ev)
        pv = r.get("privacy")
        priv = (f"<details><summary class='muted'>🔒 что видела модель: {pv['variables']} значений заменено переменными</summary>"
                f"<pre>{esc(json.dumps(pv['alert_sent_to_model'], ensure_ascii=False, indent=1))}</pre></details>") if pv else ""
        actions = "".join(f"<li>{esc(x)}</li>" for x in v["recommended_actions"])
        cards.append(f"""<div class="card">
<span class="badge" style="background:{COLORS[v['verdict']]}">{LABELS[v['verdict']]}</span>
<span class="muted"> {esc(a['id'])} · критичность: {esc(v['severity'])} · уверенность: {v['confidence']:.0%} · бэкенд: {esc(r['backend'])}</span>
<h3>{esc(a['rule'])}</h3><p class="muted">{esc(a['ts'])} · host={esc(str(a.get('host')))} user={esc(str(a.get('user')))} ip={esc(str(a.get('src_ip')))}</p>
<p>{esc(v['summary'])}</p><b>Доказательства</b><ul>{claims}</ul><b>Рекомендации</b><ul>{actions}</ul>{priv}</div>""")
    return f"<!doctype html><meta charset=utf-8><title>Detective Agent</title><style>{CSS}</style><h1>Detective Agent — разбор срабатываний</h1>{''.join(cards)}"
