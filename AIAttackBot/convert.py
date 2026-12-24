"""Convert one synthetic run using a local checkout of detective-agent."""
import json
import sys
from pathlib import Path

def main():
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python convert.py runs/<id>/alerts.jsonl")
    from detective import wazuh
    path = Path(sys.argv[1])
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    if len(rows) not in (12, 18, 32) or not all(row.get("synthetic") is True for row in rows):
        raise SystemExit("Expected one simulation run")
    tickets = wazuh.to_tickets(rows)
    events = [wazuh.to_event(row, i) for i, row in enumerate(rows, 1)]
    expected = 1 if len(rows) == 32 else 6
    if len(tickets) != expected or any(e is None for e in events):
        raise SystemExit("Unexpected conversion result. Check detective/wazuh.py")
    for ticket in tickets:
        if sum(e["host"] == ticket["host"] for e in events) != 2:
            raise SystemExit("Missing related evidence")
    with path.with_name("bundle.json").open("x", encoding="utf-8") as stream:
        json.dump({"alerts": tickets, "events": events}, stream, ensure_ascii=False, indent=2)
    print(f"{len(tickets)} tickets, {len(events)} events. Saved bundle.json")

if __name__ == "__main__":
    main()
