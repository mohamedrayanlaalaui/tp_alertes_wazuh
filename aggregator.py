"""Regroupement des événements par IP source et fenêtre temporelle."""
from collections import defaultdict
from datetime import datetime, timezone
from parser import parse_ts


def group_by_ip_and_period(events: list, window_minutes: int = 60) -> list:
    """Regroupe par (src_ip, fenêtre). Fenêtres alignées sur l'epoch UTC,
    valable pour toute taille (15, 60, 180 min...)."""
    size = window_minutes * 60
    groups = defaultdict(list)
    for ev in events:
        ts = parse_ts(ev.get("timestamp"))
        if not ev.get("src_ip") or ts is None:
            continue
        start = datetime.fromtimestamp(int(ts.timestamp() // size) * size, tz=timezone.utc)
        groups[(ev["src_ip"], start.isoformat())].append(ev)

    summary = []
    for (ip, period), items in groups.items():
        summary.append({
            "src_ip": ip,
            "period": period,
            "count": len(items),
            "max_severity": max(i.get("severity") or 0 for i in items),
            "hosts": sorted({i["host"] for i in items if i.get("host")}),
            "rules": sorted({str(i["rule_id"]) for i in items if i.get("rule_id")}),
        })
    return sorted(summary, key=lambda x: (-x["count"], x["src_ip"]))
