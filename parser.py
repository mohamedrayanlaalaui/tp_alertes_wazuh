"""Chargement et extraction des champs clés des alertes Wazuh."""
import json
import re
from datetime import datetime, timezone
from pathlib import Path


def load_alerts(filepath: str) -> list:
    """Lit un fichier JSON (array) ou NDJSON. Les lignes invalides sont ignorées."""
    content = Path(filepath).read_text(encoding="utf-8")
    try:
        data = json.loads(content)
        return data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        pass  # probablement du NDJSON
    alerts, bad = [], 0
    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            bad += 1
            continue
        if isinstance(obj, dict):
            alerts.append(obj)
    if bad:
        print(f"[WARN] {bad} ligne(s) JSON invalide(s) ignorée(s)")
    return alerts


def parse_ts(value):
    """Parse un timestamp Wazuh ('...+0000' ou '...Z') en datetime UTC.
    Piège : fromisoformat (Python < 3.11) refuse '+0000' sans ':'."""
    if not value:
        return None
    s = value.strip().replace("Z", "+00:00")
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def extract_fields(alert: dict) -> dict:
    """Extrait les champs clés (tolérant aux champs manquants)."""
    rule = alert.get("rule") or {}
    agent = alert.get("agent") or {}
    data = alert.get("data") or {}
    try:
        severity = int(rule.get("level"))
    except (TypeError, ValueError):
        severity = 0
    return {
        "alert_id": alert.get("id"),
        "timestamp": alert.get("timestamp"),
        "rule_id": rule.get("id"),
        "severity": severity,
        "description": rule.get("description"),
        "host": agent.get("name"),
        "agent_ip": agent.get("ip"),
        "src_ip": data.get("srcip") or data.get("src_ip"),
        "src_user": data.get("srcuser") or data.get("src_user"),
    }


def deduplicate(events: list) -> list:
    """Idempotence : supprime les alertes avec un alert_id déjà vu."""
    seen, out = set(), []
    for ev in events:
        eid = ev.get("alert_id")
        if eid and eid in seen:
            continue
        if eid:
            seen.add(eid)
        out.append(ev)
    return out
