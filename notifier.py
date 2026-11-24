"""Notifications console + webhook, avec anti-doublon (idempotence)."""
import json
from pathlib import Path

STATE = Path(".notified.json")


def _load_state() -> set:
    try:
        return set(json.loads(STATE.read_text()))
    except (OSError, ValueError):
        return set()


def _key(item: dict) -> str:
    return f"{item['src_ip']}|{item['period']}"


def notify_console(summary: list, threshold: int = 5):
    critical = [s for s in summary if s["count"] >= threshold]
    if not critical:
        print("[INFO] Aucune IP au-dessus du seuil.")
        return
    print(f"\n=== {len(critical)} groupe(s) IP suspect(s) (seuil={threshold}) ===")
    for i in critical:
        extra = f" reput={i['reputation']}({i['score']})" if "reputation" in i else ""
        print(f"  • {i['src_ip']:16} count={i['count']:3} sev_max={i['max_severity']} "
              f"hosts={i['hosts']}{extra}")
    print("\n[!] Décision de blocage = validation HUMAINE requise.")


def notify_webhook(summary: list, webhook_url: str, threshold: int = 5, dedupe: bool = True):
    import requests
    already = _load_state() if dedupe else set()
    critical = [s for s in summary if s["count"] >= threshold and _key(s) not in already]
    if not critical:
        print("[INFO] Webhook : rien de nouveau à notifier.")
        return
    payload = {
        "source": "tp-wazuh-automatisation",
        "threshold": threshold,
        "count_ips": len(critical),
        "ips": [{"ip": i["src_ip"], "period": i["period"], "count": i["count"],
                 "max_severity": i["max_severity"], "hosts": i["hosts"]}
                for i in critical[:20]],
    }
    try:
        r = requests.post(webhook_url, json=payload, timeout=10)
        r.raise_for_status()
    except requests.RequestException as exc:
        print(f"[ERREUR] Webhook non envoyé : {exc}")
        return
    print(f"[OK] Webhook envoyé → {webhook_url} (status {r.status_code})")
    if dedupe:
        STATE.write_text(json.dumps(sorted(already | {_key(c) for c in critical})))
