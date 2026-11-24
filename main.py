#!/usr/bin/env python3
"""TP Wazuh – agrégation, enrichissement et notification des alertes."""
import argparse

from parser import load_alerts, extract_fields, deduplicate
from aggregator import group_by_ip_and_period
from enricher import enrich_mock, enrich_abuseipdb
from reporter import export_report
from notifier import notify_console, notify_webhook


def main():
    ap = argparse.ArgumentParser(description="TP Wazuh – agrégation alertes")
    ap.add_argument("-i", "--input", required=True, help="Fichier alerts JSON/NDJSON")
    ap.add_argument("-w", "--window", type=int, default=60, help="Fenêtre (minutes)")
    ap.add_argument("-t", "--threshold", type=int, default=5, help="Seuil de notification")
    ap.add_argument("--enrich", choices=["none", "mock", "abuseipdb"], default="mock")
    ap.add_argument("--webhook", default=None, help="URL webhook de test")
    args = ap.parse_args()

    raw = load_alerts(args.input)
    print(f"[+] {len(raw)} alertes chargées")
    parsed = deduplicate([extract_fields(a) for a in raw])
    print(f"[+] {len(parsed)} alertes après dédoublonnage")
    parsed = [p for p in parsed if p.get("src_ip")]
    print(f"[+] {len(parsed)} alertes avec src_ip")

    summary = group_by_ip_and_period(parsed, window_minutes=args.window)
    print(f"[+] {len(summary)} groupes IP/période")

    if args.enrich == "mock":
        summary = enrich_mock(summary)
    elif args.enrich == "abuseipdb":
        summary = enrich_abuseipdb(summary)

    json_path, csv_path = export_report(summary)
    print(f"[+] Rapport JSON : {json_path}")
    print(f"[+] Rapport CSV  : {csv_path}")

    notify_console(summary, threshold=args.threshold)
    if args.webhook:
        notify_webhook(summary, args.webhook, threshold=args.threshold)


if __name__ == "__main__":
    main()
