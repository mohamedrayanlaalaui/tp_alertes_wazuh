# TP Wazuh – Automatisation & enrichissement des alertes

Pipeline : alertes Wazuh (JSON/NDJSON) → parsing → dédoublonnage → agrégation par IP/fenêtre
→ enrichissement (mock / AbuseIPDB) → rapports CSV+JSON → notification console + webhook.

## Installation
    pip3 install -r requirements.txt

## Récupérer les alertes (sur le manager)
    sudo tail -n 200 /var/ossec/logs/alerts/alerts.json > ~/alerts_sample.json
    sudo chown $USER ~/alerts_sample.json
(ou `python3 generate_sample.py` pour un jeu simulé)

## Utilisation
    python3 main.py -i alerts_sample.json -w 60 -t 5
    python3 main.py -i alerts_sample.json -w 60 -t 5 --enrich mock --webhook https://webhook.site/<uuid>
    python3 main.py -i alerts_sample.json --enrich abuseipdb     # clé dans .env : ABUSEIPDB_KEY=...

## Modules
| Fichier | Rôle |
|---|---|
| parser.py | chargement JSON/NDJSON, parsing timestamp, extraction, dédoublonnage |
| aggregator.py | regroupement par (IP, fenêtre), count / sévérité max / hôtes / règles |
| enricher.py | réputation mock ou AbuseIPDB (cache + repli si API HS) |
| reporter.py | export `reports/alert_summary_<ts>.{json,csv}` |
| notifier.py | console + webhook, anti-doublon via `.notified.json` |

## Robustesse
Champs manquants (`.get`), lignes JSON cassées ignorées, timestamps `+0000`/`Z`,
alertes dupliquées supprimées, API d'enrichissement/webhook en panne sans crash.
