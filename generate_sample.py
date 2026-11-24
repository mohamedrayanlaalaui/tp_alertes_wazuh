#!/usr/bin/env python3
"""Génère alerts_sample.json (NDJSON) au format Wazuh, pour tester sans manager."""
import json, random
from datetime import datetime, timedelta, timezone

random.seed(42)
start = datetime(2026, 11, 24, 9, 0, tzinfo=timezone.utc)
attackers = {"203.0.113.50": 40, "198.51.100.23": 12, "192.0.2.77": 6, "10.0.0.15": 2}
lines, n = [], 0
for ip, count in attackers.items():
    for _ in range(count):
        t = start + timedelta(seconds=random.randint(0, 5400))
        rid = random.choice(["5710", "5712", "5503"])
        n += 1
        lines.append(json.dumps({
            "timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{random.randint(0,999):03d}+0000",
            "id": f"1732440000.{n}",
            "rule": {"id": rid, "level": 10 if rid == "5712" else 5,
                     "description": "sshd: authentication failed / brute force"},
            "agent": {"id": "001", "name": random.choice(["ubuntu-agent", "web-01"]), "ip": "192.168.1.20"},
            "data": {"srcip": ip, "srcuser": "fakeuser"},
        }))
# alerte sans srcip, ligne JSON cassée, doublon : tests de robustesse
lines.append(json.dumps({"timestamp": "2026-11-24T09:10:00.000+0000", "id": "x1",
                         "rule": {"id": "510", "level": 3, "description": "no srcip"}}))
lines.append('{"timestamp": "2026-11-24T09:11:00.000+0000", "rule": {"id": "57')
lines.append(lines[0])
open("alerts_sample.json", "w").write("\n".join(lines) + "\n")
print(f"{len(lines)} lignes écrites dans alerts_sample.json")
