"""Enrichissement : mock (toujours dispo) et AbuseIPDB (optionnel, avec cache)."""
import os

_cache = {}


def enrich_mock(summary: list) -> list:
    for item in summary:
        if item["count"] >= 20:
            item["reputation"], item["score"] = "high_risk", 90
        elif item["count"] >= 5:
            item["reputation"], item["score"] = "suspicious", 60
        else:
            item["reputation"], item["score"] = "low", 20
        item["enriched"] = True
    return summary


def check_abuseipdb(ip: str) -> dict:
    """Interroge AbuseIPDB. Ne lève jamais d'exception : l'API peut être indisponible."""
    if ip in _cache:
        return _cache[ip]
    key = os.getenv("ABUSEIPDB_KEY")
    if not key:
        return {"error": "no_key"}
    try:
        import requests
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": key, "Accept": "application/json"}, timeout=8)
        if r.status_code == 200:
            d = r.json().get("data", {})
            res = {"abuse_score": d.get("abuseConfidenceScore"),
                   "country": d.get("countryCode"),
                   "total_reports": d.get("totalReports")}
        else:
            res = {"error": r.status_code}
    except Exception as exc:  # réseau, timeout, JSON...
        res = {"error": type(exc).__name__}
    _cache[ip] = res
    return res


def enrich_abuseipdb(summary: list) -> list:
    """Enrichit avec AbuseIPDB ; repli sur le mock si l'API échoue."""
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except ImportError:
        pass
    fallback = enrich_mock([dict(s) for s in summary])
    for item, fb in zip(summary, fallback):
        info = check_abuseipdb(item["src_ip"])
        if "error" in info:
            item.update(reputation=fb["reputation"], score=fb["score"],
                        enriched=False, enrich_error=str(info["error"]))
        else:
            item.update(info, enriched=True, reputation="abuseipdb",
                        score=info.get("abuse_score"))
    return summary
