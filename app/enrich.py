"""AbuseIPDB enrichment with local TTL cache.

Free tier = 1,000 checks/day (verified); never treat score as proof."""

from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import time

import requests


class AbuseIPDB:
    URL = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self, db_path="enrich_cache.db", api_key=None, ttl=86400):
        self.key = api_key or os.getenv("ABUSEIPDB_API_KEY")
        self.ttl = ttl
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS cache(ip TEXT PRIMARY KEY, ts REAL, body TEXT)")

    def check(self, ip: str) -> dict:
        base = {"source": "abuseipdb", "ip": ip}
        try:
            if not ipaddress.ip_address(ip).is_global:
                return {**base, "status": "skipped_non_public"}
        except ValueError:
            return {**base, "status": "invalid_ip"}
        row = self.db.execute("SELECT ts, body FROM cache WHERE ip=?", (ip,)).fetchone()
        if row and time.time() - row[0] < self.ttl:
            return {**json.loads(row[1]), "cached": True}
        if not self.key:
            return {**base, "status": "no_api_key"}
        try:
            r = requests.get(
                self.URL,
                headers={"Key": self.key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90},
                timeout=10,
            )
        except requests.RequestException as e:
            return {**base, "status": "error", "detail": str(e)[:100]}
        if r.status_code == 429:
            return {**base, "status": "rate_limited"}
        if r.status_code != 200:
            return {**base, "status": "error", "detail": f"http {r.status_code}"}
        d = r.json()["data"]
        out = {
            **base,
            "status": "ok",
            "abuse_score": d.get("abuseConfidenceScore"),
            "total_reports": d.get("totalReports"),
            "country": d.get("countryCode"),
            "isp": d.get("isp"),
            "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        self.db.execute(
            "INSERT OR REPLACE INTO cache VALUES(?,?,?)", (ip, time.time(), json.dumps(out))
        )
        self.db.commit()
        return out
