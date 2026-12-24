"""Shared fixtures: real-browser headers, and the incident's attacker requests."""
from __future__ import annotations

import os

from oluso.request import Request
from oluso.rulepack import load_rulepack

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_RULEPACK = os.path.join(ROOT, "oluso", "rulepacks", "default.json")
INCIDENT_RULEPACK = os.path.join(ROOT, "oluso", "rulepacks", "incidents", "2026-12.json")

CHROME_159 = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/159.0.0.0 Safari/537.36")
CHROME_121 = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/121.0.0.0 Safari/537.36")
IPHONE_SAFARI_15 = ("Mozilla/5.0 (iPhone; CPU iPhone OS 15_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
                    "Version/15.6 Mobile/15E148 Safari/604.1")
ANDROID_WEBVIEW = ("Mozilla/5.0 (Linux; Android 10; K; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 "
                   "Chrome/120.0.6099.230 Mobile Safari/537.36")


def chrome_headers(ua: str = CHROME_159, platform: str = '"Windows"', **extra) -> dict:
    """What Chrome sends on a same-origin fetch."""
    major = ua.split("Chrome/")[1].split(".")[0] if "Chrome/" in ua else "159"
    headers = {
        "User-Agent": ua,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br, zstd",
        "Sec-Ch-Ua": f'"Chromium";v="{major}", "Not:A-Brand";v="24", "Google Chrome";v="{major}"',
        "Sec-Ch-Ua-Mobile": "?0",
        "Sec-Ch-Ua-Platform": platform,
        "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Dest": "empty",
    }
    headers.update(extra)
    return headers


def rulepack():
    return load_rulepack(DEFAULT_RULEPACK)


def incident_rulepack():
    """The default pack plus the December 2026 incident's user agents and networks."""
    return load_rulepack(INCIDENT_RULEPACK)


def req(path="/", method="GET", host="app.example.com", headers=None, **kwargs) -> Request:
    return Request.build(method, host, path, chrome_headers() if headers is None else headers, **kwargs)
