"""Shared helpers for the Week 6 injection test scripts.

Safety: every script refuses to run against anything except localhost.
Only test systems you own or are explicitly authorised to test.
"""
import json
import os
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(SCRIPTS_DIR)
PAYLOAD_DIR = os.path.join(SCRIPTS_DIR, "payloads")
EVIDENCE_DIR = os.path.join(ROOT, "evidence")
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}

SQL_ERROR_SIGNS = ["syntax error", "unrecognized token", "no such column",
                   "sqlite", "SELECT ", "near \"", "incomplete input"]


def base_url():
    url = os.environ.get("TARGET", "http://127.0.0.1:5000")
    host = urlparse(url).hostname
    if host not in ALLOWED_HOSTS:
        sys.exit(f"[!] Refusing to test non-local target '{host}'. "
                 "These scripts are for the local lab API only.")
    return url.rstrip("/")


def load_lines(name):
    with open(os.path.join(PAYLOAD_DIR, name)) as f:
        return [l.rstrip("\n") for l in f if l.strip()]


def load_json(name):
    with open(os.path.join(PAYLOAD_DIR, name)) as f:
        return json.load(f)


def send(method, url, **kw):
    t0 = time.perf_counter()
    try:
        r = requests.request(method, url, timeout=15, **kw)
        elapsed = time.perf_counter() - t0
        try:
            body = r.json()
        except ValueError:
            body = r.text[:500]
        return r.status_code, body, round(elapsed, 3)
    except requests.RequestException as e:
        return None, str(e), round(time.perf_counter() - t0, 3)


def short(body, n=160):
    s = json.dumps(body) if not isinstance(body, str) else body
    return s if len(s) <= n else s[:n] + "..."


def has_sql_error(body):
    s = json.dumps(body) if not isinstance(body, str) else body
    return any(sig.lower() in s.lower() for sig in SQL_ERROR_SIGNS)


def save_evidence(name, results):
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    path = os.path.join(EVIDENCE_DIR, f"{name}.json")
    with open(path, "w") as f:
        json.dump({"generated": datetime.now(timezone.utc).isoformat(),
                   "results": results}, f, indent=2)
    print(f"[+] Evidence written to {os.path.relpath(path, ROOT)}")
    return path


def print_row(verdict, label, status, body, elapsed):
    print(f"  [{verdict:^9}] {label:<62} -> {status} ({elapsed}s) {short(body, 110)}")
