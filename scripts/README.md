# Scripts

Custom Python security scripts for the Week 6 injection assessment. They send
injection payloads at the local FitTrack API, print a `VULN`/`BLOCKED` verdict
per payload, and save raw evidence to [`../evidence/`](../evidence).

> **Authorisation.** Every script targets `http://127.0.0.1:5000` by default and
> **refuses any non-loopback host** (see `common.py`). Only run these against
> systems you own or have written permission to test.

## Prerequisites

```bash
pip install -r ../app/requirements.txt
python ../app/fitness_api.py      # start the target in another terminal
```

## Scripts

| Script | What it does |
|--------|--------------|
| `common.py` | Shared helpers: localhost-only guard, request sender, timing, evidence writer. |
| `test_sqli.py` | SQL injection — auth bypass, UNION extraction, error-based, boolean-blind. |
| `test_nosqli.py` | NoSQL injection — operator auth bypass, mass dump, blind `$regex` PIN recovery. |
| `test_cmdi.py` | OS command injection — metacharacter execution, time-based blind, filename sink. |
| `run_all.py` | Health-checks the target, then runs all three suites in order. |

## Usage

```bash
# from the scripts/ directory, with the API running
python run_all.py

# or one class at a time
python test_sqli.py
python test_nosqli.py
python test_cmdi.py
```

Each run rewrites the matching `../evidence/*_results.json`. To point at a
different *local* port, set `TARGET`, e.g. `TARGET=http://127.0.0.1:5001`.

## `payloads/`

Payload lists, usable both by these scripts and by Burp Intruder:

- `payloads/sqli.txt` — SQL injection strings.
- `payloads/nosqli.json` — NoSQL operator objects.
- `payloads/cmdi.txt` — command-injection strings.

Real engagements use curated lists (e.g. SecLists) under proper authorisation.
