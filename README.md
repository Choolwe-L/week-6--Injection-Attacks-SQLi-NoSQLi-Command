# Fitness API Security Assessment & Hardening Framework

**Internship project · JPR Solutions · Cybersecurity · Fitness & Wellness**

A 12-week project that takes a Flask-based Fitness API through a full API
security lifecycle: reconnaissance, manual and automated penetration testing,
reporting, and hardening with secure cloud deployment.

> **This repository currently covers Week 6 of 12.**

---

## Week 6 — Injection Attacks (SQLi, NoSQLi, Command Injection) · *Intermediate*

### The problem
Explore injection attack techniques that could lead to data breaches or system
compromise — particularly relevant for user-generated content — then harden the
API against them.

### What was done this week
- Mapped the API's input-handling endpoints and **identified injection points**
  (SQL, NoSQL, and OS command sinks).
- Crafted and tested payloads with **Burp Suite Repeater and Intruder**, and with
  reproducible **Python scripts**.
- Exploited **SQL injection** (auth bypass, UNION data/schema extraction,
  error-based, boolean-blind).
- Exploited **NoSQL injection** (operator auth bypass, mass document dump, blind
  `$regex` secret recovery).
- Exploited **OS command injection** (metacharacter RCE as root, time-based blind,
  filename sink).
- **Hardened** every flaw and re-tested with the same payloads to prove the fix.

### Deliverables (Week 6)
| Deliverable | Where |
|-------------|-------|
| Identify vulnerable endpoints | [`docs/01-identifying-injection-points.md`](docs/01-identifying-injection-points.md) |
| Payloads used + observed responses | [`docs/02-sqli-testing.md`](docs/02-sqli-testing.md), [`docs/03-nosqli-testing.md`](docs/03-nosqli-testing.md), [`docs/04-command-injection-testing.md`](docs/04-command-injection-testing.md), [`scripts/payloads/`](scripts/payloads), [`evidence/`](evidence) |
| Documented findings of successful injections | [`docs/week-6-report.md`](docs/week-6-report.md) |
| Custom Python security scripts | [`scripts/`](scripts) |
| Hardened, securely configured Flask API | [`app/fitness_api.py`](app/fitness_api.py) (`/api/v2/*`) |

---

## Repository layout

```
.
├── app/
│   ├── fitness_api.py        # Local target: /api/v1/* (vulnerable) + /api/v2/* (hardened)
│   ├── db.py                 # SQLite setup + tiny in-memory MongoDB-style store
│   └── requirements.txt
├── docs/
│   ├── 01-identifying-injection-points.md
│   ├── 02-sqli-testing.md
│   ├── 03-nosqli-testing.md
│   ├── 04-command-injection-testing.md
│   └── week-6-report.md      # full penetration-test report (findings + remediation)
├── scripts/
│   ├── common.py             # shared helpers (localhost-only guard, evidence saver)
│   ├── test_sqli.py
│   ├── test_nosqli.py
│   ├── test_cmdi.py
│   ├── run_all.py            # runs all three suites
│   ├── payloads/             # payload lists (also for Burp Intruder)
│   └── README.md
├── evidence/
│   ├── injection_http_capture.txt
│   ├── injection_run_output.txt
│   ├── sqli_results.json / nosqli_results.json / cmdi_results.json
│   └── README.md
└── README.md
```

## Quick start

> ⚠️ **Scope & authorisation.** The target API here is built for this project,
> is *intentionally vulnerable*, and binds to `127.0.0.1` only. Never deploy it
> or expose it to a network. Only use the injection techniques in this repo
> against systems you own or have **written permission** to test. The scripts
> refuse any non-loopback target.

### 1. Run the target API
```bash
cd app
pip install -r requirements.txt
python fitness_api.py          # serves http://127.0.0.1:5000
```

### 2. Run the full assessment
```bash
python scripts/run_all.py      # from the repo root, in a second terminal
```
Or one class at a time: `python scripts/test_sqli.py`, `test_nosqli.py`,
`test_cmdi.py`. Each prints a `VULN`/`BLOCKED` verdict per payload and writes
evidence to `evidence/`.

### 3. Reproduce a single finding in Burp
See the per-class notes in [`docs/`](docs) — each has a **Repeater** and
**Intruder** section. Example (SQLi auth bypass):
```bash
curl -X POST http://127.0.0.1:5000/api/v1/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin'\''--","password":"x"}'
```

## Practice target — test data
Fake accounts seeded into the API (plaintext/weak secrets *on purpose*, so there
are obvious findings to report):

| Username | Password | PIN | Role / plan |
|----------|----------|-----|-------------|
| `admin` | `Adm1n!FitTrack` | `9931` | admin / enterprise |
| `alice` | `alicepass123` | `1234` | member / premium |
| `bob` | `b0bRuns5k` | `4321` | member / free |
| `coach_carla` | `C4rlaCoach!` | `8080` | coach |

## Findings captured this week
See [`docs/week-6-report.md`](docs/week-6-report.md). Summary: all v1 endpoints
were exploitable — authentication bypass, full credential and schema dump,
API-key disclosure, blind PIN recovery, and remote code execution as root — all
mapped to the **OWASP API Security Top 10** and the OWASP injection cheat sheets.
Every flaw was fixed in the hardened `/api/v2/*` build, which blocked the
identical payloads.

---

*Educational security testing performed against a self-owned local target.*
