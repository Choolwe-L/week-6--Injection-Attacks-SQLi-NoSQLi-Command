# Week 6 — Injection Attacks (SQLi, NoSQLi, Command Injection)

**Fitness API Security Assessment & Hardening Framework** · Week 6 of 12 · Intermediate

An authorised, self-contained lab that explores the three major injection
classes from the OWASP API Security Top 10 against a deliberately vulnerable
**FitTrack** Flask API, then hardens every flaw and proves the fix.

> ⚠️ **Lab use only.** The `app/` API is *intentionally vulnerable* and binds
> to `127.0.0.1` only. Never deploy it or expose it to a network. The test
> scripts refuse to run against anything other than localhost.

---

## What's here

```
app/
  app.py              Flask API: /api/v1/* (vulnerable) + /api/v2/* (hardened)
  db.py               SQLite setup + tiny in-memory MongoDB-style store
scripts/
  common.py           shared helpers (localhost-only guard, evidence saver)
  test_sqli.py        SQL injection suite
  test_nosqli.py      NoSQL injection suite
  test_cmdi.py        OS command injection suite
  run_all.py          runs all three suites
payloads/
  sqli.txt            SQLi payload list (for Burp Intruder)
  nosqli.json         NoSQL operator payloads
  cmdi.txt            command-injection payloads
docs/
  findings_report.md  full penetration-test report (findings + remediation)
  burp_suite_guide.md how to reproduce each finding in Burp Repeater/Intruder
evidence/             JSON evidence written by the scripts (committed as proof)
requirements.txt
```

## Setup

```bash
pip install -r requirements.txt
```

## Run

Terminal 1 — start the target:

```bash
python app/app.py
```

Terminal 2 — run the full assessment:

```bash
python scripts/run_all.py
```

Or run one class at a time: `python scripts/test_sqli.py`,
`test_nosqli.py`, `test_cmdi.py`. Each prints a `VULN` / `BLOCKED` verdict
per payload and writes raw evidence to `evidence/*.json`.

## The vulnerabilities (v1) and their fixes (v2)

| Class | Vulnerable endpoint | Flaw | Hardened endpoint | Fix |
|-------|--------------------|------|-------------------|-----|
| SQLi | `POST /api/v1/login` | string-built query → auth bypass (`admin'--`) | `POST /api/v2/login` | parameterised query + input validation |
| SQLi | `GET /api/v1/workouts/search` | UNION / error-based extraction | `GET /api/v2/workouts/search` | allow-listed activity + bound params |
| SQLi | `GET /api/v1/workouts/<id>` | boolean-blind numeric injection | `GET /api/v2/workouts/<int:id>` | typed route + bound params |
| NoSQLi | `POST /api/v1/profile/login` | `{"$ne":""}` operator injection | `POST /api/v2/profile/login` | reject non-string types, `$eq` only |
| NoSQLi | `POST /api/v1/profile/search` | mass document dump | `POST /api/v2/profile/search` | validated allow-listed filter |
| CMDi | `POST /api/v1/devices/ping` | `shell=True` → RCE as root | `POST /api/v2/devices/ping` | `shell=False` arg list + IP validation |
| CMDi | `POST /api/v1/export` | filename interpolated into shell | `POST /api/v2/export` | pure-Python I/O + filename regex |

## Results summary

All v1 endpoints were exploited (authentication bypass, full credential &
schema dump, API-key disclosure, blind PIN recovery, remote code execution
as root). All v2 endpoints blocked the identical payloads. Full write-up with
payloads and observed responses: [`docs/findings_report.md`](docs/findings_report.md).

## Deliverables (per the brief)

- ✅ Documented findings of successful injection attacks → `docs/findings_report.md`
- ✅ Payloads used + observed responses → `docs/findings_report.md`, `payloads/`, `evidence/`
- ✅ Custom Python security scripts → `scripts/`
- ✅ Hardened, securely configured Flask API → `app/app.py` (`/api/v2/*`)
- ✅ Burp Suite Repeater/Intruder workflow → `docs/burp_suite_guide.md`

## References

- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- OWASP API Security Top 10 — API3:2019 Excessive Data Exposure
- OWASP Testing Guide — Injection testing
