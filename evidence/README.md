# Evidence

Artifacts captured during the Week 6 injection assessment. The deliverable
("payloads used and observed responses") is satisfied by the raw captures and
machine-readable results below — **screenshots are optional**.

## Files here (complete, no action needed)

- **`injection_http_capture.txt`** — real raw HTTP request/response pairs for the
  headline findings (SQLi auth bypass, UNION dump, NoSQL operator bypass, command
  injection), each shown against both the vulnerable `v1` and the hardened `v2`
  endpoint so the `200` → `400` before/after is visible. *Primary evidence.*
- **`injection_run_output.txt`** — full transcript of `scripts/run_all.py`:
  every payload with its `VULN`/`BLOCKED` verdict across all three injection
  classes.
- **`sqli_results.json`**, **`nosqli_results.json`**, **`cmdi_results.json`** —
  machine-readable results written by the test scripts (payload, status,
  whether it succeeded, and the full response body).

## Regenerating

```bash
python app/fitness_api.py          # terminal 1
python scripts/run_all.py          # terminal 2 - rewrites the *_results.json
```

## Optional: screenshots (only if you run Burp's GUI yourself)

Not required — the files above already document the attacks. If you open Burp
Suite and want to add screenshots, save them here with these names (referenced
from the `docs/` testing notes):

| Filename | What it would show |
|----------|---------------------|
| `01-repeater-sqli-bypass.png` | Repeater: `POST /api/v1/login` with `admin'--` returning `200` + token. |
| `02-intruder-sqli.png` | Intruder results sorted by status, the `200` bypass rows highlighted. |
| `03-repeater-nosqli.png` | Repeater: `{"pin":{"$ne":""}}` unlocking the admin profile. |
| `04-repeater-cmdi.png` | Repeater: `{"host":"127.0.0.1; id"}` returning `uid=0(root)`. |
