# 01 — Identifying injection points

The first step of injection testing is mapping every place where
user-controlled input reaches an interpreter — a SQL engine, a document-store
query, or an operating-system shell. This note records how the FitTrack API's
attack surface was mapped before any payloads were fired.

## The target

The practice target is `app/fitness_api.py`, a Flask API that binds to
`127.0.0.1:5000`. It exposes two parallel sets of routes:

- `/api/v1/*` — the **original, vulnerable** build.
- `/api/v2/*` — the **hardened** build written during remediation.

## Enumerating input-handling endpoints

Every endpoint that takes a parameter was listed, with the sink each value
flows into:

| Endpoint | User input | Sink (interpreter) | Suspected class |
|----------|-----------|--------------------|-----------------|
| `POST /api/v1/login` | `username`, `password` (JSON) | SQL string | SQLi |
| `GET /api/v1/workouts/search` | `activity` (query string) | SQL string | SQLi |
| `GET /api/v1/workouts/<id>` | `id` (path) | SQL string (numeric) | SQLi (blind) |
| `POST /api/v1/profile/login` | `username`, `pin` (JSON) | document-store filter | NoSQLi |
| `POST /api/v1/profile/search` | `filter` (JSON) | document-store filter | NoSQLi |
| `POST /api/v1/devices/ping` | `host` (JSON) | shell command | Command injection |
| `POST /api/v1/export` | `filename` (JSON) | shell command | Command injection |

## Probing for a reaction

Each parameter was poked with a single meta-character and the response watched
for an error or a change in behaviour:

- **SQL** — append a single quote `'`. A `500` with a database error (or any
  change from the baseline) means the value is not being parameterised.
- **NoSQL** — send the field as a JSON object, e.g. `{"$ne": ""}`, instead of a
  string. If the request is still processed, operators are reaching the query.
- **Command** — append a shell separator, e.g. `127.0.0.1; id`. Any sign of the
  second command running (output, delay, error) indicates a shell sink.

The probe results pointed at all seven endpoints, which were then tested in
full — see:

- [`02-sqli-testing.md`](02-sqli-testing.md)
- [`03-nosqli-testing.md`](03-nosqli-testing.md)
- [`04-command-injection-testing.md`](04-command-injection-testing.md)

## Tooling

Two interchangeable ways to drive the requests were used:

1. **Burp Suite** — Repeater to confirm a single payload, Intruder to run the
   payload lists in [`../scripts/payloads/`](../scripts/payloads). Burp steps
   are included in each testing note.
2. **Python scripts** — [`../scripts/`](../scripts) automate the same requests,
   classify each result `VULN`/`BLOCKED`, and save evidence.

> ⚠️ **Authorisation.** Everything here runs against a self-owned local target.
> Only use these techniques against systems you own or have written permission
> to test.
