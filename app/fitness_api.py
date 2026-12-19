"""FitTrack lab API - Week 6: Injection Attacks.

!!! INTENTIONALLY VULNERABLE - FOR LOCAL LAB USE ONLY !!!

Routes under /api/v1/... contain deliberate injection flaws.
Routes under /api/v2/... are the hardened equivalents.

The server binds to 127.0.0.1 only. Never expose it to a network.
"""
import ipaddress
import re
import subprocess

from flask import Flask, jsonify, request

from db import get_conn, init_nosql, init_sql

app = Flask(__name__)
init_sql()
profiles = init_nosql()

# Debug-style verbose errors are part of the v1 vulnerability surface.
VERBOSE_ERRORS = True


def sql_error(e, query):
    if VERBOSE_ERRORS:
        return jsonify({"error": str(e), "query": query}), 500
    return jsonify({"error": "internal error"}), 500


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


# =========================================================================== #
# v1 - VULNERABLE ENDPOINTS
# =========================================================================== #

# --- SQLi #1: authentication bypass ---------------------------------------- #
@app.post("/api/v1/login")
def v1_login():
    data = request.get_json(force=True, silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")
    query = (f"SELECT id, username, role FROM users "
             f"WHERE username = '{username}' AND password = '{password}'")
    try:
        row = get_conn().execute(query).fetchone()
    except Exception as e:
        return sql_error(e, query)
    if row:
        return jsonify({"message": "login successful", "user": dict(row),
                        "token": f"fake-jwt-for-{row['username']}"})
    return jsonify({"message": "invalid credentials"}), 401


# --- SQLi #2: UNION-based data extraction ---------------------------------- #
@app.get("/api/v1/workouts/search")
def v1_workout_search():
    activity = request.args.get("activity", "")
    query = (f"SELECT id, activity, duration_min, calories FROM workouts "
             f"WHERE activity = '{activity}'")
    try:
        rows = get_conn().execute(query).fetchall()
    except Exception as e:
        return sql_error(e, query)
    return jsonify({"results": [dict(r) for r in rows]})


# --- SQLi #3: numeric / boolean-blind -------------------------------------- #
@app.get("/api/v1/workouts/<path:workout_id>")
def v1_workout_by_id(workout_id):
    query = f"SELECT id, activity, duration_min, notes FROM workouts WHERE id = {workout_id}"
    try:
        row = get_conn().execute(query).fetchone()
    except Exception as e:
        return sql_error(e, query)
    if not row:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(row))


# --- NoSQLi: operator injection in JSON body ------------------------------- #
@app.post("/api/v1/profile/login")
def v1_profile_login():
    data = request.get_json(force=True, silent=True) or {}
    # The raw JSON values (which may be dicts like {"$ne": ""}) go straight
    # into the query.
    doc = profiles.find_one({"username": data.get("username"),
                             "pin": data.get("pin")})
    if doc:
        return jsonify({"message": "profile unlocked", "profile": doc})
    return jsonify({"message": "invalid username or pin"}), 401


@app.post("/api/v1/profile/search")
def v1_profile_search():
    data = request.get_json(force=True, silent=True) or {}
    # Whole client-supplied filter is trusted.
    docs = profiles.find(data.get("filter", {}))
    return jsonify({"results": docs})


# --- OS Command Injection: "device connectivity check" ---------------------- #
@app.post("/api/v1/devices/ping")
def v1_device_ping():
    data = request.get_json(force=True, silent=True) or {}
    host = data.get("host", "")
    cmd = f"ping -c 1 -W 1 {host}"
    out = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                         timeout=10)
    return jsonify({"command": cmd, "stdout": out.stdout,
                    "stderr": out.stderr, "rc": out.returncode})


# --- OS Command Injection: "export workouts to file" ----------------------- #
@app.post("/api/v1/export")
def v1_export():
    data = request.get_json(force=True, silent=True) or {}
    filename = data.get("filename", "export.csv")
    cmd = f"echo 'id,activity' > /tmp/{filename} && echo exported {filename}"
    out = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                         timeout=10)
    return jsonify({"stdout": out.stdout, "stderr": out.stderr})


# =========================================================================== #
# v2 - HARDENED ENDPOINTS
# =========================================================================== #
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")
ACTIVITIES = {"running", "cycling", "yoga", "strength", "rowing", "swimming"}
PIN_RE = re.compile(r"^[0-9]{4}$")
FILENAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}\.csv$")


def bad_request(msg="invalid input"):
    return jsonify({"error": msg}), 400


@app.post("/api/v2/login")
def v2_login():
    data = request.get_json(silent=True) or {}
    username, password = data.get("username"), data.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return bad_request()
    if not USERNAME_RE.match(username):
        return bad_request()
    row = get_conn().execute(
        "SELECT id, username, role FROM users WHERE username = ? AND password = ?",
        (username, password)).fetchone()
    if row:
        return jsonify({"message": "login successful",
                        "user": {"id": row["id"], "username": row["username"]}})
    return jsonify({"message": "invalid credentials"}), 401


@app.get("/api/v2/workouts/search")
def v2_workout_search():
    activity = request.args.get("activity", "")
    if activity not in ACTIVITIES:              # allow-list
        return bad_request("unknown activity")
    rows = get_conn().execute(
        "SELECT id, activity, duration_min, calories FROM workouts WHERE activity = ?",
        (activity,)).fetchall()
    return jsonify({"results": [dict(r) for r in rows]})


@app.get("/api/v2/workouts/<int:workout_id>")   # type-enforced by the router
def v2_workout_by_id(workout_id):
    row = get_conn().execute(
        "SELECT id, activity, duration_min, notes FROM workouts WHERE id = ?",
        (workout_id,)).fetchone()
    if not row:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(row))


@app.post("/api/v2/profile/login")
def v2_profile_login():
    data = request.get_json(silent=True) or {}
    username, pin = data.get("username"), data.get("pin")
    # Reject anything that is not a plain string -> blocks {"$ne": ...}
    if not isinstance(username, str) or not isinstance(pin, str):
        return bad_request()
    if not USERNAME_RE.match(username) or not PIN_RE.match(pin):
        return bad_request()
    doc = profiles.find_one({"username": {"$eq": username}, "pin": {"$eq": pin}})
    if doc:
        # Minimal data exposure (API3): never return pin/api_key
        return jsonify({"message": "profile unlocked",
                        "profile": {"username": doc["username"], "plan": doc["plan"]}})
    return jsonify({"message": "invalid username or pin"}), 401


@app.post("/api/v2/profile/search")
def v2_profile_search():
    data = request.get_json(silent=True) or {}
    plan = data.get("plan")
    if not isinstance(plan, str) or plan not in {"free", "premium", "coach", "enterprise"}:
        return bad_request()
    docs = profiles.find({"plan": {"$eq": plan}})
    return jsonify({"results": [{"username": d["username"], "plan": d["plan"]} for d in docs]})


@app.post("/api/v2/devices/ping")
def v2_device_ping():
    data = request.get_json(silent=True) or {}
    host = data.get("host")
    if not isinstance(host, str):
        return bad_request()
    try:
        ip = ipaddress.ip_address(host)         # must be a literal IP
    except ValueError:
        return bad_request("host must be an IP address")
    # Argument list, no shell -> metacharacters are never interpreted
    try:
        out = subprocess.run(["ping", "-c", "1", "-W", "1", str(ip)],
                             shell=False, capture_output=True, text=True, timeout=5)
        reachable = out.returncode == 0
    except FileNotFoundError:
        reachable = None
    return jsonify({"host": str(ip), "reachable": reachable})


@app.post("/api/v2/export")
def v2_export():
    data = request.get_json(silent=True) or {}
    filename = data.get("filename", "")
    if not isinstance(filename, str) or not FILENAME_RE.match(filename):
        return bad_request("invalid filename")
    # Pure Python file I/O - no shell at all
    with open(f"/tmp/{filename}", "w") as f:
        f.write("id,activity\n")
    return jsonify({"message": f"exported {filename}"})


@app.errorhandler(500)
def handle_500(e):
    return jsonify({"error": "internal error"}), 500


if __name__ == "__main__":
    print("[!] Intentionally vulnerable lab API - binding to 127.0.0.1 only")
    app.run(host="127.0.0.1", port=5000, debug=False)
