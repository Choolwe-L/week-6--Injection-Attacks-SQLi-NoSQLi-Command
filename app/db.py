"""Database setup for the FitTrack lab API.

Two stores are used so that both SQL and NoSQL injection can be studied:
  * SQLite  -> users and workouts tables (SQL injection target)
  * MiniMongo -> an in-memory, MongoDB-style document store (NoSQL injection
    target). It supports the operators that matter for injection testing
    ($eq, $ne, $gt, $gte, $lt, $lte, $in, $nin, $regex) without needing a real
    MongoDB server.

All data is fake and generated for the lab.
"""
import os
import re
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "fittrack.db")


# --------------------------------------------------------------------------- #
# SQLite
# --------------------------------------------------------------------------- #
def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_sql():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = get_conn()
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,      -- plaintext on purpose (lab only)
            email TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'member'
        );
        CREATE TABLE workouts (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            activity TEXT NOT NULL,
            duration_min INTEGER NOT NULL,
            calories INTEGER NOT NULL,
            notes TEXT
        );
        """
    )
    users = [
        (1, "admin", "Adm1n!FitTrack", "admin@fittrack.local", "admin"),
        (2, "alice", "alicepass123", "alice@fittrack.local", "member"),
        (3, "bob", "b0bRuns5k", "bob@fittrack.local", "member"),
        (4, "coach_carla", "C4rlaCoach!", "carla@fittrack.local", "coach"),
    ]
    workouts = [
        (1, 2, "running", 30, 320, "Morning 5k"),
        (2, 2, "yoga", 45, 180, "Stretch session"),
        (3, 3, "cycling", 60, 550, "Hill repeats"),
        (4, 3, "running", 25, 270, "Easy recovery"),
        (5, 4, "strength", 50, 400, "Coach-led HIIT"),
        (6, 1, "rowing", 20, 210, "Admin test entry"),
    ]
    cur.executemany("INSERT INTO users VALUES (?,?,?,?,?)", users)
    cur.executemany("INSERT INTO workouts VALUES (?,?,?,?,?,?)", workouts)
    conn.commit()
    conn.close()


# --------------------------------------------------------------------------- #
# MiniMongo - tiny MongoDB-like store
# --------------------------------------------------------------------------- #
def _match_value(doc_val, cond):
    if isinstance(cond, dict):
        for op, arg in cond.items():
            if op == "$eq" and not doc_val == arg:
                return False
            if op == "$ne" and not doc_val != arg:
                return False
            if op in ("$gt", "$gte", "$lt", "$lte"):
                try:
                    ok = {
                        "$gt": doc_val > arg,
                        "$gte": doc_val >= arg,
                        "$lt": doc_val < arg,
                        "$lte": doc_val <= arg,
                    }[op]
                except TypeError:
                    return False
                if not ok:
                    return False
            if op == "$in" and doc_val not in arg:
                return False
            if op == "$nin" and doc_val in arg:
                return False
            if op == "$regex" and not re.search(str(arg), str(doc_val)):
                return False
        return True
    return doc_val == cond


class Collection:
    def __init__(self, docs):
        self.docs = docs

    def find(self, query):
        return [d for d in self.docs
                if all(_match_value(d.get(k), v) for k, v in query.items())]

    def find_one(self, query):
        res = self.find(query)
        return res[0] if res else None


def init_nosql():
    profiles = Collection([
        {"username": "admin", "pin": "9931", "plan": "enterprise",
         "api_key": "FT-ADMIN-7f3c9e", "weight_kg": 82},
        {"username": "alice", "pin": "1234", "plan": "premium",
         "api_key": "FT-ALICE-11aa02", "weight_kg": 61},
        {"username": "bob", "pin": "4321", "plan": "free",
         "api_key": "FT-BOB-55be90", "weight_kg": 77},
        {"username": "coach_carla", "pin": "8080", "plan": "coach",
         "api_key": "FT-CARLA-c0ac4e", "weight_kg": 68},
    ])
    return profiles
