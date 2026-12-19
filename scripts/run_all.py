#!/usr/bin/env python3
"""Run the full Week 6 injection assessment against the local lab API.

Usage:
  python app/app.py            # terminal 1 - start the target
  python scripts/run_all.py    # terminal 2 - run all three suites
"""
import test_cmdi
import test_nosqli
import test_sqli
from common import base_url, send


def main():
    base = base_url()
    status, body, _ = send("GET", f"{base}/health")
    if status != 200:
        raise SystemExit(f"[!] Lab API not reachable at {base} - start it with "
                         "`python app/app.py` first.")
    print(f"[+] Target healthy at {base}\n" + "=" * 70)
    test_sqli.main()
    print("\n" + "=" * 70)
    test_nosqli.main()
    print("\n" + "=" * 70)
    test_cmdi.main()
    print("\n" + "=" * 70)
    print("[+] All suites complete. Evidence JSON in evidence/.")


if __name__ == "__main__":
    main()
