#!/usr/bin/env python3
"""loghound - quick SSH login analyzer for Linux auth logs."""

import sys
import re
from collections import Counter


def parse_log(path):
    ok = 0
    failed = 0
    attackers = Counter()
    first_ts = None
    last_ts = None

    ip_re = re.compile(r"from (\d{1,3}(?:\.\d{1,3}){3})")

    with open(path) as f:
        for line in f:
            if "sshd" not in line:
                continue

            ts = line[:15]
            if first_ts is None:
                first_ts = ts
            last_ts = ts

            if "Failed password" in line or "Invalid user" in line:
                failed += 1
                m = ip_re.search(line)
                if m:
                    attackers[m.group(1)] += 1
            elif "Accepted password" in line:
                ok += 1

    return ok, failed, attackers, first_ts, last_ts


def main():
    if len(sys.argv) < 2:
        print("usage: python3 loghound.py <logfile>")
        sys.exit(1)

    path = sys.argv[1]

    try:
        ok, failed, attackers, first_ts, last_ts = parse_log(path)
    except FileNotFoundError:
        print(f"error: file not found: {path}")
        sys.exit(1)
    except PermissionError:
        print(f"error: no permission to read {path} (try sudo)")
        sys.exit(1)

    print("=== loghound report ===")
    print(f"SSH logins:   OK: {ok}    FAILED: {failed}\n")

    if attackers:
        print("Top attackers (failed):")
        for ip, count in attackers.most_common(5):
            print(f"  {ip:<18} {count} tries")
        print()

    if first_ts and last_ts:
        print(f"Window: {first_ts} - {last_ts}")


if __name__ == "__main__":
    main()