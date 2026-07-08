#!/usr/bin/env python3
"""
generate_sample_logs.py

Creates a realistic-looking Linux auth.log sample for testing the
S3 -> Lambda failed-login pipeline. Every IP comes from the RFC 5737
documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24),
so nothing in the output is a real address -- safe to commit to a
public repo, and a nice professional touch to mention in the README.

Usage:
    python generate_sample_logs.py                    # 250 lines -> sample_auth.log
    python generate_sample_logs.py --lines 400 --seed 7
    python generate_sample_logs.py --out fresh_auth.log --seed 99

The script prints a ground-truth summary (failed-login lines written,
per attacker IP). Your parser's output should match those numbers
exactly -- that IS your local test.
"""

import argparse
import datetime as dt
import random

HOST = "web-01"
LEGIT_USERS = ["matt", "deploy"]
INVALID_USERS = ["admin", "test", "oracle", "postgres", "pi", "guest", "ftpuser", "ubnt"]
ATTACKER_IPS = [
    "203.0.113.45", "203.0.113.77", "203.0.113.102",
    "198.51.100.7", "198.51.100.23",
    "192.0.2.146",
]
LEGIT_IP = "192.0.2.10"


def stamp(t: dt.datetime) -> str:
    # syslog format: "Jul  5 14:22:01" (day of month is space-padded).
    # Built by hand because strftime's %e doesn't exist on Windows.
    return f"{t.strftime('%b')} {t.day:2d} {t.strftime('%H:%M:%S')}"


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate a synthetic auth.log")
    ap.add_argument("--lines", type=int, default=250, help="approximate line count")
    ap.add_argument("--out", default="sample_auth.log", help="output filename")
    ap.add_argument("--seed", type=int, default=None, help="seed for reproducible output")
    args = ap.parse_args()

    rng = random.Random(args.seed)
    t = dt.datetime.now().replace(microsecond=0) - dt.timedelta(hours=3)

    lines: list[str] = []
    failed_by_ip: dict[str, int] = {}

    while len(lines) < args.lines:
        t += dt.timedelta(seconds=rng.randint(2, 25))
        pid = rng.randint(1000, 9999)
        roll = rng.random()

        if roll < 0.55:
            # Brute-force burst: several failures from one attacker IP.
            ip = rng.choice(ATTACKER_IPS)
            for _ in range(rng.randint(3, 8)):
                t += dt.timedelta(seconds=rng.randint(1, 4))
                port = rng.randint(30000, 64000)
                user = rng.choice(INVALID_USERS + ["root", "root"])
                if user == "root":
                    lines.append(
                        f"{stamp(t)} {HOST} sshd[{pid}]: Failed password for root "
                        f"from {ip} port {port} ssh2"
                    )
                else:
                    lines.append(
                        f"{stamp(t)} {HOST} sshd[{pid}]: Failed password for invalid "
                        f"user {user} from {ip} port {port} ssh2"
                    )
                failed_by_ip[ip] = failed_by_ip.get(ip, 0) + 1
            lines.append(
                f"{stamp(t)} {HOST} sshd[{pid}]: Connection closed by authenticating "
                f"user root {ip} port {rng.randint(30000, 64000)} [preauth]"
            )
        elif roll < 0.72:
            # Pre-auth noise that is NOT a failed password.
            # Your regex must ignore all of these.
            ip = rng.choice(ATTACKER_IPS)
            port = rng.randint(30000, 64000)
            lines.append(rng.choice([
                f"{stamp(t)} {HOST} sshd[{pid}]: Connection closed by {ip} "
                f"port {port} [preauth]",
                f"{stamp(t)} {HOST} sshd[{pid}]: Received disconnect from {ip} "
                f"port {port}:11: Bye Bye [preauth]",
                f"{stamp(t)} {HOST} sshd[{pid}]: pam_unix(sshd:auth): authentication "
                f"failure; logname= uid=0 euid=0 tty=ssh ruser= rhost={ip}",
            ]))
        elif roll < 0.85:
            # Legitimate successful logins -- must NOT appear in findings.
            user = rng.choice(LEGIT_USERS)
            method = rng.choice(["password", "publickey"])
            lines.append(
                f"{stamp(t)} {HOST} sshd[{pid}]: Accepted {method} for {user} "
                f"from {LEGIT_IP} port {rng.randint(50000, 52000)} ssh2"
            )
        else:
            # Unrelated system noise.
            lines.append(
                f"{stamp(t)} {HOST} CRON[{pid}]: pam_unix(cron:session): "
                f"session opened for user root by (uid=0)"
            )

    with open(args.out, "w", newline="\n") as f:
        f.write("\n".join(lines) + "\n")

    total_failed = sum(failed_by_ip.values())
    print(f"Wrote {len(lines)} lines to {args.out}")
    print(f"Ground truth: {total_failed} failed-login lines")
    for ip, count in sorted(failed_by_ip.items(), key=lambda x: -x[1]):
        print(f"  {ip:<16} {count}")
    print("\nYour parser should find exactly these numbers.")


if __name__ == "__main__":
    main()
