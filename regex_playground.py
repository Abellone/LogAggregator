"""
regex_playground.py — standalone check for the FAILED_LOGIN pattern.

Runs the pattern against known-positive and known-negative sshd log
lines, then (if sample_auth.log is present) tallies matches per source
IP for comparison against generate_sample_logs.py's ground-truth printout.

The pattern mirrors FAILED_LOGIN in lambda_function.py — if one
changes, change both.
"""
import re

PATTERN = r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+) port (\d+)"

TEST_LINES = [
    # must MATCH -- shape 1 (invalid user)
    "Jul  7 09:14:02 web-01 sshd[4821]: Failed password for invalid user admin from 203.0.113.45 port 51022 ssh2",
    # must MATCH -- shape 2 (real account name, no 'invalid user' phrase)
    "Jul  7 09:14:05 web-01 sshd[4821]: Failed password for root from 198.51.100.7 port 40122 ssh2",
    # must SKIP -- successful login
    "Jul  7 09:15:11 web-01 sshd[4830]: Accepted publickey for matt from 192.0.2.10 port 50144 ssh2",
    # must SKIP -- pre-auth noise
    "Jul  7 09:15:40 web-01 sshd[4833]: Connection closed by 203.0.113.77 port 44210 [preauth]",
    # must SKIP -- pam noise that mentions an IP but is not a failed password
    "Jul  7 09:16:02 web-01 sshd[4835]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.23",
]


def main() -> None:
    failed_login = re.compile(PATTERN)

    print("--- unit lines ---")
    for line in TEST_LINES:
        m = failed_login.search(line)
        if not m:
            print(f"skip   {line[:58]}...")
            continue
        print(f"MATCH  user={m.group(1)}  ip={m.group(2)}  port={m.group(3)}")

    # Whole-file check: tally per-IP matches in sample_auth.log, if present
    try:
        with open("sample_auth.log") as f:
            body = f.read()
    except FileNotFoundError:
        print("\n(sample_auth.log not in this folder -- unit lines above are enough)")
        return

    counts: dict[str, int] = {}
    for line in body.splitlines():
        m = failed_login.search(line)
        if m:
            counts[m.group(2)] = counts.get(m.group(2), 0) + 1

    print("\n--- sample_auth.log tally (compare to the generator's printout) ---")
    print(f"total failed-login lines: {sum(counts.values())}")
    for ip, n in sorted(counts.items(), key=lambda x: -x[1]):
        print(f"  {ip:<16} {n}")


if __name__ == "__main__":
    main()
