"""
failed-login-parser — AWS Lambda handler.

Triggered by S3 ObjectCreated events (suffix filter: .log). Downloads
the uploaded file, extracts failed SSH login attempts, and writes one
DynamoDB item per finding.

Table: FailedLoginFindings
  partition key: source_ip   (String)
  sort key:      log_line_id (String) — "<source file>#<line number>"

Config:  FINDINGS_TABLE env var (defaults to FailedLoginFindings)
Runtime: Python 3.13 — boto3 is provided by the Lambda runtime
"""

import os
import re
import urllib.parse

import boto3

s3 = boto3.client("s3")
dynamodb = boto3.resource("dynamodb")
table = dynamodb.Table(os.environ.get("FINDINGS_TABLE", "FailedLoginFindings"))

# Matches both shapes sshd emits for a failed password attempt:
#   "... Failed password for invalid user admin from 203.0.113.45 port 51022 ssh2"
#   "... Failed password for root from 198.51.100.7 port 40122 ssh2"
# Captures: (1) username, (2) source IP, (3) port.
FAILED_LOGIN = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+) port (\d+)"
)


def lambda_handler(event, context):
    total = 0
    for record in event.get("Records", []):
        bucket = record["s3"]["bucket"]["name"]
        # S3 URL-encodes object keys in event payloads (spaces arrive as '+').
        key = urllib.parse.unquote_plus(record["s3"]["object"]["key"])
        total += process_object(bucket, key)

    print(f"Done. findings_written={total}")
    return {"findings_written": total}


def process_object(bucket: str, key: str) -> int:
    response = s3.get_object(Bucket=bucket, Key=key)
    body = response["Body"].read().decode("utf-8", errors="replace")

    findings = 0
    for lineno, line in enumerate(body.splitlines(), start=1):
        match = FAILED_LOGIN.search(line)
        if not match:
            continue

        item = {
            "source_ip": match.group(2),
            "log_line_id": f"{key}#{lineno:06d}",
            "username": match.group(1),
            "port": int(match.group(3)),
            "raw_line": line.strip(),
            "source_file": key,
        }
        table.put_item(Item=item)

        findings += 1

    print(f"{key}: {findings} failed-login findings")
    return findings
