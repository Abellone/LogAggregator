[README.md](https://github.com/user-attachments/files/30279668/README.md)
# Failed-Login Log Parser — Serverless AWS Pipeline

An event-driven AWS pipeline that automatically scans SSH authentication logs for failed-login (brute-force) attempts and writes structured findings to DynamoDB. Drop a `.log` file into an S3 bucket and a Lambda function parses it, extracts every failed-login event, and stores each one as a queryable record — no servers, no manual runs.

Built as a hands-on study of **least-privilege IAM**: every permission the function holds is scoped to exactly the resource and action it needs, and nothing more.

**Stack:** Python 3.13 · AWS Lambda · Amazon S3 · Amazon DynamoDB · Amazon CloudWatch Logs · IAM
*(boto3 + Python standard library only — no third-party dependencies)*

## What it does

- An SSH `auth.log` file is uploaded to an S3 input bucket.
- The upload fires an S3 `ObjectCreated` event, which triggers the Lambda function.
- The function reads the log, matches every failed-login line, and extracts the source IP, username, port, and the raw log line.
- Each finding is written to a DynamoDB table (`FailedLoginFindings`) as a structured item.
- Run counts and any errors are logged to CloudWatch.

A single sample log produces ~190 findings; multiple uploads accumulate in the table (387 items across two log files in the screenshots below).

## Architecture

```mermaid
flowchart LR
    A[.log file uploaded] --> B[(S3 input bucket)]
    B -- ObjectCreated event --> C["Lambda: failed-login-parser"]
    C -- s3:GetObject --> B
    C -- dynamodb:PutItem --> D[(DynamoDB: FailedLoginFindings)]
    C -. logs .-> E[(CloudWatch Logs)]
```

## Data model

Each failed-login finding is stored as one DynamoDB item:

| Attribute | Type | Role | Example |
|-----------|------|------|---------|
| `source_ip` | String | Partition key | `203.0.113.45` |
| `log_line_id` | String | Sort key | `sample_auth.log#000001` |
| `username` | String | Attempted username | `root` |
| `port` | String | Source port | `53965` |
| `source_file` | String | Origin log file | `sample_auth.log` |
| `raw_line` | String | Original log line | `Jul 6 08:23:...` |

**Why `filename#line-number` as the sort key instead of a timestamp?** Linux `auth.log` timestamps don't include a year, so they can't be reliably parsed or sorted on their own. Using `source_file#line-number` guarantees a unique, ordered key for every finding without inventing date data.

## Least-privilege IAM (the point of this project)

Two separate permission systems have to line up for this pipeline to work — and understanding the difference between them is the core lesson here:

**1. The execution role** — what the Lambda function is allowed to *do*. Scoped to exactly four actions on three specific resources (see [`least-privilege-policy.json`](least-privilege-policy.json)):

- `s3:GetObject` on the input bucket only
- `dynamodb:PutItem` on the `FailedLoginFindings` table only
- `logs:CreateLogGroup` / `logs:CreateLogStream` / `logs:PutLogEvents` on its own log group only

**2. The resource-based policy** — who is allowed to *invoke* the function. This grants the S3 service permission to trigger the Lambda, locked down with `SourceAccount` and `SourceArn` conditions so that only the intended bucket, in the intended account, can fire it.

No AWS access keys appear anywhere in the code. The function receives temporary credentials from its execution role automatically — which is the entire reason to use roles instead of hardcoded keys.

I built the role up from *zero* permissions and added each one only when the function hit an `AccessDenied` error demanding it — first for `s3:GetObject`, then for `dynamodb:PutItem`. That "deny by default, grant on demand" loop is least-privilege in practice, and both failures are captured in the screenshots below.

## Repository structure

| File | Purpose |
|------|---------|
| `lambda_function.py` | The parser — S3 read, failed-login extraction, DynamoDB write |
| `generate_sample_logs.py` | Generates synthetic `auth.log` data for testing |
| `least-privilege-policy.json` | The scoped IAM execution-role policy (ARNs shown as placeholders) |
| `test-event.json` | Sample S3 event for testing the function in the Lambda console |
| `regex_playground.py` | Scratch file used while developing the log-line regex |
| `projectscreenshots/` | Screenshots of the pipeline running end-to-end |

## Sample output

**Lambda run succeeds — findings written:**

![Lambda execution succeeded with 192 findings written](projectscreenshots/projectimage9.png)

**Findings stored in DynamoDB:**

![DynamoDB table populated with failed-login findings](projectscreenshots/projectimage3.png)

**Multiple uploads accumulate — 387 findings across two log files:**

![DynamoDB table holding 387 findings from two source logs](projectscreenshots/projectimage6.png)

**The resource-based policy (who may invoke the function):**

![Lambda resource-based policy granting S3 invoke permission](projectscreenshots/projectimage4.png)

**Least-privilege in action — `AccessDenied` before each permission was granted:**

![S3 GetObject AccessDenied before the read permission was added](projectscreenshots/projectimage1.png)

![DynamoDB PutItem AccessDenied before the write permission was added](projectscreenshots/projectimage7.png)

## Rebuild it yourself

1. **Create the resources** (all in one region): an S3 bucket, a DynamoDB table named `FailedLoginFindings` with partition key `source_ip` (String) and sort key `log_line_id` (String), and a Lambda function on the Python 3.13 runtime.
2. **Attach the execution role.** Use `least-privilege-policy.json`, replacing the ARN placeholders (`<YOUR_INPUT_BUCKET>`, `<REGION>`, `<ACCOUNT_ID>`, `<YOUR_TABLE>`, `<YOUR_FUNCTION>`) with your own values.
3. **Add the S3 trigger** so `ObjectCreated` events on the bucket invoke the function. AWS adds the resource-based policy for you when you wire the trigger through the console.
4. **Generate a sample log** with `generate_sample_logs.py` and upload it to the bucket.
5. **Check DynamoDB** — the findings should appear within a few seconds, and CloudWatch shows the run count.

## What I learned

- **Least-privilege is a process, not a setting.** Starting from zero permissions and reading each `AccessDenied` to learn exactly what the function needs is far more instructive — and more secure — than attaching a broad managed policy.
- **Execution role vs. resource-based policy are different things.** One controls what the function can do; the other controls who can invoke it. Conflating them is a common beginner mistake.
- **Never write a Lambda's output back into the bucket that triggers it** — that's an infinite invocation loop and a surprise bill. Sending output to DynamoDB makes that mistake structurally impossible.
- **S3 event keys arrive URL-encoded** (a space becomes `+`), so the object key has to be decoded with `unquote_plus` before use.
- **boto3 ships inside the Lambda Python runtime**, so this project needs no dependency packaging — standard library plus boto3 only.

## Roadmap (v2 ideas!)

- SNS email alert when failed logins from a single IP cross a threshold
- Rebuild the whole stack as Infrastructure-as-Code (Terraform or AWS SAM)
- Swap the `put_item` loop for `batch_writer` (which calls `BatchWriteItem` — a good test of whether the least-privilege policy correctly denies it)
- GeoIP enrichment of attacker IPs
- Athena queries over logs archived in S3
- Multi-file replay / historical backfill
