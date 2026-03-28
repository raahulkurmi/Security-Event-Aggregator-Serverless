# Security Event Aggregator — Complete Guide

## Architecture Overview

<img width="623" height="569" alt="Screenshot 2026-03-28 at 1 58 52 PM" src="https://github.com/user-attachments/assets/83bb305a-a71d-41be-a40b-f8d92d105594" />

<img width="626" height="390" alt="Screenshot 2026-03-28 at 1 59 26 PM" src="https://github.com/user-attachments/assets/a0b4fe3d-d3b7-4a45-959d-4419587f7468" />



```
Microservices/Agents
        ↓
   API Gateway          ← HTTPS entry point
        ↓
  Enricher Lambda       ← auth + validate + enrich + publish
        ↓
   EventBridge          ← routes by severity
   ↙         ↘
 SNS          SQS           ← two separate paths
  ↓             ↓
Email/Slack  Batch Lambda   ← SQS auto-triggers this
             ↓      ↓
          DynamoDB   S3     ← idempotency + reports
```

---

## AWS Resources Created

| Resource | Name |
|---|---|
| API Gateway | sec-agg-api |
| Lambda | sec-agg-enricher |
| Lambda | sec-agg-batch-processor |
| EventBridge Bus | security-aggregator-bus |
| EventBridge Rule | route-critical-events |
| EventBridge Rule | route-low-events |
| SNS Topic | sec-agg-critical-alerts |
| SQS Queue | sec-agg-low-severity |
| SQS DLQ | sec-agg-low-severity-dlq |
| DynamoDB Table | sec-agg-processed-events |
| S3 Bucket | sec-agg-reports-246599827010 |
| CloudWatch Alarm | sec-agg-enricher-errors |
| CloudWatch Alarm | sec-agg-batch-processor-errors |
| CloudWatch Alarm | sec-agg-dlq-depth |
| CloudWatch Alarm | sec-agg-eventbridge-failures |

---

## Directory Structure

```
security-aggregator/
├── lambdas/
│   ├── enricher/
│   │   └── handler.py
│   └── batch_processor/
│       └── handler.py
├── terraform/
│   ├── main.tf
│   ├── variables.tf
│   ├── outputs.tf
│   ├── api_gateway.tf
│   ├── lambda.tf
│   ├── eventbridge.tf
│   ├── sns.tf
│   ├── sqs.tf
│   ├── dynamodb.tf
│   └── s3.tf
├── events/
│   └── test_events.json
├── scripts/
│   └── test_pipeline.sh
└── README.md
```

---

## Lambda Code

### enricher/handler.py

```python
import json
import boto3
import os
import uuid
from datetime import datetime, timezone

eb = boto3.client("events")
BUS        = os.environ["EVENT_BUS_NAME"]
SECRET_KEY = os.environ["API_SECRET_KEY"]

SEVERITY_LEVELS = {"critical", "high", "medium", "low"}


def lambda_handler(event, context):
    # Step 1 — Auth check
    headers = event.get("headers") or {}
    api_key = headers.get("x-api-key") or headers.get("X-Api-Key")

    if not api_key or api_key != SECRET_KEY:
        print("[ENRICHER] Unauthorized request — invalid or missing API key")
        return _resp(403, {"error": "Unauthorized"})

    # Step 2 — Parse body
    try:
        body = json.loads(event.get("body", "{}"))
    except json.JSONDecodeError:
        return _resp(400, {"error": "Invalid JSON body"})

    # Step 3 — Validate required fields
    missing = [f for f in ("source", "severity", "detail") if f not in body]
    if missing:
        return _resp(400, {"error": f"Missing fields: {missing}"})

    # Step 4 — Validate field types
    if not isinstance(body["source"], str) or not body["source"].strip():
        return _resp(400, {"error": "source must be a non-empty string"})

    if not isinstance(body["detail"], dict):
        return _resp(400, {"error": "detail must be a JSON object"})

    if not isinstance(body["detail"].get("message", ""), str):
        return _resp(400, {"error": "detail.message must be a string"})

    if len(body["detail"].get("message", "")) > 1000:
        return _resp(400, {"error": "detail.message too long (max 1000 chars)"})

    # Step 5 — Validate severity
    severity = body["severity"].lower()
    if severity not in SEVERITY_LEVELS:
        return _resp(400, {"error": f"severity must be one of {SEVERITY_LEVELS}"})

    # Step 6 — Validate IP if present
    ip = body["detail"].get("ip")
    if ip and not _valid_ip(ip):
        return _resp(400, {"error": "detail.ip is not a valid IPv4 address"})

    # Step 7 — Enrich
    enriched = {
        "event_id":          str(uuid.uuid4()),
        "source":            body["source"].strip(),
        "severity":          severity,
        "detail":            body["detail"],
        "timestamp":         datetime.now(timezone.utc).isoformat(),
        "region":            os.environ["AWS_REGION"],
        "lambda_request_id": context.aws_request_id,
    }

    # Step 8 — Publish to EventBridge
    eb.put_events(Entries=[{
        "Source":       f"security.{body['source']}",
        "DetailType":   f"SecurityEvent.{severity.capitalize()}",
        "Detail":       json.dumps(enriched),
        "EventBusName": BUS,
    }])

    print(f"[ENRICHER] event_id={enriched['event_id']} severity={severity} source={enriched['source']}")
    return _resp(200, {"event_id": enriched["event_id"], "status": "accepted"})


def _valid_ip(ip):
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isdigit() or not 0 <= int(p) <= 255:
            return False
    return True


def _resp(status, body):
    return {
        "statusCode": status,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(body),
    }
```

### batch_processor/handler.py

```python
import json
import boto3
import os
from datetime import datetime, timezone
from botocore.exceptions import ClientError

s3       = boto3.client("s3")
dynamodb = boto3.resource("dynamodb")

BUCKET = os.environ["REPORT_BUCKET"]
TABLE  = os.environ["IDEMPOTENCY_TABLE"]

table = dynamodb.Table(TABLE)


def get_status(event_id):
    resp = table.get_item(Key={"event_id": event_id})
    item = resp.get("Item")
    if not item:
        return None
    return item.get("status")


def mark_in_progress(event_id):
    try:
        table.put_item(
            Item={
                "event_id":   event_id,
                "status":     "in_progress",
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
            ConditionExpression="attribute_not_exists(event_id)"
        )
        return True
    except ClientError as e:
        if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def mark_completed(event_id, s3_key):
    table.put_item(Item={
        "event_id":   event_id,
        "status":     "completed",
        "s3_key":     s3_key,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    })


def lambda_handler(event, context):
    records = event.get("Records", [])
    if not records:
        print("[BATCH] No records to process")
        return

    events  = []
    skipped = []
    failed  = []

    for r in records:
        try:
            body     = json.loads(r["body"])
            detail   = body.get("detail", body)
            event_id = detail.get("event_id", r["messageId"])

            status = get_status(event_id)

            if status == "completed":
                print(f"[BATCH] Skipping completed event_id={event_id}")
                skipped.append(event_id)
                continue

            if status == "in_progress":
                print(f"[BATCH] Skipping in_progress event_id={event_id}")
                skipped.append(event_id)
                continue

            claimed = mark_in_progress(event_id)
            if not claimed:
                print(f"[BATCH] Race condition — skipping event_id={event_id}")
                skipped.append(event_id)
                continue

            print(f"[BATCH] Claimed event_id={event_id} status=in_progress")
            events.append((event_id, detail))

        except Exception as e:
            print(f"[BATCH] Failed to parse record: {e}")
            failed.append(r["messageId"])

    if not events:
        print(f"[BATCH] Nothing to process. skipped={len(skipped)} failed={len(failed)}")
        return

    now     = datetime.now(timezone.utc)
    details = [d for _, d in events]

    report = {
        "report_id":       f"report-{now.strftime('%Y%m%d-%H%M%S')}",
        "generated_at":    now.isoformat(),
        "total_events":    len(details),
        "skipped_events":  len(skipped),
        "failed_to_parse": len(failed),
        "events":          details,
        "summary": {
            "sources":    list({e.get("source", "unknown") for e in details}),
            "severities": list({e.get("severity", "unknown") for e in details}),
        }
    }

    key = f"reports/{now.strftime('%Y/%m/%d')}/{report['report_id']}.json"
    s3.put_object(
        Bucket=BUCKET,
        Key=key,
        Body=json.dumps(report, indent=2),
        ContentType="application/json",
    )

    print(f"[BATCH] Report written: s3://{BUCKET}/{key} events={len(details)}")

    for event_id, _ in events:
        mark_completed(event_id, key)
        print(f"[BATCH] Marked completed event_id={event_id}")
```

---

## Environment Variables

### sec-agg-enricher
| Key | Value |
|---|---|
| EVENT_BUS_NAME | security-aggregator-bus |
| API_SECRET_KEY | sec-agg-secret-2024 |

### sec-agg-batch-processor
| Key | Value |
|---|---|
| REPORT_BUCKET | sec-agg-reports-246599827010 |
| IDEMPOTENCY_TABLE | sec-agg-processed-events |

---

## IAM Policies

### sec-agg-enricher-policy
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "events:PutEvents",
      "Resource": "arn:aws:events:us-east-1:246599827010:event-bus/security-aggregator-bus"
    }
  ]
}
```

### sec-agg-batch-processor-policy
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "sqs:ReceiveMessage",
        "sqs:DeleteMessage",
        "sqs:GetQueueAttributes"
      ],
      "Resource": "arn:aws:sqs:us-east-1:246599827010:sec-agg-low-severity"
    },
    {
      "Effect": "Allow",
      "Action": [
        "dynamodb:GetItem",
        "dynamodb:PutItem"
      ],
      "Resource": "arn:aws:dynamodb:us-east-1:246599827010:table/sec-agg-processed-events"
    },
    {
      "Effect": "Allow",
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::sec-agg-reports-246599827010/reports/*"
    }
  ]
}
```

---

## EventBridge Rules

### route-critical-events
```json
{
  "detail-type": ["SecurityEvent.Critical"]
}
```
Target: SNS → sec-agg-critical-alerts

### route-low-events
```json
{
  "detail-type": ["SecurityEvent.Low"]
}
```
Target: SQS → sec-agg-low-severity

---

## SNS Access Policy
```json
{
  "Version": "2008-10-17",
  "Id": "__default_policy_ID",
  "Statement": [
    {
      "Sid": "__default_statement_ID",
      "Effect": "Allow",
      "Principal": { "AWS": "*" },
      "Action": [
        "SNS:Publish",
        "SNS:RemovePermission",
        "SNS:SetTopicAttributes",
        "SNS:DeleteTopic",
        "SNS:ListSubscriptionsByTopic",
        "SNS:GetTopicAttributes",
        "SNS:AddPermission",
        "SNS:Subscribe"
      ],
      "Resource": "arn:aws:sns:us-east-1:246599827010:sec-agg-critical-alerts",
      "Condition": {
        "StringEquals": {
          "AWS:SourceAccount": "246599827010"
        }
      }
    },
    {
      "Sid": "AllowEventBridgePublish",
      "Effect": "Allow",
      "Principal": { "Service": "events.amazonaws.com" },
      "Action": "SNS:Publish",
      "Resource": "arn:aws:sns:us-east-1:246599827010:sec-agg-critical-alerts"
    }
  ]
}
```

---

## Test Commands

### Valid critical event
```bash
curl -X POST https://dpowfj7ygg.execute-api.us-east-1.amazonaws.com/dev/events \
  -H "Content-Type: application/json" \
  -H "x-api-key: sec-agg-secret-2024" \
  -d '{"source":"auth-service","severity":"critical","detail":{"message":"Brute force detected","ip":"1.2.3.4"}}'
```

### Valid low event
```bash
curl -X POST https://dpowfj7ygg.execute-api.us-east-1.amazonaws.com/dev/events \
  -H "Content-Type: application/json" \
  -H "x-api-key: sec-agg-secret-2024" \
  -d '{"source":"api-gateway","severity":"low","detail":{"message":"Rate limit warning","endpoint":"/users"}}'
```

### No API key — expect 403
```bash
curl -X POST https://dpowfj7ygg.execute-api.us-east-1.amazonaws.com/dev/events \
  -H "Content-Type: application/json" \
  -d '{"source":"auth-service","severity":"critical","detail":{"message":"test"}}'
```

### Missing field — expect 400
```bash
curl -X POST https://dpowfj7ygg.execute-api.us-east-1.amazonaws.com/dev/events \
  -H "Content-Type: application/json" \
  -H "x-api-key: sec-agg-secret-2024" \
  -d '{"source":"test","severity":"critical"}'
```

### Invalid IP — expect 400
```bash
curl -X POST https://dpowfj7ygg.execute-api.us-east-1.amazonaws.com/dev/events \
  -H "Content-Type: application/json" \
  -H "x-api-key: sec-agg-secret-2024" \
  -d '{"source":"test","severity":"critical","detail":{"message":"test","ip":"999.999.999.999"}}'
```

### Invalid severity — expect 400
```bash
curl -X POST https://dpowfj7ygg.execute-api.us-east-1.amazonaws.com/dev/events \
  -H "Content-Type: application/json" \
  -H "x-api-key: sec-agg-secret-2024" \
  -d '{"source":"test","severity":"urgent","detail":{"message":"test"}}'
```

---

## CloudWatch Alarms

| Alarm | Metric | Threshold | Notification |
|---|---|---|---|
| sec-agg-enricher-errors | Lambda Errors | > 0 | SNS email |
| sec-agg-batch-processor-errors | Lambda Errors | > 0 | SNS email |
| sec-agg-dlq-depth | SQS ApproximateNumberOfMessagesVisible | > 0 | SNS email |
| sec-agg-eventbridge-failures | EventBridge FailedInvocations | > 0 | SNS email |

---

## Terraform (Week 3)

### terraform/main.tf
```hcl
terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = {
      Project   = "security-aggregator"
      ManagedBy = "terraform"
    }
  }
}
```

### terraform/variables.tf
```hcl
variable "aws_region" {
  default = "us-east-1"
}

variable "environment" {
  default = "dev"
}

variable "project" {
  default = "sec-agg"
}

variable "account_id" {
  default = "246599827010"
}

variable "api_secret_key" {
  description = "Secret key for API authentication"
  sensitive   = true
}
```

### terraform/eventbridge.tf
```hcl
resource "aws_cloudwatch_event_bus" "main" {
  name = "security-aggregator-bus"
}

resource "aws_cloudwatch_event_rule" "critical" {
  name           = "route-critical-events"
  event_bus_name = aws_cloudwatch_event_bus.main.name
  event_pattern  = jsonencode({
    "detail-type" = ["SecurityEvent.Critical"]
  })
}

resource "aws_cloudwatch_event_rule" "low" {
  name           = "route-low-events"
  event_bus_name = aws_cloudwatch_event_bus.main.name
  event_pattern  = jsonencode({
    "detail-type" = ["SecurityEvent.Low"]
  })
}

resource "aws_cloudwatch_event_target" "critical_to_sns" {
  rule           = aws_cloudwatch_event_rule.critical.name
  event_bus_name = aws_cloudwatch_event_bus.main.name
  arn            = aws_sns_topic.alerts.arn
}

resource "aws_cloudwatch_event_target" "low_to_sqs" {
  rule           = aws_cloudwatch_event_rule.low.name
  event_bus_name = aws_cloudwatch_event_bus.main.name
  arn            = aws_sqs_queue.low_severity.arn
}
```

### terraform/sns.tf
```hcl
resource "aws_sns_topic" "alerts" {
  name = "sec-agg-critical-alerts"
}

resource "aws_sns_topic_policy" "alerts" {
  arn = aws_sns_topic.alerts.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowEventBridgePublish"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = "SNS:Publish"
        Resource  = aws_sns_topic.alerts.arn
      }
    ]
  })
}
```

### terraform/sqs.tf
```hcl
resource "aws_sqs_queue" "dlq" {
  name = "sec-agg-low-severity-dlq"
}

resource "aws_sqs_queue" "low_severity" {
  name = "sec-agg-low-severity"
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dlq.arn
    maxReceiveCount     = 3
  })
}
```

### terraform/dynamodb.tf
```hcl
resource "aws_dynamodb_table" "idempotency" {
  name         = "sec-agg-processed-events"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "event_id"

  attribute {
    name = "event_id"
    type = "S"
  }
}
```

### terraform/s3.tf
```hcl
resource "aws_s3_bucket" "reports" {
  bucket = "sec-agg-reports-${var.account_id}"
}

resource "aws_s3_bucket_public_access_block" "reports" {
  bucket                  = aws_s3_bucket.reports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
```

---

## What Each Piece Does

| Component | Job | Why it exists |
|---|---|---|
| API Gateway | Public HTTPS entry point | Microservices need a URL to POST events to |
| Enricher Lambda | Validate + enrich + publish | Stamps metadata, rejects bad events, single entry point |
| EventBridge | Routes by severity | Decouples routing from processing, easy to extend |
| SNS | Instant fan-out alerts | Notifies email/Slack/PagerDuty simultaneously |
| SQS + DLQ | Durable queue for low events | Holds events until batch processor is ready, DLQ catches failures |
| Batch Lambda | Processes low events | Aggregates events into reports, writes to S3 |
| DynamoDB | Idempotency tracking | Prevents duplicate processing |
| S3 | Report storage | Durable, cheap, queryable with Athena |
| CloudWatch Alarms | Monitoring | Alerts when anything breaks |
| IAM least privilege | Security | Limits blast radius if any service is compromised |

---

## What To Add Next

- Frontend dashboard (React + S3 static hosting)
- Real Slack webhook on SNS
- Medium/high severity EventBridge rules
- API Gateway rate limiting
- Athena queries on S3 reports
- Terraform remote state in S3
