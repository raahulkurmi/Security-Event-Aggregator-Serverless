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
    """Returns current status of event_id in DynamoDB. None if not exists."""
    resp = table.get_item(Key={"event_id": event_id})
    item = resp.get("Item")
    if not item:
        return None
    return item.get("status")


def mark_in_progress(event_id):
    """
    Atomically set status to in_progress ONLY if event_id does not exist.
    Prevents race conditions between two Lambda instances.
    """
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
    """Mark event as completed with S3 report location."""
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

            # Check current status
            status = get_status(event_id)

            if status == "completed":
                print(f"[BATCH] Skipping completed event_id={event_id}")
                skipped.append(event_id)
                continue

            if status == "in_progress":
                print(f"[BATCH] Skipping in_progress event_id={event_id}")
                skipped.append(event_id)
                continue

            # Atomically claim this event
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

    # Build report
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

    # Write to S3
    key = f"reports/{now.strftime('%Y/%m/%d')}/{report['report_id']}.json"
    s3.put_object(
        Bucket=BUCKET,
        Key=key,
        Body=json.dumps(report, indent=2),
        ContentType="application/json",
    )

    print(f"[BATCH] Report written: s3://{BUCKET}/{key} events={len(details)}")

    # Mark all as completed
    for event_id, _ in events:
        mark_completed(event_id, key)
        print(f"[BATCH] Marked completed event_id={event_id}")
