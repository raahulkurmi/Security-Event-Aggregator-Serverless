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
    """Validate IPv4 address format."""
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
