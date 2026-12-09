"""Standalone equivalent of the CloudFormation alert Lambda code."""
import json
import os
import boto3

def lambda_handler(event, context):
    detail = event.get("detail", {}) or {}
    identity = detail.get("userIdentity", {}) or {}
    request = detail.get("requestParameters", {}) or {}
    alert = {
        "severity": "HIGH",
        "event_name": detail.get("eventName", "UnknownEvent"),
        "event_source": detail.get("eventSource", "unknown"),
        "principal_arn": identity.get("arn", "unknown"),
        "bucket_name": request.get("bucketName", "not-specified"),
        "event_time": detail.get("eventTime", "unknown"),
        "event_id": detail.get("eventID", "unknown"),
        "recommended_action": "Validate actor and resource; preserve evidence; follow runbook."
    }
    topic_arn = os.environ["SNS_TOPIC_ARN"]
    boto3.client("sns").publish(
        TopicArn=topic_arn,
        Subject=f"Cloud security alert: {alert['event_name']}"[:100],
        Message=json.dumps(alert, indent=2)
    )
    print(json.dumps(alert))
    return {"status": "published", "event_id": alert["event_id"]}
