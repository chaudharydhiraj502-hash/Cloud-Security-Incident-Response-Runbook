"""Finding-driven S3 public-access remediation. Does not delete objects or bucket."""
import json
import os
import re
import boto3

S3_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")

def lambda_handler(event, context):
    bucket = event.get("bucket_name") or event.get("detail", {}).get("resource", {}).get("bucketName")
    if not bucket or not S3_BUCKET_RE.fullmatch(bucket):
        raise ValueError("A valid bucket_name is required")
    allowed = {x.strip() for x in os.environ.get("REMEDIATION_BUCKET_ALLOWLIST", "").split(",") if x.strip()}
    if bucket not in allowed:
        raise PermissionError("Bucket is not in REMEDIATION_BUCKET_ALLOWLIST; refusing to change it")

    s3 = boto3.client("s3")
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True
        }
    )
    result = {"status": "remediated", "bucket": bucket, "actions": ["enabled_all_four_public_access_block_controls"]}
    print(json.dumps(result))
    return result
