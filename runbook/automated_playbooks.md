# Automated Remediation Playbooks

## Playbook A — Public S3 exposure

**Trigger:** Trusted Security Hub / AWS Config finding or reviewed incident ticket identifying a bucket as public.

**Function:** `lambdas/remediate_public_s3.py`

**Required event**
```json
{ "bucket_name": "approved-lab-bucket-name" }
```

**Required environment**
- `REMEDIATION_BUCKET_ALLOWLIST`: comma-separated bucket names approved for this function.

**Minimum IAM permissions**
- `s3:PutBucketPublicAccessBlock` on the approved bucket ARN.
- CloudWatch Logs write permissions.
- Avoid `s3:*`; do not grant object deletion.

**Behavior**
1. Validates bucket name.
2. Requires bucket to be on explicit allowlist.
3. Enables all four bucket-level Block Public Access controls.
4. Logs a structured result.
5. Does not delete objects, bucket, or bucket policy.

**Manual follow-up:** Review policy and ACL, remove public statements/grants after preserving evidence, check access points/account-level settings, and verify anonymous access is denied.

## Playbook B — Overly permissive security group ingress

**Trigger:** Reviewed finding for a specific allowlisted security group with a risky ingress rule.

**Function:** `lambdas/remediate_open_security_group.py`

**Required event**
```json
{ "group_id": "sg-0123456789abcdef0" }
```

**Required environment**
- `REMEDIATION_SG_ALLOWLIST`: comma-separated approved security group IDs.
- `UNSAFE_CIDRS`: defaults to `0.0.0.0/0,::/0`.
- `UNSAFE_PORTS`: defaults to `22,3389,3306,5432`.

**Minimum IAM permissions**
- `ec2:DescribeSecurityGroups` (resource scoping is not supported for this read action in all cases; constrain by account/region and role trust).
- `ec2:RevokeSecurityGroupIngress` on approved security group ARNs.
- CloudWatch Logs write permissions.

**Behavior**
1. Validates security group ID and allowlist.
2. Reads ingress permissions.
3. Selects only rules that match both a configured unsafe CIDR and a configured risky port (or all-protocol rule).
4. Revokes only matching CIDR ranges; leaves unrelated sources, ports, and egress unchanged.
5. Does not delete the group or alter attached resources.

**Important:** A revoke may interrupt remote administration or application access. Use change approval, maintenance windows, break-glass access, and preapproved safe source CIDRs.

## Common automation safeguards

- Invoke only from authenticated, trusted finding pipelines.
- Use dedicated roles, explicit resource allowlists, and permission boundaries.
- Keep functions in private administrative workflows; do not expose public function URLs.
- Set reserved concurrency and alarms appropriate to the environment.
- Use idempotent actions; repeat invocation should not widen access or delete data.
- Log event ID, resource ID, decision, actions, and errors; never log secrets or object contents.
- Use dead-letter handling / retry policy and alert on failed invocations.
- Require human approval for broad account-level changes, policy deletion, credential disablement, or service-impacting network changes.
- Test in a non-production account before enabling automatic invocation.
