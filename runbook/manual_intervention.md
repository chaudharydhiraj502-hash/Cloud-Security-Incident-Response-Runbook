# Manual Intervention and Automation Failure Guide

## When to stop automation

Stop or bypass automated remediation and escalate to the Incident Commander if:
- The resource is not on the approved allowlist.
- The finding is ambiguous, stale, or conflicts with current business configuration.
- The change could interrupt a critical workload or lock out administrators.
- The Lambda lacks permission, times out, hits throttling, or returns partial failure.
- Multiple accounts, regions, access points, or organization-level policies are involved.
- Evidence preservation or legal hold requires a controlled forensic procedure.

## Manual S3 containment (Console)

1. Sign in using an approved incident-response role with MFA; verify account ID and region.
2. Open S3 and select the exact bucket named in the incident ticket.
3. Before changes, export/capture the current bucket policy, ACL, Public Access Block settings, ownership controls, access points, and relevant tags.
4. In **Permissions → Block public access**, enable all four bucket-level controls and save.
5. Review **Bucket policy**. Identify public principals (`*`) and broad actions/resources. Remove only unauthorized statements after evidence capture and approval.
6. Review **Object ownership / ACLs**. With Bucket Owner Enforced, ACLs are disabled; otherwise remove only confirmed public grants.
7. Check S3 access points and account-level Block Public Access. Do not assume bucket-level settings are the only path.
8. Verify `GetBucketPolicyStatus`, `GetPublicAccessBlock`, and a controlled anonymous access test.
9. Record before/after evidence, operator identity, timestamps, and change ticket.

## Manual security group containment (Console)

1. Verify account, region, VPC, security group ID, attached ENIs, and service owner.
2. Export the current inbound and outbound rules; identify a safe management path before removing access.
3. In EC2 → Security Groups → Inbound rules, locate rules allowing broad CIDRs (for example `0.0.0.0/0` or `::/0`) on sensitive management/data ports.
4. Confirm the rule is not an approved public service endpoint. Replace broad source ranges with approved corporate VPN/bastion CIDRs where appropriate.
5. Remove only the unauthorized ingress rule; do not delete the security group or change egress without separate approval.
6. Validate application health and administrator connectivity; record rule IDs / before-after details.

## Lambda failure troubleshooting

| Symptom | Checks | Manual fallback |
|---|---|---|
| AccessDenied | Execution role, resource ARN, policy boundary, SCP | Use approved break-glass role; request policy correction |
| Invalid event | Required `bucket_name` / `group_id`, schema version | Normalize trusted finding; do not guess resource |
| Allowlist rejection | Environment variable and account ownership | Obtain owner + IC approval; update allowlist through change control |
| Timeout / throttling | CloudWatch Logs, concurrency, API throttles | Use Console/CLI carefully; retry only after checking partial state |
| SNS not delivered | Subscription confirmation, topic policy, DLQ/retry | Use incident ticket / paging channel and repair subscription |
| EventBridge did not invoke | CloudTrail event delivery, rule state/pattern, Lambda permission | Manually inspect CloudTrail and invoke only with verified event |

## Manual CLI verification examples

```bash
aws s3api get-public-access-block --bucket APPROVED_BUCKET
aws s3api get-bucket-policy-status --bucket APPROVED_BUCKET
aws ec2 describe-security-groups --group-ids sg-0123456789abcdef0
```

Do not paste secrets, access tokens, or sensitive object contents into tickets or chat. Follow evidence retention and chain-of-custody requirements.
