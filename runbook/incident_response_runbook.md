# Incident Response Runbook: Suspected Public S3 Data Exposure

## 1. Purpose and scope

This runbook addresses suspected unauthorized public access to an S3 bucket in a simulated AWS environment. It follows the NIST incident response lifecycle: **Preparation, Detection & Analysis, Containment, Eradication, and Recovery / Post-Incident Activity**. This assignment focuses operationally on the five requested phases.

## 2. Roles and decision authority

| Role | Responsibility |
|---|---|
| Incident Commander (IC) | Declares incident severity, assigns owners, approves disruptive actions |
| Cloud Security Engineer | Validates finding, executes containment and remediation |
| Cloud Platform Owner | Confirms business impact and service dependencies |
| Forensics / SOC Analyst | Preserves logs, identifies actor, scope, and timeline |
| Communications Lead | Coordinates stakeholder and regulatory communications |

Only authorized responders should change production policies. Record approvals and timestamps in the incident ticket.

## 3. Severity guide

- **SEV-1:** Confirmed public access to sensitive or regulated data, evidence of exfiltration, or broad uncontrolled exposure.
- **SEV-2:** Public access configuration exists but data classification/exploitation is not yet confirmed.
- **SEV-3:** Attempted policy change blocked by controls; no exposure found.

Escalate immediately if data sensitivity, exposure duration, or access volume is unknown.

## 4. Detection

**Signals**
- EventBridge alert for `PutBucketPolicy`, `PutBucketAcl`, or `DeletePublicAccessBlock`.
- AWS Config / Security Hub / GuardDuty finding indicating public bucket exposure or anomalous access.
- CloudTrail S3 data events showing unusual `GetObject` activity (enable data events explicitly; they may incur cost).
- External reports, customer reports, or unexpected object access logs.

**Actions**
1. Open an incident ticket and record UTC detection time, alert ID, account, region, bucket, and alert source.
2. Verify the alert came from the expected EventBridge rule / trusted finding source.
3. Preserve the raw event JSON and relevant CloudTrail records in a restricted evidence location.
4. Notify the IC and bucket owner. Do not delete logs or objects.
5. Start a timeline and assign an incident scribe.

## 5. Analysis

1. Identify the bucket owner, business purpose, data classification, region, and dependencies.
2. Review CloudTrail management events around the change: actor ARN, source IP, user agent, session issuer, MFA context, API event name, request parameters, and response.
3. Review bucket policy, ACL, account-level and bucket-level Block Public Access, access points, replication configuration, and Object Ownership.
4. Determine whether the exposure was effective. A policy statement alone does not prove anonymous reachability if other controls deny access.
5. If enabled, query S3 data events / server access logs for `GetObject`, caller identity, object key, source IP, and request time.
6. Check for suspicious IAM access-key creation, role assumption, policy changes, and related resources.
7. Estimate exposure window and affected object inventory. Preserve hashes and copies under evidence-handling policy.
8. Classify severity using the guide above. If scope cannot be established quickly, treat as SEV-1/2 pending investigation.

**Decision point:** If public exposure is confirmed or reasonably suspected, proceed to containment immediately. Do not delay containment to complete attribution.

## 6. Containment

**Preferred immediate controls**
1. Obtain IC / service-owner approval where time permits; use emergency authority for imminent exposure.
2. Enable all four S3 Block Public Access controls at bucket level using the approved remediation Lambda or AWS Console/CLI.
3. Review and remove public bucket-policy statements and ACL grants. Preserve the original policy/ACL as evidence first.
4. Consider account-level Block Public Access if multiple buckets are affected and business impact is understood.
5. Disable or rotate compromised credentials and revoke active sessions where compromise is suspected.
6. Restrict access to the evidence bucket and ensure logs remain protected.
7. Validate from an unauthenticated test context that public access is denied; do not use real sensitive objects for testing.

**Containment validation**
- `GetPublicAccessBlock` confirms all controls are enabled.
- `GetBucketPolicyStatus` reports `IsPublic: false` (where applicable).
- Review access points and account-level controls.
- A controlled anonymous request is denied.
- Record exactly what changed, by whom, and when.

## 7. Eradication

1. Remove unauthorized policy statements, ACL grants, access points, or cross-account grants after evidence capture.
2. Identify and remove persistence: compromised IAM users/keys, unexpected roles, trust-policy changes, access keys, Lambda functions, or automation.
3. Rotate exposed credentials and secrets; update dependent workloads safely.
4. Patch the root cause (for example, overly broad deployment policy, insecure IaC defaults, or excessive permissions).
5. Add preventive controls: organization/account S3 Block Public Access, SCPs, AWS Config rules, policy-as-code checks, and CI/CD scanning.
6. Confirm the vulnerable configuration cannot be reintroduced by the deployment pipeline.

## 8. Recovery

1. Obtain owner approval and confirm the corrected access model (private, approved cross-account, or controlled CDN origin access).
2. Restore only required business access using least privilege.
3. Validate application health, integrations, replication, and backup access.
4. Monitor CloudTrail, S3 data events, Security Hub/GuardDuty findings, and access patterns at heightened frequency.
5. Keep temporary restrictions until the IC accepts the residual risk.
6. Close the incident only after validation evidence and approvals are attached to the ticket.

## 9. Post-incident activity

- Build a UTC timeline and document scope, root cause, exposure window, affected data, and confirmed/unknown exfiltration.
- Preserve evidence according to retention and legal-hold policy.
- Complete stakeholder, privacy, legal, and regulator notifications as required by applicable law and organizational policy.
- Conduct a blameless review within the organization's defined review window.
- Track corrective actions with owners and due dates; update detections, IaC guardrails, and this runbook.
- Test the playbooks in a sandbox after any material code or policy change.

## 10. Evidence checklist

- Original EventBridge / CloudTrail JSON and event IDs
- CloudTrail management and (if enabled) data events
- Before/after bucket policy, ACL, and Public Access Block configuration
- Bucket inventory, object metadata, and relevant access records
- IAM identity/session details and credential rotation record
- Approval, change, and communications timeline
- Validation results and recovery sign-off
