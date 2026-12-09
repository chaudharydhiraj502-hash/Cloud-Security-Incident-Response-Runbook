# Cloud Security Incident Response Runbook with Automated Alerting

A vendor-neutral, lab-oriented AWS security incident response project. It demonstrates a response to an S3 data-exposure incident and two Lambda remediation playbooks.

> **Safety:** The CloudFormation template intentionally creates a bucket configured for a controlled misconfiguration demonstration. Deploy only in a disposable AWS account/region with no real data. The template does **not** enable public access; the vulnerable state is simulated by a clearly labeled bucket and a lab-only remediation workflow. Never upload sensitive data or expose the bucket publicly.

## Project structure

```text
cloud-security-incident-response-runbook/
├── cloudformation/
│   └── monitoring-stack.yaml
├── lambdas/
│   ├── alert_handler.py
│   ├── remediate_public_s3.py
│   └── remediate_open_security_group.py
├── runbook/
│   ├── incident_response_runbook.md
│   ├── manual_intervention.md
│   └── automated_playbooks.md
├── events/
│   ├── cloudtrail_put_bucket_policy.json
│   ├── public_s3_finding.json
│   └── open_security_group_finding.json
├── tests/
│   └── test_remediation.py
├── diagrams/
│   └── architecture.mmd
├── requirements-dev.txt
└── SUBMISSION_NOTE.txt
```

## Architecture and event flow

1. CloudTrail records management API activity.
2. EventBridge matches selected high-risk S3 and EC2 API calls.
3. The alert Lambda formats an alert and publishes it to SNS.
4. Security Hub-style finding payloads can invoke the remediation handlers in a controlled workflow. The two remediation Lambdas are packaged separately and are intentionally **not automatically granted broad account-wide permissions** by the template.
5. Operators validate remediation, preserve evidence, and follow the runbook.

The template deploys the monitoring stack (S3 lab bucket, SNS topic, alert Lambda, EventBridge rule, execution role and permissions). The two remediation functions are standalone source files and are intended to be deployed with narrowly scoped roles after review.

## Requirements

- AWS account with permission to create CloudFormation, S3, Lambda, IAM, SNS, EventBridge, and CloudWatch Logs resources.
- AWS CLI v2 and Python 3.11 for optional deployment.
- Python 3.10+ for local unit tests.

## Local validation

From the project root:

```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
```

Tests use lightweight fake AWS clients. They do not call AWS or require credentials.

## Deploy the monitoring stack (optional)

This is optional for academic evaluation. Review the template first. Use a dedicated sandbox account.

```bash
aws cloudformation validate-template --template-body file://cloudformation/monitoring-stack.yaml
aws cloudformation deploy \
  --template-file cloudformation/monitoring-stack.yaml \
  --stack-name cloud-ir-runbook-lab \
  --capabilities CAPABILITY_IAM
```

After deployment, inspect the stack outputs. Send a test event by invoking the alert Lambda with one of the sample JSON events:

```bash
aws lambda invoke \
  --function-name cloud-ir-runbook-lab-alert-handler \
  --cli-binary-format raw-in-base64-out \
  --payload file://events/cloudtrail_put_bucket_policy.json \
  response.json
```

Check CloudWatch Logs and the SNS subscription destination. Confirm the subscription before expecting email delivery.

## Remediation playbooks

The remediation handlers are designed for explicit, finding-driven invocation:
- `lambdas/remediate_public_s3.py`: blocks public access at bucket level and removes a public bucket policy statement/ACL grants only when explicitly configured and reviewed. Default behavior enables Block Public Access and does not delete data.
- `lambdas/remediate_open_security_group.py`: removes only ingress rules that match configured unsafe CIDRs and ports. It does not delete security groups or modify egress.

Both handlers accept a normalized finding event, validate resource identifiers, log actions, and return a structured result. Apply least-privilege IAM permissions and scope resource ARNs before production use.

## Cleanup

```bash
aws cloudformation delete-stack --stack-name cloud-ir-runbook-lab
```

Verify stack deletion and remove any manually created SNS subscriptions or test artifacts. Preserve incident evidence before cleanup if this was used during an exercise.

## Operational cautions

- CloudTrail management events and EventBridge delivery are not a substitute for organization-wide logging, data events, AWS Config, GuardDuty, or Security Hub.
- The example event pattern is deliberately narrow and should be tuned to the organization's threat model.
- SNS email delivery requires subscription confirmation.
- Lambda remediation is not proof that an incident is contained. Verify effective resource policy, access paths, replication, access points, identity permissions, cached credentials, and downstream copies.
- Do not automatically delete resources or revoke broad access without change-control and business-owner review.
