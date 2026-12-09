"""Remove only explicitly configured unsafe ingress permissions from an allowlisted SG."""
import json
import os
import re
import boto3

SG_RE = re.compile(r"^sg-[0-9a-fA-F]{8,17}$")

def _port_matches(permission, ports):
    protocol = str(permission.get("IpProtocol", ""))
    if protocol == "-1":
        return True
    if protocol not in ("tcp", "udp"):
        return False
    start, end = permission.get("FromPort"), permission.get("ToPort")
    return any(start is not None and end is not None and start <= p <= end for p in ports)

def lambda_handler(event, context):
    group_id = event.get("group_id")
    if not group_id or not SG_RE.fullmatch(group_id):
        raise ValueError("A valid group_id is required")
    allowed = {x.strip() for x in os.environ.get("REMEDIATION_SG_ALLOWLIST", "").split(",") if x.strip()}
    if group_id not in allowed:
        raise PermissionError("Security group is not in REMEDIATION_SG_ALLOWLIST; refusing to change it")

    unsafe_cidrs = {x.strip() for x in os.environ.get("UNSAFE_CIDRS", "0.0.0.0/0,::/0").split(",") if x.strip()}
    unsafe_ports = {int(x) for x in os.environ.get("UNSAFE_PORTS", "22,3389,3306,5432").split(",") if x.strip()}
    ec2 = boto3.client("ec2")
    group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    revoke = []
    for permission in group.get("IpPermissions", []):
        if not _port_matches(permission, unsafe_ports):
            continue
        matched_ranges = [r for r in permission.get("IpRanges", []) if r.get("CidrIp") in unsafe_cidrs]
        matched_v6 = [r for r in permission.get("Ipv6Ranges", []) if r.get("CidrIpv6") in unsafe_cidrs]
        if matched_ranges or matched_v6:
            item = {"IpProtocol": permission["IpProtocol"]}
            for key in ("FromPort", "ToPort"):
                if key in permission:
                    item[key] = permission[key]
            if matched_ranges:
                item["IpRanges"] = matched_ranges
            if matched_v6:
                item["Ipv6Ranges"] = matched_v6
            revoke.append(item)
    if revoke:
        ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=revoke)
    result = {"status": "remediated" if revoke else "no_matching_rules", "group_id": group_id, "revoked_permissions": revoke}
    print(json.dumps(result, default=str))
    return result
