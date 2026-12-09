import os
import sys
import types
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lambdas"))

class FakeBoto3(types.SimpleNamespace):
    pass

class S3RemediationTests(unittest.TestCase):
    @patch.dict(os.environ, {"REMEDIATION_BUCKET_ALLOWLIST": "approved-lab-bucket"})
    def test_enables_all_public_access_blocks(self):
        fake_s3 = Mock()
        fake_boto = FakeBoto3(client=Mock(return_value=fake_s3))
        with patch.dict(sys.modules, {"boto3": fake_boto}):
            import importlib
            mod = importlib.import_module("remediate_public_s3")
            importlib.reload(mod)
            result = mod.lambda_handler({"bucket_name": "approved-lab-bucket"}, None)
        self.assertEqual(result["status"], "remediated")
        args = fake_s3.put_public_access_block.call_args.kwargs
        self.assertTrue(all(args["PublicAccessBlockConfiguration"].values()))

    @patch.dict(os.environ, {"REMEDIATION_BUCKET_ALLOWLIST": "approved-lab-bucket"})
    def test_refuses_bucket_not_allowlisted(self):
        fake_boto = FakeBoto3(client=Mock())
        with patch.dict(sys.modules, {"boto3": fake_boto}):
            import importlib
            mod = importlib.import_module("remediate_public_s3")
            importlib.reload(mod)
            with self.assertRaises(PermissionError):
                mod.lambda_handler({"bucket_name": "other-bucket"}, None)

    @patch.dict(os.environ, {
        "REMEDIATION_SG_ALLOWLIST": "sg-0123456789abcdef0",
        "UNSAFE_CIDRS": "0.0.0.0/0",
        "UNSAFE_PORTS": "22,3389"
    })
    def test_revokes_only_matching_open_ssh_rule(self):
        fake_ec2 = Mock()
        fake_ec2.describe_security_groups.return_value = {"SecurityGroups": [{
            "IpPermissions": [
                {"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]},
                {"IpProtocol":"tcp","FromPort":443,"ToPort":443,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}
            ]
        }]}
        fake_boto = FakeBoto3(client=Mock(return_value=fake_ec2))
        with patch.dict(sys.modules, {"boto3": fake_boto}):
            import importlib
            mod = importlib.import_module("remediate_open_security_group")
            importlib.reload(mod)
            result = mod.lambda_handler({"group_id":"sg-0123456789abcdef0"}, None)
        self.assertEqual(result["status"], "remediated")
        revoked = fake_ec2.revoke_security_group_ingress.call_args.kwargs["IpPermissions"]
        self.assertEqual(len(revoked), 1)
        self.assertEqual(revoked[0]["FromPort"], 22)

if __name__ == "__main__":
    unittest.main()
