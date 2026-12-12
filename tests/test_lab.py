"""O laboratório Terraform (lab/) recriado na AWS simulada: as expectativas de
lab/esperado.json precisam bater com o que as checagens realmente detectam."""

import json
import sys
from pathlib import Path

import boto3
from moto import mock_aws

ROOT = Path(__file__).resolve().parent.parent


def _cria_lab_como_no_terraform(account="123456789012"):
    ec2 = boto3.client("ec2", region_name="us-east-1")
    vpc = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"][0]["VpcId"]
    sg = ec2.create_security_group(GroupName="cspm-lab-ssh-aberto", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}])
    ok = ec2.create_security_group(GroupName="cspm-lab-https-ok", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=ok, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])

    s3 = boto3.client("s3", region_name="us-east-1")
    fraco, correto = f"cspm-lab-{account}-fraco", f"cspm-lab-{account}-correto"
    s3.create_bucket(Bucket=fraco)
    s3.put_public_access_block(Bucket=fraco, PublicAccessBlockConfiguration={
        "BlockPublicAcls": False, "IgnorePublicAcls": False, "BlockPublicPolicy": False, "RestrictPublicBuckets": False})
    s3.create_bucket(Bucket=correto)
    s3.put_public_access_block(Bucket=correto, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_versioning(Bucket=correto, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_policy(Bucket=correto, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Deny", "Principal": "*", "Action": "s3:*",
        "Resource": [f"arn:aws:s3:::{correto}", f"arn:aws:s3:::{correto}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}))

    iam = boto3.client("iam")
    tudo = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    iam.create_user(UserName="cspm-lab-inerte")
    iam.put_user_policy(UserName="cspm-lab-inerte", PolicyName="cspm-lab-inline-tudo", PolicyDocument=tudo)
    iam.attach_user_policy(UserName="cspm-lab-inerte", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
    arn = iam.create_policy(PolicyName="cspm-lab-tudo", PolicyDocument=tudo)["Policy"]["Arn"]
    iam.attach_user_policy(UserName="cspm-lab-inerte", PolicyArn=arn)
    iam.create_role(RoleName="cspm-lab-terceiro", AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                "Principal": {"AWS": "arn:aws:iam::111111111111:root"}}]}))


def test_lab_bate_com_as_checagens(tmp_path):
    from cspm_aws.engine import build_inventory, scan_inventory
    from cspm_aws.reporters import to_json
    from cspm_aws.session import AwsSession

    with mock_aws():
        _cria_lab_como_no_terraform()
        inv = build_inventory(AwsSession(), ["us-east-1"], workers=1)
    out = tmp_path / "scan.json"
    out.write_text(json.dumps(to_json([scan_inventory(inv)])), encoding="utf-8")

    sys.path.insert(0, str(ROOT / "lab"))
    import verificar
    assert verificar.main(str(out)) == 0
