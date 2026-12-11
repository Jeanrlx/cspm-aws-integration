"""Ambiente AWS simulado (moto) com falhas de propósito e recursos corretos.

Usado pelos testes e por tools/gerar_demo.py. Nada aqui toca uma conta real.
"""

from __future__ import annotations

import json

import boto3

ACCOUNT = "123456789012"
THIRD_PARTY = "210987654321"
R1, R2 = "us-east-1", "sa-east-1"
REGIONS = [R1, R2]
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"


def _trust(principal, condition=None):
    st = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    if condition:
        st["Condition"] = condition
    return json.dumps({"Version": "2012-10-17", "Statement": [st]})


def seed():
    iam = boto3.client("iam", region_name=R1)
    # Usuário com senha, sem MFA, admin direto e chave ativa
    iam.create_user(UserName="admin-user")
    iam.create_login_profile(UserName="admin-user", Password="Senha-Fraca-123")
    iam.attach_user_policy(UserName="admin-user", PolicyArn=ADMIN)
    iam.create_access_key(UserName="admin-user")
    # Usuário admin via grupo + política inline *:*
    iam.create_group(GroupName="admins")
    iam.attach_group_policy(GroupName="admins", PolicyArn=ADMIN)
    iam.create_user(UserName="dev-ana")
    iam.add_user_to_group(GroupName="admins", UserName="dev-ana")
    iam.put_user_policy(UserName="dev-ana", PolicyName="tudo", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    # Usuário correto: senha com MFA, sem políticas diretas
    iam.create_group(GroupName="leitura")
    iam.create_user(UserName="ops-carla")
    iam.add_user_to_group(GroupName="leitura", UserName="ops-carla")
    iam.create_login_profile(UserName="ops-carla", Password="Uma-Senha-Bem-Longa-2026!")
    mfa = iam.create_virtual_mfa_device(VirtualMFADeviceName="ops-carla")["VirtualMFADevice"]
    iam.enable_mfa_device(UserName="ops-carla", SerialNumber=mfa["SerialNumber"],
                          AuthenticationCode1="123456", AuthenticationCode2="654321")
    # Políticas do cliente
    full = iam.create_policy(PolicyName="legacy-full-access", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    narrow = iam.create_policy(PolicyName="s3-read-reports", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                                                  "Resource": "arn:aws:s3:::reports/*"}]}))
    # Roles
    iam.create_role(RoleName="lambda-exec", AssumeRolePolicyDocument=_trust({"Service": "lambda.amazonaws.com"}))
    iam.attach_role_policy(RoleName="lambda-exec", PolicyArn=narrow["Policy"]["Arn"])
    iam.create_role(RoleName="debug-access", AssumeRolePolicyDocument=_trust({"AWS": "*"}))
    iam.attach_role_policy(RoleName="debug-access", PolicyArn=full["Policy"]["Arn"])
    iam.create_role(RoleName="vendor-monitoring",
                    AssumeRolePolicyDocument=_trust({"AWS": f"arn:aws:iam::{THIRD_PARTY}:root"}))
    iam.create_role(RoleName="vendor-backup", AssumeRolePolicyDocument=_trust(
        {"AWS": f"arn:aws:iam::{THIRD_PARTY}:root"}, {"StringEquals": {"sts:ExternalId": "a1b2c3"}}))
    iam.update_account_password_policy(MinimumPasswordLength=8)

    # S3
    s3 = boto3.client("s3", region_name=R1)
    s3.create_bucket(Bucket="acme-public-site")
    s3.put_bucket_policy(Bucket="acme-public-site", Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::acme-public-site/*"}]}))
    s3.create_bucket(Bucket="acme-logs")
    s3.create_bucket(Bucket="acme-trail")
    s3.create_bucket(Bucket="acme-reports")
    s3.put_public_access_block(Bucket="acme-reports", PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_versioning(Bucket="acme-reports", VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_policy(Bucket="acme-reports", Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Deny", "Principal": "*", "Action": "s3:*",
         "Resource": ["arn:aws:s3:::acme-reports", "arn:aws:s3:::acme-reports/*"],
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}))
    s3.put_bucket_acl(Bucket="acme-logs", ACL="log-delivery-write")
    s3.put_bucket_logging(Bucket="acme-reports", BucketLoggingStatus={
        "LoggingEnabled": {"TargetBucket": "acme-logs", "TargetPrefix": "reports/"}})

    # EC2 em us-east-1: SG aberto, instância com IMDSv1
    ec2 = boto3.client("ec2", region_name=R1)
    vpc = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"][0]["VpcId"]
    sg = ec2.create_security_group(GroupName="web-admin", Description="admin", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}])
    good = ec2.create_security_group(GroupName="web-https", Description="https", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=good, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t3.micro", SecurityGroupIds=[sg],
                      MetadataOptions={"HttpTokens": "optional"},
                      TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "web-01"}]}])
    ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t3.micro", SecurityGroupIds=[good],
                      MetadataOptions={"HttpTokens": "required"},
                      TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "web-02"}]}])
    # EBS padrão criptografado só em sa-east-1
    boto3.client("ec2", region_name=R2).enable_ebs_encryption_by_default()

    # CloudTrail: só uma região, sem validação nem KMS
    ct = boto3.client("cloudtrail", region_name=R1)
    ct.create_trail(Name="management-events", S3BucketName="acme-trail", IsMultiRegionTrail=False)
    ct.start_logging(Name="management-events")

    # RDS público e sem criptografia; outro correto
    rds = boto3.client("rds", region_name=R1)
    rds.create_db_instance(DBInstanceIdentifier="prod-db", DBInstanceClass="db.t3.micro", Engine="mysql",
                           MasterUsername="admin", MasterUserPassword="x" * 12, AllocatedStorage=20,
                           PubliclyAccessible=True, StorageEncrypted=False, BackupRetentionPeriod=0,
                           AutoMinorVersionUpgrade=False)
    rds.create_db_instance(DBInstanceIdentifier="app-db", DBInstanceClass="db.t3.micro", Engine="postgres",
                           MasterUsername="app", MasterUserPassword="y" * 12, AllocatedStorage=20,
                           PubliclyAccessible=False, StorageEncrypted=True, BackupRetentionPeriod=7,
                           MultiAZ=True, AutoMinorVersionUpgrade=True)

    # KMS: uma chave sem rotação e outra com
    kms = boto3.client("kms", region_name=R1)
    kms.create_key(Description="sem rotação")
    k = kms.create_key(Description="com rotação")["KeyMetadata"]["KeyId"]
    kms.enable_key_rotation(KeyId=k)

    # GuardDuty só em sa-east-1
    boto3.client("guardduty", region_name=R2).create_detector(Enable=True)
