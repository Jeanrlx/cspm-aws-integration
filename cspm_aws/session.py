"""Sessões AWS: perfil local, AssumeRole entre contas e descoberta de regiões."""

from __future__ import annotations

import boto3
from botocore.config import Config

BOTO_CONFIG = Config(retries={"max_attempts": 10, "mode": "adaptive"}, user_agent_extra="cspm-aws")


class AwsSession:
    """Guarda credenciais e cria clients novos por chamada (sessões boto3 não são thread-safe)."""

    def __init__(self, profile: str | None = None, role_arn: str | None = None,
                 external_id: str | None = None, default_region: str = "us-east-1"):
        base = boto3.Session(profile_name=profile, region_name=default_region)
        self.default_region = default_region
        if role_arn:
            params = {"RoleArn": role_arn, "RoleSessionName": "cspm-aws-scan", "DurationSeconds": 3600}
            if external_id:
                params["ExternalId"] = external_id
            creds = base.client("sts", config=BOTO_CONFIG).assume_role(**params)["Credentials"]
            self._creds = {
                "aws_access_key_id": creds["AccessKeyId"],
                "aws_secret_access_key": creds["SecretAccessKey"],
                "aws_session_token": creds["SessionToken"],
            }
        else:
            frozen = base.get_credentials()
            if frozen is None:
                raise RuntimeError("Credenciais AWS não encontradas. Use --profile ou configure o AWS CLI.")
            frozen = frozen.get_frozen_credentials()
            self._creds = {
                "aws_access_key_id": frozen.access_key,
                "aws_secret_access_key": frozen.secret_key,
                "aws_session_token": frozen.token,
            }

    def client(self, service: str, region: str | None = None):
        return boto3.Session(region_name=region or self.default_region, **self._creds).client(
            service, config=BOTO_CONFIG)

    def account_id(self) -> str:
        return self.client("sts").get_caller_identity()["Account"]

    def enabled_regions(self) -> list:
        regions = self.client("ec2").describe_regions(AllRegions=False)["Regions"]
        return sorted(r["RegionName"] for r in regions)
