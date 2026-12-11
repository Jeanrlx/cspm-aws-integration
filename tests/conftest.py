import os
import sys
from pathlib import Path

import pytest

os.environ.setdefault("MOTO_IAM_LOAD_MANAGED_POLICIES", "true")
for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
             "AWS_SESSION_TOKEN": "testing", "AWS_DEFAULT_REGION": "us-east-1"}.items():
    os.environ[k] = v
os.environ.pop("AWS_PROFILE", None)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from moto import mock_aws  # noqa: E402


@pytest.fixture(scope="session")
def inventory():
    """Inventário coletado do ambiente simulado pelos coletores reais."""
    from aws_seed import REGIONS, seed
    from cspm_aws.engine import build_inventory
    from cspm_aws.session import AwsSession

    with mock_aws():
        seed()
        inv = build_inventory(AwsSession(), REGIONS, workers=1)
    return inv


@pytest.fixture(scope="session")
def result(inventory):
    from cspm_aws.engine import scan_inventory
    return scan_inventory(inventory)
