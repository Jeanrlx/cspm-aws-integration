"""Testes unitários: leitura de políticas, CLI, relatórios."""

import csv
import json

from cspm_aws.checks import load_all
from cspm_aws.checks._policy import condition_keys, grants_full_admin, is_public_allow
from cspm_aws.cli import main


def test_full_admin():
    assert grants_full_admin({"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}})
    assert grants_full_admin({"Statement": [{"Effect": "Allow", "Action": ["s3:*", "*:*"], "Resource": ["*"]}]})
    assert not grants_full_admin({"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]})
    assert not grants_full_admin({"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]})
    assert not grants_full_admin({"Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]})


def test_public_principal():
    assert is_public_allow({"Effect": "Allow", "Principal": "*"})
    assert is_public_allow({"Effect": "Allow", "Principal": {"AWS": ["arn:aws:iam::1:root", "*"]}})
    assert not is_public_allow({"Effect": "Allow", "Principal": "*", "Condition": {"IpAddress": {"aws:SourceIp": "1.2.3.4"}}})
    assert not is_public_allow({"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}})


def test_condition_keys_case_insensitive():
    assert "sts:externalid" in condition_keys({"Condition": {"StringEquals": {"sts:ExternalId": "x"}}})


def test_catalogo_consistente():
    checks = load_all()
    assert len(checks) >= 40
    for c in checks.values():
        assert c.meta.title and c.meta.risk and c.meta.remediation, c.meta.id
        assert c.meta.scope in ("global", "regional")


def test_cli_demo_gera_relatorios(tmp_path):
    code = main(["demo", "-o", str(tmp_path), "--fail-on", "critical"])
    assert code == 3   # a conta de exemplo tem falhas críticas
    files = {p.suffix: p for p in tmp_path.iterdir()}
    assert set(files) == {".html", ".json", ".csv"}
    data = json.loads(files[".json"].read_text(encoding="utf-8"))
    assert data["accounts"][0]["account_id"] == "123456789012"
    rows = list(csv.DictReader(files[".csv"].open(encoding="utf-8")))
    assert len(rows) == len(data["accounts"][0]["findings"])
    html = files[".html"].read_text(encoding="utf-8")
    assert "Postura de segurança AWS" in html and "<script>" in html


def test_cli_inventario_salvo(tmp_path):
    from importlib import resources
    inv = tmp_path / "inv.json"
    inv.write_text(resources.files("cspm_aws.data").joinpath("demo_inventory.json").read_text(encoding="utf-8"))
    assert main(["scan", "--inventory", str(inv), "-o", str(tmp_path / "o"), "-f", "json",
                 "--checks", "rds_encrypted"]) == 0
    data = json.loads(next((tmp_path / "o").glob("*.json")).read_text(encoding="utf-8"))
    assert {f["check_id"] for f in data["accounts"][0]["findings"]} == {"rds_encrypted"}


def test_allowlist_exige_motivo(tmp_path):
    bad = tmp_path / "a.json"
    bad.write_text(json.dumps([{"check_id": "*"}]))
    assert main(["demo", "-o", str(tmp_path), "--allowlist", str(bad)]) == 2


def test_guardduty_sem_assinatura_vira_desativado():
    from botocore.exceptions import ClientError

    from cspm_aws.checks import Ctx, load_all
    from cspm_aws.collectors.regional import guardduty

    class FakeClient:
        def can_paginate(self, m):
            return False

        def list_detectors(self, **kw):
            raise ClientError({"Error": {"Code": "SubscriptionRequiredException", "Message": "x"}}, "ListDetectors")

    class FakeSession:
        def client(self, *a, **kw):
            return FakeClient()

    data = guardduty(FakeSession(), "us-east-1")
    assert data == {"detectors": [], "subscription_required": True}
    inv = {"account_id": "1", "collected_at": "2026-01-01T00:00:00+00:00", "regions": ["us-east-1"],
           "global": {}, "regional": {"us-east-1": {"guardduty": data}}, "errors": []}
    (status, _, detail), = list(load_all()["guardduty_enabled"].fn(Ctx(inv, "us-east-1")))
    assert status.value == "FAIL" and "nunca ativado" in detail


def test_verbose_depois_do_subcomando(tmp_path):
    assert main(["demo", "-v", "-o", str(tmp_path), "-f", "json"]) == 0


def test_regioes_em_uso_ignora_regioes_vazias():
    from cspm_aws.models import ScanResult
    import copy
    from cspm_aws.engine import regions_in_use, scan_inventory
    from importlib import resources
    inv = json.loads(resources.files("cspm_aws.data").joinpath("demo_inventory.json").read_text(encoding="utf-8"))
    # região vazia: só o que a AWS cria por padrão (VPC e SG default)
    empty = copy.deepcopy(inv["regional"]["sa-east-1"])
    empty["ec2"].update(instances=[], vpcs=[{"id": "vpc-x", "default": True}],
                        security_groups=[{"id": "sg-x", "name": "default", "vpc_id": "vpc-x", "ingress": [], "egress": []}])
    empty["rds"] = {"instances": []}
    empty["kms"] = {"customer_keys": []}
    empty["guardduty"] = {"detectors": []}
    empty["config"] = {"recorders": []}
    empty["cloudtrail"] = {"trails": []}
    inv["regional"]["eu-west-3"] = empty
    inv["regions"] = inv["regions"] + ["eu-west-3"]
    assert "eu-west-3" not in regions_in_use(inv)
    full = scan_inventory(inv)
    lean = scan_inventory(inv, only_used_regions=True)
    assert lean.skipped_regions == ["eu-west-3"]
    assert any(f.region == "eu-west-3" for f in full.findings)
    assert not any(f.region == "eu-west-3" for f in lean.findings)
    assert ScanResult.from_dict(lean.to_dict()).skipped_regions == ["eu-west-3"]


def test_conta_vazia_mantem_regiao_principal():
    from cspm_aws.engine import scan_inventory
    inv = {"schema": 1, "account_id": "123456789012", "collected_at": "2026-01-01T00:00:00+00:00",
           "regions": ["ap-south-1", "us-east-1"], "global": {}, "regional": {"ap-south-1": {}, "us-east-1": {}},
           "errors": []}
    r = scan_inventory(inv, only_used_regions=True)
    assert r.regions == ["us-east-1"] and r.skipped_regions == ["ap-south-1"]


def test_mapeamento_attack_consistente():
    from cspm_aws.engine import attack_map
    am = attack_map()
    ids = set(load_all())
    assert set(am["checks"]) <= ids, set(am["checks"]) - ids
    used = {t for ts in am["checks"].values() for t in ts}
    assert used == set(am["techniques"])
    for t, v in am["techniques"].items():
        assert v["url"].startswith("https://attack.mitre.org/techniques/") and v["name"] and v["tactics"]
