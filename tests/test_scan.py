"""Testes de ponta a ponta: coletores reais contra AWS simulada (moto) + checagens."""

import json

from cspm_aws.engine import apply_allowlist, scan_inventory
from cspm_aws.models import Status


def status_of(result, check_id, resource=None, region=None):
    out = {(f.resource_id, f.region): f.status for f in result.findings if f.check_id == check_id}
    if resource is None:
        return set(out.values())
    return {s for (res, reg), s in out.items() if res == resource and (region is None or reg == region)}


def test_coleta_sem_erros_inesperados(inventory):
    # O moto ainda não implementa o Access Analyzer; os demais serviços devem coletar.
    assert {e["service"] for e in inventory["errors"]} <= {"accessanalyzer"}
    assert set(inventory["global"]) == {"iam", "s3"}
    json.dumps(inventory)  # inventário precisa ser JSON puro


def test_iam_detecta_falhas_e_aprova_o_correto(result):
    assert status_of(result, "iam_user_console_mfa", "user/admin-user") == {Status.FAIL}
    assert status_of(result, "iam_user_console_mfa", "user/ops-carla") == {Status.PASS}
    assert status_of(result, "iam_user_no_administrator_access", "user/dev-ana") == {Status.FAIL}
    assert status_of(result, "iam_user_no_administrator_access", "user/ops-carla") == {Status.PASS}
    assert status_of(result, "iam_inline_policy_no_full_admin", "user/dev-ana") == {Status.FAIL}
    assert status_of(result, "iam_customer_policy_no_full_admin", "legacy-full-access") == {Status.FAIL}
    assert status_of(result, "iam_customer_policy_no_full_admin", "s3-read-reports") == {Status.PASS}
    assert status_of(result, "iam_password_policy_length", "account") == {Status.FAIL}


def test_trust_policy(result):
    assert status_of(result, "iam_role_trust_not_public", "role/debug-access") == {Status.FAIL}
    assert status_of(result, "iam_role_trust_not_public", "role/lambda-exec") == {Status.PASS}
    assert status_of(result, "iam_role_cross_account_external_id", "role/vendor-monitoring") == {Status.FAIL}
    assert status_of(result, "iam_role_cross_account_external_id", "role/vendor-backup") == {Status.PASS}


def test_s3(result):
    assert status_of(result, "s3_bucket_policy_not_public", "acme-public-site") == {Status.FAIL}
    assert status_of(result, "s3_bucket_public_access_block", "acme-reports") == {Status.PASS}
    assert status_of(result, "s3_bucket_secure_transport", "acme-reports") == {Status.PASS}
    assert status_of(result, "s3_bucket_secure_transport", "acme-public-site") == {Status.FAIL}
    assert status_of(result, "s3_bucket_versioning", "acme-reports") == {Status.PASS}
    assert status_of(result, "s3_bucket_access_logging", "acme-reports") == {Status.PASS}
    assert status_of(result, "s3_bucket_no_public_acl") == {Status.PASS}


def test_ec2_por_regiao(result):
    v4 = [f for f in result.findings if f.check_id == "ec2_sg_no_admin_ports_ipv4" and f.status == Status.FAIL]
    v6 = [f for f in result.findings if f.check_id == "ec2_sg_no_admin_ports_ipv6" and f.status == Status.FAIL]
    assert len(v4) == 1 and "SSH" in v4[0].detail and v4[0].region == "us-east-1"
    assert len(v6) == 1 and "RDP" in v6[0].detail
    imds = {f.detail: f.status for f in result.findings if f.check_id == "ec2_imdsv2_required"}
    assert imds == {"web-01": Status.FAIL, "web-02": Status.PASS}
    assert status_of(result, "ec2_ebs_default_encryption", "account", "us-east-1") == {Status.FAIL}
    assert status_of(result, "ec2_ebs_default_encryption", "account", "sa-east-1") == {Status.PASS}


def test_cloudtrail_rds_kms_guardduty(result):
    assert status_of(result, "cloudtrail_multi_region_enabled") == {Status.FAIL}
    assert status_of(result, "cloudtrail_log_validation", "management-events") == {Status.FAIL}
    assert status_of(result, "cloudtrail_logging_active", "management-events") == {Status.PASS}
    assert status_of(result, "rds_not_public", "prod-db") == {Status.FAIL}
    assert status_of(result, "rds_not_public", "app-db") == {Status.PASS}
    assert status_of(result, "rds_encrypted", "app-db") == {Status.PASS}
    assert status_of(result, "kms_key_rotation") == {Status.PASS, Status.FAIL}
    assert status_of(result, "guardduty_enabled", "account", "sa-east-1") == {Status.PASS}
    assert status_of(result, "guardduty_enabled", "account", "us-east-1") == {Status.FAIL}


def test_servico_nao_coletado_vira_erro(result):
    assert status_of(result, "iam_access_analyzer_enabled") == {Status.ERROR}


def test_allowlist(inventory):
    r = scan_inventory(inventory)
    apply_allowlist(r.findings, [{"check_id": "rds_*", "resource": "prod-db", "reason": "banco de laboratório"}])
    muted = [f for f in r.findings if f.status == Status.MUTED]
    assert muted and all(f.resource_id == "prod-db" and f.muted_reason for f in muted)
    assert r.summary()["by_status"]["MUTED"] == len(muted)


def test_score(result):
    s = result.summary()
    bs = s["by_status"]
    assert s["score"] == round(100 * bs["PASS"] / (bs["PASS"] + bs["FAIL"]), 1)
