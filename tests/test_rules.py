"""Testes das regras. Rodar com: python -m unittest discover tests"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

import log_detector  # noqa: E402
from rules import evaluate  # noqa: E402


def ids(result):
    return {(f["rule_id"], f["resource"]) for f in result["findings"]}


class TestPostura(unittest.TestCase):
    def setUp(self):
        from main import MOCK_DATA
        self.r = evaluate(MOCK_DATA)

    def test_role_de_servico_nao_gera_alerta(self):
        self.assertFalse(any(res == "role/lambda-exec" for _, res in ids(self.r)))

    def test_role_publica_e_terceiro_sem_externalid(self):
        self.assertIn(("IAM-TRUST-PUBLIC", "role/debug-access"), ids(self.r))
        self.assertIn(("IAM-TRUST-EXTID", "role/vendor-monitoring"), ids(self.r))

    def test_politica_restrita_nao_gera_alerta(self):
        self.assertNotIn(("IAM-POLICY-ADMIN", "s3-read-reports"), ids(self.r))
        self.assertIn(("IAM-POLICY-ADMIN", "legacy-full-access"), ids(self.r))

    def test_root(self):
        self.assertIn(("IAM-ROOT-MFA", "root"), ids(self.r))
        self.assertIn(("IAM-ROOT-KEYS", "root"), ids(self.r))

    def test_sg_aberto(self):
        self.assertIn(("EC2-OPEN-22", "sg-0abc123"), ids(self.r))

    def test_conta_limpa_sem_findings(self):
        clean = {"IAM": {"Users": [], "Roles": [], "PasswordPolicy": {
            "MinimumPasswordLength": 14, "PasswordReusePrevention": 24}},
            "EC2": {"SecurityGroups": [], "Instances": []}, "S3": {"Buckets": []},
            "CloudTrail": {"Trails": [{"Name": "t", "IsMultiRegionTrail": True,
                                       "LogFileValidationEnabled": True, "Status": {"IsLogging": True}}]},
            "RDS": {"DBInstances": []}}
        self.assertEqual(evaluate(clean)["total"], 0)


class TestLogs(unittest.TestCase):
    def setUp(self):
        records = log_detector.load_file(ROOT / "samples" / "cloudtrail_ataque_simulado.json")
        self.alerts = log_detector.detect(records)["alerts"]
        self.rules = [a["rule_id"] for a in self.alerts]

    def test_cadeia_do_ataque(self):
        for rid in ("CT-BRUTEFORCE", "CT-BRUTE-SUCCESS", "CT-RECON", "CT-CREATE-USER",
                    "CT-ADMIN-ATTACH", "CT-KEY-OTHER", "CT-SG-OPEN", "CT-TRAIL-TAMPER", "CT-ROOT-LOGIN"):
            self.assertIn(rid, self.rules)

    def test_ruido_normal_nao_gera_alerta(self):
        self.assertFalse(any(a["actor"] in ("ops-carla", "role/ci-deploy") for a in self.alerts))

    def test_poucas_falhas_nao_e_forca_bruta(self):
        base = log_detector.load_file(ROOT / "samples" / "cloudtrail_ataque_simulado.json")
        fails = [r for r in base if (r.get("responseElements") or {}).get("ConsoleLogin") == "Failure"][:3]
        self.assertNotIn("CT-BRUTEFORCE", [a["rule_id"] for a in log_detector.detect(fails)["alerts"]])


if __name__ == "__main__":
    unittest.main()
