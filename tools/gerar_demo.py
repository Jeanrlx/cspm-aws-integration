"""Gera cspm_aws/data/demo_inventory.json a partir do ambiente simulado (moto).

O inventário sai dos coletores reais rodando contra a AWS simulada. Depois,
alguns campos de data são envelhecidos para a demo mostrar as checagens de
idade de credencial (o moto cria tudo com data de hoje). Conta fictícia.

Uso: python tools/gerar_demo.py   (precisa de: pip install -e .[dev])
"""

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
os.environ.setdefault("MOTO_IAM_LOAD_MANAGED_POLICIES", "true")
for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
    os.environ[k] = "testing"
os.environ.pop("AWS_PROFILE", None)

from moto import mock_aws  # noqa: E402

from aws_seed import REGIONS, seed  # noqa: E402
from cspm_aws.engine import build_inventory  # noqa: E402
from cspm_aws.session import AwsSession  # noqa: E402

COLLECTED_AT = "2026-12-11T17:00:00+00:00"

with mock_aws():
    seed()
    inv = build_inventory(AwsSession(), REGIONS, workers=1)

inv["collected_at"] = COLLECTED_AT
# O simulador ainda não implementa o Access Analyzer: na demo, nenhum analyzer criado.
inv["errors"] = [e for e in inv["errors"] if e["service"] != "accessanalyzer"]
for region in REGIONS:
    inv["regional"][region]["accessanalyzer"] = {"analyzers": []}
# Envelhece credenciais do admin-user: chave de 2024 nunca usada, senha parada desde jan/2025.
for row in inv["global"]["iam"]["credential_report"]:
    if row["user"] == "admin-user":
        row.update({"user_creation_time": "2024-06-01T12:00:00+00:00",
                    "access_key_1_last_rotated": "2024-06-01T12:00:00+00:00",
                    "access_key_1_last_used_date": "N/A",
                    "password_last_used": "2025-01-10T09:00:00+00:00"})

# IDs de chave fictícios, fora do padrão de 20 caracteres, para não disparar scanners de segredo.
for i, user in enumerate(inv["global"]["iam"]["users"], 1):
    for key in user["access_keys"]:
        key["id"] = f"AKIAEXAMPLE{i:07d}"

out = ROOT / "cspm_aws" / "data" / "demo_inventory.json"
out.write_text(json.dumps(inv, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"ok: {out}")
