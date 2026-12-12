"""Confere se a análise do CSPM encontrou o que o laboratório criou de propósito.

Uso: python lab/verificar.py <análise.json>
O JSON é o exportado pelo painel (Histórico > JSON) ou o cspm-aws-*.json da linha de comando.
Sai com código 1 se alguma expectativa não for atendida.
"""

import json
import sys
from pathlib import Path


def main(path: str) -> int:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    findings = [f for acc in data["accounts"] for f in acc["findings"]]
    expected = json.loads((Path(__file__).parent / "esperado.json").read_text(encoding="utf-8"))
    ok = required = 0
    for exp in expected:
        hit = any(f["check_id"] == exp["check_id"] and f["status"] == exp["status"]
                  and (exp["contains"] in f["resource_id"] or exp["contains"] in f["detail"])
                  for f in findings)
        optional = exp.get("optional", False)
        required += not optional
        ok += hit and not optional
        tag = "OK   " if hit else ("INFO " if optional else "FALTA")
        print(f"{tag} {exp['status']:<4} {exp['check_id']:<36} {exp['contains']}"
              + (f"  ({exp['nota']})" if optional and not hit else ""))
    print(f"\n{ok}/{required} expectativas obrigatórias atendidas")
    return 0 if ok == required else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
