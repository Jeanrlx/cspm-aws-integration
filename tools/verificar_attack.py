"""Confere cspm_aws/data/attack.json contra a base oficial do MITRE ATT&CK (STIX).

Uso: python tools/verificar_attack.py enterprise-attack.json
Baixe o arquivo em https://github.com/mitre-attack/attack-stix-data (enterprise-attack/).
Falha se alguma técnica não existir, estiver revogada/obsoleta, mudar de nome ou não valer para IaaS.
"""

import json
import sys
from pathlib import Path


def main(stix_path: str) -> int:
    stix = json.loads(Path(stix_path).read_text(encoding="utf-8"))
    ours = json.loads((Path(__file__).resolve().parent.parent / "cspm_aws/data/attack.json").read_text(encoding="utf-8"))
    live = {}
    for o in stix["objects"]:
        if o["type"] == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            for r in o.get("external_references", []):
                if r.get("source_name") == "mitre-attack":
                    live[r["external_id"]] = (o["name"], "IaaS" in o.get("x_mitre_platforms", []))
    bad = 0
    for tid, info in ours["techniques"].items():
        got = live.get(tid)
        ok = got is not None and got[0] == info["name"] and got[1]
        bad += not ok
        print(f"{'OK  ' if ok else 'ERRO'} {tid} {info['name']}" + ("" if ok else f"  (base: {got})"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
