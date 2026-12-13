"""Ponto de entrada do aplicativo (executável): abre o painel no navegador.

Diferenças em relação a `cspm-aws ui`:
- histórico e log ficam em Documentos/CSPM-AWS (ou ~/CSPM-AWS);
- encerra sozinho alguns minutos depois que a página é fechada, ou pelo botão "Sair";
- `--check` roda um autoteste sem rede (usado no build).
"""

from __future__ import annotations

import json
import logging
import sys
from importlib import resources
from pathlib import Path

IDLE_EXIT_SECONDS = 180


def data_dir() -> Path:
    docs = Path.home() / "Documents"
    base = docs if docs.is_dir() else Path.home()
    d = base / "CSPM-AWS"
    d.mkdir(parents=True, exist_ok=True)
    return d


def self_check() -> int:
    """Confere que os arquivos embutidos existem e que a avaliação roda (conta de exemplo)."""
    from .engine import scan_inventory
    from .ui.server import make_handler, App
    import tempfile

    inv = json.loads(resources.files("cspm_aws.data").joinpath("demo_inventory.json").read_text(encoding="utf-8"))
    result = scan_inventory(inv)
    assert result.findings, "nenhum resultado na conta de exemplo"
    with tempfile.TemporaryDirectory() as tmp:
        make_handler(App(Path(tmp), 0))   # carrega a página embutida
    import boto3  # noqa: F401  - dependência empacotada
    import awscrt.auth  # noqa: F401  - necessário para perfis do "aws login"
    return 0


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if "--check" in argv:
        return self_check()
    d = data_dir()
    logging.basicConfig(filename=d / "cspm-aws.log", encoding="utf-8", level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    from .ui.server import serve
    try:
        return serve(data_dir=d, open_browser=True, idle_exit=IDLE_EXIT_SECONDS)
    except Exception:  # noqa: BLE001
        logging.exception("falha ao iniciar o painel")
        return 1


if __name__ == "__main__":
    sys.exit(main())
