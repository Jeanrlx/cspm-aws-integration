"""
crewai_client.py
Envia os dados coletados da AWS para o agente CSPM no CrewAI e
acompanha o status da execução até obter o relatório final.
"""

import os
import time
import json
import requests
from datetime import datetime

# ─────────────────────────────────────────────
# Configuração
# ─────────────────────────────────────────────

CREW_BASE_URL = os.getenv("CREWAI_BASE_URL", "")
CREW_BEARER_TOKEN = os.getenv("CREWAI_BEARER_TOKEN", "")


def _headers():
    if not CREW_BASE_URL:
        raise ValueError("Defina a variável de ambiente CREWAI_BASE_URL.")
    if not CREW_BEARER_TOKEN:
        raise ValueError("Defina a variável de ambiente CREWAI_BEARER_TOKEN.")
    return {
        "Authorization": f"Bearer {CREW_BEARER_TOKEN}",
        "Content-Type": "application/json",
    }


# ─────────────────────────────────────────────
# Endpoints
# ─────────────────────────────────────────────

def get_crew_inputs():
    """Retorna os inputs esperados pelo crew."""
    resp = requests.get(f"{CREW_BASE_URL}/inputs", headers=_headers(), timeout=30)
    resp.raise_for_status()
    return resp.json()


def kickoff_crew(aws_data: dict) -> str:
    """
    Dispara a execução do crew com os dados reais da AWS.
    Retorna o kickoff_id para acompanhamento.
    """
    payload = {
        "inputs": {
            # Converte cada serviço AWS em string JSON para o agente interpretar
            "aws_data": json.dumps(aws_data, default=str),
            "scan_timestamp": aws_data.get("collected_at", datetime.utcnow().isoformat()),
            "cloud_provider": "AWS",
            "region": aws_data.get("region", "us-east-1"),
        }
    }

    print(f"[CrewAI] Disparando execução...")
    resp = requests.post(
        f"{CREW_BASE_URL}/kickoff",
        headers=_headers(),
        json=payload,
        timeout=60,
    )
    resp.raise_for_status()
    result = resp.json()
    kickoff_id = result.get("kickoff_id") or result.get("task_id")
    print(f"[CrewAI] Execução iniciada. kickoff_id: {kickoff_id}")
    return kickoff_id


def poll_status(kickoff_id: str, interval: int = 15, max_wait: int = 600) -> dict:
    """
    Aguarda a conclusão da execução, verificando o status a cada `interval` segundos.
    Retorna o resultado completo quando o status for 'SUCCESS' ou 'FAILED'.
    """
    url = f"{CREW_BASE_URL}/status/{kickoff_id}"
    elapsed = 0

    print(f"[CrewAI] Aguardando resultado (máx {max_wait}s)...")

    while elapsed < max_wait:
        resp = requests.get(url, headers=_headers(), timeout=30)
        resp.raise_for_status()
        data = resp.json()
        status = data.get("status", "").upper()

        print(f"  [{elapsed}s] Status: {status}")

        if status in ("SUCCESS", "COMPLETE", "COMPLETED"):
            print("[CrewAI] ✅ Execução concluída com sucesso.")
            return data
        elif status in ("FAILED", "ERROR"):
            print("[CrewAI] ❌ Execução falhou.")
            return data

        time.sleep(interval)
        elapsed += interval

    raise TimeoutError(f"Execução não concluiu em {max_wait}s. kickoff_id: {kickoff_id}")


def extract_report(result: dict) -> str:
    """Extrai o texto do relatório do resultado retornado pelo crew."""
    # O campo pode variar dependendo de como o crew foi configurado
    for field in ("result", "output", "final_output", "report"):
        if field in result and result[field]:
            return result[field]

    # Fallback: serializa tudo
    return json.dumps(result, indent=2, default=str)


# ─────────────────────────────────────────────
# Execução completa (coleta → envio → relatório)
# ─────────────────────────────────────────────

def run_full_scan(aws_data: dict, save_report: bool = True) -> dict:
    """
    Executa o pipeline completo:
    1. Envia dados AWS ao crew
    2. Aguarda o relatório de vulnerabilidades
    3. Salva o resultado em arquivo
    """
    kickoff_id = kickoff_crew(aws_data)
    result = poll_status(kickoff_id)
    report_text = extract_report(result)

    output = {
        "kickoff_id": kickoff_id,
        "status": result.get("status"),
        "scanned_at": aws_data.get("collected_at"),
        "region": aws_data.get("region"),
        "report": report_text,
        "raw_result": result,
    }

    if save_report:
        ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        filename = f"cspm_report_{ts}.json"
        with open(filename, "w") as f:
            json.dump(output, f, indent=2, default=str)
        print(f"[CrewAI] Relatório salvo em {filename}")

    return output


if __name__ == "__main__":
    # Teste: verifica se o crew está online
    try:
        inputs = get_crew_inputs()
        print("Crew online. Inputs esperados:", json.dumps(inputs, indent=2))
    except Exception as e:
        print(f"Erro ao verificar crew: {e}")
