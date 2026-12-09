# CSPM AWS · configuração incorreta e ameaças em nuvem

Projeto acadêmico em equipe da graduação em Defesa Cibernética da FIAP, reformulado depois por Jean Rodrigues.

Verifica a configuração de segurança de uma conta AWS (com foco em IAM) e procura sinais de ataque nos eventos do CloudTrail. O resultado sai no terminal e num painel HTML.

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-boto3-FF9900?logo=amazonaws&logoColor=white)

> **Demo sem conta AWS:** `python main.py --mock` usa uma conta fictícia com falhas de propósito e um ataque simulado no CloudTrail.

## Como funciona

```
configuração da conta ── boto3 (somente leitura) ── rules.py ────────┐
                                                                     ├── terminal + painel HTML
eventos do CloudTrail ── arquivo ou LookupEvents ── log_detector.py ─┘
                                                        (opcional) ── resumo por agente de IA (CrewAI)
```

1. **Postura:** `aws_collector.py` lê a configuração com uma política IAM só de leitura. `rules.py` aplica checagens determinísticas, cada uma com severidade, recurso, correção e referência.
2. **Ameaças:** `log_detector.py` lê eventos do CloudTrail (arquivo `.json` no formato `Records` ou a API `LookupEvents`) e gera alertas numa linha do tempo, com a técnica do MITRE ATT&CK.
3. **Ligação:** quando um alerta de log toca um recurso que também tem finding de postura (ex.: o security group aberto), o painel mostra a ligação.
4. **IA (opcional):** `--ai` envia o snapshot e os findings a um agente CrewAI para um resumo em texto. A detecção não depende dele.

## Checagens de postura

Referências: controles do AWS Security Hub e requisitos do CIS AWS Foundations Benchmark v5.0.0. "Boa prática" indica regra sem controle equivalente. As severidades são decisão do projeto.

| Serviço | O que verifica | Referência |
|---|---|---|
| **IAM** | Root sem MFA | IAM.9 · CIS 1.4 |
| | Root com access key ativa | IAM.4 · CIS 1.3 |
| | Usuário com console sem MFA | IAM.5 · CIS 1.9 |
| | Access key sem rotação há mais de 90 dias | IAM.3 · CIS 1.13 |
| | Senha ou chave sem uso há mais de 45 dias | IAM.22 · CIS 1.11 |
| | Política gerenciada com `*:*` | IAM.1 |
| | Política inline com `*:*`, `AdministratorAccess` no usuário | Boa prática |
| | Políticas anexadas direto no usuário | IAM.2 · CIS 1.14 |
| | `AWSCloudShellFullAccess` | IAM.27 · CIS 1.21 |
| | Política de senha ausente, curta ou com reuso | IAM.15/16 · CIS 1.7/1.8 |
| | Role assumível por qualquer conta (`Principal: *`) | Boa prática |
| | Role de outra conta sem `sts:ExternalId` | Boa prática |
| **EC2** | SSH/RDP abertos para `0.0.0.0/0` ou `::/0` | EC2.53/54 · CIS 5.3/5.4 |
| | Instância aceitando IMDSv1 | EC2.8 · CIS 5.7 |
| **S3** | Block Public Access ausente ou parcial | S3.8 · CIS 2.1.4 |
| | Sem criptografia padrão, versionamento ou logs de acesso | Boa prática |
| **CloudTrail** | Sem trail ou sem trail multi-região | CloudTrail.1 · CIS 3.1 |
| | Trail parada | Boa prática |
| | Validação de integridade desligada | CloudTrail.4 · CIS 3.2 |
| **RDS** | Banco público | RDS.2 · CIS 2.2.3 |
| | Sem criptografia em repouso | RDS.3 · CIS 2.2.1 |
| | Sem Multi-AZ | RDS.5 · CIS 2.2.4 |
| | Sem backup automático | Boa prática |

## Detecções no CloudTrail

| Alerta | Lógica | MITRE ATT&CK |
|---|---|---|
| Força bruta no console | 5+ `ConsoleLogin` com falha, mesmo usuário e IP, em 10 min | T1110 |
| Login após força bruta | Sucesso do mesmo usuário e IP até 30 min depois | T1078.004 |
| Login sem MFA / login do root | `ConsoleLogin` com `MFAUsed=No` ou identidade `Root` | T1078.004 |
| Rajada de acesso negado | 5+ `AccessDenied` do mesmo autor em 5 min | T1580 (possível) |
| Usuário IAM criado | `CreateUser` | T1136.003 |
| Admin concedido | `Attach*Policy` com `AdministratorAccess` | T1098.003 |
| Chave criada para outro usuário | `CreateAccessKey` com `userName` diferente do autor | T1098.001 |
| Security group aberto | `AuthorizeSecurityGroupIngress` com `0.0.0.0/0` ou `::/0` | T1562.007 |
| CloudTrail alterado | `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors` | T1562.008 |

Limites conhecidos: regras por evento e janela de tempo, sem linha de base de comportamento; `LookupEvents` lê só eventos de gerenciamento de uma região.

## Como rodar

```bash
pip install -r requirements.txt

python main.py --mock                       # demo completa, sem AWS
python main.py --mock --no-logs             # só postura
python main.py --logs eventos.json          # coleta real + arquivo de eventos do CloudTrail
python main.py --profile audit --region sa-east-1 --logs-hours 48
python main.py --collect-only               # só salva o snapshot
python main.py --file snapshot.json         # avalia um snapshot salvo
python main.py --mock --ai                  # + resumo pelo agente CrewAI (precisa de .env)
python -m unittest discover tests           # testes
```

Para a coleta real, crie um usuário ou role com [`config/iam_policy_cspm_readonly.json`](config/iam_policy_cspm_readonly.json) e configure com `aws configure`. O `.env` (só para `--ai`) segue o `.env.example` e nunca vai para o repositório.

A amostra `samples/cloudtrail_ataque_simulado.json` é fictícia: conta `123456789012`, IPs de faixas de documentação. Ela é gerada por `tools/gerar_amostra_cloudtrail.py`.

## Decisões de segurança

- **Menor privilégio:** a coleta só usa permissões de leitura.
- **Sem segredo no código:** credenciais vêm do perfil da AWS CLI e de variáveis de ambiente.
- **Dados ficam locais:** a análise roda na máquina. Só o modo `--ai` envia dados a um serviço externo.
- **Tolerante a falha:** se um serviço falha, o erro é registrado e os outros seguem.

## Estrutura

```
main.py                     CLI e dados de exemplo
src/aws_collector.py        coleta (IAM, EC2, S3, CloudTrail, RDS) com paginação
src/rules.py                checagens de postura
src/log_detector.py         detecção em eventos do CloudTrail
src/report_html.py          painel HTML autocontido
src/crewai_client.py        integração opcional com agente de IA
tools/                      gerador da amostra de eventos
samples/                    eventos de exemplo
tests/                      testes
config/                     política IAM só leitura
```

## Equipe

Projeto original desenvolvido em equipe na FIAP: [nomes da equipe].
Reformulação (regras, detecção em logs, painel e testes): Jean Rodrigues · [@Jeanrlx](https://github.com/Jeanrlx)
