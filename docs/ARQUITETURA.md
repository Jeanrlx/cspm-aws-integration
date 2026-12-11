# Arquitetura

## Fluxo

```
AWS APIs ──► collectors ──► inventário (JSON) ──► checks ──► findings ──► allowlist ──► reporters
             (paralelo,                           (funções                (FAIL→MUTED)    terminal
              só leitura)                          puras)                                 HTML/JSON/CSV
```

1. **Sessão** (`session.py`): usa o perfil local ou assume uma role em outra conta (`sts:AssumeRole` com ExternalId opcional). Descobre as regiões habilitadas com `ec2:DescribeRegions`. Cada thread cria seu próprio client, porque sessões boto3 não são thread-safe. Retentativas em modo `adaptive` lidam com throttling.
2. **Coleta** (`collectors/`): cada coletor devolve um dicionário normalizado. IAM e S3 são globais; o resto é por região. Uma falha (permissão negada, serviço não habilitado na região) é registrada em `errors` e não interrompe as outras coletas. Erros por recurso (ex.: policy de um bucket negada) ficam marcados como `{"_error": código}` dentro do inventário.
3. **Checagens** (`checks/`): funções registradas com `@check(...)`, com metadados (id, serviço, severidade, escopo, serviços exigidos, risco, correção, referências). Cada uma lê o inventário e gera `(status, recurso, detalhe)`. Se um serviço exigido não foi coletado, o motor gera `ERROR` em vez de um falso `PASS`.
4. **Exceções** (`--allowlist`): regras com curingas por `check_id`, `resource`, `region` e `account_id`, sempre com `reason`. Um `FAIL` que casa vira `MUTED` e continua no relatório.
5. **Relatórios** (`reporters/`): o score é `PASS ÷ (PASS + FAIL)`, sem contar erros e exceções.

## Decisões

| Decisão | Motivo |
|---|---|
| Separar coleta de avaliação | Testar regras sem AWS, reavaliar inventários salvos, adicionar checagens sem mexer na coleta. |
| `ERROR` explícito | Sem permissão não é o mesmo que conforme; esconder isso daria falsa sensação de segurança. |
| Só leitura e execução local | Ferramenta de segurança não deve criar risco: nenhum dado de configuração sai da máquina. |
| Referências oficiais por checagem | Rastreabilidade para auditoria; severidade é decisão do projeto e está documentada como tal. |
| moto nos testes | Exercita os coletores reais contra APIs simuladas, não só a lógica das regras. |

## Como adicionar uma checagem

```python
# cspm_aws/checks/ec2.py
@check(id="ec2_instance_no_public_ip", service="EC2", severity="medium", requires=("ec2",),
       title="Instâncias sem IP público",
       risk="Instância com IP público fica exposta à internet se o SG permitir.",
       remediation="Usar subnets privadas e um load balancer ou NAT.")
def no_public_ip(ctx):
    for i in ctx.r["ec2"]["instances"]:
        yield (fail if i["public_ip"] else ok)(i["id"], i["public_ip"] or "")
```

Depois, adicionar um caso no `tests/aws_seed.py` e uma asserção em `tests/test_scan.py`.
