# Como o programa funciona

Este guia explica, sem pressupor que você conhece o código, o que acontece desde o clique em **Iniciar análise** até o relatório.

## 1. O problema que ele resolve

Boa parte dos incidentes em nuvem não nasce de um ataque sofisticado, e sim de uma **configuração errada**: uma porta SSH aberta para a internet, um bucket S3 sem HTTPS obrigatório, um usuário com permissão total, a conta root sem MFA. Um CSPM (Cloud Security Posture Management) procura esses erros de forma automática e repetível, em vez de alguém conferir tela por tela no console.

## 2. Entrada: um acesso só de leitura

O programa usa um perfil do AWS CLI que **só consegue ler** a configuração (política [`config/iam_policy_cspm_readonly.json`](../config/iam_policy_cspm_readonly.json) ou a gerenciada `SecurityAudit`). Ele nunca cria, altera ou apaga nada na conta, e não pede chaves: usa as credenciais que já estão configuradas no computador. Nenhum dado sai da máquina.

## 3. Coleta (inventário)

Os coletores chamam as APIs de leitura da AWS e montam um **inventário** em JSON:

- **Globais:** IAM (usuários, grupos, roles, políticas, resumo de credenciais) e S3 (buckets, bloqueio de acesso público, políticas, versionamento).
- **Por região:** EC2/VPC (security groups, NACLs, instâncias, EBS, Flow Logs), CloudTrail, RDS, KMS, AWS Config, IAM Access Analyzer e GuardDuty.

As regiões são lidas em paralelo. Se faltar permissão para algo, aquela parte vira `ERROR` no relatório (e não um falso "está tudo certo"), e o resto continua.

Opcionalmente, o programa avalia **só as regiões em uso** (com recursos de verdade), para não repetir 17 vezes o mesmo aviso sobre VPCs padrão vazias.

## 4. Avaliação (checagens)

Cada uma das 43 checagens é uma função que lê o inventário e devolve, para cada recurso:

| Status | Significado |
|---|---|
| `PASS` | configurado como deveria |
| `FAIL` | configuração insegura |
| `ERROR` | não foi possível avaliar (sem permissão ou serviço indisponível) |
| `MUTED` | falha conhecida e aceita como exceção, com motivo registrado |

Cada checagem tem severidade (crítica, alta, média, baixa), o risco explicado, a correção e as referências: **CIS AWS Foundations Benchmark v5.0.0** e controles do **AWS Security Hub**. O catálogo completo está em [CHECKS.md](CHECKS.md).

## 5. Contexto de ameaça (MITRE ATT&CK)

Uma falha de configuração só importa porque facilita algo que um atacante faz. Por isso 34 checagens apontam para 12 técnicas do **MITRE ATT&CK Enterprise v20.1** (plataforma IaaS). Exemplos:

- SSH aberto para a internet ou usuário de console sem MFA facilitam **T1110 Brute Force**;
- CloudTrail desligado facilita **T1685.002 Disable or Modify Cloud Log**;
- bucket sem bloqueio de acesso público facilita **T1530 Data from Cloud Storage**.

Os IDs foram conferidos na base STIX oficial da MITRE (`tools/verificar_attack.py`). O mapeamento é uma decisão deste projeto, não uma publicação da MITRE.

## 6. Resultado

- **Score de conformidade** = PASS ÷ (PASS + FAIL), sem contar erros e exceções.
- **Painel local** (`cspm-aws ui` ou o executável): visão geral, relatório com filtros, plano de melhorias priorizado, visão por serviço, técnicas ATT&CK e histórico com comparação entre análises. Há um botão para **ocultar o ID da conta** em apresentações.
- **Arquivos**: HTML, JSON e CSV, e código de saída para uso em pipeline de CI (`--fail-on`).

## 7. Como sabemos que funciona

1. **Testes automatizados** com uma AWS simulada ([moto](https://github.com/getmoto/moto)): criam recursos errados e corretos, rodam os coletores reais e conferem cada checagem.
2. **Laboratório numa conta AWS real** ([`lab/`](../lab/README.md)): um Terraform cria falhas de propósito (gratuitas e inertes), o CSPM analisa com o perfil só leitura e `lab/verificar.py` confere item por item. Depois tudo é destruído. Resultado do teste de dezembro de 2026 no [README do laboratório](../lab/README.md#resultado-numa-conta-real).

## 8. O que ele não faz

- Não calcula permissão efetiva (SCP, permission boundary, conditions): isso é CIEM.
- Não detecta ataques em tempo real: isso é papel de GuardDuty ou de um SIEM.
- Não corrige nada sozinho: aponta o problema e a correção.
