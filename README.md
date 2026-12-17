<img src="docs/icone.png" alt="Ícone do CSPM AWS: uma coruja vigia em forma de nuvem" width="96" align="right">

# cspm-aws

**Cloud Security Posture Management para AWS.** Lê a configuração de uma ou mais contas com permissão só de leitura, avalia 43 checagens de segurança e gera relatório em HTML, JSON e CSV com score de conformidade.

Primeira vez aqui? Comece por [**Como o programa funciona**](docs/COMO-FUNCIONA.md), uma explicação passo a passo sem precisar ler o código.

Projeto acadêmico de Jean Rodrigues (Defesa Cibernética, FIAP), reescrito do zero na versão 2.

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-boto3-FF9900?logo=amazonaws&logoColor=white)
![Checagens](https://img.shields.io/badge/checagens-43-555)

## Baixar e usar (sem instalar Python)

1. Baixe o arquivo do seu sistema na página [Releases](https://github.com/Jeanrlx/cspm-aws-integration/releases/latest): `CSPM-AWS-windows.exe`, `CSPM-AWS-macos` ou `CSPM-AWS-linux`.
2. Abra com dois cliques. O painel abre no navegador; não há janela de terminal no Windows.
3. Clique em **Usar conta de exemplo** para ver sem AWS, ou em **Iniciar análise de postura** para analisar sua conta.

Para analisar uma conta real, o computador precisa de um perfil do [AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) com permissão só de leitura: crie um usuário IAM com a política de [`config/iam_policy_cspm_readonly.json`](config/iam_policy_cspm_readonly.json) (ou a gerenciada `SecurityAudit`) e adicione o perfil na aba **Perfis AWS** do aplicativo (com a chave de acesso desse usuário ou pelo login temporário `aws login`). O perfil fica nos arquivos do próprio AWS CLI deste computador; o app não guarda cópia, não registra a chave em log e recusa chave do root.

O histórico fica em `Documentos/CSPM-AWS`. O aplicativo fecha pelo botão **Sair** ou sozinho, alguns minutos depois que a aba é fechada.

> Para conferir que o arquivo saiu deste repositório e não foi alterado: `gh attestation verify CSPM-AWS-windows.exe --repo Jeanrlx/cspm-aws-integration` (detalhes em [SECURITY.md](SECURITY.md)). Cada Release traz também o SBOM (`sbom.cdx.json`).
>
> O executável não tem assinatura digital (certificado pago). Na primeira vez, o Windows pode mostrar "O Windows protegeu o computador": clique em **Mais informações → Executar assim mesmo**. No macOS, clique com o botão direito → **Abrir**. Confira o arquivo com o `SHA256SUMS.txt` da Release.

## Instalar pelo código (desenvolvedores)

```bash
pip install .
cspm-aws ui            # abre a interface no navegador
cspm-aws demo          # ou só o relatório da conta fictícia, sem AWS, em cspm-output/
```

## O que faz

| Etapa | Como |
|---|---|
| **Inventário** | Coletores leem IAM e S3 (globais) e EC2/VPC, CloudTrail, RDS, KMS, AWS Config, IAM Access Analyzer e GuardDuty em **todas as regiões habilitadas**, em paralelo. |
| **Avaliação** | Cada checagem gera um resultado por recurso: `PASS`, `FAIL`, `ERROR` (sem permissão ou API indisponível) ou `MUTED` (exceção aceita). |
| **Priorização** | Severidade crítica, alta, média ou baixa, com risco e correção em cada checagem. |
| **Conformidade** | Mapeamento para CIS AWS Foundations Benchmark v5.0.0 e controles do AWS Security Hub. |
| **Ameaças** | Cada falha aponta a técnica do MITRE ATT&CK (Enterprise v20.1, IaaS) que ela facilita: 34 checagens ligadas a 12 técnicas, conferidas na base STIX oficial (`tools/verificar_attack.py`). |
| **Regiões em uso** | Opção para avaliar só regiões com recursos, sem repetir a VPC padrão e serviços desligados em regiões vazias. |
| **Relatório** | Terminal, HTML (score, filtros, busca), JSON e CSV. Código de saída para CI (`--fail-on`). |

Cobertura atual (catálogo completo em [docs/CHECKS.md](docs/CHECKS.md)):

| Serviço | Checagens | Exemplos |
|---|---|---|
| IAM | 16 | root sem MFA ou com chave, usuário de console sem MFA, chave com mais de 90 dias, credencial parada há 45 dias, políticas `*:*`, role com `Principal: *`, outra conta sem ExternalId |
| S3 | 7 | Block Public Access (conta e bucket), policy ou ACL pública, HTTPS obrigatório, versionamento |
| EC2/VPC | 7 | SSH/RDP abertos (IPv4/IPv6), SG default, NACL, IMDSv2, EBS criptografado por padrão, Flow Logs |
| CloudTrail | 5 | trail multi-região, logging ativo, validação de integridade, KMS, logs do bucket |
| RDS | 5 | público, criptografia, backup, Multi-AZ, atualização automática |
| KMS, Config, GuardDuty | 3 | rotação de chave, recorder ativo, detector ativo |

## Interface

`cspm-aws ui` abre um painel local no navegador (no Windows, basta clicar duas vezes em `iniciar-cspm.bat`, que cria o ambiente Python na primeira vez).

![Visão geral do painel](docs/painel-visao-geral.png)

| Aba | O que mostra |
|---|---|
| **Nova análise** | Escolha do perfil do AWS CLI e das regiões, botão de análise com barra de progresso, ou a conta de exemplo |
| **Visão geral** | Score, falhas por severidade, conformidade por serviço, maiores riscos, técnicas MITRE ATT&CK facilitadas e variação desde a análise anterior da mesma conta |
| **Relatório** | Todos os resultados, com filtros por serviço, severidade, status, região e busca; cada linha abre detalhe, risco, correção e referências CIS/Security Hub |
| **Melhorias** | Plano de ação: uma ação por checagem com falha, ordenada por severidade e recursos afetados, com o ganho de score de cada correção, aviso quando a correção gera custo na AWS e filtro "só sem custo" |
| **Serviços** | Um cartão por serviço com score e falhas por severidade; o clique filtra o relatório |
| **Histórico** | Análises salvas, com abrir, excluir e exportar em HTML, CSV ou JSON |
| **Perfis AWS** | Lista os perfis do AWS CLI com o tipo de credencial, testa cada um (mostra conta e identidade, avisa se for root), adiciona por chave de acesso (validada na AWS antes de gravar) ou por login temporário (`aws login`) e remove, guardando uma cópia `.cspm-bak` dos arquivos |

O botão "Ocultar ID da conta" mascara o número da conta na tela, para prints e apresentações. O painel escuta só em `127.0.0.1`, confere o cabeçalho `Host`, exige um token por sessão em toda chamada da API e usa CSP com nonce. A chave digitada na aba Perfis AWS vai direto para o arquivo de credenciais do AWS CLI: nunca é devolvida pela API, gravada em outro lugar ou registrada em log. O histórico fica em `cspm-output/scans/`.

## Uso

```bash
# Conta do perfil local, todas as regiões
cspm-aws scan --profile auditoria

# Regiões específicas, só falhas altas ou críticas quebram o pipeline
cspm-aws scan --regions us-east-1,sa-east-1 --fail-on high

# Várias contas via AssumeRole com ExternalId
cspm-aws scan --role-arn arn:aws:iam::111111111111:role/CspmReadOnly \
              --role-arn arn:aws:iam::222222222222:role/CspmReadOnly --external-id <id>

# Só regiões com recursos (a região padrão entra sempre)
cspm-aws scan --only-used-regions

# Exceções aceitas (FAIL vira MUTED, com motivo)
cspm-aws scan --allowlist examples/allowlist.json

# Reavaliar um inventário salvo, sem chamar a AWS
cspm-aws scan --save-inventory
cspm-aws scan --inventory cspm-output/inventory-123456789012.json

cspm-aws checks             # lista o catálogo
```

Saídas em `cspm-output/` (ou `-o pasta`), formatos com `-f html,json,csv`.

## Permissões

- **Na própria conta:** use [`config/iam_policy_cspm_readonly.json`](config/iam_policy_cspm_readonly.json). Ela tem só as ações de leitura que os coletores chamam. Se faltar alguma permissão, aquela parte vira `ERROR` e o resto segue.
- **Em outra conta:** crie nela uma role com essa política e o trust de [`config/cross_account_trust_policy.json`](config/cross_account_trust_policy.json), que exige `sts:ExternalId`.

Nenhum dado sai da máquina onde a ferramenta roda.

## Arquitetura

```
cspm_aws/
├── cli.py            comandos scan, demo, checks, ui
├── session.py        credenciais, AssumeRole, regiões habilitadas
├── collectors/       APIs da AWS → inventário JSON (global e por região)
├── checks/           catálogo: uma função por checagem, registrada com @check
├── engine.py         coleta em paralelo, roda checagens, aplica exceções
├── reporters/        terminal, JSON, CSV, HTML
├── ui/               painel local (servidor HTTP + página única)
└── data/             inventário da conta fictícia usada no demo
```

Coleta e avaliação são separadas: as checagens leem apenas o inventário. Isso permite testar sem AWS, reavaliar inventários salvos e adicionar uma checagem sem tocar na coleta. Detalhes em [docs/ARQUITETURA.md](docs/ARQUITETURA.md).

## Testes

```bash
pip install -e ".[dev]"
pytest
```

Os testes de ponta a ponta sobem uma AWS simulada com [moto](https://github.com/getmoto/moto), criam recursos com falhas de propósito e recursos corretos, rodam os **coletores reais** e conferem o resultado de cada checagem. O inventário do `demo` é gerado do mesmo ambiente por `tools/gerar_demo.py`.

## Laboratório

[`lab/`](lab/README.md) tem um Terraform que cria falhas de propósito (gratuitas e inertes) numa conta de laboratório e um script que confere se o CSPM pegou cada uma. O mesmo cenário roda nos testes com AWS simulada.

Numa conta real (dezembro de 2026), o CSPM detectou todas as falhas que o laboratório conseguiu criar: SSH aberto para IPv4 e IPv6, bucket sem HTTPS obrigatório e sem versionamento, e usuário com permissão total por três caminhos. As versões corretas passaram. Números e detalhes em [lab/README.md](lab/README.md#resultado-numa-conta-real).

## Limites conhecidos

- Validado com AWS simulada (moto) e numa conta real de laboratório (17 regiões, ~33 s), inclusive com falhas plantadas pelo [laboratório](lab/README.md#resultado-numa-conta-real). Ainda não testado em conta grande ou em AWS Organizations.
- O IAM Access Analyzer não existe no moto, então essa coleta só roda contra AWS real.
- Não calcula permissão efetiva (SCP, permission boundary, conditions). Isso é escopo de CIEM, previsto para o futuro.
- Avalia configuração, não detecta ameaça em tempo real (papel de GuardDuty ou SIEM).

## Roadmap

- Mais serviços: Lambda, ECS/EKS, Secrets Manager, ELB, CloudFront.
- Exportação no formato ASFF (Security Hub).
- CIEM: caminhos de escalada de privilégio e permissões sem uso.

## Contribuindo

Contribuições são muito bem-vindas! Tem uma ideia, achou um bug ou quer implementar uma checagem nova? Veja o [CONTRIBUTING.md](CONTRIBUTING.md) e mande o PR. 🤝

## Licença

[MIT](LICENSE) © 2026 Jean Rodrigues

## Autor

Jean Rodrigues · [LinkedIn](https://www.linkedin.com/in/imjeanrodrigues) · [janthesec.com](https://janthesec.com) · [@Jeanrlx](https://github.com/Jeanrlx)
