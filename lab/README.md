# Laboratório vulnerável (Terraform)

Cria numa conta **de laboratório** um conjunto pequeno de recursos com falhas de configuração de propósito, ao lado de versões corretas, para provar que o CSPM detecta cada uma numa conta real. Depois, tudo é destruído.

Tudo é gratuito e inerte: o usuário IAM criado não tem senha nem chave, o security group não está ligado a nenhuma máquina, a role não tem permissão nenhuma e o bucket não fica público de verdade.

| Recurso | Falha de propósito | Checagem que deve pegar |
|---|---|---|
| SG `cspm-lab-ssh-aberto` | SSH aberto para 0.0.0.0/0 e ::/0 | `ec2_sg_no_admin_ports_ipv4/ipv6` |
| Bucket `...-fraco` | sem bloqueio próprio, sem HTTPS obrigatório, sem versionamento | `s3_bucket_public_access_block`, `s3_bucket_secure_transport`, `s3_bucket_versioning` |
| Usuário `cspm-lab-inerte` | `*:*` inline, AdministratorAccess e política própria `*:*` direto no usuário | `iam_inline_policy_no_full_admin`, `iam_user_no_administrator_access`, `iam_customer_policy_no_full_admin`, `iam_user_no_direct_policies` |
| Role `cspm-lab-terceiro` (opcional) | confia em outra conta sem ExternalId | `iam_role_cross_account_external_id` |
| SG `cspm-lab-https-ok` e bucket `...-correto` | configurados certo | as mesmas checagens devem **passar** |

## Passo a passo

1. Instale o [Terraform](https://developer.hashicorp.com/terraform/install).
2. Crie um perfil do AWS CLI **com permissão de escrita** só para isto (o perfil do scanner é só leitura e não consegue criar nada). Não use o root. Caminho sugerido:
   - no console, crie um usuário IAM (ex.: `cspm-admin`) com acesso ao console e senha personalizada, dentro de um grupo com `AdministratorAccess`;
   - no terminal, `aws login --profile cspm-admin --remote` e abra o link numa **janela anônima** (se o navegador estiver logado como root, a AWS reaproveita essa sessão e grava credenciais do root);
   - a última linha precisa terminar em `:user/cspm-admin`.
3. Crie o laboratório:
   ```bash
   cd lab
   terraform init
   terraform apply -var profile=cspm-admin
   ```
   A role `cspm-lab-terceiro` só é criada se você passar o ID de **outra conta AWS que exista** (`-var conta_externa=<ID>`): a IAM recusa contas inexistentes. Sem ela, essa linha do verificador sai como opcional.
4. Rode o CSPM com o perfil só leitura (painel ou `cspm-aws scan --profile <perfil> --regions us-east-1 -f json`).
5. Confira o resultado: `python lab/verificar.py <arquivo .json da análise>`. Todas as linhas obrigatórias devem sair `OK`.
6. **Destrua tudo**: `terraform destroy -var profile=cspm-admin`. Depois, `aws logout --profile cspm-admin` e apague o usuário de escrita (ou ative MFA nele, se for mantê-lo).

O mesmo cenário roda nos testes com a AWS simulada (`tests/test_lab.py`), então `esperado.json` e as checagens não saem de sincronia.
