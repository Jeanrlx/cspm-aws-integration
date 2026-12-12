# Catálogo de checagens

Gerado com `cspm-aws checks --markdown`. Referências: CIS AWS Foundations Benchmark v5.0.0 e controles do AWS Security Hub, conforme a [tabela de mapeamento da AWS](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html). "Boa prática" = sem controle equivalente. Severidades são decisão do projeto.

| ID | Serviço | Severidade | Checagem | Referência |
|---|---|---|---|---|
| `cloudtrail_logging_active` | CloudTrail | high | Trails estão registrando | Boa prática |
| `cloudtrail_multi_region_enabled` | CloudTrail | high | Trail multi-região ativa com eventos de leitura e escrita | CIS AWS v5.0.0 3.1 · Security Hub CloudTrail.1 |
| `cloudtrail_kms_encryption` | CloudTrail | medium | Logs do CloudTrail criptografados com KMS | CIS AWS v5.0.0 3.5 · Security Hub CloudTrail.2 |
| `cloudtrail_log_validation` | CloudTrail | medium | Validação de integridade dos logs ativa | CIS AWS v5.0.0 3.2 · Security Hub CloudTrail.4 |
| `cloudtrail_bucket_access_logging` | CloudTrail | low | Bucket da trail com logs de acesso | CIS AWS v5.0.0 3.4 · Security Hub CloudTrail.7 |
| `config_recorder_enabled` | Config | medium | AWS Config gravando todos os recursos | CIS AWS v5.0.0 3.3 · Security Hub Config.1 |
| `ec2_sg_no_admin_ports_ipv4` | EC2 | critical | Security groups sem SSH/RDP aberto para 0.0.0.0/0 | CIS AWS v5.0.0 5.3 · Security Hub EC2.53 |
| `ec2_sg_no_admin_ports_ipv6` | EC2 | critical | Security groups sem SSH/RDP aberto para ::/0 | CIS AWS v5.0.0 5.4 · Security Hub EC2.54 |
| `ec2_default_sg_restricts_all` | EC2 | medium | Security group default não permite tráfego | CIS AWS v5.0.0 5.5 · Security Hub EC2.2 |
| `ec2_ebs_default_encryption` | EC2 | medium | Criptografia padrão de EBS ativa | CIS AWS v5.0.0 5.1.1 · Security Hub EC2.7 |
| `ec2_imdsv2_required` | EC2 | medium | Instâncias exigem IMDSv2 | CIS AWS v5.0.0 5.7 · Security Hub EC2.8 |
| `ec2_nacl_no_admin_ports` | EC2 | medium | Network ACLs sem SSH/RDP liberado para a internet | CIS AWS v5.0.0 5.2 · Security Hub EC2.21 |
| `ec2_vpc_flow_logs` | EC2 | medium | VPC Flow Logs ativos | CIS AWS v5.0.0 3.7 · Security Hub EC2.6 |
| `guardduty_enabled` | GuardDuty | medium | GuardDuty ativo | Boa prática |
| `iam_role_trust_not_public` | IAM | critical | Roles não podem ser assumidas por qualquer conta | Boa prática |
| `iam_root_mfa_enabled` | IAM | critical | Usuário root com MFA | CIS AWS v5.0.0 1.4 · Security Hub IAM.9 |
| `iam_root_no_access_keys` | IAM | critical | Usuário root sem access keys | CIS AWS v5.0.0 1.3 · Security Hub IAM.4 |
| `iam_customer_policy_no_full_admin` | IAM | high | Políticas do cliente anexadas não concedem *:* | Security Hub IAM.1 |
| `iam_inline_policy_no_full_admin` | IAM | high | Políticas inline de usuário não concedem *:* | Boa prática |
| `iam_user_console_mfa` | IAM | high | Usuários com acesso ao console usam MFA | CIS AWS v5.0.0 1.9 · Security Hub IAM.5 |
| `iam_user_no_administrator_access` | IAM | high | Usuários sem AdministratorAccess | Boa prática |
| `iam_access_key_rotated` | IAM | medium | Access keys rotacionadas em até 90 dias | CIS AWS v5.0.0 1.13 · Security Hub IAM.3 |
| `iam_password_policy_length` | IAM | medium | Política de senha exige 14+ caracteres | CIS AWS v5.0.0 1.7 · Security Hub IAM.15 |
| `iam_role_cross_account_external_id` | IAM | medium | Acesso de outra conta exige ExternalId | Boa prática |
| `iam_access_analyzer_enabled` | IAM | low | IAM Access Analyzer ativo | CIS AWS v5.0.0 1.19 · Security Hub IAM.28 |
| `iam_no_cloudshell_full_access` | IAM | low | Ninguém com AWSCloudShellFullAccess | CIS AWS v5.0.0 1.21 · Security Hub IAM.27 |
| `iam_password_policy_reuse` | IAM | low | Política de senha impede reuso | CIS AWS v5.0.0 1.8 · Security Hub IAM.16 |
| `iam_support_role_exists` | IAM | low | Existe role para incidentes com o AWS Support | CIS AWS v5.0.0 1.16 · Security Hub IAM.18 |
| `iam_unused_credentials` | IAM | low | Credenciais sem uso há mais de 45 dias desativadas | CIS AWS v5.0.0 1.11 · Security Hub IAM.22 |
| `iam_user_no_direct_policies` | IAM | low | Usuários recebem permissões só por grupos | CIS AWS v5.0.0 1.14 · Security Hub IAM.2 |
| `kms_key_rotation` | KMS | medium | Rotação automática das chaves KMS do cliente | CIS AWS v5.0.0 3.6 · Security Hub KMS.4 |
| `rds_not_public` | RDS | critical | Bancos RDS não acessíveis publicamente | CIS AWS v5.0.0 2.2.3 · Security Hub RDS.2 |
| `rds_encrypted` | RDS | high | Bancos RDS criptografados em repouso | CIS AWS v5.0.0 2.2.1 · Security Hub RDS.3 |
| `rds_backup_enabled` | RDS | medium | Backups automáticos ativos | Boa prática |
| `rds_auto_minor_upgrade` | RDS | low | Atualização automática de versão menor | CIS AWS v5.0.0 2.2.2 · Security Hub RDS.13 |
| `rds_multi_az` | RDS | low | Bancos RDS com Multi-AZ | CIS AWS v5.0.0 2.2.4 · Security Hub RDS.5 |
| `s3_bucket_policy_not_public` | S3 | critical | Bucket policy não libera acesso a qualquer pessoa | Boa prática |
| `s3_account_public_access_block` | S3 | high | Block Public Access ativo na conta | CIS AWS v5.0.0 2.1.4 · Security Hub S3.1 |
| `s3_bucket_no_public_acl` | S3 | high | Bucket sem ACL pública | Boa prática |
| `s3_bucket_public_access_block` | S3 | high | Buckets com acesso público bloqueado | CIS AWS v5.0.0 2.1.4 · Security Hub S3.8 |
| `s3_bucket_secure_transport` | S3 | medium | Bucket exige HTTPS | CIS AWS v5.0.0 2.1.1 · Security Hub S3.5 |
| `s3_bucket_access_logging` | S3 | low | Logs de acesso ao bucket ativos | Boa prática |
| `s3_bucket_versioning` | S3 | low | Versionamento ativo | Boa prática |
