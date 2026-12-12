# Segurança

## Como reportar uma vulnerabilidade

Use **Security → Report a vulnerability** neste repositório (relato privado). Não abra issue pública para falhas de segurança.

Inclua: versão (`cspm-aws --version` ou a Release), sistema operacional, passos para reproduzir e impacto esperado. A resposta inicial vem em até 7 dias.

## Escopo

- O aplicativo e o painel local (`cspm_aws/`), o executável das Releases e o workflow de build.
- Fora do escopo: configurações da sua própria conta AWS apontadas pelo CSPM (são achados, não vulnerabilidades do projeto).

## Garantias de projeto

- **Somente leitura:** o scanner só chama APIs `List*`, `Describe*` e `Get*` (política em `config/iam_policy_cspm_readonly.json`); a única exceção é `iam:GenerateCredentialReport`, que não altera nada.
- **Credenciais:** nunca pedidas, gravadas ou enviadas; vêm do AWS CLI da máquina.
- **Painel local:** escuta só em `127.0.0.1`, confere o cabeçalho `Host`, exige token por sessão e usa CSP com nonce.
- **Build:** executáveis gerados pelo GitHub Actions a partir do código público, com atestado de origem (Sigstore), SBOM CycloneDX e `SHA256SUMS.txt`.

## Verificar um download

```bash
gh attestation verify CSPM-AWS-windows.exe --repo Jeanrlx/cspm-aws-integration
```

Se a verificação passar, o arquivo foi gerado pelo workflow deste repositório e não foi alterado depois.
