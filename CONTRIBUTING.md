# Como contribuir

Que bom que você quer ajudar! 🤝 Toda contribuição é bem-vinda, de uma correção de texto a uma checagem nova.

## Ideias de onde começar

- Uma checagem nova (veja o [Roadmap](README.md#roadmap) e [docs/CHECKS.md](docs/CHECKS.md)).
- Um serviço novo: Lambda, ECS/EKS, Secrets Manager, ELB, CloudFront.
- Melhorias no painel, na documentação ou nos testes.
- Achou um falso positivo ou um bug? Abra uma issue contando o caso.

## Passo a passo

1. Faça um fork e crie uma branch a partir da `master`.
2. Prepare o ambiente:
   ```sh
   python -m venv .venv
   . .venv/bin/activate        # no Windows: .venv\Scripts\activate
   pip install -e ".[dev]"
   ```
3. Escreva o teste junto com a mudança. Os testes usam AWS simulada (moto), então não precisam de conta real:
   ```sh
   pytest
   ```
4. Uma checagem nova precisa de: id, severidade, risco, correção e, quando houver, referência ao CIS AWS Foundations Benchmark e ao AWS Security Hub. A arquitetura está em [docs/ARQUITETURA.md](docs/ARQUITETURA.md).
5. Abra o PR explicando o que muda e por quê.

## Regras de ouro

- O CSPM só **lê** a conta. Nada de chamadas que criem ou alterem recursos.
- Nunca inclua dados de uma conta real (ID da conta, ARNs, nomes de perfil, saídas de varredura) em código, testes ou prints.
- Vulnerabilidade de segurança no projeto? Não abra issue pública: siga o [SECURITY.md](SECURITY.md).

Ao contribuir, você concorda que sua contribuição seja distribuída sob a [licença MIT](LICENSE) do projeto.
