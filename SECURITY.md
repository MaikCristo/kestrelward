# Política de Segurança e Uso Ético — KestrelWard

## 1. Uso Ético e Autorização Legal
O **KestrelWard** é uma plataforma open-source de **Defesa Ativa, Cyber Deception e Purple Teaming** licenciada sob a **Apache License 2.0**.

O módulo `tools/KestrelWard.Adversary` existe **exclusivamente** para validar controles defensivos em ambientes de propriedade do operador ou com autorização formal explícita e documentada (ambientes `DEV`, `SEC` ou redes internas isoladas).

- É estritamente proibido utilizar qualquer componente deste repositório contra sistemas de terceiros sem permissão prévia por escrito.
- Os mantenedores não se responsabilizam por uso indevido, violações legais ou desativação deliberada das travas de segurança (`ScopeGuard`, `.authorized-targets.json`, `KILL_SWITCH`).

## 2. Guardrails Integrados por Design
- **Fail-Closed Scope Lock:** `KestrelWard.Adversary` recusa iniciar se `.authorized-targets.json` estiver ausente, inválido ou divergir do hash `KESTRELWARD_SCOPE_SHA256`.
- **Anti-DNS Rebinding:** Mesmo hostnames listados têm seus IPs resolvidos verificados contra os CIDRs privados autorizados.
- **Kill-Switch de Emergência:** Criar um arquivo vazio chamado `KILL_SWITCH` na raiz do repositório interrompe imediatamente qualquer execução do agente antes da próxima requisição.
- **Privacidade (LGPD/GDPR):** `PiiSanitizer` e `dataset_extractor.py` removem senhas, JWTs reais, CPFs, e-mails e mascaram IPs via HMAC-SHA256 antes de qualquer uso em RAG ou Fine-Tuning.

## 3. Divulgação Responsável de Vulnerabilidades
Se você descobrir uma vulnerabilidade de segurança no `KestrelWard.Core`, `KestrelWard.Gateway`, `KestrelWard.McpServer` ou nos scripts Python:

1. **Não** abra uma Issue pública contendo detalhes de exploração ativa.
2. Envie um relato privado utilizando o recurso **GitHub Security Advisories** do repositório ou entre em contato com os mantenedores informando:
   - Componente e versão afetados;
   - Passos mínimos de reprodução em ambiente local;
   - Impacto estimado e, se possível, sugestão de correção.
3. Comprometemo-nos a acusar recebimento em até **72 horas** e coordenar correção e divulgação responsável.
