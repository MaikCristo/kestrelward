# CLAUDE.md — Regras de Governança para Agentes de IA no KestrelWard

Este arquivo define as diretrizes inegociáveis para qualquer agente autônomo de IA (Claude Code, Google Antigravity, Copilot ou agentes MCP Blue/Red Team) operando neste repositório.

## 1. Ética, Escopo e Segurança (Invioláveis)
1. **NUNCA** executar `KestrelWard.Adversary` contra domínios públicos, sistemas de terceiros ou ambiente `PROD`.
2. **NUNCA** modificar `.authorized-targets.json` para adicionar IPs públicos ou domínios externos sem autorização formal por escrito do proprietário do sistema.
3. **NUNCA** remover ou contornar as 3 travas do `ScopeGuard` (`allowlist + DNS check`, `rate limit`, `KILL_SWITCH`).
4. **NUNCA** logar, commitar ou incluir em datasets RAG/ML credenciais reais, tokens JWT de usuários, CPFs, e-mails reais ou chaves de API (`JIRA_API_TOKEN`, segredos de banco). Apenas tokens sintéticos `kw_canary_*` são rastreados em claro.

## 2. Padrões de Engenharia (.NET 8 & Python 3.12)
- **Clean Architecture & SOLID:** Mantenha `KestrelWard.Core` livre de dependências de infraestrutura pesada (apenas ASP.NET Core + `YamlDotNet`). Novas integrações (Redis, SIEM, Jira, ONNX runtime) devem seguir interfaces bem definidas.
- **Documentação XML & ADRs:** Toda nova classe pública em C# deve possuir comentários XML claros explicando seu papel arquitetural; decisões estruturais devem gerar um novo ADR em `docs/adr/`.
- **Performance no Hot-Path HTTP:** Nunca execute I/O síncrono de disco ou rede dentro de `CanaryTrapMiddleware`. Toda telemetria deve passar pelo `Channel<OcsfSecurityEvent>` do `OcsfSecurityLogger`.
- **Licença Open-Source:** Todas as dependências adicionadas devem ser compatíveis com **Apache License 2.0** (evitar pacotes com licenças comerciais restritivas ou GPL incompatíveis).

## 3. Fluxo de Verificação Obrigatório
Antes de abrir PR ou finalizar qualquer alteração:
1. `dotnet build KestrelWard.sln -c Release` -> **0 erros e 0 avisos**.
2. `dotnet test KestrelWard.sln -c Release` -> **100% dos testes aprovados** (incluindo testes de Canary Traps, OCSF LGPD sanitization e bloqueio 403).
3. Validar sintaxe Python (`python -m py_compile tools/KestrelWard.Adversary/*.py tools/KestrelWard.McpServer/*.py ml-pipeline/*.py`).
