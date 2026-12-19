# ADR 002 — Estado de Deception Distribuível (Postgres) e Resolução Segura do IP de Origem

- **Status:** Aceito (v0.2.0)
- **Data:** 2026-12-19
- **Ticket:** KestrelWard-123301
- **Autores:** KestrelWard Core Security Architecture

## Contexto

A v0.1 validada em `verb-gerencia-sectest` (Cloud Run, `min-instances=0`, `max-instances=2`) expôs duas limitações:

1. **Spoofing de IP (BUG 1):** o `CanaryTrapMiddleware` derivava o IP de origem do primeiro valor do cabeçalho `X-Forwarded-For` bruto. Como esse cabeçalho é controlado pelo cliente, um atacante podia escapar da contenção de IP trocando o valor, ou forçar o bloqueio do IP de um usuário legítimo (negação de serviço dirigida).
2. **Estado por instância (BUG 2):** `InMemoryCanaryCredentialStore` guardava tokens e blocklist na memória de cada réplica. No Cloud Run, um IP contido numa instância não era bloqueado nas demais, e o scale-to-zero zerava o estado.

A ADR 001 havia antecipado um provider distribuído via Redis/Valkey. Dado o estágio pré-receita do projeto e a existência de uma instância **Cloud SQL (Postgres)** já paga e em uso pelo VerbGerencia, optou-se por reutilizá-la (custo marginal próximo de zero) em vez de provisionar Memorystore/Redis.

## Decisão

1. **Resolução segura do IP (Secure-by-Default):** o IP de origem passa a ser o `Connection.RemoteIpAddress`, já resolvido de forma confiável pelo host via `UseForwardedHeaders` quando atrás de proxy. A leitura do `X-Forwarded-For` bruto só ocorre sob opt-in explícito `KestrelWardOptions.TrustForwardedForHeader = true`.
2. **Abstração do estado distribuível:** introduzida a interface `ICanaryStateStore` (persistência de tokens isca + blocklist de IP), com `InMemoryCanaryStateStore` como padrão. O `InMemoryCanaryCredentialStore` foi renomeado para `CanaryCredentialStore` e passou a **delegar apenas a persistência**, mantendo todo o parsing de requisições (cabeçalhos, cookies, query, corpo) centralizado no Core (DRY).
3. **Backend Postgres em projeto separado:** `KestrelWard.Deception.Sql` implementa `ICanaryStateStore` sobre Postgres com padrão **Write-Behind Cache + Periodic Refresh**:
   - Leituras do hot-path (`IsIpBlocked`, `TryGetToken`) resolvem apenas do cache em memória — nunca I/O de rede síncrono no `CanaryTrapMiddleware` (regra do CLAUDE.md).
   - Escritas atualizam o cache e são enfileiradas (`Channel` ilimitado — eventos de canary são raros) para persistência assíncrona.
   - Um `BackgroundService` cria o schema, drena as escritas e recarrega a blocklist compartilhada no cache a cada `SyncIntervalSeconds` (padrão 5s), propagando a contenção entre réplicas.
   - Fail-safe: falhas de banco são registradas, nunca derrubam o pipeline HTTP; sem connection string, o backend fica inerte e opera só com cache local.
4. **Core permanece leve:** a dependência `Npgsql` vive apenas no projeto `KestrelWard.Deception.Sql`, preservando `KestrelWard.Core` com apenas ASP.NET Core + `YamlDotNet`.

## Consequências

- **Positivas:** contenção de IP consistente entre réplicas reutilizando infraestrutura existente; correção de uma falha de segurança real sem quebrar a API pública (`AddKestrelWard` + `UseKestrelWard` inalterados); hot-path intacto.
- **Trade-offs:** a atribuição forense de um token isca emitido em outra réplica pode ser degradada até a próxima sincronização (o bloqueio em si já ocorre pela heurística de prefixo isca). A opção Redis/Valkey continua válida para cenários de altíssima escala, implementando a mesma `ICanaryStateStore`.
- **Operação:** em `SEC`/`PROD`, definir `KestrelWard__Postgres__ConnectionString` e conceder ao app o privilégio de criar/escrever nas tabelas `kestrelward_blocked_ips` e `kestrelward_canary_tokens`.
