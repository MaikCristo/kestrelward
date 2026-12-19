# Changelog

Todas as mudanças notáveis do KestrelWard são documentadas aqui.
O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e o versionamento é [SemVer](https://semver.org/lang/pt-BR/).

## [0.2.0] — 2026-12-19

Estabilização da v0.1 (ticket **KestrelWard-123301**): correções de segurança no núcleo, estado de deception compartilhável entre réplicas e portão de CI completo.

### Adicionado
- **`KestrelWard.Deception.Sql`** — novo projeto/pacote: backend de estado de Cyber Deception sobre **Postgres** (ex.: Cloud SQL), compartilhado entre réplicas. Usa cache *write-through* + sincronização em background; o hot-path HTTP lê apenas de memória (respeita a regra do CLAUDE.md de não fazer I/O de rede síncrono no `CanaryTrapMiddleware`).
  - **Como usar:** após `AddKestrelWard(...)`, chame `AddKestrelWardPostgresDeception(configuration)` e defina a connection string na seção `KestrelWard:Postgres` (ou via env `KestrelWard__Postgres__ConnectionString`). Sem connection string o backend fica **inerte** (opera só com cache local, como na v0.1). O serviço cria as tabelas `kestrelward_blocked_ips` e `kestrelward_canary_tokens` automaticamente.
- **`KestrelWardOptions.TrustForwardedForHeader`** (padrão `false`): opt-in explícito para derivar o IP de origem do cabeçalho `X-Forwarded-For`. Mantido apenas para ambientes com borda confiável que sobrescreve o cabeçalho e onde `UseForwardedHeaders` não é viável.
- **`ICanaryStateStore`** + `InMemoryCanaryStateStore`: abstração do estado distribuível (tokens isca + blocklist de IP), permitindo backends alternativos sem duplicar o parsing de requisições, que permanece no Core.

### Corrigido
- **[Segurança] Spoofing de IP via `X-Forwarded-For` (BUG 1).** O `CanaryTrapMiddleware` confiava no primeiro valor do cabeçalho `X-Forwarded-For` bruto, controlado pelo cliente. Isso permitia (1) escapar da contenção de IP trocando o cabeçalho e (2) forçar o bloqueio do IP de um usuário legítimo (negação de serviço dirigida). Agora o IP de origem é, por padrão, o `Connection.RemoteIpAddress` já resolvido pelo host via `UseForwardedHeaders`.
- **[Correção] Contenção de IP inconsistente entre réplicas (BUG 2).** A blocklist de IP vivia na memória de cada instância; no Cloud Run (`min-instances=0`, múltiplas réplicas) um IP contido numa instância não era bloqueado nas demais, e o scale-to-zero zerava o estado. Com o backend Postgres, a blocklist passa a ser consistente entre réplicas em poucos segundos. (O bloqueio de *reuso de token* já era resiliente entre réplicas pela heurística de prefixo criptográfico isca.)

### Alterado
- `InMemoryCanaryCredentialStore` renomeado para **`CanaryCredentialStore`**: agora delega a persistência a um `ICanaryStateStore` injetado, centralizando todo o parsing de requisições no Core (DRY). Consumidores que só usam `AddKestrelWard(...)` não precisam de alteração.
- **CI** (`.github/workflows/kestrelward-codeguard.yml`): além do CodeGuard SAST, agora roda `dotnet build` + `dotnet test` (gate de build .NET) e `py_compile` de todos os scripts Python, conforme o fluxo obrigatório do CLAUDE.md.
- Versão do pacote `KestrelWard.Core` elevada para `0.2.0`.

### Notas de migração
- Nenhuma mudança de API para quem embute via `AddKestrelWard(...)` + `UseKestrelWard()`.
- Atrás de proxy/Load Balancer (ex.: Cloud Run), garanta `app.UseForwardedHeaders(...)` configurado corretamente — o KestrelWard passa a confiar no IP resolvido por ele. Se não usar `UseForwardedHeaders`, avalie `KestrelWard:TrustForwardedForHeader=true` (ciente do risco descrito acima).

## [0.1.0] — 2026-12

- MVP inicial: `Core` (.NET 8), `Gateway` (YARP), Canary Traps YAML, bloqueio 403 no reuso de credencial isca, modos `AuditOnly`/`Enforce`, telemetria OCSF v1.1 com sanitização LGPD, `CodeGuard` SAST pré-commit, CLI, `McpServer` e pipeline ML (IsolationForest → ONNX).
