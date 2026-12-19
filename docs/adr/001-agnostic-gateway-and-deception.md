# ADR 001 — Proxy Reverso Agnóstico (YARP), Cyber Deception e Telemetria OCSF

- **Status:** Aceito (MVP v0.1)
- **Data:** 2026-12-18
- **Autores:** KestrelWard Core Security Architecture

## Contexto

Empresas modernas raramente operam em uma única stack tecnológica. Embora o primeiro sistema a validar o **KestrelWard** seja um ERP em ASP.NET Core (.NET), o objetivo do projeto open-source é proteger qualquer aplicação web ou API (Java/Spring Boot, Node.js, Python/FastAPI, Go ou .NET) com:
1. Detecção de invasores com **taxa de falsos positivos próxima de 0%** (superando WAFs puramente baseados em regex que geram fadiga de alertas).
2. Telemetria padronizada para integração com SIEMs, agentes de IA (via MCP) e modelos de Machine Learning (ONNX).
3. Capacidade de validação contínua em ambiente `SEC` sem risco jurídico ou operacional contra alvos externos.

## Decisão

1. **Separação Core + Gateway Agnóstico (.NET 8 + YARP):**
   - Toda a lógica defensiva reside em `KestrelWard.Core` (`.NET 8` LTS, compatível com .NET 8/9/10) expondo `AddKestrelWard(...)` e `UseKestrelWard()`.
   - `KestrelWard.Gateway` empacota o `KestrelWard.Core` na frente do **Microsoft YARP (Yet Another Reverse Proxy)**, permitindo proteger qualquer linguagem via `appsettings.json` sem acoplamento no código do cliente.
2. **Cyber Deception via Goal Displacement e Canary Credentials:**
   - Rotas isca declarativas em YAML (`rules/attack-patterns/default-canary-rules.yaml`) respondem com payloads verossímeis contendo uma credencial sintética única (`kw_canary_<hex>`).
   - Como nenhum usuário legítimo jamais descobre ou recebe essa credencial, qualquer reutilização em um endpoint real confirma atividade maliciosa com **0% de falso positivo**, disparando `HTTP 403 Forbidden`, bloqueio temporário de IP e evento `Critical (severity_id=5)`.
3. **Telemetria OCSF v1.1 Assíncrona + Privacy-by-Design (LGPD):**
   - Logs gravados em `.jsonl` via `System.Threading.Channels` (canal limitado `DropOldest`) para proteger o hot-path HTTP contra degradação sob rajadas.
   - `PiiSanitizer` mascara senhas, tokens reais, CPFs e e-mails antes da persistência, preservando apenas tokens isca sintéticos.
4. **Guardrails Criptográficos no Red Team (`KestrelWard.Adversary`):**
   - Fail-Closed contra `.authorized-targets.json` (validando hostname + IPs resolvidos contra DNS rebinding + SHA-256 opcional), rate limit rígido e `KILL_SWITCH` síncrono.

## Consequências

- **Positivas:** Adoção drop-in em minutos para qualquer empresa; logs prontos para `IsolationForest` (ONNX), RAG e servidores MCP; zero impacto em latência de I/O no caminho crítico HTTP.
- **Trade-offs / Evoluções Futuras:** No MVP v0.1, o `InMemoryCanaryCredentialStore` mantém estado por instância; em cenários multi-réplica de alta escala (ex.: Cloud Run com várias instâncias), a evolução natural será um provider distribuído via Redis/Valkey implementando a mesma interface `ICanaryCredentialStore`.
