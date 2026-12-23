# KestrelWard — Guia Completo

> **Autonomous Purple Team, Cyber Deception & Active Defense Engine** — Apache-2.0
> .NET 8 (biblioteca) + Python 3.10+ (ferramental) + Telemetria OCSF v1.1 (sanitizada/LGPD)

Este guia reúne, de ponta a ponta: o que o KestrelWard faz e o que previne, quais pacotes existem e
qual "edição" usar, como instalar/ativar, como rodar com segurança num projeto SEC na GCP (exemplo real
`verb-gerencia-sectest`), como colocar a defesa em produção, como ler os logs, como o agente **aprende**,
como diferenciar **ataques de teste** (do próprio agente) de **ataques reais** em produção, como usar o
MCP com uma LLM Blue Team, o roadmap de melhorias e como **plugar outras IAs** (local/Ollama, DeepSeek,
Llama, Claude, Gemini) tanto na defesa quanto no ataque — sempre em ambiente seguro.

---

## Índice

1. [O que é e o que previne](#1-o-que-é-e-o-que-previne)
2. [Componentes e "edições" (defesa, defesa+teste, teste)](#2-componentes-e-edições)
3. [Instalação e download dos pacotes](#3-instalação-e-download-dos-pacotes)
4. [Ativação do agente de defesa (.NET)](#4-ativação-do-agente-de-defesa-net)
5. [Referência de configuração (`appsettings`)](#5-referência-de-configuração)
6. [Rodando em ambiente seguro SEC na GCP](#6-rodando-em-ambiente-seguro-sec-na-gcp)
7. [Colocando a defesa em produção](#7-colocando-a-defesa-em-produção)
8. [Lendo os logs (OCSF)](#8-lendo-os-logs-ocsf)
9. [Como o agente aprende (ML)](#9-como-o-agente-aprende-ml)
10. [Ataques de teste vs. ataques reais](#10-ataques-de-teste-vs-ataques-reais)
11. [O agente de teste (Adversary)](#11-o-agente-de-teste-adversary)
12. [MCP e a LLM Blue Team](#12-mcp-e-a-llm-blue-team)
13. [Como a "nossa LLM" funciona (visão honesta)](#13-como-a-nossa-llm-funciona)
14. [Roadmap — o que melhorar no futuro](#14-roadmap--o-que-melhorar-no-futuro)
15. [Conectar outras IAs (local/DeepSeek/Llama/Claude/Gemini)](#15-conectar-outras-ias)

Documentos relacionados: `docs/adr/*` (decisões), `docs/PUBLISHING.md` (release),
`CHANGELOG.md`, e no repo do consumidor: `C:\verb\docs\runbooks\kestrelward-sec-gcp-deploy.md`.

---

## 1. O que é e o que previne

O KestrelWard não é um WAF tradicional de assinatura: é um motor de **engano ativo (deception)** +
**defesa ativa** + **telemetria rica** desenhado para detectar e conter um **atacante autônomo**
(o modelo de ameaça interno, inspirado no adversário "ARTEX" — que é **ameaça a combater, nunca produto**).

**O que previne / mitiga:**

| Ameaça | Mecanismo do KestrelWard |
|---|---|
| Roubo e reuso de credenciais | **Canary Traps** expõem rotas isca que entregam **Canary Credentials** (`kw_canary_*`). Qualquer uso dessas credenciais é prova de comprometimento. |
| Movimentação pós-exploração | **Defesa ativa**: no reuso de uma Canary Credential → `HTTP 403` + **contenção do IP** por `IpBlockMinutes`. |
| Injeção e sondagem (SQLi, XSS, Traversal, CMDi, LFI/RFI, SSTI, SSRF, XXE, desserialização, Log4Shell/JNDI, OGNL/SpEL, NoSQLi, CRLF, open redirect, LDAP/XPath, prototype pollution, web shells, scanners, endpoints de CVEs explorados) | **Catálogo de 3.196 assinaturas** YAML (Etapa 8) mapeadas a OWASP/CWE/MITRE, com normalização anti-evasão e regex NonBacktracking (anti-ReDoS) → enriquecem o OCSF (**detecção**, não bloqueiam). Ver `docs/SIGNATURE-CATALOG.md`. |
| Fuzzing/varredura/payloads ofuscados | **ML não-supervisionado** (IsolationForest→ONNX) sobre features numéricas (entropia de URL, ratio de caracteres especiais, RPM por IP…). |
| Enumeração silenciosa | **Goal Displacement**: iscas plausíveis desviam o atacante para alvos monitorados. |
| Vazamento de PII em logs (LGPD) | **Sanitização OCSF**: CPFs, e-mails, tokens e segredos são mascarados antes de persistir. |
| Vulnerabilidades no próprio código | **CodeGuard** (SAST pré-commit/PR, OWASP/CWE, SARIF). |

**Postura central (secure-by-default):** o bloqueio de certeza máxima é o **reuso de Canary Credential**. Desde a 0.10.0
(Etapa 9), o **motor de resposta graduada** pode também bloquear requisições e conter atacantes a partir de uma pontuação
de confiança (assinaturas + iscas + anomalia corroborada). Ele vem em **Monitor** por padrão (só registra `WouldBlock`)
e precisa de `Response:Mode = Enforce` para agir. Ver `docs/ACTIVE-RESPONSE.md`. Desde a 0.11.0 (Etapa 10), a mesma
pontuação recebe os sinais de **abuso de autenticação e de API** (força bruta, credential stuffing, JWT forjado, token
roubado, enumeração/BOLA). Ver `docs/AUTH-ABUSE.md`. Desde a 0.12.0 (Etapa 11), evidência de que o atacante já está
**dentro** (web shell, isca reusada de IP interno, egress para metadados ou com isca) vira um pedido assinado de
**contenção de workload** ao `KestrelWard.Responder`, um serviço separado que isola com aprovação humana por padrão. Ver
`docs/WORKLOAD-CONTAINMENT.md`. Desde a 0.13.0 (Etapa 12), ele detecta **abuso/flood na camada 7** e recomenda a regra de
rate limit da borda de rede (multi-nuvem); não é anti-DDoS. Ver `docs/L7-FLOOD.md`.

---

## 2. Componentes e "edições"

Pense em três papéis, montados a partir de pacotes:

### 🛡️ Agente de DEFESA (só defesa) — para produção e homologação
- **`KestrelWard.Core`** (NuGet, .NET 8) — o coração: Canary Traps, Canary Auth Handler, defesa ativa
  403+contenção, extrator de features ML, validação de regras, assinaturas, logger OCSF.
- **`KestrelWard.Gateway`** (YARP) — *opcional*, proxy reverso para proteger apps em **qualquer linguagem**
  (Java, Node, Go, Python) sem embutir no código.
- **`KestrelWard.Deception.Sql`** (NuGet, opt-in) — estado de deception (tokens + blocklist de IP)
  **compartilhado entre réplicas** via Postgres (necessário quando há mais de 1 instância).
- **`KestrelWard.Detection.Onnx`** (NuGet, opt-in) — motor de **anomalia ONNX** (ML treinado).

### 🥷 + 🛡️ Agente de DEFESA + TESTE (purple team) — para o ambiente SEC
Tudo acima **+**:
- **`KestrelWard.Adversary`** (Python) — **agente que testa a defesa**: cliente de ataque controlado
  (allowlist estrita, rate-limit, KILL_SWITCH e **escopo assinado Ed25519**), com modo `scenarios`
  (cenários fixos) e `agent` (laço autônomo Perceptor→Planner→Executor).

### 🔬 Agente que TESTA a defesa (isolado)
- **`KestrelWard.Adversary`** sozinho, apontado **apenas** para um alvo autorizado (nunca produção).

### 🧰 Ferramental transversal
- **`KestrelWard.Cli`** (Python) — observabilidade: `logs`, `ml-status`, `ml-registry`, `report`, `posture`, `validate-rules`, `signatures`.
- **`KestrelWard.McpServer`** (Python) — ponte **MCP** entre uma **LLM Blue Team** (Claude Code / Antigravity)
  e os logs OCSF + Jira, com **autenticação por token** (escopos read/write).
- **`ml-pipeline/`** (Python) — treino do IsolationForest→ONNX e extração de datasets (RAG/fine-tuning).
- **`KestrelWard.CodeGuard`** — SAST pré-commit/PR.

### Mapa rápido: "quero… → use…"
| Objetivo | Pacotes |
|---|---|
| Proteger um app ASP.NET Core em produção | `Core` (+`Deception.Sql` se multi-réplica) |
| Proteger app não-.NET | `Gateway` (+`Core`) |
| Adicionar ML de anomalia | +`Detection.Onnx` + `ml-pipeline` |
| Validar a defesa num ambiente seguro | +`Adversary` (modo `agent`/`scenarios`) no SEC |
| Analisar incidentes com uma LLM | +`McpServer` + `Cli` |

---

## 3. Instalação e download dos pacotes

Os pacotes são distribuídos como **NuGet**. Hoje o consumo é via **feed local** (fonte única de verdade;
sem cópia de código). A publicação em registro (privado ou nuget.org) é um passo manual — ver
`docs/PUBLISHING.md`.

### 3.1. Gerar os pacotes (a partir do repositório)
```bash
dotnet pack src/KestrelWard.Core/KestrelWard.Core.csproj            -c Release -o dist
dotnet pack src/KestrelWard.Deception.Sql/KestrelWard.Deception.Sql.csproj -c Release -o dist
dotnet pack src/KestrelWard.Detection.Onnx/KestrelWard.Detection.Onnx.csproj -c Release -o dist
```
Gera `*.nupkg` + `*.snupkg` (símbolos) em `dist/`.

### 3.2. Consumir via feed local (como o `verb-gerencia` faz)
Copie os `.nupkg` para a pasta de feed do consumidor e aponte o `nuget.config`:
```xml
<!-- nuget.config do consumidor -->
<configuration>
  <packageSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
    <add key="kestrelward-local" value="./packages" />
  </packageSources>
</configuration>
```
```xml
<!-- .csproj do consumidor -->
<PackageReference Include="KestrelWard.Core" Version="0.6.0" />
<!-- opcionais: -->
<PackageReference Include="KestrelWard.Deception.Sql" Version="0.2.0" />
<PackageReference Include="KestrelWard.Detection.Onnx" Version="0.6.0" />
```
```bash
dotnet restore && dotnet build -c Release
```

### 3.3. Ferramental Python
```bash
pip install -r tools/KestrelWard.McpServer/requirements.txt   # servidor MCP
pip install -r ml-pipeline/requirements.txt                   # treino ONNX (scikit-learn, skl2onnx)
# Adversary, CLI e ThreatIntel são stdlib-only (PyYAML é opcional no CLI p/ validate-rules).
```

**Threat-intel (Etapa 13).** O job `tools/KestrelWard.ThreatIntel/intel_job.py` acompanha feeds públicos (CISA KEV,
NVD, MITRE ATT&CK, abuse.ch, GreyNoise) e **propõe** regras — nunca aplica. É um CLI agnóstico de nuvem (agende com
Cloud Scheduler, EventBridge, Container Apps Job ou cron). O motor **recusa carregar** famílias `status: proposed`, e
a promoção exige token Ed25519 de um aprovador humano. Guia completo: `docs/THREAT-INTEL.md`.

```bash
python tools/KestrelWard.ThreatIntel/intel_job.py run --store intel/intel.jsonl --proposals proposals  # offline
python tools/KestrelWard.ThreatIntel/intel_job.py run --live --feeds cisa-kev mitre-attack --store intel/intel.jsonl
```

---

## 4. Ativação do agente de defesa (.NET)

Em `Program.cs`:
```csharp
builder.Services.AddKestrelWard(builder.Configuration);
// Opcional — estado compartilhado entre réplicas (Postgres):
builder.Services.AddKestrelWardPostgresDeception(builder.Configuration);
// Opcional — motor de anomalia ONNX:
builder.Services.AddKestrelWardOnnxDetection(builder.Configuration);

var app = builder.Build();

// IMPORTANTE: atrás de proxy (Cloud Run/LB), configure ForwardedHeaders ANTES:
app.UseForwardedHeaders();
app.UseKestrelWard();   // registra o CanaryTrapMiddleware (antes do roteamento/proxy)
```

**Padrão de sobrescrita (override):** o Core registra defaults com `TryAddSingleton` (o primeiro vence).
Para trocar uma peça, registre a sua **depois** de `AddKestrelWard` (a última resolução vence):
`ICanaryStateStore` (→ Deception.Sql), `IAnomalyDetectionEngine` (→ Detection.Onnx),
`IEngagementLabeler`. `AddKestrelWardPostgresDeception`/`AddKestrelWardOnnxDetection` já fazem isso.

---

## 5. Referência de configuração

Seção `KestrelWard` do `appsettings.json` (ligada a `KestrelWardOptions`). Principais chaves:

| Chave | Padrão | O que faz |
|---|---|---|
| `Enabled` | `true` | Liga/desliga todo o pipeline. |
| `DetectionMode` | `Enforce` | `Enforce` = bloqueia reuso de canary (produção). `AuditOnly` = só registra `WouldBlock` (baseline, sem bloquear). |
| `EnvironmentName` | `SEC` | `DEV`/`HOMOLOG`/`SEC`/`PROD`. |
| `RulesFilePath` | `rules/attack-patterns/default-canary-rules.yaml` | Catálogo de Canary Traps. |
| `ValidateRulesOnStartup` | `true` | Valida o catálogo no boot (loga achados). |
| `ThrowOnInvalidRulesAtStartup` | `false` | Fail-fast se houver **erros** de regra (prioriza disponibilidade por padrão). |
| `OcsfLogFilePath` | `logs/kestrelward-ocsf.jsonl` | Arquivo de telemetria. |
| `WriteToFile` | `true` | Grava OCSF em arquivo (desligue em containers read-only). |
| `EmitToStdout` | `false` | Emite OCSF em JSON de linha no stdout (ingestão Cloud Logging/CloudWatch/Loki). |
| `LogAllRequests` | `false` | Registra **todas** as requisições (alimenta o treino de ML). Ligar no SEC. |
| `BlockIpOnCanaryReuse` | `true` | Contém o IP no reuso de credencial isca. |
| `IpBlockMinutes` | `60` | Duração da contenção. |
| `CanaryTokenPrefix` | `kw_canary_` | Prefixo rastreável das credenciais isca. |
| `TrustForwardedForHeader` | `false` | **Mantenha `false`** e use `UseForwardedHeaders()` (evita spoof de IP). |
| `SignatureInspectionEnabled` | `true` | Catálogo de assinaturas (detecção). |
| `SignatureParanoiaLevel` | `1` | 1..4 (estilo OWASP CRS). 1 = quase-zero falso-positivo. |
| `DisabledSignatureRules` | `[]` | Ids de regra (`KW-SIG-RECON-0001`) ou família (`KW-SIG-RECON`) a desligar. |
| `SignatureCatalogPaths` | `[]` | YAMLs extras do operador (falha o startup se inválidos). |
| `IncludeBuiltInSignatureCatalog` | `true` | Usa o catálogo embutido. |
| `AnomalyDetectionEnabled` | `true` | Pontuação de anomalia (inerte sem backend ONNX). |
| `SuspiciousUrlEntropyThreshold` | `4.2` | Limiar de entropia p/ sinalizar. |
| `Engagement:SigningKey` | — | Chave HMAC do rótulo de engajamento (ver §10). |
| `Response:Mode` | `Monitor` | Motor de resposta (Etapa 9). `Enforce` bloqueia e contém; `Monitor` só registra `WouldBlock`. |
| `Response:Silent` | `true` | Sem cabeçalhos `X-KestrelWard-*` e bloqueio como 404 genérico (`BlockStyle`). |
| `Response:BlockRequestScore` / `ContainActorScore` | `6` / `30` | Limiares de bloqueio da requisição e de contenção do ator. |
| `Response:AllowlistCidrs` | `[]` | Redes nunca bloqueadas (monitoração, parceiros). CIDR inválido derruba o startup. |
| `Response:AlertWebhookUrl` / `AlertWebhookSecret` | — | Webhook de alertas de alta fidelidade (HMAC). O segredo só via secret/env. |
| `AuthAbuse:LoginPaths` | rotas comuns de login | Caminhos de login observados (só `POST`). Ajuste para a sua aplicação (Etapa 10). |
| `AuthAbuse:AccountFields` | `username`, `email`, `login`, `user`, `cpf` | Campos do corpo que identificam a conta (viram HMAC; nunca registrados). |
| `AuthAbuse:BruteForceFailuresPerActor` | `10` | Falhas de login por ator em 5 min antes de barrar as próximas tentativas. |
| `AuthAbuse:ExpectedJwtAlgorithms` | `[]` | Algoritmos de JWT aceitos (ex.: `["HS256"]`); outro algoritmo vira confusão de algoritmo. |
| `AuthAbuse:EnumerationDistinctIds` / `EnumerationDeniedRatio` | `25` / `0.6` | Enumeração/BOLA: IDs distintos na mesma rota com maioria negada. |
| `Workload:ResponderUrl` / `EmitterId` | — | Para onde mandar o pedido de contenção e com que identidade (Etapa 11). Sem URL, a evidência vira só alerta. |
| `Workload:SigningKeyPem` | — | Chave privada P-256 do emissor. **Nunca no appsettings**: Secret Manager ou variável de ambiente. |
| `Workload:UploadPaths` / `ScriptExtensions` | pastas e extensões comuns | O que conta como web shell. |
| `Workload:EgressGuardMode` | `Monitor` | Guarda de egress (`AddKestrelWardEgressGuard()`): `Monitor` ou `Enforce`. |
| `Flood:Enabled` | `true` | Detecção de flood L7 (Etapa 12). Não é anti-DDoS; ver `docs/L7-FLOOD.md`. |
| `Flood:BurstRequestsPerWindow` / `WindowSeconds` | `120` / `10` | Rajada por ator na janela curta. |
| `Flood:ExpensiveRoutePrefixes` | relatório/exportação/busca/GraphQL | Rotas caras (limiar menor por ator). |

Subseções: `KestrelWard:Postgres` (Deception.Sql) e `KestrelWard:Onnx` (`ModelFilePath`, `Enabled`).

---

## 6. Rodando em ambiente seguro SEC na GCP

Exemplo real: **`verb-gerencia-sectest`** (projeto GCP isolado, Opção A). O pipeline dedicado
`deploy/gcp/cloudbuild-security.yaml` do consumidor já:
- roda testes .NET, auditoria de CVEs NuGet, Gitleaks, build Docker endurecido (non-root), Trivy;
- faz deploy no Cloud Run `verb-gerencia-sectest` **com o KestrelWard ligado**:
  ```
  KestrelWard__Enabled=true
  KestrelWard__EnvironmentName=SEC
  KestrelWard__EmitToStdout=true      # OCSF → Cloud Logging
  KestrelWard__WriteToFile=false      # container efêmero
  KestrelWard__LogAllRequests=true    # alimenta o ML
  --set-secrets KestrelWard__Postgres__ConnectionString=verb-kestrelward-pg-conn:latest
  ```
- executa um **smoke test** que valida o fluxo Canary Trap → Canary Credential → **403** e OWASP ZAP (DAST).

Como o `Dockerfile` copia a pasta `packages/` + `nuget.config` antes do `restore`, o `Core` entra na
imagem **sem mudança de infra**. Deploy (executado por você):
```bash
gcloud builds submit --project="<PROJETO-SECTEST>" \
  --config="deploy/gcp/cloudbuild-security.yaml" \
  --substitutions="_CLOUDSQL_INSTANCE=<PROJETO-SECTEST>:southamerica-east1:verb-gerencia-pg-sectest,_PUBLIC_BASE_URL=https://<URL-SECTEST>"
```
Runbook detalhado: `C:\verb\docs\runbooks\kestrelward-sec-gcp-deploy.md`.

**Regra de ouro:** o agente de **ataque** só roda contra a **URL autorizada do SEC** — nunca produção,
domínios públicos ou terceiros.

---

## 7. Colocando a defesa em produção

Checklist para produção (ex.: `verb-gerencia` PROD):

1. `DetectionMode=Enforce`, `BlockIpOnCanaryReuse=true`, `Enabled=true`.
2. **Nunca** `TrustForwardedForHeader=true`; use `app.UseForwardedHeaders()` com `KnownProxies`/`ForwardLimit`
   (o IP vem de `RemoteIpAddress`, resolvido pelo proxy). Isso evita que o atacante escape da contenção
   trocando o `X-Forwarded-For` ou bloqueie usuários legítimos.
3. Multi-réplica (Cloud Run com `max-instances>1`): use **`KestrelWard.Deception.Sql`** para compartilhar
   tokens e blocklist de IP entre instâncias (senão cada réplica tem estado próprio).
4. Telemetria: `EmitToStdout=true`, `WriteToFile=false` (containers efêmeros) → Cloud Logging.
5. `LogAllRequests`: em PROD, ligue com consciência de volume/custo (é o que alimenta o ML; pode começar
   ligado por janelas de coleta e depois ajustar).
6. **Não** exponha nem rode o `Adversary` contra produção. Produção é alvo **proibido** do agente de ataque.
7. Rotacione e gerencie segredos (ex.: `Engagement:SigningKey`) via Secret Manager — nunca no `appsettings`.

---

## 8. Lendo os logs (OCSF)

Todo evento é um JSON OCSF v1.1 (uma linha). Campos-chave: `time_iso`, `action`
(`Observed`/`Blocked`/`WouldBlock`), `severity_id`, `src_endpoint.ip`, `http_request.url_path`,
`finding_info` (`rule_id`, `mitre_attack_id`, `canary_token_id`…), `ml_features` (as 5 features),
`detection` (assinaturas + anomalia), e o rótulo de `engagement` (ver §10).

**Formas de ler:**
- **CLI** (local/arquivo):
  ```bash
  python tools/KestrelWard.Cli/cli.py logs --min-severity 4 --limit 50
  python tools/KestrelWard.Cli/cli.py report     # relatório executivo/técnico OWASP/MITRE
  python tools/KestrelWard.Cli/cli.py posture    # checagem passiva de postura HTTP (alvos autorizados)
  ```
- **GCP (Cloud Logging):** como `EmitToStdout=true`, filtre por `resource.labels.service_name="verb-gerencia-sectest"`
  e `jsonPayload.component` do KestrelWard. Exportação:
  ```powershell
  .\deploy\gcp\export-kestrelward-logs.ps1   # ajuste projeto/serviço
  ```
- **MCP (via LLM):** ferramentas `get_recent_ocsf_events`, `summarize_attack_telemetry`,
  `list_canary_breaches` (ver §12).

---

## 9. Como o agente aprende (ML)

**Importante:** o "aprendizado" aqui é **ML não-supervisionado** (não é uma LLM). O ciclo:

```
Tráfego real/testes  ──(LogAllRequests=true)──►  OCSF .jsonl  ──►  ml-pipeline/train_anomaly_detector.py
        ▲                                                                      │
        │                                                     treina scikit-learn IsolationForest
        │                                                                      │
  Detection.Onnx (inferência em .NET)  ◄────── exporta modelo .onnx + histórico ┘
```

1. **Coleta:** com `LogAllRequests=true`, cada requisição vira um evento OCSF com o **vetor de 5 features**:
   `url_entropy` (entropia de Shannon da URL), `payload_length`, `special_char_ratio`
   (proporção de caracteres de injeção; penaliza `../`), `requests_per_minute_by_ip` (janela deslizante),
   `is_canary_triggered`.
2. **Treino:**
   ```bash
   python ml-pipeline/train_anomaly_detector.py --ocsf logs/kestrelward-ocsf.jsonl
   ```
   Lê o OCSF, treina o IsolationForest e **exporta ONNX** + registra um **histórico** de evolução.
   (Se ainda há poucos logs, há geração de baseline sintético inicial.)
3. **Inferência:** `KestrelWard.Detection.Onnx` carrega o `.onnx` uma vez e pontua cada requisição; o
   resultado entra no bloco `detection.anomaly_score`/`model_flagged_anomaly` do OCSF — **detecção apenas**.
4. **Acompanhar a evolução:**
   ```bash
   python tools/KestrelWard.Cli/cli.py ml-status    # histórico quantitativo da ML (ONNX)
   python tools/KestrelWard.Cli/cli.py ml-registry  # linhagem de modelos (MLOps): produção, deriva, aprovação
   ```
4b. **Retreino automatizado (MLOps, Etapa 14).** O job `ml-pipeline/retrain_job.py` retreina numa janela deslizante do
   OCSF, versiona o modelo, mede **deriva (PSI)** vs. a produção e **recomenda** — mas **nunca troca** o modelo sozinho.
   A troca do `.onnx` que o .NET carrega exige **aprovação humana assinada** (`promote_model.py`, token Ed25519). É um
   CLI agnóstico de nuvem (agende com Cloud Scheduler, EventBridge, Container Apps Job ou cron). Guia: `docs/MLOPS.md`.
   ```bash
   python ml-pipeline/retrain_job.py --input logs/kestrelward-ocsf.jsonl --window-days 14  # registra candidato
   python ml-pipeline/promote_model.py approve --version N --out approval.json             # aprovador humano assina
   python ml-pipeline/promote_model.py promote --version N --approval approval.json --approver-pubkey <pub>
   ```
5. **Datasets (RAG/fine-tuning):**
   ```bash
   python ml-pipeline/dataset_extractor.py          # datasets anonimizados (LGPD)
   ```

Como ele "aprende": aprende o **perfil normal** do tráfego do seu app e passa a sinalizar o que foge desse
perfil (payloads ofuscados, fuzzing, picos por IP). Quanto mais tráfego real coletado no SEC/PROD, melhor
o baseline — por isso o retreino é periódico.

---

## 10. Ataques de teste vs. ataques reais

Essa distinção é um **recurso de primeira classe** (Etapa 2 — rótulo de engajamento):

- Quando o **agente de teste autorizado** ataca, ele assina cada requisição com um **rótulo de engajamento
  HMAC** (`Engagement:SigningKey` no defensor; `KESTRELWARD_ENGAGEMENT_KEY` no atacante). O KestrelWard
  **verifica** o rótulo e marca o evento OCSF como simulação autorizada (`engagement`), com `engagement_id`.
- Em **produção**, não há atacante autorizado → eventos **sem rótulo de engajamento válido** são **ataques
  reais**. É assim que você separa "nosso pentest" de "alguém tentando invadir de verdade o ERP".

Para ver cada classe:
```bash
# Reuso de canary (crítico) — normalmente ataque real em PROD:
python tools/KestrelWard.Cli/cli.py logs --min-severity 5
# No MCP: list_canary_breaches  (severidade >= 5 / Blocked)
```
Em PROD, um `list_canary_breaches` com resultado **sem** rótulo de engajamento = incidente real → abra
ticket (MCP `create_jira_security_ticket`).

---

## 11. O agente de teste (Adversary)

Fica em `tools/KestrelWard.Adversary/`. Travas de segurança (todas obrigatórias): allowlist estrita
`.authorized-targets.json` (+ trava SHA-256 opcional), rate-limit (`--max-rps`), `KILL_SWITCH`, e
**escopo assinado Ed25519** (o modo `agent` exige um grant assinado).

```bash
# 1) Emissor gera par de chaves (a semente privada NUNCA sai do emissor):
python tools/KestrelWard.Adversary/scope_grant.py keygen

# 2) Emissor assina um escopo (alvo SEC, técnicas, janela, orçamento):
export KESTRELWARD_SCOPE_SIGNING_SEED=<hex-da-semente>
python tools/KestrelWard.Adversary/scope_grant.py issue \
  --subject "pentest-sec" --target https://<URL-SECTEST> \
  --technique health_probe --technique canary_discovery \
  --technique canary_reuse --technique anomaly_probe \
  --engagement-id ENG-2026-01 --max-requests 200 --out grant.json

# 3) Host do atacante só precisa da chave pública; roda o laço autônomo:
export KESTRELWARD_ENGAGEMENT_KEY=<chave-hmac-combinada-com-o-defensor>
python tools/KestrelWard.Adversary/adversary.py \
  --mode agent --grant grant.json --issuer-pubkey <hex-pubkey> \
  --target https://<URL-SECTEST> --max-rps 2 --max-steps 20 \
  --json-out resultado.json
```
- `--mode scenarios`: cenários fixos pré-definidos.
- `--mode agent`: laço **Perceptor → Planner → Executor**; cada ação passa pela 4ª trava
  (`authorize_action`) que valida janela, host, técnica e orçamento do grant. O planner padrão é o
  `HeuristicPlanner` (determinístico, offline) e **é plugável** (ver §15).

Os eventos gerados aparecem no OCSF com o rótulo de engajamento (§10).

---

## 12. MCP e a LLM Blue Team

O `tools/KestrelWard.McpServer/server.py` conecta uma **LLM analista** (Claude Code, Google Antigravity ou
qualquer cliente MCP) aos logs OCSF e ao Jira. **Autenticação obrigatória** (Etapa 6): token de capacidade
com escopos `read`/`write`.

**Ferramentas expostas:** `get_recent_ocsf_events` [read], `summarize_attack_telemetry` [read],
`list_canary_breaches` [read], `recommend_defensive_rule` [read], `create_jira_security_ticket` [write].

**Ativar com segurança:**
```bash
export KESTRELWARD_MCP_TOKEN=<token-operador-read+write>
export KESTRELWARD_MCP_READONLY_TOKEN=<token-somente-leitura>   # opcional
export KESTRELWARD_OCSF_LOG=/caminho/para/kestrelward-ocsf.jsonl
python tools/KestrelWard.McpServer/server.py
```
Sem token e sem `KESTRELWARD_MCP_ALLOW_INSECURE=1`, o servidor fica **fail-closed** (nega tudo). Cada chamada
de ferramenta recebe `auth_token`; decisões são auditadas no stderr (só o **fingerprint** do token, nunca o
token). Para Jira real: `JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`, `JIRA_PROJECT_KEY`.

**Registrar no Claude Code** (exemplo de `mcp` config):
```json
{
  "mcpServers": {
    "kestrelward-soc": {
      "command": "python",
      "args": ["C:/kestrelward/tools/KestrelWard.McpServer/server.py"],
      "env": {
        "KESTRELWARD_MCP_TOKEN": "<token>",
        "KESTRELWARD_OCSF_LOG": "C:/verb/logs/kestrelward-ocsf.jsonl"
      }
    }
  }
}
```
Detalhes de segurança: `docs/adr/008-mcp-authentication.md`.

---

## 13. Como a "nossa LLM" funciona

Para evitar confusão: **o KestrelWard em si não é uma LLM.** A "inteligência" tem três camadas distintas:

1. **Determinística** (regras + assinaturas): Canary Traps e regex — rápidas e explicáveis.
2. **ML não-supervisionado** (IsolationForest→ONNX): aprende o perfil normal e sinaliza anomalias (§9).
3. **LLM (opcional, no "loop humano/analista")**: entra via **MCP** como **analista Blue Team**. A LLM lê a
   telemetria pelas ferramentas MCP, resume técnicas MITRE, correlaciona IPs, sugere regras e (com escopo
   `write`) abre tickets. Ela **não** fica no caminho da requisição e **não** toma decisão de bloqueio —
   isso é da camada determinística, por segurança e latência.

### 13.1. O assistente RAG (`KestrelWard.Analyst`, Etapa 15)

A "nossa IA" propriamente dita é o `tools/KestrelWard.Analyst/`: um analista RAG que recupera contexto (OCSF +
threat-intel + catálogo, por BM25 leve) e **propõe** explicações/regras. Três garantias de **código** (não só de
prompt):
- **Provedor plugável** (`LlmProvider`): `ollama`/`stub` locais (grátis/offline) ou `anthropic`/`deepseek`/`gemini`
  externos (chave **só** por env). Rode grátis, pago ou misto via `KW_ANALYST_PROVIDER`.
- **Nunca PII para API externa** (`pii_guard`, padrão `block`; opção `redact`): dado sensível não sai; o modelo local
  pode vê-lo (on-prem).
- **A LLM propõe, nunca executa**: a guarda de saída reescreve qualquer alegação de execução; quem aplica é o motor
  (§9/§11) ou um humano, e o ticket vai pelo MCP.

```bash
python tools/KestrelWard.Analyst/analyst.py ask "explique KW-RESPONSE-ACTOR-CONTAINED em /api/login"
python tools/KestrelWard.Analyst/evals.py          # casos-ouro de LLMOps (offline)
```

Guia completo: `docs/RAG-ANALYST.md`.

No agente de **ataque**, o "cérebro" hoje é o `HeuristicPlanner` (determinístico). Uma LLM pode assumir o
papel de planner (§15), mas **sempre** subordinada às travas do `ScopeGuard`.

---

## 14. Roadmap — o que melhorar no futuro

- **Validação dinâmica/viva de regras:** usar o agente autônomo (Adversary) contra o SEC para provar, de
  ponta a ponta, que cada Canary Trap engana e bloqueia — complementando o lint estático (ADR 006).
- **MCP via HTTP/SSE:** expor o servidor MCP por rede mapeando `auth_token` → `Authorization: Bearer`, com
  tokens assináveis/expiráveis (reusar o Ed25519 da Etapa 3) e escopos mais finos por ferramenta (ADR 008).
- **Planner LLM plugável no Adversary** (ver §15) com guarda-trilhos e orçamento por passo.
- **Feedback loop de ML automatizado:** retreino agendado (Cloud Run Job) + versionamento de modelos +
  métricas de deriva (drift) no `ml-status`.
- **Detecção supervisionada:** usar os datasets rotulados (engagement) para um classificador supervisionado
  complementar ao IsolationForest.
- **Publicação dos pacotes** em feed privado/nuget.org (hoje é manual — `docs/PUBLISHING.md`).
- **Enriquecimento OCSF:** geolocalização de IP, correlação de sessão, mapeamento ampliado MITRE ATT&CK.
- **Dashboards** (ex.: painel SOC) consumindo o OCSF agregado.

---

## 15. Conectar outras IAs

Você pode plugar LLMs locais (Ollama/Llama), DeepSeek, Claude, Gemini etc. — em **dois pontos distintos**,
sempre em ambiente seguro.

### 15.1. LLM na DEFESA (analista Blue Team, via MCP) — recomendado
Qualquer LLM com cliente MCP pode consumir o servidor (§12). Para LLMs **sem** MCP nativo:
- **Opção A (bridge MCP):** rode um cliente/bridge MCP que fale com o modelo (Ollama/DeepSeek/Gemini) e aponte
  para o `server.py`. A autenticação/escopos do servidor continuam valendo.
- **Opção B (contexto via CLI):** gere o contexto com `cli.py report` / `summarize` ou
  `ml-pipeline/dataset_extractor.py` e envie à API do modelo (Claude/Gemini/DeepSeek) como prompt/RAG.
- **Nunca** envie PII a serviços externos: o OCSF já é sanitizado, mas valide antes de mandar para uma API
  de terceiros. Prefira **modelos locais (Ollama/Llama)** para dados sensíveis.
- A LLM analista permanece **fora do caminho de bloqueio** (apenas lê/sugere; decisão de bloquear é da
  camada determinística).

> ⚠️ Não substitua a decisão de bloqueio por uma chamada de LLM no hot-path: acrescenta latência, custo e um
> ponto de falha/manipulação (prompt injection vindo do próprio atacante nos campos da requisição).

### 15.2. LLM no ATAQUE (planner do Adversary) — só no SEC
O laço do Adversary usa um `Planner` (protocolo em `agent_core.py`): recebe uma `Perception` e decide a
próxima `Action`. Para um planner com LLM:
```python
class LlmPlanner:
    def plan(self, perception) -> Action:
        # Monte o prompt a partir de `perception` (respostas observadas, contenção etc.)
        # Chame o backend desejado:
        #   - Local:   Ollama  (http://localhost:11434)  → Llama/DeepSeek-Coder
        #   - DeepSeek:API OpenAI-compat
        #   - Claude:  API da Anthropic
        #   - Gemini:  API Google
        # Converta a resposta em uma Action entre as TÉCNICAS CONHECIDAS.
        return Action(technique="canary_discovery", target_url=..., ...)
```
**Guarda-trilhos obrigatórios (não negociáveis):**
- Toda `Action` continua passando por `ScopeGuard.authorize_action()` (4ª trava): janela, host, técnica e
  orçamento do grant Ed25519 — a LLM **não pode** ampliar o escopo.
- A LLM só pode escolher entre as técnicas conhecidas (`health_probe`, `canary_discovery`, `canary_reuse`,
  `anomaly_probe`); nada fora do grant assinado.
- Alvo **apenas** o SEC autorizado; allowlist + rate-limit + KILL_SWITCH permanecem ativos.
- Trate a saída da LLM como **não confiável**: valide/clampeie antes de executar (evita que o modelo
  "alucine" uma ação fora do catálogo).

### 15.3. Backends e segredos
- **Local (recomendado p/ dados sensíveis):** Ollama com Llama 3.x / DeepSeek-Coder — nada sai da máquina.
- **APIs externas:** guarde chaves em variável de ambiente/Secret Manager (nunca no código/commit); respeite
  LGPD; não envie PII.
- Mantenha o backend de IA **configurável** (env/flag), para trocar de modelo sem mexer na lógica.

---

*Fim do guia. Para decisões de arquitetura, veja `docs/adr/`. Para publicar pacotes, `docs/PUBLISHING.md`.
Para deploy no SEC da GCP, `C:\verb\docs\runbooks\kestrelward-sec-gcp-deploy.md`.*
