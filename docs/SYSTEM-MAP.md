# Mapa do sistema — KestrelWard (GERADO)

> **Arquivo gerado por `tools/KestrelWard.Map/mapgen.py` — não edite à mão.** Para atualizar: rode
> `python tools/KestrelWard.Map/mapgen.py`. A CI roda `--check` e falha se este mapa divergir do código
> (anti-drift). A fonte da verdade é sempre o código; este mapa é um índice dos fatos transversais.

Conteúdo: [Componentes](#componentes) · [Sinais de abuso](#sinais-de-abuso) · [Índice de códigos KW-*](#índice-de-códigos-kw) · [Opções](#opções-de-configuração) · [Campos OCSF](#campos-ocsf) · [Catálogo de assinaturas](#catálogo-de-assinaturas)

## Componentes

| Projeto | TFM | Versão | Referências de projeto | Pacotes |
|---------|-----|--------|------------------------|---------|
| `KestrelWard.Core` | net8.0 | 0.16.1 | — | YamlDotNet 18.1.2 |
| `KestrelWard.Core.Tests` | net8.0 | — | KestrelWard.Core, KestrelWard.Deception.Sql, KestrelWard.Detection.Onnx, KestrelWard.Gateway, KestrelWard.Responder | FluentAssertions 6.12.2, Microsoft.AspNetCore.TestHost 8.0.15, Microsoft.NET.Test.Sdk 17.12.0, coverlet.collector 6.0.4, xunit 2.9.3, xunit.runner.visualstudio 2.8.2 |
| `KestrelWard.Deception.Sql` | net8.0 | 0.2.0 | KestrelWard.Core | Npgsql 10.0.3 |
| `KestrelWard.Detection.Onnx` | net8.0 | 0.6.0 | KestrelWard.Core | Microsoft.Extensions.Configuration.Abstractions 8.0.0, Microsoft.Extensions.Configuration.Binder 8.0.2, Microsoft.Extensions.DependencyInjection.Abstractions 8.0.2, Microsoft.Extensions.Logging.Abstractions 8.0.2, Microsoft.Extensions.Options 8.0.2, Microsoft.ML.OnnxRuntime 1.20.1 |
| `KestrelWard.Gateway` | net8.0 | — | KestrelWard.Core | Yarp.ReverseProxy 2.2.0 |
| `KestrelWard.Responder` | net8.0 | 0.1.0 | KestrelWard.Core | — |

## Sinais de abuso

34 sinais `AbuseSignal` (auth/API/L7/workload). `bloqueia?` = `MayBlock` (conta para bloquear a requisição e pontua o ator); `só alerta?` = `AlertOnly` (não pontua ninguém — ator é a vítima ou um coletivo).

| Id | Sev | Bloqueia? | Só alerta? | CWE | MITRE | Título |
|----|-----|-----------|------------|-----|-------|--------|
| `KW-API-BOLA` | 4 | não | não | CWE-639 | T1190 | Varredura de IDs sequenciais com respostas negadas: sondagem de IDOR/BOLA |
| `KW-API-ENUM` | 4 | sim | não | CWE-639 | T1190 | Enumeração de IDs na API com respostas negadas (tentativa de IDOR/BOLA) |
| `KW-API-SCRAPE` | 3 | não | não | CWE-639 | T1119 | Varredura de objetos em volume na mesma rota (possível BOLA explorado ou scraping) |
| `KW-AUTH-ACCOUNT-TARGETED` | 4 | não | sim | CWE-307 | T1110.003 | Ataque distribuído a uma conta (falhas a partir de muitos atores) |
| `KW-AUTH-BRUTEFORCE` | 4 | sim | não | CWE-307 | T1110.001 | Força bruta de login a partir do mesmo ator |
| `KW-AUTH-BRUTEFORCE-SUCCESS` | 5 | não | não | CWE-307 | T1078 | Login bem-sucedido após rajada de falhas: possível conta comprometida |
| `KW-AUTH-CSRF` | 3 | não | sim | CWE-352 | T1189 | Mutação cross-origin com cookie de sessão e Origin/Referer não confiável: possível CSRF |
| `KW-AUTH-JWT-ALG-CONFUSION` | 4 | sim | não | CWE-327 | T1606 | Algoritmo de JWT inesperado: possível confusão de algoritmo (RS256→HS256) |
| `KW-AUTH-JWT-KEY-INJECTION` | 5 | sim | não | CWE-347 | T1606 | JWT com chave de verificação injetada (jwk embutido ou jku/x5u não confiável) |
| `KW-AUTH-JWT-KID-INJECTION` | 5 | sim | não | CWE-22 | T1606 | Injeção no cabeçalho kid do JWT (travessia de caminho/SQL/comando) |
| `KW-AUTH-JWT-MALFORMED` | 2 | não | não | CWE-20 | T1606 | JWT malformado (adulteração ou fuzzing de token) |
| `KW-AUTH-JWT-NONE` | 5 | sim | não | CWE-347 | T1606 | JWT sem assinatura (alg=none): tentativa de forjar identidade |
| `KW-AUTH-JWT-STALE` | 3 | não | não | CWE-613 | T1550.001 | JWT vencido há muito tempo reapresentado (token antigo ou vazado) |
| `KW-AUTH-JWT-TIME-FORGED` | 4 | sim | não | CWE-345 | T1606 | JWT com datas forjadas (emitido no futuro) |
| `KW-AUTH-STUFFING` | 5 | sim | não | CWE-307 | T1110.004 | Credential stuffing: falhas de login em muitas contas a partir do mesmo ator |
| `KW-AUTH-STUFFING-WAVE` | 4 | não | sim | CWE-307 | T1110.004 | Onda de falhas de login acima do normal (credential stuffing distribuído) |
| `KW-AUTH-TOKEN-FORGERY` | 4 | sim | não | CWE-347 | T1606 | Vários JWTs válidos no formato, mas rejeitados pelo backend: forja ou adulteração de token |
| `KW-AUTH-TOKEN-MULTI-ORIGIN` | 4 | não | sim | CWE-384 | T1550.001 | Mesmo token aceito de muitas origens: possível sequestro ou compartilhamento de sessão |
| `KW-AUTH-TOKEN-REPLAY` | 3 | não | não | CWE-294 | T1550.001 | Replay de token rejeitado (revogado ou roubado) |
| `KW-CRS-ORACLE-BLOCK` | 5 | sim | não | CWE-707 | T1190 | WAF CRS externo (oráculo) marcou a requisição para bloqueio |
| `KW-L7-BURST` | 3 | não | não | CWE-770 | T1499.002 | Rajada de requisições do mesmo ator (possível flood de camada 7) |
| `KW-L7-DISTRIBUTED` | 3 | não | sim | CWE-400 | T1498.001 | Rota cara atingida por muitos atores distintos (flood L7 distribuído — mitigação na borda de rede) |
| `KW-L7-GLOBAL-SURGE` | 3 | não | sim | CWE-400 | T1498 | Surto global de tráfego muito acima da linha de base (avaliar mitigação na borda de rede/CDN) |
| `KW-L7-ROUTE-HAMMER` | 4 | não | não | CWE-400 | T1499.003 | Rota cara martelada pelo mesmo ator (exaustão de recurso na aplicação) |
| `KW-L7-SUSTAINED` | 4 | não | não | CWE-770 | T1499.002 | Flood sustentado do mesmo ator (alta taxa por tempo prolongado) |
| `KW-RUNTIME-ANOMALY` | 3 | não | não | CWE-693 | T1562 | Sinal de runtime de alta severidade não classificado pelo adaptador |
| `KW-RUNTIME-EGRESS` | 4 | não | não | CWE-200 | T1048 | Conexão de saída suspeita do workload (metadados da nuvem ou host não esperado) |
| `KW-RUNTIME-PRIVESC` | 5 | não | não | CWE-269 | T1068 | Tentativa de elevação de privilégio/escape de contêiner no workload |
| `KW-RUNTIME-PROCESS-SPAWN` | 5 | não | não | CWE-77 | T1059 | Processo inesperado iniciado no workload (ex.: shell dentro do contêiner) |
| `KW-RUNTIME-SENSITIVE-FILE` | 4 | não | não | CWE-552 | T1552.001 | Acesso a arquivo sensível no workload (credenciais/segredos montados) |
| `KW-WORKLOAD-CANARY-INTERNAL` | 5 | sim | não | CWE-522 | T1552 | Credencial isca reusada de dentro da rede: provável workload interno comprometido (movimento lateral) |
| `KW-WORKLOAD-EGRESS-CANARY` | 5 | não | não | CWE-522 | T1552.001 | Credencial isca plantada no workload foi usada numa chamada de saída: segredos do workload foram lidos |
| `KW-WORKLOAD-EGRESS-METADATA` | 5 | não | não | CWE-918 | T1552.005 | Chamada de saída ao serviço de metadados de nuvem: roubo de credencial da conta de serviço |
| `KW-WORKLOAD-WEBSHELL` | 5 | sim | não | CWE-434 | T1505.003 | Script executado a partir da pasta de uploads respondeu com sucesso: web shell provável |

## Índice de códigos KW-*

Todos os códigos `KW-*` por família de prefixo (inclui os que não são `AbuseSignal`: validação de regras, upload, resposta, canary, assinaturas do catálogo, etc.).

| Família | Qtde | Fontes |
|---------|------|--------|
| `KW-ANOMALY-*` | 1 | `src/KestrelWard.Core/Middleware/CanaryTrapMiddleware.cs` |
| `KW-API-*` | 3 | `src/KestrelWard.Core/Abuse/AbuseSignal.cs` |
| `KW-AUTH-*` | 17 | `src/KestrelWard.Core/Abuse/AbuseSignal.cs`, `src/KestrelWard.Core/Middleware/CanaryTrapMiddleware.cs` |
| `KW-CANARY-*` | 3 | `src/KestrelWard.Core/Middleware/CanaryAuthHandler.cs`, `src/KestrelWard.Core/Rules/YamlCanaryRuleProvider.cs` |
| `KW-CRS-*` | 2 | `src/KestrelWard.Core/Detection/Crs/CrsOracleSignals.cs`, `src/KestrelWard.Core/Detection/Crs/CrsSecLangImporter.cs` |
| `KW-HEURISTIC-*` | 1 | `src/KestrelWard.Core/Middleware/CanaryTrapMiddleware.cs` |
| `KW-IP-*` | 1 | `src/KestrelWard.Core/Middleware/CanaryAuthHandler.cs` |
| `KW-KEY-*` | 2 | `src/KestrelWard.Core/Deception/CanaryCredentialStore.cs`, `src/KestrelWard.Core/Middleware/CanaryAuthHandler.cs` |
| `KW-L7-*` | 6 | `src/KestrelWard.Core/Abuse/L7FloodSignals.cs`, `src/KestrelWard.Core/Middleware/CanaryTrapMiddleware.cs` |
| `KW-RESP-*` | 4 | `src/KestrelWard.Core/Detection/ResponseLeakInspector.cs` |
| `KW-RESPONSE-*` | 2 | `src/KestrelWard.Core/Middleware/CanaryTrapMiddleware.cs`, `src/KestrelWard.Core/Response/HighFidelityAlerts.cs` |
| `KW-RULEVAL-*` | 13 | `src/KestrelWard.Core/Rules/CanaryRuleValidator.cs` |
| `KW-RUNTIME-*` | 5 | `src/KestrelWard.Core/Runtime/RuntimeSensorSignals.cs` |
| `KW-SIG-*` | 3250 | `src/KestrelWard.Core/Detection/Catalog/a01-open-redirect.yaml`, `src/KestrelWard.Core/Detection/Catalog/a01-sensitive-files.yaml`, `src/KestrelWard.Core/Detection/Catalog/a01-traversal.yaml`, `src/KestrelWard.Core/Detection/Catalog/a03-cmdi.yaml` (+24) |
| `KW-UPLOAD-*` | 5 | `src/KestrelWard.Core/Detection/UploadInspector.cs` |
| `KW-WORKLOAD-*` | 4 | `src/KestrelWard.Core/Workload/WorkloadSignals.cs` |

## Opções de configuração

### `ActiveResponseOptions`
<sub>`src/KestrelWard.Core/Configuration/ActiveResponseOptions.cs`</sub>

| Opção | Tipo | Default |
|-------|------|---------|
| `ActorWindowSeconds` | `int` | `600` |
| `AlertActorScore` | `int` | `12` |
| `AlertWebhookSecret` | `string?` | — |
| `AlertWebhookUrl` | `string?` | — |
| `AllowlistCidrs` | `List<string>` | `new()` |
| `BlockRequestScore` | `int` | `6` |
| `BlockStyle` | `ActiveResponseBlockStyle` | `ActiveResponseBlockStyle.NotFound` |
| `ContainActorScore` | `int` | `30` |
| `ContainMinutes` | `int` | `15` |
| `Enabled` | `bool` | `true` |
| `MaxAlertsPerMinute` | `int` | `60` |
| `MaxContainedActors` | `int` | `5_000` |
| `MaxContainmentsPerMinute` | `int` | `30` |
| `MaxTrackedActors` | `int` | `50_000` |
| `Mode` | `ActiveResponseMode` | `ActiveResponseMode.Monitor` |
| `MonitorOnlyFamilies` | `List<string>` | `new()` |
| `Silent` | `bool` | `true` |

### `AuthAbuseOptions`
<sub>`src/KestrelWard.Core/Configuration/AuthAbuseOptions.cs`</sub>

| Opção | Tipo | Default |
|-------|------|---------|
| `AccountFields` | `List<string>` | `new() { "username", "email", "login", "user", "cpf" }` |
| `BolaSequentialRun` | `int` | `6` |
| `BruteForceFailuresPerActor` | `int` | `10` |
| `CsrfDetectionEnabled` | `bool` | `true` |
| `CsrfFlagMissingOriginReferer` | `bool` | — |
| `CsrfTrustedOrigins` | `List<string>` | `new()` |
| `Enabled` | `bool` | `true` |
| `EnumerationDeniedRatio` | `double` | `0.6` |
| `EnumerationDistinctIds` | `int` | `25` |
| `EnumerationScrapeIds` | `int` | `100` |
| `ExpectedJwtAlgorithms` | `List<string>` | `new()` |
| `ForgedTokenRejectionsPerActor` | `int` | `5` |
| `GlobalLoginFailuresPerMinute` | `int` | `120` |
| `LoginFailureStatusCodes` | `List<int>` | `new() { 401, 403 }` |
| `LoginPaths` | `List<string>` | `new()
    {
        "/login",
        "/signin",
        "/account/login",
        "/api/login",
        "/api/auth/login",
        "/api/token",
        "/connect/token",
        "/oauth/token",
    }` |
| `LoginSuccessStatusCodes` | `List<int>` | `new()` |
| `MaxLoginBodyBytes` | `int` | `8 * 1024` |
| `MaxOriginsPerToken` | `int` | `4` |
| `MaxTrackedKeys` | `int` | `50_000` |
| `RejectedTokenReplaysPerActor` | `int` | `10` |
| `StaleJwtDays` | `int` | `7` |
| `StuffingDistinctAccountsPerActor` | `int` | `5` |
| `TargetedAccountDistinctActors` | `int` | `5` |
| `TrustedJwksHosts` | `List<string>` | `new()` |
| `WindowSeconds` | `int` | `300` |

### `CrsOracleOptions`
<sub>`src/KestrelWard.Core/Configuration/CrsOracleOptions.cs`</sub>

| Opção | Tipo | Default |
|-------|------|---------|
| `BlockMinAnomalyScore` | `int` | — |
| `BlockOnVerdict` | `bool` | — |
| `Enabled` | `bool` | — |
| `Endpoint` | `string` | `"http://127.0.0.1:8099/evaluate"` |
| `TimeoutMs` | `int` | `50` |

### `EngagementLabelingOptions`
<sub>`src/KestrelWard.Core/Configuration/EngagementLabelingOptions.cs`</sub>

| Opção | Tipo | Default |
|-------|------|---------|
| `ClockSkewSeconds` | `int` | `300` |
| `Enabled` | `bool` | `true` |
| `HeaderName` | `string` | `"X-KestrelWard-Engagement"` |
| `MaxEngagementIdLength` | `int` | `64` |
| `SigningKey` | `string` | `string.Empty` |

### `KestrelWardOptions` — seção `KestrelWard`
<sub>`src/KestrelWard.Core/Configuration/KestrelWardOptions.cs`</sub>

| Opção | Tipo | Default |
|-------|------|---------|
| `AnomalyDetectionEnabled` | `bool` | `true` |
| `AuthAbuse` | `AuthAbuseOptions` | `new()` |
| `BlockIpOnCanaryReuse` | `bool` | `true` |
| `BodyInspectionEnabled` | `bool` | — |
| `CanaryTokenPrefix` | `string` | `"kw_canary_"` |
| `CanaryTokenTtlMinutes` | `int` | `1440` |
| `CrsAnomalyScoringEnabled` | `bool` | — |
| `CrsInboundAnomalyThreshold` | `int` | `5` |
| `CrsOracle` | `CrsOracleOptions` | `new()` |
| `DangerousUploadExtensions` | `List<string>` | `new()
    {
        ".php", ".php3", ".php4", ".php5", ".php7", ".phtml", ".pht", ".phar",
        ".jsp", ".jspx", ".jspf", ".jsw", ".jsv", ".asp", ".aspx", ".ascx", ".ashx", ".asmx", ".cer",
        ".cfm", ".shtml", ".exe", ".dll", ".com", ".scr", ".msi", ".bat", ".cmd", ".sh", ".bash",
        ".ps1", ".psm1", ".vbs", ".wsf", ".jar", ".war", ".py", ".pl", ".rb", ".cgi",
        ".svg", ".html", ".htm", ".xhtml", ".htaccess",
    }` |
| `DetectionMode` | `KestrelWardDetectionMode` | `KestrelWardDetectionMode.Enforce` |
| `DisabledSignatureRules` | `List<string>` | `new()` |
| `EmitToStdout` | `bool` | `false` |
| `Enabled` | `bool` | `true` |
| `Engagement` | `EngagementLabelingOptions` | `new()` |
| `EnvironmentName` | `string` | `"SEC"` |
| `Flood` | `L7FloodOptions` | `new()` |
| `IncludeBuiltInSignatureCatalog` | `bool` | `true` |
| `IpBlockMinutes` | `int` | `60` |
| `LogAllRequests` | `bool` | `false` |
| `LogChannelCapacity` | `int` | `10_000` |
| `MaxBodyInspectionBytes` | `int` | `64 * 1024` |
| `MaxResponseInspectionBytes` | `int` | `32 * 1024` |
| `MaxUploadBytes` | `long` | `16L * 1024 * 1024` |
| `MaxUploadPartsInspected` | `int` | `64` |
| `OcsfLogFilePath` | `string` | `Path.Combine("logs", "kestrelward-ocsf.jsonl")` |
| `Response` | `ActiveResponseOptions` | `new()` |
| `ResponseInspectionEnabled` | `bool` | — |
| `RulesFilePath` | `string` | `Path.Combine("rules", "attack-patterns", "default-canary-rules.yaml")` |
| `RuntimeSensor` | `RuntimeSensorOptions` | `new()` |
| `SignatureCatalogPaths` | `List<string>` | `new()` |
| `SignatureInspectionEnabled` | `bool` | `true` |
| `SignatureParanoiaLevel` | `int` | `1` |
| `SuspiciousSpecialCharRatioThreshold` | `double` | `0.20` |
| `SuspiciousUrlEntropyThreshold` | `double` | `4.2` |
| `ThrowOnInvalidRulesAtStartup` | `bool` | — |
| `TrustForwardedForHeader` | `bool` | — |
| `UploadInspectionEnabled` | `bool` | — |
| `ValidateRulesOnStartup` | `bool` | `true` |
| `Workload` | `WorkloadOptions` | `new()` |
| `WriteToFile` | `bool` | `true` |

### `L7FloodOptions`
<sub>`src/KestrelWard.Core/Configuration/L7FloodOptions.cs`</sub>

| Opção | Tipo | Default |
|-------|------|---------|
| `BurstRequestsPerWindow` | `int` | `120` |
| `DistinctActorsPerExpensiveRoute` | `int` | `80` |
| `Enabled` | `bool` | `true` |
| `ExpensiveRoutePrefixes` | `List<string>` | `new()
    {
        "/api/reports",
        "/api/export",
        "/api/search",
        "/search",
        "/graphql",
        "/api/graphql",
    }` |
| `GlobalSurgeDetection` | `bool` | `true` |
| `GlobalSurgeMultiplier` | `double` | `8.0` |
| `GlobalWarmupWindows` | `int` | `6` |
| `MaxTrackedKeys` | `int` | `50_000` |
| `RouteHammerRequestsPerWindow` | `int` | `40` |
| `SignalCooldownSeconds` | `int` | `30` |
| `SustainedRequestsPerWindow` | `int` | `600` |
| `SustainedWindowSeconds` | `int` | `60` |
| `WindowSeconds` | `int` | `10` |

### `RuntimeSensorOptions` — seção `KestrelWard:RuntimeSensor`
<sub>`src/KestrelWard.Core/Configuration/RuntimeSensorOptions.cs`</sub>

| Opção | Tipo | Default |
|-------|------|---------|
| `Enabled` | `bool` | — |
| `IgnoredRuleNames` | `List<string>` | `new()` |
| `MinSeverity` | `int` | `3` |
| `PodNamespace` | `string?` | — |

### `WorkloadOptions`
<sub>`src/KestrelWard.Core/Configuration/WorkloadOptions.cs`</sub>

| Opção | Tipo | Default |
|-------|------|---------|
| `CooldownSeconds` | `int` | `600` |
| `EgressGuardMode` | `EgressGuardMode` | `EgressGuardMode.Monitor` |
| `EmitterId` | `string?` | — |
| `Enabled` | `bool` | `true` |
| `InstanceId` | `string?` | — |
| `InternalNetworks` | `List<string>` | `new() { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7" }` |
| `MetadataHosts` | `List<string>` | `new() { "metadata.google.internal", "metadata", "instance-data", "metadata.azure.internal" }` |
| `MetadataNetworks` | `List<string>` | `new() { "169.254.0.0/16", "fd00:ec2::254/128", "100.100.100.200/32" }` |
| `PlantedDecoySha256` | `List<string>` | `new()` |
| `QueueCapacity` | `int` | `100` |
| `RequestTtlSeconds` | `int` | `300` |
| `ResponderUrl` | `string?` | — |
| `ScriptExtensions` | `List<string>` | `new()
    {
        ".php", ".phtml", ".php5", ".phar", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".asmx", ".cshtml", ".cgi", ".pl", ".py", ".sh",
    }` |
| `SigningKeyPem` | `string?` | — |
| `UploadPaths` | `List<string>` | `new()
    {
        "/uploads/", "/upload/", "/files/", "/media/", "/static/uploads/", "/wp-content/uploads/", "/userfiles/", "/attachments/",
    }` |

## Campos OCSF

33 campos (`JsonPropertyName`) emitidos na telemetria OCSF.

| Campo JSON | Tipo C# | Propriedade | Fonte |
|------------|---------|-------------|-------|
| `action` | `string` | `Action` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `activity_id` | `int` | `ActivityId` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `body_signatures` | `IReadOnlyList<string>` | `BodySignatures` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `category_uid` | `int` | `CategoryUid` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `circuit_open` | `bool` | `CircuitOpen` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `class_uid` | `int` | `ClassUid` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `contained_until` | `string?` | `ContainedUntil` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `cwes` | `IReadOnlyList<string>` | `Cwes` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `detection` | `OcsfDetection?` | `Detection` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `disposition` | `string` | `Disposition` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `engagement` | `OcsfEngagement?` | `Engagement` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `environment` | `string` | `Environment` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `event_id` | `string` | `EventId` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `finding_info` | `OcsfFindingInfo?` | `FindingInfo` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `http_request` | `required OcsfHttpRequest` | `HttpRequest` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `http_response` | `required OcsfHttpResponse` | `HttpResponse` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `metadata` | `OcsfMetadata` | `Metadata` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `ml_features` | `required MlFeatureVector` | `MlFeatures` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `name` | `string` | `Name` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `product` | `OcsfProduct` | `Product` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `response` | `OcsfResponseDecision?` | `Response` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `response_findings` | `IReadOnlyList<string>` | `ResponseFindings` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `rules` | `IReadOnlyList<string>` | `Rules` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `severity_id` | `int` | `SeverityId` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `silent` | `bool` | `Silent` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `src_endpoint` | `required OcsfEndpoint` | `SrcEndpoint` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `status_id` | `int` | `StatusId` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `suppressed_hits` | `int` | `SuppressedHits` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `time` | `long` | `Time` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `time_iso` | `string` | `TimeIso` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `upload_findings` | `IReadOnlyList<string>` | `UploadFindings` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `vendor_name` | `string` | `VendorName` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |
| `version` | `string` | `Version` | `src/KestrelWard.Core/Telemetry/OcsfEventModels.cs` |

## Catálogo de assinaturas

28 famílias, 3221 regras. O motor recusa carregar família com `status` != `approved` (portão da Etapa 13).

| Família | Categoria | OWASP | CWE | MITRE | Sev | Alvo | Regras | Status |
|---------|-----------|-------|-----|-------|-----|------|--------|--------|
| `KW-SIG-CMDI` | Command Injection | A03:2021 | CWE-78 | T1059 | 5 | url | 419 | approved (implícito) |
| `KW-SIG-CODEI` | Server-Side Code Injection | A03:2021 | CWE-94 | T1059 | 5 | url | 146 | approved (implícito) |
| `KW-SIG-CRLF` | CRLF / Header Injection | A03:2021 | CWE-113 | T1190 | 4 | url | 37 | approved (implícito) |
| `KW-SIG-CVE` | Known Exploited Vulnerability Probe | A06:2021 | CWE-1395 | T1190 | 5 | url | 107 | approved (implícito) |
| `KW-SIG-DESER` | Insecure Deserialization | A08:2021 | CWE-502 | T1190 | 5 | url | 117 | approved (implícito) |
| `KW-SIG-ELI` | Expression Language Injection (OGNL/SpEL/EL) | A03:2021 | CWE-917 | T1190 | 5 | url | 66 | approved (implícito) |
| `KW-SIG-EVASION` | Encoding Evasion | A03:2021 | CWE-172 | T1027 | 3 | url | 37 | approved (implícito) |
| `KW-SIG-FILE` | Sensitive File Access | A01:2021 | CWE-538 | T1083 | 4 | url | 406 | approved (implícito) |
| `KW-SIG-GRAPHQL` | GraphQL Introspection / Abuse | A05:2021 | CWE-200 | T1595.002 | 2 | url | 11 | approved (implícito) |
| `KW-SIG-JNDI` | JNDI/Lookup Injection (Log4Shell) | A06:2021 | CWE-917 | T1190 | 5 | url | 61 | approved (implícito) |
| `KW-SIG-LDAPI` | LDAP Injection | A03:2021 | CWE-90 | T1190 | 4 | url | 20 | approved (implícito) |
| `KW-SIG-LFI` | Local/Remote File Inclusion | A03:2021 | CWE-98 | T1505.003 | 4 | url | 48 | approved (implícito) |
| `KW-SIG-LLM01` | Prompt Injection (LLM) | LLM01:2025 | CWE-1427 | T1059 | 3 | body | 25 | approved (implícito) |
| `KW-SIG-MASSASSIGN` | Mass Assignment / Privilege Parameter | A04:2021 | CWE-915 | T1068 | 3 | url | 25 | approved (implícito) |
| `KW-SIG-NOSQLI` | NoSQL Injection | A03:2021 | CWE-943 | T1190 | 4 | url | 92 | approved (implícito) |
| `KW-SIG-OAST` | Out-of-Band Interaction Probe (OAST) | A10:2021 | CWE-918 | T1595.002 | 4 | url | 45 | approved (implícito) |
| `KW-SIG-PROTO` | Prototype Pollution | A08:2021 | CWE-1321 | T1190 | 4 | url | 15 | approved (implícito) |
| `KW-SIG-RECON` | Reconnaissance / Wordlist Probe | A05:2021 | CWE-200 | T1595.003 | 2 | path | 256 | approved (implícito) |
| `KW-SIG-REDIRECT` | Open Redirect | A01:2021 | CWE-601 | T1566.002 | 3 | url | 57 | approved (implícito) |
| `KW-SIG-SCANNER` | Automated Scanner / Attack Tool | A05:2021 | CWE-200 | T1595.002 | 2 | user_agent | 120 | approved (implícito) |
| `KW-SIG-SQLI` | SQL Injection | A03:2021 | CWE-89 | T1190 | 4 | url | 280 | approved (implícito) |
| `KW-SIG-SSRF` | Server-Side Request Forgery | A10:2021 | CWE-918 | T1190 | 4 | url | 96 | approved (implícito) |
| `KW-SIG-SSTI` | Server-Side Template Injection | A03:2021 | CWE-1336 | T1190 | 5 | url | 148 | approved (implícito) |
| `KW-SIG-TRAVERSAL` | Path Traversal | A01:2021 | CWE-22 | T1083 | 4 | url | 51 | approved (implícito) |
| `KW-SIG-WEBSHELL` | Web Shell Access | A05:2021 | CWE-506 | T1505.003 | 5 | path | 69 | approved (implícito) |
| `KW-SIG-XPATHI` | XPath Injection | A03:2021 | CWE-643 | T1190 | 4 | url | 22 | approved (implícito) |
| `KW-SIG-XSS` | Cross-Site Scripting | A03:2021 | CWE-79 | T1059.007 | 3 | url | 402 | approved (implícito) |
| `KW-SIG-XXE` | XML External Entity | A05:2021 | CWE-611 | T1190 | 5 | url | 43 | approved (implícito) |

