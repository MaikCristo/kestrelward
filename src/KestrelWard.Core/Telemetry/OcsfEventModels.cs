namespace KestrelWard.Core.Telemetry;

using System.Text.Json.Serialization;
using KestrelWard.Core.MachineLearning;

/// <summary>
/// Evento de telemetria de segurança estruturado segundo o padrão aberto OCSF v1.1
/// (Open Cybersecurity Schema Framework — Classe <c>4002</c>: HTTP Activity), enriquecido com
/// metadados MITRE ATT&amp;CK, rastreamento de Canary Credentials e vetor numérico de ML.
/// </summary>
/// <remarks>
/// <para>
/// <b>Papel na Arquitetura:</b> Formato canônico de telemetria emitido pelo <see cref="OcsfSecurityLogger"/>
/// em <c>.jsonl</c>, consumido simultaneamente por SIEMs, pelo pipeline de ML (<c>train_anomaly_detector.py</c>),
/// pelo extrator de datasets RAG (<c>dataset_extractor.py</c>) e pelo servidor MCP (<c>KestrelWard.McpServer</c>).
/// </para>
/// </remarks>
public sealed record OcsfSecurityEvent
{
    /// <summary>Identificador único do evento (UUID v4).</summary>
    [JsonPropertyName("event_id")]
    public string EventId { get; init; } = Guid.NewGuid().ToString("N");

    /// <summary>OCSF Category UID (<c>4</c> = Network Activity).</summary>
    [JsonPropertyName("category_uid")]
    public int CategoryUid { get; init; } = 4;

    /// <summary>OCSF Class UID (<c>4002</c> = HTTP Activity).</summary>
    [JsonPropertyName("class_uid")]
    public int ClassUid { get; init; } = 4002;

    /// <summary>OCSF Activity ID (<c>1</c> = Connect/Request, <c>2</c> = Canary Deception, <c>3</c> = Canary Reuse Block).</summary>
    [JsonPropertyName("activity_id")]
    public int ActivityId { get; init; } = 1;

    /// <summary>OCSF Type UID (<c>class_uid * 100 + activity_id</c>).</summary>
    [JsonPropertyName("type_uid")]
    public int TypeUid => (ClassUid * 100) + ActivityId;

    /// <summary>Severidade OCSF (<c>1</c>=Informational, <c>2</c>=Low, <c>3</c>=Medium, <c>4</c>=High, <c>5</c>=Critical).</summary>
    [JsonPropertyName("severity_id")]
    public int SeverityId { get; init; } = 1;

    /// <summary>Rótulo textual da severidade OCSF.</summary>
    [JsonPropertyName("severity")]
    public string Severity => SeverityId switch
    {
        <= 1 => "Informational",
        2 => "Low",
        3 => "Medium",
        4 => "High",
        5 => "Critical",
        _ => "Fatal"
    };

    /// <summary>Status OCSF (<c>1</c> = Success, <c>2</c> = Failure/Blocked).</summary>
    [JsonPropertyName("status_id")]
    public int StatusId { get; init; } = 1;

    /// <summary>Ação executada pelo motor (<c>Allowed</c>, <c>Deceived</c>, <c>Blocked</c>).</summary>
    [JsonPropertyName("action")]
    public string Action { get; init; } = "Allowed";

    /// <summary>Descrição legível da disposição tomada pelo KestrelWard.</summary>
    [JsonPropertyName("disposition")]
    public string Disposition { get; init; } = "Observed";

    /// <summary>Timestamp Unix em milissegundos (OCSF <c>time</c>).</summary>
    [JsonPropertyName("time")]
    public long Time { get; init; } = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    /// <summary>Timestamp UTC no formato ISO-8601 para leitura humana e indexação temporal.</summary>
    [JsonPropertyName("time_iso")]
    public string TimeIso { get; init; } = DateTimeOffset.UtcNow.ToString("O");

    /// <summary>Ambiente de execução (<c>DEV</c>, <c>HOMOLOG</c>, <c>SEC</c>, <c>PROD</c>).</summary>
    [JsonPropertyName("environment")]
    public string Environment { get; init; } = "SEC";

    /// <summary>Metadados OCSF do produto emissor.</summary>
    [JsonPropertyName("metadata")]
    public OcsfMetadata Metadata { get; init; } = new();

    /// <summary>Endpoint de origem da requisição.</summary>
    [JsonPropertyName("src_endpoint")]
    public required OcsfEndpoint SrcEndpoint { get; init; }

    /// <summary>Detalhes sanitizados (LGPD) da requisição HTTP.</summary>
    [JsonPropertyName("http_request")]
    public required OcsfHttpRequest HttpRequest { get; init; }

    /// <summary>Detalhes da resposta HTTP entregue pelo KestrelWard ou upstream.</summary>
    [JsonPropertyName("http_response")]
    public required OcsfHttpResponse HttpResponse { get; init; }

    /// <summary>Informações de detecção (regra YAML, MITRE ATT&amp;CK e Canary Credential).</summary>
    [JsonPropertyName("finding_info")]
    public OcsfFindingInfo? FindingInfo { get; init; }

    /// <summary>Vetor numérico de features extraído pelo <see cref="MlFeatureExtractor"/>.</summary>
    [JsonPropertyName("ml_features")]
    public required MlFeatureVector MlFeatures { get; init; }

    /// <summary>
    /// Rótulo de engajamento (Etapa 2): presente quando a requisição carrega um token de engajamento.
    /// <c>null</c> indica tráfego não rotulado. É o ground-truth do dataset — ver <see cref="OcsfEngagement"/>.
    /// </summary>
    [JsonPropertyName("engagement")]
    public OcsfEngagement? Engagement { get; init; }

    /// <summary>
    /// Sinais do motor de detecção (Etapa 5): pontuação de anomalia do modelo ONNX e assinaturas de ataque
    /// casadas. <c>null</c> quando nada foi avaliado. Somente detecção/telemetria — ver <see cref="OcsfDetection"/>.
    /// </summary>
    [JsonPropertyName("detection")]
    public OcsfDetection? Detection { get; init; }

    /// <summary>
    /// Etapa 9: decisão do motor de resposta graduada (modo, ação, pontuações e motivos). Ausente quando o motor
    /// está desligado ou não houve decisão relevante.
    /// </summary>
    [JsonPropertyName("response")]
    public OcsfResponseDecision? Response { get; init; }

    /// <summary>
    /// Etapa 10: sinais de abuso de autenticação/API desta requisição (força bruta, JWT forjado, enumeração). Nunca traz
    /// o token, a senha nem o identificador da conta em claro.
    /// </summary>
    [JsonPropertyName("auth_abuse")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public OcsfAuthAbuse? AuthAbuse { get; init; }

    /// <summary>
    /// Etapa 11: evidência de workload comprometido e o pedido de contenção ao Responder. Ausente (omitido) quando não
    /// houve sinal de workload.
    /// </summary>
    [JsonPropertyName("workload")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public OcsfWorkload? Workload { get; init; }

    /// <summary>
    /// Etapa 12: sinais de flood/abuso na camada 7 desta requisição (rajada, flood sustentado, rota cara, surto). Ausente
    /// quando não houve sinal de flood.
    /// </summary>
    [JsonPropertyName("l7_flood")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public OcsfL7Flood? L7Flood { get; init; }
}

/// <summary>
/// Bloco OCSF (extensão KestrelWard) com os sinais de flood na camada 7 desta requisição (Etapa 12).
/// </summary>
/// <param name="Signals">Ids dos sinais de flood observados (ex.: <c>KW-L7-BURST</c>).</param>
/// <param name="ActorRequestsInWindow">Requisições do ator na janela longa quando o sinal disparou.</param>
public sealed record OcsfL7Flood(
    [property: JsonPropertyName("signals")] IReadOnlyList<string> Signals,
    [property: JsonPropertyName("actor_requests_in_window")] int ActorRequestsInWindow)
{
    /// <summary>Rota cara associada ao sinal, quando aplicável (prefixo normalizado).</summary>
    [JsonPropertyName("route")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Route { get; init; }
}

/// <summary>
/// Etapa 11: bloco OCSF de evidência de workload comprometido.
/// </summary>
/// <param name="Signals">Ids dos sinais (ex.: <c>KW-WORKLOAD-WEBSHELL</c>).</param>
/// <param name="TargetKind">Alvo apontado: <c>self</c> ou <c>source_ip</c>.</param>
/// <param name="ContainmentRequested">Se um pedido assinado foi enfileirado para o Responder.</param>
public sealed record OcsfWorkload(
    [property: JsonPropertyName("signals")] IReadOnlyList<string> Signals,
    [property: JsonPropertyName("target_kind")] string TargetKind,
    [property: JsonPropertyName("containment_requested")] bool ContainmentRequested)
{
    /// <summary>Id do pedido enviado ao Responder (correlação com a auditoria dele).</summary>
    [JsonPropertyName("request_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RequestId { get; init; }

    /// <summary>Id do emissor na política do Responder.</summary>
    [JsonPropertyName("emitter_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? EmitterId { get; init; }

    /// <summary>Host de destino da chamada de saída suspeita (sinais de egress).</summary>
    [JsonPropertyName("egress_host")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? EgressHost { get; init; }

    /// <summary>A chamada de saída foi recusada pelo guarda de egress (modo Enforce).</summary>
    [JsonPropertyName("egress_blocked")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool EgressBlocked { get; init; }
}

/// <summary>
/// Bloco OCSF (extensão KestrelWard) com a decisão do motor de resposta graduada para a requisição: o que foi
/// decidido, se foi aplicado (<c>enforced</c>) ou só simulado (modo Monitor), e por quê.
/// </summary>
public sealed record OcsfResponseDecision(
    [property: JsonPropertyName("mode")] string Mode,
    [property: JsonPropertyName("action")] string Action,
    [property: JsonPropertyName("enforced")] bool Enforced,
    [property: JsonPropertyName("request_score")] int RequestScore,
    [property: JsonPropertyName("actor_score")] int ActorScore,
    [property: JsonPropertyName("reasons")] IReadOnlyList<string> Reasons)
{
    /// <summary>Fim da contenção do ator (UTC, ISO-8601), quando houver.</summary>
    [JsonPropertyName("contained_until")]
    public string? ContainedUntil { get; init; }

    /// <summary>Freio de emergência aberto: o motor deixou de conter atores novos por excesso de contenções.</summary>
    [JsonPropertyName("circuit_open")]
    public bool CircuitOpen { get; init; }

    /// <summary>Resposta silenciosa (sem cabeçalhos do KestrelWard para o atacante).</summary>
    [JsonPropertyName("silent")]
    public bool Silent { get; init; }

    /// <summary>Requisições do ator contido absorvidas desde o último evento (agregação anti-ruído).</summary>
    [JsonPropertyName("suppressed_hits")]
    public int SuppressedHits { get; init; }
}

/// <summary>
/// Etapa 10: sinais de abuso de autenticação e de API observados na borda.
/// </summary>
/// <param name="Signals">Ids dos sinais (ex.: <c>KW-AUTH-BRUTEFORCE</c>, <c>KW-AUTH-JWT-NONE</c>).</param>
/// <param name="Cwes">CWEs associados aos sinais.</param>
public sealed record OcsfAuthAbuse(
    [property: JsonPropertyName("signals")] IReadOnlyList<string> Signals,
    [property: JsonPropertyName("cwes")] IReadOnlyList<string> Cwes)
{
    /// <summary>Resultado do login (<c>failure</c>/<c>success</c>), quando a requisição era uma tentativa de login.</summary>
    [JsonPropertyName("login_outcome")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? LoginOutcome { get; init; }

    /// <summary>
    /// Referência pseudônima da conta (prefixo de HMAC com chave aleatória do processo): correlaciona tentativas dentro
    /// da mesma execução, sem revelar o e-mail/CPF e sem ser reversível.
    /// </summary>
    [JsonPropertyName("account_ref")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? AccountRef { get; init; }

    /// <summary>Algoritmo declarado no JWT apresentado (ex.: <c>RS256</c>, <c>none</c>), quando houver.</summary>
    [JsonPropertyName("jwt_alg")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? JwtAlgorithm { get; init; }
}

/// <summary>
/// Sinais do motor de detecção (Etapa 5) gravados na telemetria OCSF.
/// </summary>
/// <remarks>
/// <b>Somente detecção/telemetria:</b> não altera por si só decisões de bloqueio (que permanecem atreladas ao
/// reuso de Canary Credential). Enriquece o evento para triagem no SOC e para o pipeline de ML.
/// </remarks>
public sealed record OcsfDetection(
    [property: JsonPropertyName("model_loaded")] bool ModelLoaded,
    [property: JsonPropertyName("model_flagged_anomaly")] bool ModelFlaggedAnomaly,
    [property: JsonPropertyName("anomaly_score")] double AnomalyScore,
    [property: JsonPropertyName("signatures")] IReadOnlyList<string> Signatures)
{
    /// <summary>Etapa 8: ids das regras específicas do catálogo que dispararam (ex.: <c>KW-SIG-SQLI-0001</c>).</summary>
    [JsonPropertyName("rules")]
    public IReadOnlyList<string> Rules { get; init; } = Array.Empty<string>();

    /// <summary>Etapa 8: CWEs associados às famílias detectadas (ex.: <c>CWE-89</c>).</summary>
    [JsonPropertyName("cwes")]
    public IReadOnlyList<string> Cwes { get; init; } = Array.Empty<string>();

    /// <summary>
    /// Etapa 19: score de anomalia de entrada no estilo OWASP CRS (soma por severidade das famílias). <b>Somente
    /// telemetria</b>: presente quando <c>CrsAnomalyScoringEnabled</c> está ligado; nunca entra na decisão de bloqueio.
    /// </summary>
    [JsonPropertyName("crs_anomaly_score")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? CrsAnomalyScore { get; init; }

    /// <summary>
    /// Etapa 19: <c>true</c> se o score CRS cruzou o limiar configurado — o que um WAF CRS faria, para comparação. O
    /// KestrelWard <b>não</b> bloqueia com base nisto (monitor-only). Presente só com o scoring CRS ligado.
    /// </summary>
    [JsonPropertyName("crs_would_block")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? CrsWouldBlock { get; init; }

    /// <summary>
    /// Etapa 17: famílias de assinatura encontradas no <b>corpo</b> da requisição (ex.: injeção de prompt, SQLi/XSS
    /// enviados no body). <b>Somente monitoramento</b>: enriquece a telemetria e NÃO entra na decisão de bloqueio
    /// (a borda não interpreta a lógica de negócio do endpoint). Vazio quando a inspeção de corpo está desligada.
    /// </summary>
    [JsonPropertyName("body_signatures")]
    public IReadOnlyList<string> BodySignatures { get; init; } = Array.Empty<string>();

    /// <summary>
    /// Etapa 17: vazamentos detectados na <b>resposta</b> que saiu para o cliente (stack-trace, formato de segredo,
    /// CORS curinga com credenciais, divulgação de versão). <b>Somente alerta</b>: a resposta não é alterada nem
    /// bloqueada; serve para o operador corrigir a origem. Carrega só o código do achado (nunca o valor). Vazio
    /// quando a inspeção de resposta está desligada.
    /// </summary>
    [JsonPropertyName("response_findings")]
    public IReadOnlyList<string> ResponseFindings { get; init; } = Array.Empty<string>();

    /// <summary>
    /// Etapa 17: achados da inspeção de <b>upload</b> (<c>multipart/form-data</c>): extensão perigosa, dupla extensão,
    /// conteúdo executável/ativo pelos primeiros bytes, tamanho. <b>Somente monitoramento</b>: não altera a decisão de
    /// bloqueio. Carrega só o código do achado (nunca o nome do arquivo nem o conteúdo). Vazio quando a inspeção de
    /// upload está desligada.
    /// </summary>
    [JsonPropertyName("upload_findings")]
    public IReadOnlyList<string> UploadFindings { get; init; } = Array.Empty<string>();

    /// <summary>
    /// Etapa 20: veredito do <b>oráculo CRS externo</b> (sidecar em Go com libinjection e, adiante, Coraza), quando a
    /// integração está ligada (opt-in). <b>Somente telemetria / monitor-only</b>: registra o que um WAF CRS de paridade
    /// plena faria, mas NUNCA altera a decisão de bloqueio do Core; em erro/timeout o Core segue fail-open (ADR 029).
    /// Ausente quando o oráculo está desligado ou a requisição não foi consultada (rota de infra/estática).
    /// </summary>
    [JsonPropertyName("crs_oracle")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public OcsfCrsOracle? CrsOracle { get; init; }
}

/// <summary>
/// Etapa 20: veredito do oráculo CRS externo (o sidecar em Go) para uma requisição. <b>Monitor-only</b>: o Core
/// registra o resultado para comparação/telemetria, mas não bloqueia com base nele (ADR 029).
/// </summary>
/// <remarks>
/// Quando <c>available</c> é <c>false</c>, o sidecar não respondeu (timeout/erro/desligado) e o Core seguiu
/// <b>fail-open</b> — os demais campos são o fallback neutro, não um veredito real.
/// </remarks>
public sealed record OcsfCrsOracle(
    [property: JsonPropertyName("available")] bool Available,
    [property: JsonPropertyName("blocked")] bool Blocked,
    [property: JsonPropertyName("anomaly_score")] int AnomalyScore,
    [property: JsonPropertyName("matched_rule_ids")] IReadOnlyList<string> MatchedRuleIds,
    [property: JsonPropertyName("messages")] IReadOnlyList<string> Messages);

/// <summary>
/// Rótulo de engajamento gravado na telemetria OCSF para construção do dataset rotulado.
/// </summary>
/// <remarks>
/// <b>Somente telemetria:</b> não influencia bloqueio/deception. <c>is_authorized_test = present &amp;&amp; verified</c>
/// é o rótulo confiável (ground-truth) de "tráfego de simulação de ataque autorizada". Um claim presente porém
/// não verificado (<c>verified = false</c>) sinaliza tentativa de forjar o rótulo.
/// </remarks>
public sealed record OcsfEngagement(
    [property: JsonPropertyName("present")] bool Present,
    [property: JsonPropertyName("verified")] bool Verified,
    [property: JsonPropertyName("engagement_id")] string? EngagementId,
    [property: JsonPropertyName("is_authorized_test")] bool IsAuthorizedTest);

/// <summary>Metadados OCSF de versão de schema e produto.</summary>
public sealed record OcsfMetadata
{
    /// <summary>Versão do schema OCSF.</summary>
    [JsonPropertyName("version")]
    public string Version { get; init; } = "1.1.0";

    /// <summary>Identificação do produto emissor.</summary>
    [JsonPropertyName("product")]
    public OcsfProduct Product { get; init; } = new();
}

/// <summary>Identificação do produto no bloco <c>metadata.product</c> do OCSF.</summary>
public sealed record OcsfProduct
{
    /// <summary>Nome do motor.</summary>
    [JsonPropertyName("name")]
    public string Name { get; init; } = "KestrelWard";

    /// <summary>Fornecedor / Projeto.</summary>
    [JsonPropertyName("vendor_name")]
    public string VendorName { get; init; } = "KestrelWard Open Source";

    /// <summary>Versão do pacote.</summary>
    [JsonPropertyName("version")]
    public string Version { get; init; } = "0.1.0";
}

/// <summary>Endpoint de rede de origem no padrão OCSF.</summary>
public sealed record OcsfEndpoint(
    [property: JsonPropertyName("ip")] string Ip,
    [property: JsonPropertyName("port")] int Port);

/// <summary>Requisição HTTP sanitizada em conformidade com a LGPD.</summary>
public sealed record OcsfHttpRequest(
    [property: JsonPropertyName("http_method")] string HttpMethod,
    [property: JsonPropertyName("url_path")] string UrlPath,
    [property: JsonPropertyName("query_sanitized")] string QuerySanitized,
    [property: JsonPropertyName("user_agent")] string UserAgent,
    [property: JsonPropertyName("headers_sanitized")] Dictionary<string, string> HeadersSanitized,
    [property: JsonPropertyName("body_length")] long BodyLength);

/// <summary>Resumo da resposta HTTP no padrão OCSF.</summary>
public sealed record OcsfHttpResponse(
    [property: JsonPropertyName("code")] int Code);

/// <summary>Detalhes de achado de segurança (Canary Trap, Canary Reuse ou Anomalia).</summary>
public sealed record OcsfFindingInfo(
    [property: JsonPropertyName("rule_id")] string RuleId,
    [property: JsonPropertyName("title")] string Title,
    [property: JsonPropertyName("mitre_attack_id")] string MitreAttackId,
    [property: JsonPropertyName("canary_token_id")] string? CanaryTokenId,
    [property: JsonPropertyName("canary_token")] string? CanaryToken,
    [property: JsonPropertyName("canary_carrier")] string? CanaryCarrier);
