namespace KestrelWard.Core.Middleware;

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Abuse;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Deception;
using KestrelWard.Core.Detection;
using KestrelWard.Core.Detection.Crs;
using KestrelWard.Core.Engagement;
using KestrelWard.Core.MachineLearning;
using KestrelWard.Core.Response;
using KestrelWard.Core.Rules;
using KestrelWard.Core.Telemetry;
using KestrelWard.Core.Workload;

/// <summary>
/// Middleware principal do KestrelWard que orquestra defesa ativa contra reuso de credenciais isca
/// (<see cref="ICanaryAuthHandler"/>), interceptação de rotas isca YAML (Goal Displacement com emissão de
/// Canary Credentials) e coleta contínua de telemetria OCSF + vetor ML.
/// </summary>
/// <remarks>
/// <para>
/// <b>Papel na Arquitetura:</b> Ponto único de entrada no pipeline HTTP (registrado via <c>app.UseKestrelWard()</c>),
/// aplicável tanto em aplicações ASP.NET Core nativas quanto no proxy reverso agnóstico <c>KestrelWard.Gateway</c> (YARP).
/// </para>
/// <para>
/// <b>Padrão de Projeto / Princípio:</b> Middleware / Intercepting Filter Pattern (OWASP Active Defense).
/// </para>
/// </remarks>
public sealed class CanaryTrapMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ICanaryRuleProvider _ruleProvider;
    private readonly ICanaryCredentialStore _credentialStore;
    private readonly ICanaryAuthHandler _canaryAuthHandler;
    private readonly IMlFeatureExtractor _featureExtractor;
    private readonly IEngagementLabeler _engagementLabeler;
    private readonly IRequestSignatureInspector _signatureInspector;
    private readonly IAnomalyDetectionEngine _anomalyEngine;
    private readonly IOcsfSecurityLogger _ocsfLogger;
    private readonly IActiveResponseEngine _responseEngine;
    private readonly HighFidelityAlertPublisher _alertPublisher;
    private readonly IAuthAbuseDetector _authAbuse;
    private readonly IL7FloodDetector _flood;
    private readonly IWorkloadContainmentEmitter _workload;
    private readonly ICrsOracle _crsOracle;
    private readonly IOptions<KestrelWardOptions> _options;
    private readonly ILogger<CanaryTrapMiddleware> _logger;

    /// <summary>
    /// Inicializa o middleware de Cyber Deception e Telemetria OCSF.
    /// </summary>
    public CanaryTrapMiddleware(
        RequestDelegate next,
        ICanaryRuleProvider ruleProvider,
        ICanaryCredentialStore credentialStore,
        ICanaryAuthHandler canaryAuthHandler,
        IMlFeatureExtractor featureExtractor,
        IEngagementLabeler engagementLabeler,
        IRequestSignatureInspector signatureInspector,
        IAnomalyDetectionEngine anomalyEngine,
        IOcsfSecurityLogger ocsfLogger,
        IActiveResponseEngine responseEngine,
        HighFidelityAlertPublisher alertPublisher,
        IAuthAbuseDetector authAbuseDetector,
        IL7FloodDetector floodDetector,
        IWorkloadContainmentEmitter workloadEmitter,
        IOptions<KestrelWardOptions> options,
        ILogger<CanaryTrapMiddleware> logger,
        ICrsOracle? crsOracle = null)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _ruleProvider = ruleProvider ?? throw new ArgumentNullException(nameof(ruleProvider));
        _credentialStore = credentialStore ?? throw new ArgumentNullException(nameof(credentialStore));
        _canaryAuthHandler = canaryAuthHandler ?? throw new ArgumentNullException(nameof(canaryAuthHandler));
        _featureExtractor = featureExtractor ?? throw new ArgumentNullException(nameof(featureExtractor));
        _engagementLabeler = engagementLabeler ?? throw new ArgumentNullException(nameof(engagementLabeler));
        _signatureInspector = signatureInspector ?? throw new ArgumentNullException(nameof(signatureInspector));
        _anomalyEngine = anomalyEngine ?? throw new ArgumentNullException(nameof(anomalyEngine));
        _ocsfLogger = ocsfLogger ?? throw new ArgumentNullException(nameof(ocsfLogger));
        _responseEngine = responseEngine ?? throw new ArgumentNullException(nameof(responseEngine));
        _alertPublisher = alertPublisher ?? throw new ArgumentNullException(nameof(alertPublisher));
        _authAbuse = authAbuseDetector ?? throw new ArgumentNullException(nameof(authAbuseDetector));
        _flood = floodDetector ?? throw new ArgumentNullException(nameof(floodDetector));
        _workload = workloadEmitter ?? throw new ArgumentNullException(nameof(workloadEmitter));
        _crsOracle = crsOracle ?? NullCrsOracle.Instance;
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    /// Processa cada requisição HTTP avaliando (1) reuso de Canary Credential, (2) rotas isca YAML e (3) telemetria ML/OCSF.
    /// </summary>
    public async Task InvokeAsync(HttpContext context)
    {
        var opts = _options.Value;
        if (!opts.Enabled)
        {
            await _next(context);
            return;
        }

        var sourceIp = ResolveClientIp(context, opts);

        // Etapa 2: resolve o rótulo de engajamento UMA vez e o propaga via HttpContext.Items para todos os
        // pontos de emissão (inclusive o handler de bloqueio, executado a seguir). Somente telemetria — não
        // altera nenhuma decisão de bloqueio/deception.
        var engagement = _engagementLabeler.Resolve(context);
        context.Items[EngagementLabel.HttpContextItemKey] = engagement;

        // 1. Defesa Ativa: bloqueia imediatamente (403) se a requisição reutilizar qualquer Canary Credential ou vier de IP contido
        if (await _canaryAuthHandler.TryInterceptCanaryReuseAsync(context, sourceIp, context.RequestAborted))
        {
            return;
        }

        // 2. Detecção (Etapas 5/8): assinaturas avaliadas ANTES de qualquer decisão, para que o motor de resposta
        // (Etapa 9) possa agir antes de a requisição alcançar o backend.
        var requestPath = context.Request.Path.Value ?? "/";
        var pathAndQuery = string.Concat(requestPath, context.Request.QueryString.Value ?? string.Empty);
        var signatures = InspectSignatures(context, pathAndQuery, opts);

        // 3. Cyber Deception (Goal Displacement): intercepta rotas isca carregadas do YAML
        var matchedRule = _ruleProvider.Match(requestPath, context.Request.Method);

        if (matchedRule is not null)
        {
            await HandleCanaryTrapAsync(context, matchedRule, sourceIp, opts, signatures);
            return;
        }

        // 3b. Etapa 17: inspeção de corpo (monitor-only). Lê o corpo uma vez, com teto e EnableBuffering (o backend
        // ainda o relê), e roda as assinaturas de conteúdo sobre ele. O resultado SÓ enriquece a telemetria OCSF —
        // nunca entra na decisão de bloqueio (a borda não conhece a lógica de negócio do endpoint).
        var bodySignatures = await InspectRequestBodyAsync(context, opts, context.RequestAborted);

        // 3c. Etapa 17: inspeção de upload (monitor-only). Em multipart/form-data, examina extensão/dupla extensão/magic
        // bytes/tamanho de cada parte de arquivo. SÓ enriquece a telemetria — nunca bloqueia (a borda não conhece a
        // política de upload do app).
        var uploadFindings = await InspectUploadAsync(context, opts, context.RequestAborted);

        // 3d. Etapa 20: oráculo CRS externo (sidecar em Go). Consulta opt-in e FAIL-OPEN. Por padrão MONITOR-ONLY (o
        // veredito só enriquece a telemetria OCSF). Com CrsOracle.BlockOnVerdict ligado, o veredito vira um sinal de
        // abuso que ENTRA na decisão de bloqueio — mas pelo motor de resposta (Enforce/allowlist/tetos), nunca isolado
        // (ADR 029). null = não consultado.
        var crsOracle = await ConsultCrsOracleAsync(context, opts, requestPath, pathAndQuery, context.RequestAborted);
        var crsOracleSignals = CrsOracleSignals.FromVerdict(crsOracle, opts.CrsOracle);

        // 4. Fluxo normal + telemetria ML/OCSF
        var features = _featureExtractor.Extract(context.Request, sourceIp, isCanaryTriggered: false);
        var anomaly = opts.AnomalyDetectionEnabled ? _anomalyEngine.Score(features) : AnomalyScore.Inert;

        var isHeuristicAnomaly =
            features.UrlEntropy >= opts.SuspiciousUrlEntropyThreshold ||
            features.SpecialCharRatio >= opts.SuspiciousSpecialCharRatioThreshold;
        var modelFlaggedAnomaly = anomaly.ModelLoaded && anomaly.IsAnomaly;

        // 5. Etapa 10: abuso de autenticação/API conhecido antes do backend (JWT forjado, ator já em força bruta,
        // stuffing ou enumeração). Só lê o corpo em POST de login, de forma assíncrona e com teto.
        var auth = await _authAbuse.ObserveRequestAsync(context, sourceIp, context.RequestAborted);

        // 5b. Etapa 12: taxa por ator/rota (flood L7). A rajada não bloqueia a requisição (MayBlock=false), mas soma ao
        // ator; um flood sustentado acumula o bastante para a Etapa 9 conter o ator. Rotas de infra não contam.
        var floodEligible = opts.Flood.Enabled &&
            !requestPath.StartsWith("/health", StringComparison.OrdinalIgnoreCase) &&
            !requestPath.StartsWith("/_framework/", StringComparison.OrdinalIgnoreCase);
        var flood = floodEligible ? _flood.Observe(sourceIp, requestPath) : L7FloodObservation.None;

        // 6. Etapa 9: resposta graduada. Em Enforce, bloqueia a requisição ou o ator contido antes do backend.
        var decision = _responseEngine.Evaluate(new ActiveResponseInput(
            sourceIp, signatures, CanaryTrap: false, ModelAnomaly: modelFlaggedAnomaly, HeuristicAnomaly: isHeuristicAnomaly,
            Behavior: CombineBehavior(auth.PreSignals, flood.Signals, crsOracleSignals)));

        var l7Flood = flood.HasSignals
            ? new OcsfL7Flood(
                flood.Signals.Concat(flood.AlertSignals).Select(s => s.Id).ToArray(),
                flood.ActorRequestsInWindow) { Route = flood.RouteKey }
            : null;

        if (decision.ShouldBlock)
        {
            await WriteBlockResponseAsync(context, decision, opts);
            if (decision.ShouldLog)
            {
                var blockedEvent = BuildTrafficEvent(context, opts, sourceIp, requestPath, features, engagement, anomaly, signatures,
                    decision, isHeuristicAnomaly, modelFlaggedAnomaly, isSuspicious: true,
                    authAbuse: ToOcsf(auth, AuthResponseObservation.None), l7Flood: l7Flood, bodySignatures: bodySignatures,
                    uploadFindings: uploadFindings, crsOracleVerdict: crsOracle);
                _ocsfLogger.Enqueue(blockedEvent);
                PublishAlertIfNeeded(blockedEvent, decision);
                PublishStandaloneAlerts(blockedEvent, sourceIp, auth.PreAlertSignals);
                PublishFloodAlerts(blockedEvent, sourceIp, flood.AlertSignals);
            }

            return;
        }

        // Etapa 17: envolve o backend para inspecionar a RESPOSTA (alerta-apenas). Sem a flag, chama o next direto.
        var responseFindings = await InvokeNextWithResponseInspectionAsync(context, opts);

        // 7. Etapa 10: o status do backend revela a falha de login, o token rejeitado e o recurso negado. A requisição
        // já passou; a evidência soma ao ator (pode contê-lo para as próximas) e os sinais sem ator viram só alerta.
        var authResult = auth.NeedsResponse && decision.Action != ActiveResponseAction.Contained
            ? _authAbuse.ObserveResponse(auth, sourceIp, context.Response.StatusCode)
            : AuthResponseObservation.None;
        if (authResult.Signals.Count > 0)
        {
            decision = Merge(decision, _responseEngine.Evaluate(new ActiveResponseInput(
                sourceIp, Array.Empty<RequestSignatureMatch>(), Behavior: authResult.Signals, AfterResponse: true)));
        }

        var authAbuse = ToOcsf(auth, authResult);

        // 8. Etapa 11: script executado na pasta de uploads com sucesso = web shell provável. Soma ao ator (contém as
        // próximas requisições) e pede ao Responder a contenção do próprio workload.
        var webShell = opts.Workload.Enabled &&
            WorkloadEvidenceRules.IsWebShellHit(requestPath, context.Response.StatusCode, opts.Workload);
        if (webShell)
        {
            decision = Merge(decision, _responseEngine.Evaluate(new ActiveResponseInput(
                sourceIp, Array.Empty<RequestSignatureMatch>(), Behavior: new[] { WorkloadSignals.WebShell }, AfterResponse: true)));
        }

        var isNoisyInfraOrStaticPath = IsNoisyInfraOrStaticPath(requestPath);

        var hasDecision = decision.Action != ActiveResponseAction.None && decision.ShouldLog;
        if (isNoisyInfraOrStaticPath && !hasDecision)
        {
            return;
        }

        var hasAuthSignals = authAbuse is { Signals.Count: > 0 };
        var isSuspicious = isHeuristicAnomaly || signatures.Count > 0 || modelFlaggedAnomaly || hasDecision || hasAuthSignals || webShell || flood.HasSignals || bodySignatures.Count > 0 || responseFindings.Count > 0 || uploadFindings.Count > 0;

        if (opts.LogAllRequests || isSuspicious || authResult.AlertSignals.Count > 0 || flood.AlertSignals.Count > 0)
        {
            var evt = BuildTrafficEvent(context, opts, sourceIp, requestPath, features, engagement, anomaly, signatures,
                decision, isHeuristicAnomaly, modelFlaggedAnomaly, isSuspicious, authAbuse, l7Flood, bodySignatures, responseFindings, uploadFindings, crsOracle);
            if (webShell)
            {
                var outcome = _workload.Report(
                    new WorkloadEvidence(WorkloadSignals.WebShell, ContainmentTargetKinds.Self, sourceIp, new ContainmentEvidence
                    {
                        Path = evt.HttpRequest.UrlPath,
                        HttpStatus = context.Response.StatusCode,
                    }),
                    evt);
                evt = evt with
                {
                    SeverityId = 5,
                    FindingInfo = evt.FindingInfo ?? new OcsfFindingInfo(WorkloadSignals.WebShell.Id, WorkloadSignals.WebShell.Title,
                        WorkloadSignals.WebShell.MitreAttackId, null, null, null),
                    Workload = new OcsfWorkload(new[] { WorkloadSignals.WebShell.Id }, ContainmentTargetKinds.Self,
                        outcome == WorkloadReportOutcome.Requested),
                };
            }

            _ocsfLogger.Enqueue(evt);
            PublishAlertIfNeeded(evt, decision);
            PublishStandaloneAlerts(evt, sourceIp, authResult.AlertSignals);
            PublishStandaloneAlerts(evt, sourceIp, auth.PreAlertSignals);
            PublishFloodAlerts(evt, sourceIp, flood.AlertSignals);
        }
    }

    /// <summary>Junta os sinais comportamentais de auth, de flood e do oráculo CRS para a avaliação antes do backend.</summary>
    private static IReadOnlyList<AbuseSignal> CombineBehavior(
        IReadOnlyList<AbuseSignal> auth, IReadOnlyList<AbuseSignal> flood, IReadOnlyList<AbuseSignal> crsOracle)
    {
        var total = auth.Count + flood.Count + crsOracle.Count;
        if (total == 0)
        {
            return System.Array.Empty<AbuseSignal>();
        }

        // Atalho sem alocação quando só uma das fontes tem sinais (o caso comum).
        if (auth.Count == total)
        {
            return auth;
        }

        if (flood.Count == total)
        {
            return flood;
        }

        if (crsOracle.Count == total)
        {
            return crsOracle;
        }

        var combined = new List<AbuseSignal>(total);
        combined.AddRange(auth);
        combined.AddRange(flood);
        combined.AddRange(crsOracle);
        return combined;
    }

    /// <summary>Publica os sinais de flood sem ator atribuível (distribuído, surto global) como alerta de alta fidelidade.</summary>
    private void PublishFloodAlerts(OcsfSecurityEvent trafficEvent, string sourceIp, IReadOnlyList<AbuseSignal> alertSignals)
    {
        foreach (var signal in alertSignals)
        {
            var reason = signal.Id.Replace("KW-L7-", "l7_", StringComparison.Ordinal)
                .ToLowerInvariant().Replace('-', '_');
            var alertDecision = _responseEngine.RaiseStandaloneAlert(sourceIp, reason, new[] { signal.Id });
            if (alertDecision.RaiseAlert)
            {
                _alertPublisher.Publish(trafficEvent, alertDecision, signal.Title, signal.MitreAttackId);
            }
        }
    }

    /// <summary>Combina a decisão de antes do backend com a de depois (a mais severa vence; alertas e motivos se somam).</summary>
    private static ActiveResponseDecision Merge(ActiveResponseDecision before, ActiveResponseDecision after)
    {
        if (after.Action == ActiveResponseAction.None && !after.RaiseAlert)
        {
            return before;
        }

        var primary = after.Action >= before.Action ? after : before;
        var raised = after.RaiseAlert ? after : before;
        return primary with
        {
            ActorScore = Math.Max(before.ActorScore, after.ActorScore),
            RequestScore = before.RequestScore + after.RequestScore,
            Reasons = before.Reasons.Concat(after.Reasons).Distinct(StringComparer.Ordinal).ToArray(),
            RaiseAlert = before.RaiseAlert || after.RaiseAlert,
            AlertReason = raised.AlertReason,
            ContainedUntilUtc = after.ContainedUntilUtc ?? before.ContainedUntilUtc,
            CircuitOpen = before.CircuitOpen || after.CircuitOpen,
        };
    }

    private void PublishStandaloneAlerts(OcsfSecurityEvent trafficEvent, string sourceIp, IReadOnlyList<AbuseSignal> alertSignals)
    {
        foreach (var signal in alertSignals)
        {
            var reason = "auth_" + signal.Id.Replace("KW-AUTH-", string.Empty, StringComparison.Ordinal)
                .ToLowerInvariant().Replace('-', '_');
            var alertDecision = _responseEngine.RaiseStandaloneAlert(sourceIp, reason, new[] { signal.Id });
            if (alertDecision.RaiseAlert)
            {
                _alertPublisher.Publish(trafficEvent, alertDecision, signal.Title, signal.MitreAttackId);
            }
        }
    }

    private OcsfAuthAbuse? ToOcsf(AuthRequestObservation request, AuthResponseObservation response)
    {
        if (ReferenceEquals(request, AuthRequestObservation.None))
        {
            return null;
        }

        var all = request.PreSignals.Concat(request.PreAlertSignals).Concat(response.Signals).Concat(response.AlertSignals)
            .DistinctBy(s => s.Id).ToArray();
        if (all.Length == 0 && response.LoginOutcome is null)
        {
            return null;
        }

        return new OcsfAuthAbuse(
            Signals: all.Select(s => s.Id).ToArray(),
            Cwes: all.Select(s => s.Cwe).Distinct(StringComparer.Ordinal).ToArray())
        {
            LoginOutcome = response.LoginOutcome,
            AccountRef = request.IsLoginAttempt ? _authAbuse.AccountReference(request) : null,
            JwtAlgorithm = request.Jwt.Algorithm,
        };
    }

    private OcsfSecurityEvent BuildTrafficEvent(
        HttpContext context,
        KestrelWardOptions opts,
        string sourceIp,
        string requestPath,
        MlFeatureVector features,
        EngagementLabel engagement,
        AnomalyScore anomaly,
        IReadOnlyList<RequestSignatureMatch> signatures,
        ActiveResponseDecision decision,
        bool isHeuristicAnomaly,
        bool modelFlaggedAnomaly,
        bool isSuspicious,
        OcsfAuthAbuse? authAbuse = null,
        OcsfL7Flood? l7Flood = null,
        IReadOnlyList<RequestSignatureMatch>? bodySignatures = null,
        IReadOnlyList<string>? responseFindings = null,
        IReadOnlyList<string>? uploadFindings = null,
        CrsOracleVerdict? crsOracleVerdict = null)
    {
        var topSignature = signatures.Count > 0
            ? signatures.OrderByDescending(s => s.SeverityId).First()
            : null;

        var severityId = 1;
        if (isHeuristicAnomaly)
        {
            severityId = Math.Max(severityId, 3);
        }
        if (modelFlaggedAnomaly)
        {
            severityId = Math.Max(severityId, 4);
        }
        if (topSignature is not null)
        {
            severityId = Math.Max(severityId, topSignature.SeverityId);
        }
        if (decision.Action >= ActiveResponseAction.BlockRequest)
        {
            severityId = Math.Max(severityId, 4);
        }

        var topAuthSignal = TopAuthSignal(authAbuse);
        if (topAuthSignal is not null)
        {
            severityId = Math.Max(severityId, topAuthSignal.SeverityId);
        }

        var topFloodSignal = TopFloodSignal(l7Flood);
        if (topFloodSignal is not null)
        {
            severityId = Math.Max(severityId, topFloodSignal.SeverityId);
        }

        // Achado prioriza a assinatura nomeada (maior valor forense), depois o modelo, depois a heurística.
        var findingInfo =
            topSignature is not null
                ? new OcsfFindingInfo(
                    RuleId: topSignature.SignatureId,
                    Title: $"Assinatura de ataque detectada: {topSignature.Category}",
                    MitreAttackId: topSignature.MitreAttackId,
                    CanaryTokenId: null,
                    CanaryToken: null,
                    CanaryCarrier: null)
                : topAuthSignal is not null
                    ? new OcsfFindingInfo(
                        RuleId: topAuthSignal.Id,
                        Title: topAuthSignal.Title,
                        MitreAttackId: topAuthSignal.MitreAttackId,
                        CanaryTokenId: null,
                        CanaryToken: null,
                        CanaryCarrier: null)
                : topFloodSignal is not null
                    ? new OcsfFindingInfo(
                        RuleId: topFloodSignal.Id,
                        Title: topFloodSignal.Title,
                        MitreAttackId: topFloodSignal.MitreAttackId,
                        CanaryTokenId: null,
                        CanaryToken: null,
                        CanaryCarrier: null)
                : decision.Action == ActiveResponseAction.Contained
                    ? new OcsfFindingInfo(
                        RuleId: "KW-RESPONSE-CONTAINED",
                        Title: "Requisição de ator contido pelo motor de resposta",
                        MitreAttackId: "T1190",
                        CanaryTokenId: null,
                        CanaryToken: null,
                        CanaryCarrier: null)
                    : modelFlaggedAnomaly
                        ? new OcsfFindingInfo(
                            RuleId: "KW-ANOMALY-001",
                            Title: "Anomalia detectada pelo modelo de ML (ONNX)",
                            MitreAttackId: "T1190",
                            CanaryTokenId: null,
                            CanaryToken: null,
                            CanaryCarrier: null)
                        : isHeuristicAnomaly
                            ? new OcsfFindingInfo(
                                RuleId: "KW-HEURISTIC-001",
                                Title: "Anomalia heurística de URL (alta entropia ou caracteres de injeção)",
                                MitreAttackId: "T1190",
                                CanaryTokenId: null,
                                CanaryToken: null,
                                CanaryCarrier: null)
                            : null;

        var (action, disposition, activityId, statusId) = DescribeOutcome(decision, isSuspicious);

        return new OcsfSecurityEvent
        {
            ActivityId = activityId,
            SeverityId = severityId,
            StatusId = statusId ?? (context.Response.StatusCode >= 400 ? 2 : 1),
            Action = action,
            Disposition = disposition,
            Environment = opts.EnvironmentName,
            SrcEndpoint = new OcsfEndpoint(sourceIp, context.Connection.RemotePort),
            HttpRequest = new OcsfHttpRequest(
                HttpMethod: context.Request.Method,
                UrlPath: PiiSanitizer.SanitizeFreeText(requestPath),
                QuerySanitized: PiiSanitizer.SanitizeQueryString(context.Request.Query, opts.CanaryTokenPrefix),
                UserAgent: PiiSanitizer.SanitizeFreeText(context.Request.Headers.UserAgent.ToString()),
                HeadersSanitized: PiiSanitizer.SanitizeHeaders(context.Request.Headers, opts.CanaryTokenPrefix),
                BodyLength: Math.Max(0L, context.Request.ContentLength ?? 0L)),
            HttpResponse = new OcsfHttpResponse(context.Response.StatusCode),
            FindingInfo = findingInfo,
            MlFeatures = features,
            Engagement = engagement.ToOcsf(),
            Detection = BuildDetection(anomaly, signatures, bodySignatures, responseFindings, uploadFindings,
                opts.CrsAnomalyScoringEnabled
                    ? CrsAnomalyScorer.Score(
                        bodySignatures is { Count: > 0 } ? signatures.Concat(bodySignatures) : signatures,
                        opts.CrsInboundAnomalyThreshold)
                    : null,
                crsOracleVerdict),
            Response = ToOcsf(decision, opts),
            AuthAbuse = authAbuse,
            L7Flood = l7Flood,
        };
    }

    private static AbuseSignal? TopFloodSignal(OcsfL7Flood? l7Flood)
    {
        if (l7Flood is null || l7Flood.Signals.Count == 0)
        {
            return null;
        }

        AbuseSignal? top = null;
        foreach (var id in l7Flood.Signals)
        {
            if (L7FloodSignals.ById.TryGetValue(id, out var signal) && (top is null || signal.SeverityId > top.SeverityId))
            {
                top = signal;
            }
        }

        return top;
    }

    private static AbuseSignal? TopAuthSignal(OcsfAuthAbuse? authAbuse)
    {
        if (authAbuse is null || authAbuse.Signals.Count == 0)
        {
            return null;
        }

        AbuseSignal? top = null;
        foreach (var id in authAbuse.Signals)
        {
            if (AuthAbuseSignals.ById.TryGetValue(id, out var signal) && (top is null || signal.SeverityId > top.SeverityId))
            {
                top = signal;
            }
        }

        return top;
    }

    private static (string Action, string Disposition, int ActivityId, int? StatusId) DescribeOutcome(
        ActiveResponseDecision decision, bool isSuspicious)
    {
        var blocking = decision.Action >= ActiveResponseAction.BlockRequest;
        if (blocking && decision.Enforced)
        {
            return decision.Action switch
            {
                ActiveResponseAction.Contained => ("Blocked", "Active Response: request from contained actor absorbed", 3, 2),
                ActiveResponseAction.ContainActor => ("Blocked", "Active Response: request blocked and actor contained", 3, 2),
                _ => ("Blocked", "Active Response: attack request blocked before backend", 3, 2),
            };
        }

        if (blocking)
        {
            var why = decision.Allowlisted ? "allowlisted actor" : "Monitor mode";
            return ("WouldBlock", $"Active Response ({why}): would {DescribeAction(decision.Action)}", 1, null);
        }

        if (decision.Action == ActiveResponseAction.Alert)
        {
            return ("Allowed", "High-fidelity alert raised (no blocking threshold reached)", 1, null);
        }

        return ("Allowed", isSuspicious ? "Suspicious Traffic Observed (detection-only)" : "Normal Traffic Observed", 1, null);
    }

    private static string DescribeAction(ActiveResponseAction action) => action switch
    {
        ActiveResponseAction.ContainActor => "block request and contain actor",
        ActiveResponseAction.Contained => "block request from contained actor",
        _ => "block request",
    };

    private static OcsfResponseDecision? ToOcsf(ActiveResponseDecision decision, KestrelWardOptions opts)
    {
        if (decision.Action == ActiveResponseAction.None)
        {
            return null;
        }

        var enforceConfigured = opts.Response.Mode == ActiveResponseMode.Enforce && opts.DetectionMode == KestrelWardDetectionMode.Enforce;
        return new OcsfResponseDecision(
            Mode: enforceConfigured ? "enforce" : "monitor",
            Action: decision.Action switch
            {
                ActiveResponseAction.Alert => "alert",
                ActiveResponseAction.BlockRequest => "block_request",
                ActiveResponseAction.ContainActor => "contain_actor",
                ActiveResponseAction.Contained => "contained",
                _ => "none",
            },
            Enforced: decision.Enforced && decision.Action >= ActiveResponseAction.BlockRequest,
            RequestScore: decision.RequestScore,
            ActorScore: decision.ActorScore,
            Reasons: decision.Reasons)
        {
            ContainedUntil = decision.ContainedUntilUtc?.ToString("O"),
            CircuitOpen = decision.CircuitOpen,
            Silent = opts.Response.Silent,
            SuppressedHits = decision.SuppressedHits,
        };
    }

    private void PublishAlertIfNeeded(OcsfSecurityEvent trafficEvent, ActiveResponseDecision decision)
    {
        if (decision.RaiseAlert)
        {
            _alertPublisher.Publish(trafficEvent, decision);
        }
    }

    private static async Task WriteBlockResponseAsync(HttpContext context, ActiveResponseDecision decision, KestrelWardOptions opts)
    {
        var cfg = opts.Response;
        if (!cfg.Silent)
        {
            context.Response.Headers["X-KestrelWard-Action"] =
                decision.Action >= ActiveResponseAction.ContainActor ? "Contained" : "Blocked";
        }

        switch (cfg.BlockStyle)
        {
            case ActiveResponseBlockStyle.Forbidden:
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                context.Response.ContentType = "application/json; charset=utf-8";
                await context.Response.WriteAsync("{\"error\":\"access_denied\"}", context.RequestAborted);
                break;
            case ActiveResponseBlockStyle.Deceive:
                context.Response.StatusCode = StatusCodes.Status200OK;
                context.Response.ContentType = "application/json; charset=utf-8";
                await context.Response.WriteAsync("{}", context.RequestAborted);
                break;
            default:
                // Igual ao 404 padrão do ASP.NET Core: sem corpo, sem pistas.
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                break;
        }
    }

    private async Task HandleCanaryTrapAsync(
        HttpContext context,
        CanaryRule rule,
        string sourceIp,
        KestrelWardOptions opts,
        IReadOnlyList<RequestSignatureMatch> signatures)
    {
        var requestPath = context.Request.Path.Value ?? "/";

        // Etapa 9: a isca soma pontos ao ator (reconhecimento). Um ator já contido não recebe mais iscas: é bloqueado.
        var decision = _responseEngine.Evaluate(new ActiveResponseInput(sourceIp, signatures, CanaryTrap: true));
        if (decision.ShouldBlock)
        {
            await WriteBlockResponseAsync(context, decision, opts);
            if (decision.ShouldLog)
            {
                var blockedFeatures = _featureExtractor.Extract(context.Request, sourceIp, isCanaryTriggered: true);
                var blockedEvent = BuildTrafficEvent(context, opts, sourceIp, requestPath, blockedFeatures,
                    EngagementLabel.FromContext(context), AnomalyScore.Inert, signatures, decision,
                    isHeuristicAnomaly: false, modelFlaggedAnomaly: false, isSuspicious: true);
                _ocsfLogger.Enqueue(blockedEvent);
                PublishAlertIfNeeded(blockedEvent, decision);
            }

            return;
        }

        var canaryRecord = _credentialStore.IssueToken(rule.Id, requestPath, sourceIp);
        var features = _featureExtractor.Extract(context.Request, sourceIp, isCanaryTriggered: true);

        // Etapa 8: a isca também carrega a inspeção de assinaturas (feita no InvokeAsync), correlacionando a deception
        // (ex.: /.env) com o indicador nomeado/CWE do catálogo. Não altera a resposta enganosa.
        var anomaly = opts.AnomalyDetectionEnabled ? _anomalyEngine.Score(features) : AnomalyScore.Inert;

        if (rule.DelayMs > 0)
        {
            await Task.Delay(Math.Min(rule.DelayMs, 3000), context.RequestAborted);
        }

        var responseBody = RenderDeceptivePayload(rule, canaryRecord, opts.EnvironmentName);

        var ocsfEvent = new OcsfSecurityEvent
        {
            ActivityId = 2,
            SeverityId = Math.Clamp(rule.SeverityId, 1, 5),
            StatusId = 1,
            Action = "Deceived",
            Disposition = $"Goal Displacement Applied — Canary Credential Issued ({canaryRecord.KeyId})",
            Environment = opts.EnvironmentName,
            SrcEndpoint = new OcsfEndpoint(sourceIp, context.Connection.RemotePort),
            HttpRequest = new OcsfHttpRequest(
                HttpMethod: context.Request.Method,
                UrlPath: PiiSanitizer.SanitizeFreeText(requestPath),
                QuerySanitized: PiiSanitizer.SanitizeQueryString(context.Request.Query, opts.CanaryTokenPrefix),
                UserAgent: PiiSanitizer.SanitizeFreeText(context.Request.Headers.UserAgent.ToString()),
                HeadersSanitized: PiiSanitizer.SanitizeHeaders(context.Request.Headers, opts.CanaryTokenPrefix),
                BodyLength: Math.Max(0L, context.Request.ContentLength ?? 0L)),
            HttpResponse = new OcsfHttpResponse(rule.StatusCode),
            FindingInfo = new OcsfFindingInfo(
                RuleId: rule.Id,
                Title: $"Canary Trap acionada: {rule.Name}",
                MitreAttackId: rule.MitreAttackId,
                CanaryTokenId: canaryRecord.KeyId,
                CanaryToken: canaryRecord.Token,
                CanaryCarrier: "canary_lure_response"),
            MlFeatures = features,
            Engagement = EngagementLabel.FromContext(context).ToOcsf(),
            Detection = BuildDetection(anomaly, signatures),
            Response = ToOcsf(decision, opts),
        };

        _ocsfLogger.Enqueue(ocsfEvent);
        PublishAlertIfNeeded(ocsfEvent, decision);

        _logger.LogWarning(
            "[KestrelWard][CANARY] Rota isca '{RuleId}' ({Path}) acionada por {Ip}. Canary Credential '{KeyId}' emitida para rastreamento.",
            rule.Id,
            requestPath,
            sourceIp,
            canaryRecord.KeyId);

        context.Response.StatusCode = rule.StatusCode;
        context.Response.ContentType = string.IsNullOrWhiteSpace(rule.ContentType)
            ? "application/json; charset=utf-8"
            : rule.ContentType;

        await context.Response.WriteAsync(responseBody, context.RequestAborted);
    }

    private IReadOnlyList<RequestSignatureMatch> InspectSignatures(HttpContext context, string pathAndQuery, KestrelWardOptions opts) =>
        opts.SignatureInspectionEnabled
            ? _signatureInspector.InspectRequest(pathAndQuery, context.Request.Headers.UserAgent.ToString())
            : Array.Empty<RequestSignatureMatch>();

    /// <summary>
    /// Etapa 17: lê o corpo da requisição (uma vez, com teto e <c>EnableBuffering</c> para o backend poder relê-lo) e
    /// roda as assinaturas de conteúdo sobre ele. <b>Somente monitoramento</b> — o resultado enriquece a telemetria,
    /// nunca a decisão de bloqueio. Ignora silenciosamente corpos ausentes, grandes demais, binários ou truncados.
    /// </summary>
    private async ValueTask<IReadOnlyList<RequestSignatureMatch>> InspectRequestBodyAsync(
        HttpContext context, KestrelWardOptions opts, CancellationToken ct)
    {
        if (!opts.BodyInspectionEnabled || !opts.SignatureInspectionEnabled)
        {
            return Array.Empty<RequestSignatureMatch>();
        }

        var text = await ReadInspectableBodyTextAsync(context, opts, ct).ConfigureAwait(false);
        return text is null
            ? Array.Empty<RequestSignatureMatch>()
            : _signatureInspector.InspectBody(text);
    }

    /// <summary>
    /// Lê o corpo da requisição como texto — uma vez, com teto de tamanho e só para tipos textuais —, usando
    /// <c>EnableBuffering</c> para o backend ainda poder relê-lo. Reutilizável (inspeção de corpo e oráculo CRS).
    /// Devolve <c>null</c> para corpo ausente, grande demais, binário ou truncado. Nunca loga o conteúdo.
    /// </summary>
    private static async ValueTask<string?> ReadInspectableBodyTextAsync(
        HttpContext context, KestrelWardOptions opts, CancellationToken ct)
    {
        var request = context.Request;
        var length = request.ContentLength;
        var max = Math.Clamp(opts.MaxBodyInspectionBytes, 1024, 1024 * 1024);
        if (length is null or <= 0 || length > max || !IsInspectableBodyContentType(request.ContentType))
        {
            return null;
        }

        request.EnableBuffering();
        var buffer = new byte[(int)length.Value];
        var read = 0;
        try
        {
            while (read < buffer.Length)
            {
                var n = await request.Body.ReadAsync(buffer.AsMemory(read), ct).ConfigureAwait(false);
                if (n == 0)
                {
                    break;
                }

                read += n;
            }
        }
        catch (Exception ex) when (ex is System.IO.IOException or BadHttpRequestException)
        {
            // Corpo truncado ou conexão encerrada: a requisição segue normalmente (sem corpo para inspecionar).
            return null;
        }
        finally
        {
            request.Body.Position = 0;
        }

        return read == 0 ? null : System.Text.Encoding.UTF8.GetString(buffer, 0, read);
    }

    /// <summary>Cabeçalhos seguros (não-sensíveis) relevantes para WAF, enviados ao oráculo CRS (política "Equilibrada").</summary>
    private static readonly string[] SafeOracleHeaderNames = { "User-Agent", "Content-Type", "Referer", "Accept-Language" };

    /// <summary>
    /// Etapa 20: consulta o oráculo CRS externo (o sidecar em Go), se ligado. <b>Opt-in, fail-open e monitor-only</b>:
    /// se desligado ou em rota de infra/estática ruidosa devolve <c>null</c> (sem consulta); se o sidecar não responder,
    /// devolve o veredito indisponível (fail-open) — o Core segue sempre com o motor local, nunca derruba a requisição.
    /// Política "Equilibrada" (decisão do operador): envia método + URI + corpo (texto, com teto) e SÓ um conjunto
    /// SEGURO de cabeçalhos; nunca <c>Authorization</c>/<c>Cookie</c> nem valores com o prefixo de token isca — sem
    /// credenciais/segredos no canal. O corpo vai só ao sidecar em loopback e nunca é logado.
    /// </summary>
    private async ValueTask<CrsOracleVerdict?> ConsultCrsOracleAsync(
        HttpContext context, KestrelWardOptions opts, string requestPath, string pathAndQuery, CancellationToken ct)
    {
        if (!_crsOracle.Enabled || IsNoisyInfraOrStaticPath(requestPath))
        {
            return null;
        }

        var headers = BuildSafeOracleHeaders(context.Request, opts);
        var body = await ReadInspectableBodyTextAsync(context, opts, ct).ConfigureAwait(false);

        try
        {
            return await _crsOracle
                .EvaluateAsync(new CrsOracleRequest(context.Request.Method, pathAndQuery, headers, body), ct)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // O contrato promete fail-open, mas reforçamos: uma falha do oráculo nunca afeta a requisição.
            _logger.LogDebug(ex, "Consulta ao oráculo CRS falhou; seguindo fail-open (monitor-only).");
            return CrsOracleVerdict.Unavailable;
        }
    }

    /// <summary>
    /// Monta o conjunto SEGURO de cabeçalhos para o oráculo: só nomes não-sensíveis do allowlist, pulando vazios e
    /// qualquer valor que carregue o prefixo de token isca. Nunca inclui credenciais (Authorization/Cookie).
    /// </summary>
    private static IReadOnlyDictionary<string, string> BuildSafeOracleHeaders(HttpRequest request, KestrelWardOptions opts)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in SafeOracleHeaderNames)
        {
            if (!request.Headers.TryGetValue(name, out var raw))
            {
                continue;
            }

            var value = raw.ToString();
            if (string.IsNullOrEmpty(value))
            {
                continue;
            }

            if (!string.IsNullOrEmpty(opts.CanaryTokenPrefix) &&
                value.Contains(opts.CanaryTokenPrefix, StringComparison.Ordinal))
            {
                continue;
            }

            headers[name] = value;
        }

        return headers;
    }

    /// <summary>Rotas de infra/estáticas ruidosas: não geram evento por si só nem são consultadas no oráculo CRS.</summary>
    private static bool IsNoisyInfraOrStaticPath(string requestPath) =>
        requestPath.StartsWith("/health", StringComparison.OrdinalIgnoreCase) ||
        requestPath.StartsWith("/_framework/", StringComparison.OrdinalIgnoreCase) ||
        requestPath.StartsWith("/lib/", StringComparison.OrdinalIgnoreCase) ||
        requestPath.EndsWith(".css", StringComparison.OrdinalIgnoreCase) ||
        requestPath.EndsWith(".js", StringComparison.OrdinalIgnoreCase) ||
        requestPath.EndsWith(".png", StringComparison.OrdinalIgnoreCase) ||
        requestPath.EndsWith(".ico", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Etapa 17: inspeciona o upload (<c>multipart/form-data</c>) por extensão/dupla extensão/conteúdo/tamanho.
    /// <b>Somente monitoramento</b> — enriquece a telemetria, nunca a decisão de bloqueio. Vazio quando desligado.
    /// </summary>
    private async ValueTask<IReadOnlyList<string>> InspectUploadAsync(HttpContext context, KestrelWardOptions opts, CancellationToken ct)
    {
        if (!opts.UploadInspectionEnabled)
        {
            return Array.Empty<string>();
        }

        var settings = new UploadInspectionSettings(
            MaxUploadBytes: Math.Clamp(opts.MaxUploadBytes, 64 * 1024, 256L * 1024 * 1024),
            DangerousExtensions: opts.DangerousUploadExtensions
                .Select(e => e.Trim().ToLowerInvariant())
                .Where(e => e.Length > 0)
                .ToHashSet(StringComparer.Ordinal),
            MaxPartsInspected: Math.Clamp(opts.MaxUploadPartsInspected, 1, 1024));

        return await UploadInspector.InspectAsync(context.Request, settings, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Etapa 17: chama o backend; se a inspeção de resposta estiver ligada, captura os primeiros bytes (sem bufferizar
    /// a resposta inteira) e inspeciona cabeçalhos + corpo por vazamentos. <b>Alerta-apenas</b>: a resposta nunca é
    /// alterada nem bloqueada. Retorna os códigos de achado (vazio quando desligado ou nada encontrado).
    /// </summary>
    private async ValueTask<IReadOnlyList<string>> InvokeNextWithResponseInspectionAsync(HttpContext context, KestrelWardOptions opts)
    {
        if (!opts.ResponseInspectionEnabled)
        {
            await _next(context);
            return Array.Empty<string>();
        }

        var cap = Math.Clamp(opts.MaxResponseInspectionBytes, 1024, 512 * 1024);
        var originalBody = context.Response.Body;
        var capture = new ResponseCaptureStream(originalBody, cap);
        context.Response.Body = capture;
        try
        {
            await _next(context);
        }
        finally
        {
            context.Response.Body = originalBody;
        }

        try
        {
            var body = IsInspectableResponseContentType(context.Response.ContentType)
                ? capture.GetCapturedText()
                : null;
            return ResponseLeakInspector.Inspect(context.Response.Headers, body);
        }
        finally
        {
            capture.ReturnBuffer();
        }
    }

    /// <summary>Tipos textuais de resposta que valem inspeção de corpo (stack-trace/segredo). Binários são ignorados.</summary>
    private static bool IsInspectableResponseContentType(string? contentType)
    {
        if (string.IsNullOrEmpty(contentType))
        {
            return false;
        }

        return contentType.Contains("json", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("xml", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("html", StringComparison.OrdinalIgnoreCase)
            || contentType.StartsWith("text/", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Tipos de conteúdo textuais onde payloads de injeção/prompt chegam. Binários são ignorados.</summary>
    private static bool IsInspectableBodyContentType(string? contentType)
    {
        if (string.IsNullOrEmpty(contentType))
        {
            return false;
        }

        return contentType.Contains("json", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("xml", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("graphql", StringComparison.OrdinalIgnoreCase)
            || contentType.StartsWith("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase)
            || contentType.StartsWith("multipart/form-data", StringComparison.OrdinalIgnoreCase)
            || contentType.StartsWith("text/", StringComparison.OrdinalIgnoreCase);
    }

    private static OcsfDetection BuildDetection(
        AnomalyScore anomaly,
        IReadOnlyList<RequestSignatureMatch> signatures,
        IReadOnlyList<RequestSignatureMatch>? bodySignatures = null,
        IReadOnlyList<string>? responseFindings = null,
        IReadOnlyList<string>? uploadFindings = null,
        CrsAnomalyScore? crs = null,
        CrsOracleVerdict? crsOracle = null) =>
        new(
            ModelLoaded: anomaly.ModelLoaded,
            ModelFlaggedAnomaly: anomaly.ModelLoaded && anomaly.IsAnomaly,
            AnomalyScore: Math.Round(anomaly.Score, 4),
            Signatures: signatures.Select(s => s.SignatureId).ToArray())
        {
            Rules = signatures.SelectMany(s => s.RuleIds).ToArray(),
            Cwes = signatures.Select(s => s.Cwe).OfType<string>().Distinct(StringComparer.Ordinal).ToArray(),
            CrsAnomalyScore = crs?.InboundScore,
            CrsWouldBlock = crs is null ? null : crs.WouldBlock,
            CrsOracle = crsOracle is null
                ? null
                : new OcsfCrsOracle(crsOracle.Available, crsOracle.Blocked, crsOracle.AnomalyScore,
                    crsOracle.MatchedRuleIds, crsOracle.Messages),
            BodySignatures = bodySignatures is { Count: > 0 }
                ? bodySignatures.Select(s => s.SignatureId).ToArray()
                : Array.Empty<string>(),
            ResponseFindings = responseFindings is { Count: > 0 }
                ? responseFindings.ToArray()
                : Array.Empty<string>(),
            UploadFindings = uploadFindings is { Count: > 0 }
                ? uploadFindings.ToArray()
                : Array.Empty<string>(),
        };

    private static string RenderDeceptivePayload(CanaryRule rule, CanaryTokenRecord record, string environmentName)
    {
        var template = string.IsNullOrWhiteSpace(rule.ResponseBody)
            ? "{\"status\":\"ok\",\"key_id\":\"{{CANARY_KEY_ID}}\",\"access_token\":\"{{CANARY_TOKEN}}\",\"environment\":\"{{ENVIRONMENT}}\"}"
            : rule.ResponseBody;

        return template
            .Replace("{{CANARY_TOKEN}}", record.Token, StringComparison.Ordinal)
            .Replace("{{CANARY_KEY_ID}}", record.KeyId, StringComparison.Ordinal)
            .Replace("{{ENVIRONMENT}}", environmentName, StringComparison.Ordinal)
            .Replace("{{TIMESTAMP}}", record.IssuedAtUtc.ToString("O"), StringComparison.Ordinal);
    }

    /// <summary>
    /// Resolve o IP de origem de forma segura. Por padrão (Secure-by-Default) confia apenas no
    /// <see cref="Microsoft.AspNetCore.Http.ConnectionInfo.RemoteIpAddress"/> — já resolvido pelo host via
    /// <c>UseForwardedHeaders</c> quando atrás de proxy — e ignora o cabeçalho <c>X-Forwarded-For</c> bruto,
    /// que é controlado pelo cliente e permitiria evasão da contenção de IP ou bloqueio de vítimas legítimas.
    /// O cabeçalho só é considerado quando <see cref="KestrelWardOptions.TrustForwardedForHeader"/> está explicitamente ativo.
    /// </summary>
    private static string ResolveClientIp(HttpContext context, KestrelWardOptions opts)
    {
        if (opts.TrustForwardedForHeader)
        {
            var forwardedFor = context.Request.Headers["X-Forwarded-For"].FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(forwardedFor))
            {
                var firstHop = forwardedFor.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault();
                if (!string.IsNullOrWhiteSpace(firstHop))
                {
                    return firstHop;
                }
            }
        }

        return context.Connection.RemoteIpAddress?.ToString() ?? "127.0.0.1";
    }
}
