namespace KestrelWard.Core.Middleware;

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Deception;
using KestrelWard.Core.Detection;
using KestrelWard.Core.Engagement;
using KestrelWard.Core.MachineLearning;
using KestrelWard.Core.Rules;
using KestrelWard.Core.Telemetry;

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
        IOptions<KestrelWardOptions> options,
        ILogger<CanaryTrapMiddleware> logger)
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

        // 2. Cyber Deception (Goal Displacement): intercepta rotas isca carregadas do YAML
        var requestPath = context.Request.Path.Value ?? "/";
        var matchedRule = _ruleProvider.Match(requestPath, context.Request.Method);

        if (matchedRule is not null)
        {
            await HandleCanaryTrapAsync(context, matchedRule, sourceIp, opts);
            return;
        }

        // 3. Fluxo normal (encaminha ao próximo middleware / YARP) + telemetria ML/OCSF para requisições anômalas ou modo coleta total
        var features = _featureExtractor.Extract(context.Request, sourceIp, isCanaryTriggered: false);

        // Etapa 5: detecção por assinaturas (SQLi/XSS/etc.) e por modelo de anomalia (ex.: ONNX).
        // Somente detecção/telemetria — NÃO altera o fluxo nem bloqueia; apenas enriquece o evento OCSF.
        var pathAndQuery = string.Concat(requestPath, context.Request.QueryString.Value ?? string.Empty);
        var signatures = InspectSignatures(context, pathAndQuery, opts);
        var anomaly = opts.AnomalyDetectionEnabled ? _anomalyEngine.Score(features) : AnomalyScore.Inert;

        await _next(context);

        var isHeuristicAnomaly =
            features.UrlEntropy >= opts.SuspiciousUrlEntropyThreshold ||
            features.SpecialCharRatio >= opts.SuspiciousSpecialCharRatioThreshold;

        var isNoisyInfraOrStaticPath =
            requestPath.StartsWith("/health", StringComparison.OrdinalIgnoreCase) ||
            requestPath.StartsWith("/_framework/", StringComparison.OrdinalIgnoreCase) ||
            requestPath.StartsWith("/lib/", StringComparison.OrdinalIgnoreCase) ||
            requestPath.EndsWith(".css", StringComparison.OrdinalIgnoreCase) ||
            requestPath.EndsWith(".js", StringComparison.OrdinalIgnoreCase) ||
            requestPath.EndsWith(".png", StringComparison.OrdinalIgnoreCase) ||
            requestPath.EndsWith(".ico", StringComparison.OrdinalIgnoreCase);

        if (isNoisyInfraOrStaticPath)
        {
            return;
        }

        var hasSignature = signatures.Count > 0;
        var modelFlaggedAnomaly = anomaly.ModelLoaded && anomaly.IsAnomaly;
        var isSuspicious = isHeuristicAnomaly || hasSignature || modelFlaggedAnomaly;

        if (opts.LogAllRequests || isSuspicious)
        {
            var topSignature = hasSignature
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

            var evt = new OcsfSecurityEvent
            {
                ActivityId = 1,
                SeverityId = severityId,
                StatusId = context.Response.StatusCode >= 400 ? 2 : 1,
                Action = "Allowed",
                Disposition = isSuspicious
                    ? "Suspicious Traffic Observed (detection-only)"
                    : "Normal Traffic Observed",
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
                Detection = BuildDetection(anomaly, signatures)
            };

            _ocsfLogger.Enqueue(evt);
        }
    }

    private async Task HandleCanaryTrapAsync(
        HttpContext context,
        CanaryRule rule,
        string sourceIp,
        KestrelWardOptions opts)
    {
        var requestPath = context.Request.Path.Value ?? "/";
        var canaryRecord = _credentialStore.IssueToken(rule.Id, requestPath, sourceIp);
        var features = _featureExtractor.Extract(context.Request, sourceIp, isCanaryTriggered: true);

        // Etapa 8: a isca também recebe a inspeção de assinaturas — correlaciona a deception (ex.: /.env) com o
        // indicador nomeado/CWE do catálogo. Somente telemetria: não altera a resposta enganosa.
        var pathAndQuery = string.Concat(requestPath, context.Request.QueryString.Value ?? string.Empty);
        var signatures = InspectSignatures(context, pathAndQuery, opts);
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
            Detection = BuildDetection(anomaly, signatures)
        };

        _ocsfLogger.Enqueue(ocsfEvent);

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

    private static OcsfDetection BuildDetection(AnomalyScore anomaly, IReadOnlyList<RequestSignatureMatch> signatures) =>
        new(
            ModelLoaded: anomaly.ModelLoaded,
            ModelFlaggedAnomaly: anomaly.ModelLoaded && anomaly.IsAnomaly,
            AnomalyScore: Math.Round(anomaly.Score, 4),
            Signatures: signatures.Select(s => s.SignatureId).ToArray())
        {
            Rules = signatures.SelectMany(s => s.RuleIds).ToArray(),
            Cwes = signatures.Select(s => s.Cwe).OfType<string>().Distinct(StringComparer.Ordinal).ToArray(),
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
