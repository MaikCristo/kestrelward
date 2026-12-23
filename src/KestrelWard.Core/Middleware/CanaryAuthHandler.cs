namespace KestrelWard.Core.Middleware;

using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Deception;
using KestrelWard.Core.Engagement;
using KestrelWard.Core.MachineLearning;
using KestrelWard.Core.Telemetry;
using KestrelWard.Core.Workload;

/// <summary>
/// Contrato do tratador de defesa ativa contra reuso de Canary Credentials e IPs previamente bloqueados.
/// </summary>
public interface ICanaryAuthHandler
{
    /// <summary>
    /// Verifica se a requisição atual apresenta uma Canary Credential (ou provém de IP bloqueado por reuso)
    /// e, em caso afirmativo, emite alerta crítico OCSF e interrompe a requisição com <c>403 Forbidden</c>.
    /// </summary>
    /// <returns><c>true</c> se a requisição foi bloqueada; caso contrário <c>false</c>.</returns>
    Task<bool> TryInterceptCanaryReuseAsync(
        HttpContext context,
        string sourceIp,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Implementação de defesa ativa que bloqueia imediatamente com <c>HTTP 403 Forbidden</c> qualquer tentativa
/// de reutilização de Canary Credentials em qualquer endpoint protegido, gerando alerta crítico OCSF (<c>MITRE T1078</c>).
/// </summary>
/// <remarks>
/// <para>
/// <b>Papel na Arquitetura:</b> Fecha o ciclo de Cyber Deception: uma vez que o atacante captura a credencial
/// isca entregue pelo <see cref="CanaryTrapMiddleware"/> e tenta usá-la em um recurso real (ex.: <c>/api/orders</c>
/// ou <c>/produtos</c>), este handler detecta o abuso com zero falsos positivos, registra a telemetria forense
/// e aplica bloqueio ativo.
/// </para>
/// <para>
/// <b>Padrão de Projeto / Princípio:</b> Active Defense / Chain of Responsibility (Fail-Closed).
/// </para>
/// </remarks>
public sealed class CanaryAuthHandler : ICanaryAuthHandler
{
    private readonly ICanaryCredentialStore _credentialStore;
    private readonly IMlFeatureExtractor _featureExtractor;
    private readonly IOcsfSecurityLogger _ocsfLogger;
    private readonly IOptions<KestrelWardOptions> _options;
    private readonly ILogger<CanaryAuthHandler> _logger;
    private readonly IWorkloadContainmentEmitter? _workload;

    /// <summary>
    /// Inicializa o handler de defesa ativa de Canary Credentials.
    /// </summary>
    public CanaryAuthHandler(
        ICanaryCredentialStore credentialStore,
        IMlFeatureExtractor featureExtractor,
        IOcsfSecurityLogger ocsfLogger,
        IOptions<KestrelWardOptions> options,
        ILogger<CanaryAuthHandler> logger,
        IWorkloadContainmentEmitter? workloadEmitter = null)
    {
        _credentialStore = credentialStore ?? throw new ArgumentNullException(nameof(credentialStore));
        _featureExtractor = featureExtractor ?? throw new ArgumentNullException(nameof(featureExtractor));
        _ocsfLogger = ocsfLogger ?? throw new ArgumentNullException(nameof(ocsfLogger));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _workload = workloadEmitter;
    }

    /// <inheritdoc />
    public async Task<bool> TryInterceptCanaryReuseAsync(
        HttpContext context,
        string sourceIp,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);

        var opts = _options.Value;
        var (found, token, carrier, record) = await _credentialStore.TryExtractFromRequestAsync(context.Request, cancellationToken);

        if (found && token is not null)
        {
            record?.IncrementReuse();

            var isAuditOnly = opts.DetectionMode == KestrelWardDetectionMode.AuditOnly;
            if (!isAuditOnly && opts.BlockIpOnCanaryReuse)
            {
                _credentialStore.BlockIp(sourceIp);
            }

            var features = _featureExtractor.Extract(context.Request, sourceIp, isCanaryTriggered: true);
            var incidentId = Guid.NewGuid().ToString("N")[..12].ToUpperInvariant();

            var ocsfEvent = new OcsfSecurityEvent
            {
                ActivityId = 3,
                SeverityId = 5, // Critical
                StatusId = isAuditOnly ? 1 : 2,
                Action = isAuditOnly ? "WouldBlock" : "Blocked",
                Disposition = isAuditOnly
                    ? "AuditOnly: Canary Credential Reuse Observed (Would Block with 403 in Enforce Mode)"
                    : "Canary Credential Reuse Detected — Access Denied (403 Forbidden)",
                Environment = opts.EnvironmentName,
                SrcEndpoint = new OcsfEndpoint(sourceIp, context.Connection.RemotePort),
                HttpRequest = new OcsfHttpRequest(
                    HttpMethod: context.Request.Method,
                    UrlPath: PiiSanitizer.SanitizeFreeText(context.Request.Path.Value),
                    QuerySanitized: PiiSanitizer.SanitizeQueryString(context.Request.Query, opts.CanaryTokenPrefix),
                    UserAgent: PiiSanitizer.SanitizeFreeText(context.Request.Headers.UserAgent.ToString()),
                    HeadersSanitized: PiiSanitizer.SanitizeHeaders(context.Request.Headers, opts.CanaryTokenPrefix),
                    BodyLength: Math.Max(0L, context.Request.ContentLength ?? 0L)),
                HttpResponse = new OcsfHttpResponse(isAuditOnly ? StatusCodes.Status200OK : StatusCodes.Status403Forbidden),
                FindingInfo = new OcsfFindingInfo(
                    RuleId: record?.RuleId ?? "KW-CANARY-REUSE",
                    Title: isAuditOnly
                        ? "AuditOnly [Critical]: Reuso de Canary Credential detectado (bloqueio desativado para baseline)"
                        : "Critical: Reuso de Canary Credential detectado — invasor ativo confirmado",
                    MitreAttackId: "T1078",
                    CanaryTokenId: record?.KeyId ?? "KW-KEY-UNKNOWN",
                    CanaryToken: token,
                    CanaryCarrier: carrier),
                MlFeatures = features,
                Engagement = EngagementLabel.FromContext(context).ToOcsf()
            };

            _ocsfLogger.Enqueue(ocsfEvent);

            // Etapa 11: a isca só existe como isca. Se volta de DENTRO da rede, quem a usa está num workload interno.
            if (_workload is not null && opts.Workload.Enabled &&
                WorkloadEvidenceRules.IsInNetworks(sourceIp, opts.Workload.InternalNetworks))
            {
                _workload.Report(
                    new WorkloadEvidence(WorkloadSignals.CanaryInternalReuse, ContainmentTargetKinds.SourceIp, sourceIp,
                        new ContainmentEvidence
                        {
                            Path = PiiSanitizer.SanitizeFreeText(context.Request.Path.Value),
                            CanaryKeyId = record?.KeyId,
                        }),
                    ocsfEvent with { FindingInfo = ocsfEvent.FindingInfo! with { CanaryToken = null } });
            }

            if (isAuditOnly)
            {
                context.Response.Headers["X-KestrelWard-Action"] = "WouldBlock";
                context.Response.Headers["X-KestrelWard-Incident"] = incidentId;

                _logger.LogWarning(
                    "[KestrelWard][AUDIT-ONLY] Reuso de Canary Credential ({KeyId}) observado via {Carrier} em {Method} {Path} de {Ip}. IncidentId={IncidentId}. (Seria bloqueado com 403 em Enforce).",
                    record?.KeyId ?? "UNKNOWN",
                    carrier,
                    context.Request.Method,
                    context.Request.Path.Value,
                    sourceIp,
                    incidentId);

                return false;
            }

            _logger.LogCritical(
                "[KestrelWard][CRITICAL] Reuso de Canary Credential ({KeyId}) detectado via {Carrier} em {Method} {Path} a partir de {Ip}. IncidentId={IncidentId}. Bloqueando com 403.",
                record?.KeyId ?? "UNKNOWN",
                carrier,
                context.Request.Method,
                context.Request.Path.Value,
                sourceIp,
                incidentId);

            await WriteForbiddenResponseAsync(context, incidentId, "KW_CANARY_CREDENTIAL_REUSE", cancellationToken);
            return true;
        }

        // Bloqueio persistente para IP previamente flagrado reutilizando Canary Credential (apenas em modo Enforce)
        if (opts.DetectionMode == KestrelWardDetectionMode.Enforce &&
            opts.BlockIpOnCanaryReuse &&
            _credentialStore.IsIpBlocked(sourceIp))
        {
            var features = _featureExtractor.Extract(context.Request, sourceIp, isCanaryTriggered: true);
            var incidentId = Guid.NewGuid().ToString("N")[..12].ToUpperInvariant();

            var ocsfEvent = new OcsfSecurityEvent
            {
                ActivityId = 3,
                SeverityId = 4, // High
                StatusId = 2,
                Action = "Blocked",
                Disposition = "Source IP Blocked Due to Prior Canary Credential Abuse",
                Environment = opts.EnvironmentName,
                SrcEndpoint = new OcsfEndpoint(sourceIp, context.Connection.RemotePort),
                HttpRequest = new OcsfHttpRequest(
                    HttpMethod: context.Request.Method,
                    UrlPath: PiiSanitizer.SanitizeFreeText(context.Request.Path.Value),
                    QuerySanitized: PiiSanitizer.SanitizeQueryString(context.Request.Query, opts.CanaryTokenPrefix),
                    UserAgent: PiiSanitizer.SanitizeFreeText(context.Request.Headers.UserAgent.ToString()),
                    HeadersSanitized: PiiSanitizer.SanitizeHeaders(context.Request.Headers, opts.CanaryTokenPrefix),
                    BodyLength: Math.Max(0L, context.Request.ContentLength ?? 0L)),
                HttpResponse = new OcsfHttpResponse(StatusCodes.Status403Forbidden),
                FindingInfo = new OcsfFindingInfo(
                    RuleId: "KW-IP-CONTAINMENT",
                    Title: "Contenção Ativa: IP bloqueado após abuso de Canary Credential",
                    MitreAttackId: "T1078",
                    CanaryTokenId: null,
                    CanaryToken: null,
                    CanaryCarrier: "ip_blocklist"),
                MlFeatures = features,
                Engagement = EngagementLabel.FromContext(context).ToOcsf()
            };

            _ocsfLogger.Enqueue(ocsfEvent);
            await WriteForbiddenResponseAsync(context, incidentId, "KW_IP_CONTAINMENT_ACTIVE", cancellationToken);
            return true;
        }

        return false;
    }

    private static async Task WriteForbiddenResponseAsync(
        HttpContext context,
        string incidentId,
        string code,
        CancellationToken cancellationToken)
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        context.Response.ContentType = "application/json; charset=utf-8";
        context.Response.Headers["X-KestrelWard-Action"] = "Blocked";
        context.Response.Headers["X-KestrelWard-Incident"] = incidentId;

        var payload = JsonSerializer.Serialize(new
        {
            error = "access_denied",
            code,
            incident_id = incidentId,
            message = "Access denied by active security policy."
        });

        await context.Response.WriteAsync(payload, cancellationToken);
    }
}
