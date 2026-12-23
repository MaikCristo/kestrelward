namespace KestrelWard.Core.Workload;

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Threading.Channels;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Abuse;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.MachineLearning;
using KestrelWard.Core.Response;
using KestrelWard.Core.Telemetry;

/// <summary>Uma evidência de workload comprometido observada pelo app.</summary>
/// <param name="Signal">Sinal (ver <see cref="WorkloadSignals"/>).</param>
/// <param name="TargetKind">Alvo apontado (<see cref="ContainmentTargetKinds"/>).</param>
/// <param name="SourceIp">IP de origem da requisição que trouxe a evidência (quando houver).</param>
/// <param name="Details">Evidência sanitizada.</param>
public sealed record WorkloadEvidence(AbuseSignal Signal, string TargetKind, string? SourceIp, ContainmentEvidence Details);

/// <summary>O que aconteceu com uma evidência reportada.</summary>
public enum WorkloadReportOutcome
{
    /// <summary>Detecção de workload desligada.</summary>
    Disabled = 0,

    /// <summary>Mesmo sinal e alvo já reportados dentro do intervalo de deduplicação.</summary>
    Suppressed = 1,

    /// <summary>Alerta local emitido; nenhum Responder configurado (ou chave inválida).</summary>
    AlertOnly = 2,

    /// <summary>Alerta local emitido e pedido assinado enfileirado para o Responder.</summary>
    Requested = 3,
}

/// <summary>
/// Recebe evidências de workload comprometido, emite o alerta OCSF de alta fidelidade e, se houver Responder
/// configurado, enfileira um <see cref="ContainmentRequest"/> assinado. Nunca bloqueia o chamador.
/// </summary>
public interface IWorkloadContainmentEmitter
{
    /// <summary><c>true</c> quando os pedidos podem ser enviados (URL, emissor e chave válidos).</summary>
    bool ContainmentConfigured { get; }

    /// <summary>
    /// Reporta uma evidência. Faz só trabalho em memória: o envio ao Responder acontece em segundo plano.
    /// </summary>
    /// <param name="evidence">Evidência observada.</param>
    /// <param name="trafficEvent">Evento de tráfego já sanitizado que originou a evidência, se houver (dá contexto ao alerta).</param>
    /// <param name="egressBlocked">A chamada de saída foi recusada pelo guarda de egress.</param>
    WorkloadReportOutcome Report(WorkloadEvidence evidence, OcsfSecurityEvent? trafficEvent = null, bool egressBlocked = false);
}

/// <summary>
/// Implementação padrão de <see cref="IWorkloadContainmentEmitter"/>: deduplica, alerta e envia o pedido assinado ao
/// <c>POST {ResponderUrl}/v1/containment-requests</c> com até 3 tentativas. O app nunca recebe de volta poder de ação:
/// a resposta do Responder só é registrada.
/// </summary>
public sealed class WorkloadContainmentEmitter : BackgroundService, IWorkloadContainmentEmitter
{
    /// <summary>Caminho do endpoint de pedidos no Responder.</summary>
    public const string RequestsPath = "v1/containment-requests";

    private const int MaxTrackedKeys = 10_000;

    private readonly IOptions<KestrelWardOptions> _options;
    private readonly HighFidelityAlertPublisher _alerts;
    private readonly ILogger<WorkloadContainmentEmitter> _logger;
    private readonly TimeProvider _time;
    private readonly HttpMessageHandler? _handler;
    private readonly ConcurrentDictionary<string, long> _lastReport = new(StringComparer.Ordinal);
    private readonly Channel<(byte[] Body, string Signature, string RequestId)> _queue;
    private readonly ECDsa? _signingKey;
    private readonly Uri? _endpoint;
    private HttpClient? _client;

    /// <summary>Inicializa o emissor.</summary>
    public WorkloadContainmentEmitter(
        IOptions<KestrelWardOptions> options,
        HighFidelityAlertPublisher alerts,
        ILogger<WorkloadContainmentEmitter> logger)
        : this(options, alerts, logger, TimeProvider.System, handler: null)
    {
    }

    /// <summary>Construtor para testes: relógio e transporte HTTP próprios.</summary>
    public WorkloadContainmentEmitter(
        IOptions<KestrelWardOptions> options,
        HighFidelityAlertPublisher alerts,
        ILogger<WorkloadContainmentEmitter> logger,
        TimeProvider time,
        HttpMessageHandler? handler)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _alerts = alerts ?? throw new ArgumentNullException(nameof(alerts));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _handler = handler;

        var cfg = options.Value.Workload;
        _queue = Channel.CreateBounded<(byte[], string, string)>(new BoundedChannelOptions(Math.Clamp(cfg.QueueCapacity, 1, 10_000))
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
        });

        (_endpoint, _signingKey) = Configure(cfg);
    }

    /// <inheritdoc />
    public bool ContainmentConfigured => _endpoint is not null && _signingKey is not null;

    /// <summary>Pedidos efetivamente enfileirados (diagnóstico e testes).</summary>
    public int RequestsQueued => _requestsQueued;

    private int _requestsQueued;

    /// <inheritdoc />
    public WorkloadReportOutcome Report(WorkloadEvidence evidence, OcsfSecurityEvent? trafficEvent = null, bool egressBlocked = false)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        var opts = _options.Value;
        var cfg = opts.Workload;
        if (!opts.Enabled || !cfg.Enabled)
        {
            return WorkloadReportOutcome.Disabled;
        }

        var now = _time.GetUtcNow();
        var key = string.Join('|', evidence.Signal.Id, evidence.TargetKind,
            evidence.TargetKind == ContainmentTargetKinds.SourceIp ? evidence.SourceIp : string.Empty,
            evidence.Details.EgressHost);
        if (IsDuplicate(key, now, cfg))
        {
            return WorkloadReportOutcome.Suppressed;
        }

        ContainmentRequest? request = null;
        if (ContainmentConfigured)
        {
            request = BuildRequest(evidence, cfg, now);
            var body = ContainmentSigning.Serialize(request);
            var signature = ContainmentSigning.Sign(body, request.EmitterId, _signingKey!);
            if (_queue.Writer.TryWrite((body, signature, request.RequestId)))
            {
                Interlocked.Increment(ref _requestsQueued);
            }
        }

        _alerts.PublishFinding(BuildAlert(evidence, trafficEvent, opts, request, egressBlocked));
        _logger.LogCritical(
            "[KestrelWard][WORKLOAD] {Signal} ({Target}). Pedido de contenção: {Requested}.",
            evidence.Signal.Id,
            evidence.TargetKind,
            request is null ? "não (sem Responder configurado)" : request.RequestId);

        return request is null ? WorkloadReportOutcome.AlertOnly : WorkloadReportOutcome.Requested;
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!ContainmentConfigured)
        {
            return;
        }

        _client = _handler is null ? new HttpClient() : new HttpClient(_handler, disposeHandler: false);
        _client.Timeout = TimeSpan.FromSeconds(5);

        try
        {
            await foreach (var (body, signature, requestId) in _queue.Reader.ReadAllAsync(stoppingToken))
            {
                await SendAsync(body, signature, requestId, stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // desligamento normal
        }
    }

    /// <inheritdoc />
    public override void Dispose()
    {
        _client?.Dispose();
        _signingKey?.Dispose();
        base.Dispose();
    }

    private (Uri? Endpoint, ECDsa? Key) Configure(WorkloadOptions cfg)
    {
        if (string.IsNullOrWhiteSpace(cfg.ResponderUrl))
        {
            return (null, null);
        }

        if (string.IsNullOrWhiteSpace(cfg.EmitterId) || string.IsNullOrWhiteSpace(cfg.SigningKeyPem))
        {
            _logger.LogError("[KestrelWard][WORKLOAD] ResponderUrl definida sem EmitterId ou SigningKeyPem: pedidos de contenção desativados (só alerta).");
            return (null, null);
        }

        if (!Uri.TryCreate(cfg.ResponderUrl.TrimEnd('/') + "/", UriKind.Absolute, out var baseUri) ||
            !(baseUri.Scheme == Uri.UriSchemeHttps || (baseUri.Scheme == Uri.UriSchemeHttp && baseUri.IsLoopback)))
        {
            _logger.LogError("[KestrelWard][WORKLOAD] ResponderUrl precisa ser HTTPS (HTTP só em loopback): pedidos de contenção desativados.");
            return (null, null);
        }

        try
        {
            var key = ContainmentSigning.ImportKey(cfg.SigningKeyPem);
            try
            {
                // Uma chave pública importa sem erro, mas não assina: exige a parte privada.
                _ = key.ExportParameters(includePrivateParameters: true);
            }
            catch (CryptographicException)
            {
                key.Dispose();
                throw;
            }

            return (new Uri(baseUri, RequestsPath), key);
        }
        catch (CryptographicException)
        {
            _logger.LogError("[KestrelWard][WORKLOAD] SigningKeyPem inválida (esperado ECDSA P-256 privada em PEM): pedidos de contenção desativados.");
            return (null, null);
        }
    }

    private bool IsDuplicate(string key, DateTimeOffset now, WorkloadOptions cfg)
    {
        var cooldown = TimeSpan.FromSeconds(Math.Max(0, cfg.CooldownSeconds)).Ticks;
        var nowTicks = now.UtcTicks;
        if (_lastReport.TryGetValue(key, out var last) && nowTicks - last < cooldown)
        {
            return true;
        }

        if (_lastReport.Count >= MaxTrackedKeys)
        {
            foreach (var entry in _lastReport)
            {
                if (nowTicks - entry.Value >= cooldown)
                {
                    _lastReport.TryRemove(entry.Key, out _);
                }
            }
        }

        _lastReport[key] = nowTicks;
        return false;
    }

    private static ContainmentRequest BuildRequest(WorkloadEvidence evidence, WorkloadOptions cfg, DateTimeOffset now)
    {
        var issued = now.ToUnixTimeSeconds();
        return new ContainmentRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            EmitterId = cfg.EmitterId!,
            TargetKind = evidence.TargetKind,
            InstanceHint = evidence.TargetKind == ContainmentTargetKinds.Self ? ResolveInstanceHint(cfg) : null,
            SourceIp = evidence.TargetKind == ContainmentTargetKinds.SourceIp ? evidence.SourceIp : null,
            Signals = new[]
            {
                new ContainmentSignal(evidence.Signal.Id, evidence.Signal.SeverityId, evidence.Signal.MitreAttackId, evidence.Signal.Cwe),
            },
            SeverityId = evidence.Signal.SeverityId,
            Evidence = evidence.Details,
            IssuedAt = issued,
            ExpiresAt = issued + Math.Clamp(cfg.RequestTtlSeconds, 30, 3600),
            Nonce = ContainmentSigning.NewNonce(),
        };
    }

    /// <summary>Dica de instância: configuração, depois <c>K_REVISION</c> (Cloud Run), depois <c>HOSTNAME</c>.</summary>
    internal static string? ResolveInstanceHint(WorkloadOptions cfg)
    {
        var hint = cfg.InstanceId;
        if (string.IsNullOrWhiteSpace(hint))
        {
            hint = Environment.GetEnvironmentVariable("K_REVISION");
        }

        if (string.IsNullOrWhiteSpace(hint))
        {
            hint = Environment.GetEnvironmentVariable("HOSTNAME");
        }

        if (string.IsNullOrWhiteSpace(hint))
        {
            return null;
        }

        hint = hint.Trim();
        return hint.Length <= 253 && hint.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.') ? hint : null;
    }

    private static OcsfSecurityEvent BuildAlert(
        WorkloadEvidence evidence,
        OcsfSecurityEvent? trafficEvent,
        KestrelWardOptions opts,
        ContainmentRequest? request,
        bool egressBlocked)
    {
        var signal = evidence.Signal;
        var baseEvent = trafficEvent ?? new OcsfSecurityEvent
        {
            Environment = opts.EnvironmentName,
            SrcEndpoint = new OcsfEndpoint(evidence.SourceIp ?? "workload", 0),
            HttpRequest = new OcsfHttpRequest(
                HttpMethod: "EGRESS",
                UrlPath: PiiSanitizer.SanitizeFreeText(evidence.Details.Path ?? "/"),
                QuerySanitized: string.Empty,
                UserAgent: string.Empty,
                HeadersSanitized: new Dictionary<string, string>(),
                BodyLength: 0),
            HttpResponse = new OcsfHttpResponse(evidence.Details.HttpStatus ?? 0),
            MlFeatures = new MlFeatureVector(0, 0, 0, 0, 0),
        };

        return baseEvent with
        {
            EventId = Guid.NewGuid().ToString("N"),
            CategoryUid = 2,
            ClassUid = HighFidelityAlertPublisher.DetectionFindingClassUid,
            ActivityId = 1,
            SeverityId = Math.Clamp(signal.SeverityId, 1, 5),
            Action = egressBlocked ? "Blocked" : "Alerted",
            Disposition = request is null
                ? "High-Fidelity Alert: workload compromise evidence (no Responder configured)"
                : "High-Fidelity Alert: workload compromise evidence, containment requested from Responder",
            FindingInfo = new OcsfFindingInfo(
                RuleId: signal.Id,
                Title: signal.Title,
                MitreAttackId: signal.MitreAttackId,
                CanaryTokenId: evidence.Details.CanaryKeyId,
                CanaryToken: null,
                CanaryCarrier: null),
            Workload = new OcsfWorkload(new[] { signal.Id }, evidence.TargetKind, request is not null)
            {
                RequestId = request?.RequestId,
                EmitterId = request?.EmitterId,
                EgressHost = evidence.Details.EgressHost,
                EgressBlocked = egressBlocked,
            },
        };
    }

    private async Task SendAsync(byte[] body, string signature, string requestId, CancellationToken ct)
    {
        for (var attempt = 1; attempt <= 3; attempt++)
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, _endpoint)
                {
                    Content = new ByteArrayContent(body),
                };
                request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
                request.Headers.TryAddWithoutValidation(ContainmentSigning.HeaderName, signature);

                using var response = await _client!.SendAsync(request, ct);
                var status = (int)response.StatusCode;
                if (response.IsSuccessStatusCode)
                {
                    _logger.LogWarning("[KestrelWard][WORKLOAD] Responder aceitou o pedido {RequestId} ({Status}).", requestId, status);
                    return;
                }

                if (status is >= 400 and < 500 && status != 429)
                {
                    // Recusa de política/assinatura: repetir não muda nada. O Responder audita o motivo.
                    _logger.LogError("[KestrelWard][WORKLOAD] Responder recusou o pedido {RequestId} ({Status}).", requestId, status);
                    return;
                }

                _logger.LogWarning("[KestrelWard][WORKLOAD] Responder respondeu {Status} (tentativa {Attempt}/3).", status, attempt);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("[KestrelWard][WORKLOAD] Falha ao enviar o pedido {RequestId} (tentativa {Attempt}/3): {Error}",
                    requestId, attempt, ex.GetType().Name);
            }

            await Task.Delay(TimeSpan.FromMilliseconds(300 * attempt), ct);
        }
    }
}
