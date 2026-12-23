namespace KestrelWard.Core.Response;

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Telemetry;

/// <summary>
/// Destino fora de banda de alertas de alta fidelidade (ex.: webhook do SOC, Pub/Sub, chat). Implementações não podem
/// bloquear: o método é chamado no hot-path e deve só enfileirar.
/// </summary>
public interface IHighFidelityAlertSink
{
    /// <summary>Enfileira um alerta já sanitizado (OCSF Detection Finding, <c>class_uid</c> 2004).</summary>
    void Publish(OcsfSecurityEvent alert);
}

/// <summary>
/// Monta e distribui os alertas de alta fidelidade: um evento OCSF <b>Detection Finding</b> (<c>class_uid</c> 2004,
/// categoria 2) separado do evento de tráfego, para que o SOC filtre só o que exige ação. O alerta vai para o
/// <see cref="IOcsfSecurityLogger"/> e para cada <see cref="IHighFidelityAlertSink"/> registrado.
/// </summary>
public sealed class HighFidelityAlertPublisher
{
    /// <summary>OCSF class_uid de Detection Finding.</summary>
    public const int DetectionFindingClassUid = 2004;

    private readonly IOcsfSecurityLogger _ocsfLogger;
    private readonly IReadOnlyList<IHighFidelityAlertSink> _sinks;
    private readonly ILogger<HighFidelityAlertPublisher> _logger;

    /// <summary>Inicializa o publicador.</summary>
    public HighFidelityAlertPublisher(
        IOcsfSecurityLogger ocsfLogger,
        IEnumerable<IHighFidelityAlertSink> sinks,
        ILogger<HighFidelityAlertPublisher> logger)
    {
        _ocsfLogger = ocsfLogger ?? throw new ArgumentNullException(nameof(ocsfLogger));
        _sinks = (sinks ?? Array.Empty<IHighFidelityAlertSink>()).ToArray();
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    /// Deriva o alerta a partir do evento de tráfego já sanitizado e o distribui. Não faz I/O no chamador.
    /// </summary>
    /// <param name="trafficEvent">Evento de tráfego já sanitizado que originou o alerta.</param>
    /// <param name="decision">Decisão do motor de resposta (motivo, pontuações).</param>
    /// <param name="title">Título do alerta; quando omitido, é derivado do motivo.</param>
    /// <param name="mitreAttackId">Técnica MITRE do alerta; quando omitida, vem do evento de tráfego.</param>
    public void Publish(OcsfSecurityEvent trafficEvent, ActiveResponseDecision decision, string? title = null, string? mitreAttackId = null)
    {
        ArgumentNullException.ThrowIfNull(trafficEvent);
        ArgumentNullException.ThrowIfNull(decision);

        var reason = decision.AlertReason ?? "high_fidelity";
        var alert = trafficEvent with
        {
            EventId = Guid.NewGuid().ToString("N"),
            CategoryUid = 2,
            ClassUid = DetectionFindingClassUid,
            ActivityId = 1,
            SeverityId = decision.Action >= ActiveResponseAction.ContainActor || decision.CircuitOpen
                ? 5
                : Math.Max(4, trafficEvent.SeverityId),
            Disposition = $"High-Fidelity Alert: {reason}",
            FindingInfo = new OcsfFindingInfo(
                RuleId: "KW-RESPONSE-" + reason.ToUpperInvariant().Replace('_', '-'),
                Title: title ?? AlertTitle(reason, decision),
                MitreAttackId: mitreAttackId ?? trafficEvent.FindingInfo?.MitreAttackId ?? "T1190",
                CanaryTokenId: trafficEvent.FindingInfo?.CanaryTokenId,
                CanaryToken: trafficEvent.FindingInfo?.CanaryToken,
                CanaryCarrier: trafficEvent.FindingInfo?.CanaryCarrier),
        };

        _ocsfLogger.Enqueue(alert);

        foreach (var sink in _sinks)
        {
            try
            {
                sink.Publish(alert);
            }
            catch (Exception ex)
            {
                // Um destino com defeito nunca pode derrubar a requisição nem os demais destinos.
                _logger.LogWarning(ex, "[KestrelWard][ALERT] Falha ao enfileirar alerta em {Sink}.", sink.GetType().Name);
            }
        }
    }

    /// <summary>
    /// Distribui um alerta já montado (OCSF <c>class_uid</c> 2004) ao log e a cada destino. Usado por detectores que não
    /// passam pelo motor de resposta (Etapa 11: evidência de workload comprometido).
    /// </summary>
    /// <param name="alert">Alerta já sanitizado.</param>
    public void PublishFinding(OcsfSecurityEvent alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        _ocsfLogger.Enqueue(alert);
        foreach (var sink in _sinks)
        {
            try
            {
                sink.Publish(alert);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[KestrelWard][ALERT] Falha ao enfileirar alerta em {Sink}.", sink.GetType().Name);
            }
        }
    }

    private static string AlertTitle(string reason, ActiveResponseDecision decision) => reason switch
    {
        "actor_contained" => $"Ator contido pelo motor de resposta (pontuação {decision.ActorScore}{(decision.Enforced ? string.Empty : ", simulado")})",
        "request_blocked" => $"Requisição de ataque bloqueada (pontuação {decision.RequestScore}{(decision.Enforced ? string.Empty : ", simulado")})",
        "containment_circuit_open" => "Freio de emergência aberto: excesso de contenções; possível tentativa de abusar da resposta",
        _ => $"Ator com pontuação de ataque elevada ({decision.ActorScore})",
    };
}

/// <summary>
/// Envia alertas de alta fidelidade a um webhook HTTP(S) (<see cref="ActiveResponseOptions.AlertWebhookUrl"/>) em
/// segundo plano. O corpo é o JSON OCSF do alerta; os cabeçalhos <c>X-KestrelWard-Timestamp</c> e
/// <c>X-KestrelWard-Signature</c> (<c>sha256=HMAC(segredo, timestamp + "." + corpo)</c>) permitem ao receptor validar a
/// origem e rejeitar replay. A fila é limitada (descarta o mais antigo) e nunca bloqueia o hot-path.
/// </summary>
public sealed class WebhookAlertSink : BackgroundService, IHighFidelityAlertSink
{
    private const int QueueCapacity = 1_000;

    private readonly Channel<OcsfSecurityEvent> _queue = Channel.CreateBounded<OcsfSecurityEvent>(
        new BoundedChannelOptions(QueueCapacity) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });

    private readonly IOptions<KestrelWardOptions> _options;
    private readonly ILogger<WebhookAlertSink> _logger;
    private readonly HttpMessageHandler? _handler;
    private HttpClient? _client;

    /// <summary>Inicializa o destino de webhook.</summary>
    public WebhookAlertSink(IOptions<KestrelWardOptions> options, ILogger<WebhookAlertSink> logger)
        : this(options, logger, handler: null)
    {
    }

    /// <summary>Construtor para testes, com um <see cref="HttpMessageHandler"/> próprio.</summary>
    public WebhookAlertSink(IOptions<KestrelWardOptions> options, ILogger<WebhookAlertSink> logger, HttpMessageHandler? handler)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _handler = handler;
    }

    /// <summary><c>true</c> quando há URL configurada.</summary>
    public bool IsConfigured => !string.IsNullOrWhiteSpace(_options.Value.Response.AlertWebhookUrl);

    /// <inheritdoc />
    public void Publish(OcsfSecurityEvent alert)
    {
        if (IsConfigured)
        {
            _queue.Writer.TryWrite(alert);
        }
    }

    /// <summary>Calcula a assinatura HMAC-SHA256 no formato <c>sha256=&lt;hex&gt;</c>.</summary>
    public static string Sign(string secret, string timestamp, string body)
    {
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        var mac = hmac.ComputeHash(Encoding.UTF8.GetBytes(timestamp + "." + body));
        return "sha256=" + Convert.ToHexString(mac).ToLowerInvariant();
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!IsConfigured)
        {
            return;
        }

        var cfg = _options.Value.Response;
        if (!Uri.TryCreate(cfg.AlertWebhookUrl, UriKind.Absolute, out var url) ||
            (url.Scheme != Uri.UriSchemeHttps && url.Scheme != Uri.UriSchemeHttp))
        {
            _logger.LogError("[KestrelWard][ALERT] AlertWebhookUrl inválida; webhook desativado.");
            return;
        }

        if (url.Scheme == Uri.UriSchemeHttp && !url.IsLoopback)
        {
            _logger.LogWarning("[KestrelWard][ALERT] AlertWebhookUrl usa HTTP sem TLS fora de loopback; prefira HTTPS.");
        }

        if (string.IsNullOrEmpty(cfg.AlertWebhookSecret))
        {
            _logger.LogWarning("[KestrelWard][ALERT] AlertWebhookSecret vazio: alertas serão enviados sem assinatura HMAC.");
        }

        _client = _handler is null ? new HttpClient() : new HttpClient(_handler, disposeHandler: false);
        _client.Timeout = TimeSpan.FromSeconds(5);

        await foreach (var alert in _queue.Reader.ReadAllAsync(stoppingToken))
        {
            await SendAsync(url, cfg.AlertWebhookSecret, alert, stoppingToken);
        }
    }

    /// <inheritdoc />
    public override void Dispose()
    {
        _client?.Dispose();
        base.Dispose();
    }

    private async Task SendAsync(Uri url, string? secret, OcsfSecurityEvent alert, CancellationToken ct)
    {
        var body = JsonSerializer.Serialize(alert, OcsfSecurityLogger.JsonOptions);
        for (var attempt = 1; attempt <= 3; attempt++)
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, url)
                {
                    Content = new StringContent(body, Encoding.UTF8, "application/json"),
                };
                var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture);
                request.Headers.Add("X-KestrelWard-Timestamp", timestamp);
                if (!string.IsNullOrEmpty(secret))
                {
                    request.Headers.Add("X-KestrelWard-Signature", Sign(secret, timestamp, body));
                }

                using var response = await _client!.SendAsync(request, ct);
                if (response.IsSuccessStatusCode)
                {
                    return;
                }

                _logger.LogWarning("[KestrelWard][ALERT] Webhook respondeu {Status} (tentativa {Attempt}/3).", (int)response.StatusCode, attempt);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("[KestrelWard][ALERT] Falha no webhook (tentativa {Attempt}/3): {Error}", attempt, ex.GetType().Name);
            }

            await Task.Delay(TimeSpan.FromMilliseconds(250 * attempt), ct);
        }
    }
}
