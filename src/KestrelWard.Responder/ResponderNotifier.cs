namespace KestrelWard.Responder;

using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Response;

/// <summary>
/// Avisa o SOC (webhook) a cada mudança relevante de um caso: aberto (aguardando aprovação), planejado, isolado,
/// recusado, desfeito. Mesmo formato de assinatura dos alertas do Core (<c>X-KestrelWard-Signature</c>, HMAC-SHA256 de
/// <c>timestamp + "." + corpo</c>). A fila é limitada e nunca bloqueia o Responder.
/// </summary>
public sealed class ResponderNotifier : BackgroundService
{
    private readonly Channel<string> _queue = Channel.CreateBounded<string>(
        new BoundedChannelOptions(500) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });

    private readonly IOptions<ResponderOptions> _options;
    private readonly ILogger<ResponderNotifier> _logger;
    private readonly HttpMessageHandler? _handler;

    /// <summary>Inicializa o aviso.</summary>
    public ResponderNotifier(IOptions<ResponderOptions> options, ILogger<ResponderNotifier> logger)
        : this(options, logger, handler: null)
    {
    }

    /// <summary>Construtor para testes.</summary>
    public ResponderNotifier(IOptions<ResponderOptions> options, ILogger<ResponderNotifier> logger, HttpMessageHandler? handler)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _handler = handler;
    }

    /// <summary>Enfileira o aviso de um evento do caso.</summary>
    public void Notify(string @event, ContainmentCase @case)
    {
        ArgumentNullException.ThrowIfNull(@case);
        var opts = _options.Value;
        if (string.IsNullOrWhiteSpace(opts.NotifyWebhookUrl))
        {
            return;
        }

        var baseUrl = opts.PublicBaseUrl?.TrimEnd('/');
        var payload = new Dictionary<string, object?>
        {
            ["event"] = @event,
            ["case_id"] = @case.Id,
            ["status"] = @case.Status.ToString(),
            ["emitter_id"] = @case.EmitterId,
            ["platform"] = @case.Platform,
            ["target_kind"] = @case.TargetKind,
            ["instance_hint"] = @case.InstanceHint,
            ["source_ip"] = @case.SourceIp,
            ["signals"] = @case.Signals,
            ["severity_id"] = @case.SeverityId,
            ["plan"] = @case.Plan,
            ["reason"] = @case.Reason,
            ["release_at"] = @case.ReleaseAt?.ToString("O"),
            ["manual_next_steps"] = @case.ManualNextSteps,
            ["approve_url"] = baseUrl is null || @case.Status != CaseStatus.PendingApproval ? null : $"{baseUrl}/v1/cases/{@case.Id}/approve",
        };

        _queue.Writer.TryWrite(JsonSerializer.Serialize(payload));
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var opts = _options.Value;
        if (string.IsNullOrWhiteSpace(opts.NotifyWebhookUrl) ||
            !Uri.TryCreate(opts.NotifyWebhookUrl, UriKind.Absolute, out var url) ||
            !(url.Scheme == Uri.UriSchemeHttps || (url.Scheme == Uri.UriSchemeHttp && url.IsLoopback)))
        {
            if (!string.IsNullOrWhiteSpace(opts.NotifyWebhookUrl))
            {
                _logger.LogError("[Responder] NotifyWebhookUrl precisa ser HTTPS (HTTP só em loopback); aviso desativado.");
            }

            return;
        }

        using var client = _handler is null ? new HttpClient() : new HttpClient(_handler, disposeHandler: false);
        client.Timeout = TimeSpan.FromSeconds(5);
        try
        {
            await foreach (var body in _queue.Reader.ReadAllAsync(stoppingToken))
            {
                try
                {
                    using var request = new HttpRequestMessage(HttpMethod.Post, url)
                    {
                        Content = new StringContent(body, Encoding.UTF8, "application/json"),
                    };
                    var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture);
                    request.Headers.Add("X-KestrelWard-Timestamp", ts);
                    if (!string.IsNullOrEmpty(opts.NotifyWebhookSecret))
                    {
                        request.Headers.Add("X-KestrelWard-Signature", WebhookAlertSink.Sign(opts.NotifyWebhookSecret, ts, body));
                    }

                    using var response = await client.SendAsync(request, stoppingToken);
                    if (!response.IsSuccessStatusCode)
                    {
                        _logger.LogWarning("[Responder] Webhook de aviso respondeu {Status}.", (int)response.StatusCode);
                    }
                }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !stoppingToken.IsCancellationRequested)
                {
                    _logger.LogWarning("[Responder] Falha no webhook de aviso: {Error}", ex.GetType().Name);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // desligamento normal
        }
    }
}

/// <summary>Laço de manutenção: expira pendentes e faz o rollback por TTL.</summary>
public sealed class ResponderMaintenance : BackgroundService
{
    private readonly ContainmentService _service;
    private readonly IOptions<ResponderOptions> _options;
    private readonly ILogger<ResponderMaintenance> _logger;

    /// <summary>Inicializa o laço.</summary>
    public ResponderMaintenance(ContainmentService service, IOptions<ResponderOptions> options, ILogger<ResponderMaintenance> logger)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var interval = TimeSpan.FromSeconds(Math.Clamp(_options.Value.MaintenanceIntervalSeconds, 1, 300));
        using var timer = new PeriodicTimer(interval);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                try
                {
                    await _service.RunMaintenanceAsync(stoppingToken);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogError(ex, "[Responder] Falha na manutenção.");
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // desligamento normal
        }
    }
}
