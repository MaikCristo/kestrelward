namespace KestrelWard.Core.Runtime;

using System;
using System.Threading;
using System.Threading.Tasks;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Workload;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Serviço de fundo que consome uma <see cref="IRuntimeSignalSource"/> e encaminha cada sinal de runtime ao
/// <see cref="IWorkloadContainmentEmitter"/> da Etapa 11 (que já deduplica, alerta e, se configurado, enfileira um
/// pedido de contenção assinado com aprovação humana por padrão). É <b>opt-in</b> (só roda se registrado por
/// <c>AddKestrelWardRuntimeSensor</c>) e fail-safe: uma fonte vazia ou um sinal malformado nunca derrubam o laço, e
/// nada é bloqueado de forma síncrona na requisição.
/// </summary>
public sealed class RuntimeSignalMonitor : BackgroundService
{
    private readonly IRuntimeSignalSource _source;
    private readonly IWorkloadContainmentEmitter _emitter;
    private readonly IOptions<KestrelWardOptions> _options;
    private readonly ILogger<RuntimeSignalMonitor> _logger;

    /// <summary>Cria o monitor.</summary>
    /// <param name="source">A fonte plugável de sinais de runtime.</param>
    /// <param name="emitter">O emissor de contenção da Etapa 11.</param>
    /// <param name="options">As opções do KestrelWard (seção <c>RuntimeSensor</c>).</param>
    /// <param name="logger">Logger.</param>
    public RuntimeSignalMonitor(
        IRuntimeSignalSource source,
        IWorkloadContainmentEmitter emitter,
        IOptions<KestrelWardOptions> options,
        ILogger<RuntimeSignalMonitor> logger)
    {
        _source = source ?? throw new ArgumentNullException(nameof(source));
        _emitter = emitter ?? throw new ArgumentNullException(nameof(emitter));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>Contagem de sinais encaminhados à contenção (telemetria/teste).</summary>
    public long Forwarded { get; private set; }

    /// <summary>Contagem de sinais filtrados (severidade baixa ou regra ignorada).</summary>
    public long Filtered { get; private set; }

    /// <summary>
    /// Contagem de sinais de outros pods, descartados: o pedido de contenção sempre mira o próprio workload, então
    /// encaminhá-los isolaria o pod errado.
    /// </summary>
    public long Foreign { get; private set; }

    /// <summary>
    /// Avalia um único sinal (gating por severidade e allowlist) e, se aprovado, encaminha ao emissor. Exposto para
    /// teste determinístico sem precisar subir o laço de fundo.
    /// </summary>
    /// <param name="signal">O sinal a processar.</param>
    /// <returns><c>true</c> se o sinal foi encaminhado; <c>false</c> se filtrado.</returns>
    public bool Process(RuntimeSignal signal)
    {
        ArgumentNullException.ThrowIfNull(signal);
        var cfg = _options.Value.RuntimeSensor;

        if (IsForeign(signal))
        {
            if (Foreign++ == 0)
            {
                _logger.LogWarning(
                    "[KestrelWard][RUNTIME] o sensor entrega eventos de outros pods (ex.: '{Pod}'); eles são descartados aqui. Cada app deve receber os seus. Se este É o pod do app, defina KestrelWard:Workload:InstanceId com o nome do pod.",
                    signal.PodName);
            }

            return false;
        }

        // Natureza reconhecida: vale também a severidade do catálogo. O Falco marca "Terminal shell in container" como
        // NOTICE (2); filtrar só pela dica do sensor descartaria em silêncio o sinal mais importante.
        var severity = signal.Kind == RuntimeSignalKind.Unknown
            ? signal.SeverityHint
            : Math.Max(signal.SeverityHint, RuntimeSensorSignals.ForKind(signal.Kind).SeverityId);

        if (severity < cfg.MinSeverity ||
            cfg.IgnoredRuleNames.Contains(signal.RuleName, StringComparer.OrdinalIgnoreCase))
        {
            Filtered++;
            return false;
        }

        var evidence = RuntimeSignalMapper.ToEvidence(signal);
        _emitter.Report(evidence);
        Forwarded++;
        _logger.LogInformation(
            "[KestrelWard][RUNTIME] sinal {Signal} de {Source} (regra '{Rule}', workload '{Workload}') encaminhado à contenção (aprovação humana por padrão).",
            evidence.Signal.Id, signal.Source, signal.RuleName, signal.Workload ?? "?");
        return true;
    }

    /// <summary>
    /// Se o evento é de outro pod. Sensor sem dado de pod (contêiner fora do Kubernetes) não é filtrado aqui.
    /// </summary>
    private bool IsForeign(RuntimeSignal signal)
    {
        if (string.IsNullOrEmpty(signal.PodName))
        {
            return false;
        }

        var ownNamespace = _options.Value.RuntimeSensor.PodNamespace;
        return !string.Equals(signal.PodName, WorkloadContainmentEmitter.ResolveInstanceHint(_options.Value.Workload), StringComparison.Ordinal)
            || (!string.IsNullOrWhiteSpace(ownNamespace) && !string.Equals(signal.PodNamespace, ownNamespace, StringComparison.Ordinal));
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_options.Value.RuntimeSensor.Enabled)
        {
            _logger.LogInformation("[KestrelWard][RUNTIME] sensor de runtime desligado (KestrelWard:RuntimeSensor:Enabled=false).");
            return;
        }

        try
        {
            await foreach (var signal in _source.ReadAsync(stoppingToken).ConfigureAwait(false))
            {
                try
                {
                    Process(signal);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "[KestrelWard][RUNTIME] falha ao processar um sinal de runtime (ignorado).");
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Encerramento normal.
        }
    }
}
