namespace KestrelWard.Core.Runtime;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Channels;

/// <summary>
/// Natureza de um sinal de runtime, normalizada a partir do sensor de origem (Falco, Tetragon ou próprio).
/// </summary>
public enum RuntimeSignalKind
{
    /// <summary>Sinal cuja natureza não foi reconhecida (gated pela severidade de origem).</summary>
    Unknown = 0,

    /// <summary>Processo inesperado iniciado no workload (ex.: shell interativo dentro de um contêiner).</summary>
    ProcessSpawn = 1,

    /// <summary>Acesso a arquivo sensível (credenciais, segredos montados, <c>/etc/shadow</c>).</summary>
    SensitiveFileAccess = 2,

    /// <summary>Conexão de saída suspeita (endpoint de metadados da nuvem, host não esperado).</summary>
    SuspiciousEgress = 3,

    /// <summary>Tentativa de elevação de privilégio (setuid, escape de contêiner, montagem indevida).</summary>
    PrivilegeEscalation = 4,
}

/// <summary>
/// Um sinal de runtime <b>normalizado</b>: o detector in-workload (Falco/Tetragon/…) observou algo no host/contêiner
/// e o KestrelWard o traduz para este formato único, independente de sensor. A partir daqui o
/// <see cref="RuntimeSignalMonitor"/> encaminha ao mesmo caminho de contenção assinado e com aprovação humana da
/// Etapa 11 — o KestrelWard não executa resposta no kernel (isso é fase futura do roadmap, e o Cloud Run nem permite
/// eBPF). Só carrega metadados; nunca o conteúdo de um segredo.
/// </summary>
public sealed record RuntimeSignal
{
    /// <summary>Natureza normalizada do sinal.</summary>
    public required RuntimeSignalKind Kind { get; init; }

    /// <summary>Sensor de origem (<c>falco</c>, <c>tetragon</c>, <c>custom</c>).</summary>
    public required string Source { get; init; }

    /// <summary>Nome da regra/política que disparou no sensor de origem (não é segredo).</summary>
    public required string RuleName { get; init; }

    /// <summary>Workload observado (nome do pod/contêiner), quando disponível.</summary>
    public string? Workload { get; init; }

    /// <summary>
    /// Pod Kubernetes onde o evento ocorreu, quando o sensor informa. Falco e Tetragon rodam um por nó e veem todos os
    /// pods: o <see cref="RuntimeSignalMonitor"/> usa este campo para só propor contenção do próprio pod.
    /// </summary>
    public string? PodName { get; init; }

    /// <summary>Namespace do pod, quando o sensor informa.</summary>
    public string? PodNamespace { get; init; }

    /// <summary>Caminho do binário/arquivo envolvido, já sem valor de segredo.</summary>
    public string? Path { get; init; }

    /// <summary>Host de destino, quando o sinal é de egresso.</summary>
    public string? EgressHost { get; init; }

    /// <summary>Severidade de origem normalizada (1–5); usada para gating de sinais não reconhecidos.</summary>
    public int SeverityHint { get; init; } = 3;

    /// <summary>Momento observado (do evento de origem, se houver; senão o de ingestão).</summary>
    public System.DateTimeOffset ObservedAt { get; init; } = System.DateTimeOffset.UtcNow;
}

/// <summary>
/// Fonte plugável de sinais de runtime. O cliente escolhe a implementação (tail de arquivo de alertas do Falco,
/// stdin, webhook gRPC/HTTP do Tetragon, fila…) registrando-a antes de <c>AddKestrelWardRuntimeSensor</c>. Fail-safe:
/// uma fonte que não produz nada simplesmente não gera contenção.
/// </summary>
public interface IRuntimeSignalSource
{
    /// <summary>Fluxo assíncrono de sinais normalizados até o cancelamento.</summary>
    IAsyncEnumerable<RuntimeSignal> ReadAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Fonte baseada em <see cref="Channel{T}"/>: um adaptador de ingestão (ex.: um endpoint de webhook que recebe eventos
/// do Tetragon/Falco e os parseia) chama <see cref="Publish"/>, e o <see cref="RuntimeSignalMonitor"/> consome. Não
/// bloqueia o produtor e descarta com segurança sob backpressure se a capacidade for excedida.
/// </summary>
public sealed class ChannelRuntimeSignalSource : IRuntimeSignalSource
{
    private readonly Channel<RuntimeSignal> _channel;

    /// <summary>Cria a fonte com uma capacidade máxima (o excedente é descartado, nunca bloqueia o produtor).</summary>
    /// <param name="capacity">Capacidade do buffer (padrão 1024).</param>
    public ChannelRuntimeSignalSource(int capacity = 1024)
    {
        _channel = Channel.CreateBounded<RuntimeSignal>(new BoundedChannelOptions(System.Math.Max(1, capacity))
        {
            FullMode = BoundedChannelFullMode.DropWrite,
            SingleReader = true,
        });
    }

    /// <summary>Publica um sinal. Devolve <c>false</c> se foi descartado por backpressure.</summary>
    /// <param name="signal">O sinal normalizado a enfileirar.</param>
    public bool Publish(RuntimeSignal signal) => _channel.Writer.TryWrite(signal);

    /// <inheritdoc />
    public IAsyncEnumerable<RuntimeSignal> ReadAsync(CancellationToken cancellationToken) =>
        _channel.Reader.ReadAllAsync(cancellationToken);
}
