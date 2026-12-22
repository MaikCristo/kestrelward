namespace KestrelWard.Core.Telemetry;

using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Configuration;

/// <summary>
/// Contrato do logger de telemetria de segurança no formato OCSF <c>.jsonl</c>.
/// </summary>
public interface IOcsfSecurityLogger
{
    /// <summary>
    /// Enfileira de forma não-bloqueante um evento OCSF para persistência assíncrona.
    /// </summary>
    void Enqueue(OcsfSecurityEvent securityEvent);

    /// <summary>
    /// Aguarda a drenagem e gravação em disco de todos os eventos atualmente enfileirados.
    /// </summary>
    Task FlushAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Logger assíncrono de alta performance baseado em <see cref="Channel{T}"/> (bounded, <c>DropOldest</c>)
/// que persiste eventos de segurança no padrão OCSF (<c>.jsonl</c>) sem introduzir latência no caminho crítico HTTP.
/// </summary>
/// <remarks>
/// <para>
/// <b>Papel na Arquitetura:</b> Desacopla o hot-path de interceptação HTTP da escrita em I/O de disco,
/// garantindo vazão elevada mesmo sob ataques de força bruta ou varredura automatizada.
/// </para>
/// <para>
/// <b>Padrão de Projeto / Princípio:</b> Producer-Consumer Pattern (<c>System.Threading.Channels</c>) + Backpressure Protection.
/// </para>
/// </remarks>
public sealed class OcsfSecurityLogger : IOcsfSecurityLogger, IHostedService, IAsyncDisposable
{
    internal static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
    };

    private readonly Channel<OcsfSecurityEvent> _channel;
    private readonly string _logFilePath;
    private readonly bool _writeToFile;
    private readonly bool _emitToStdout;
    private readonly ILogger<OcsfSecurityLogger> _logger;
    private readonly SemaphoreSlim _writeGate = new(1, 1);
    private readonly CancellationTokenSource _shutdownCts = new();

    private Task? _consumerTask;
    private long _pendingCount;
    private int _disposed;

    /// <summary>
    /// Inicializa o logger OCSF criando o diretório de destino e o canal assíncrono limitado.
    /// </summary>
    public OcsfSecurityLogger(
        IOptions<KestrelWardOptions> options,
        ILogger<OcsfSecurityLogger> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));

        var opts = options.Value;
        _logFilePath = string.IsNullOrWhiteSpace(opts.OcsfLogFilePath)
            ? Path.Combine("logs", "kestrelward-ocsf.jsonl")
            : opts.OcsfLogFilePath;
        _writeToFile = opts.WriteToFile;
        _emitToStdout = opts.EmitToStdout;

        var capacity = Math.Max(100, opts.LogChannelCapacity);
        _channel = Channel.CreateBounded<OcsfSecurityEvent>(new BoundedChannelOptions(capacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.DropOldest
        });

        if (_writeToFile)
        {
            EnsureDirectoryExists(_logFilePath);
        }
    }

    /// <summary>
    /// Caminho completo do arquivo <c>.jsonl</c> onde os eventos OCSF estão sendo gravados.
    /// </summary>
    public string LogFilePath => _logFilePath;

    /// <inheritdoc />
    public void Enqueue(OcsfSecurityEvent securityEvent)
    {
        ArgumentNullException.ThrowIfNull(securityEvent);

        Interlocked.Increment(ref _pendingCount);
        if (!_channel.Writer.TryWrite(securityEvent))
        {
            Interlocked.Decrement(ref _pendingCount);
        }
    }

    /// <inheritdoc />
    public Task StartAsync(CancellationToken cancellationToken)
    {
        _consumerTask ??= Task.Run(() => ConsumeLoopAsync(_shutdownCts.Token), CancellationToken.None);
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public async Task StopAsync(CancellationToken cancellationToken)
    {
        _channel.Writer.TryComplete();

        if (_consumerTask is not null)
        {
            await Task.WhenAny(_consumerTask, Task.Delay(TimeSpan.FromSeconds(5), cancellationToken));
        }

        await FlushAsync(cancellationToken);
    }

    /// <inheritdoc />
    public async Task FlushAsync(CancellationToken cancellationToken = default)
    {
        // Drena diretamente qualquer item restante caso StartAsync não tenha sido chamado (ex.: testes isolados)
        if (_consumerTask is null)
        {
            var batch = new List<OcsfSecurityEvent>();
            while (_channel.Reader.TryRead(out var item))
            {
                batch.Add(item);
            }

            if (batch.Count > 0)
            {
                await WriteBatchAsync(batch, cancellationToken);
                Interlocked.Add(ref _pendingCount, -batch.Count);
            }

            return;
        }

        // Aguarda o consumidor em background drenar a fila
        var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        while (Volatile.Read(ref _pendingCount) > 0 && DateTimeOffset.UtcNow < deadline && !cancellationToken.IsCancellationRequested)
        {
            await Task.Delay(10, cancellationToken);
        }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _channel.Writer.TryComplete();
        await _shutdownCts.CancelAsync();

        if (_consumerTask is not null)
        {
            try
            {
                await _consumerTask;
            }
            catch (OperationCanceledException)
            {
                // Encerramento limpo
            }
        }

        _shutdownCts.Dispose();
        _writeGate.Dispose();
    }

    private async Task ConsumeLoopAsync(CancellationToken cancellationToken)
    {
        var batch = new List<OcsfSecurityEvent>(64);

        try
        {
            while (await _channel.Reader.WaitToReadAsync(cancellationToken))
            {
                batch.Clear();
                while (batch.Count < 64 && _channel.Reader.TryRead(out var item))
                {
                    batch.Add(item);
                }

                if (batch.Count > 0)
                {
                    await WriteBatchAsync(batch, CancellationToken.None);
                    Interlocked.Add(ref _pendingCount, -batch.Count);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Drena itens finais no encerramento
            batch.Clear();
            while (_channel.Reader.TryRead(out var remaining))
            {
                batch.Add(remaining);
            }

            if (batch.Count > 0)
            {
                await WriteBatchAsync(batch, CancellationToken.None);
                Interlocked.Add(ref _pendingCount, -batch.Count);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[KestrelWard] Falha no consumidor assíncrono de logs OCSF.");
        }
    }

    private async Task WriteBatchAsync(IReadOnlyList<OcsfSecurityEvent> batch, CancellationToken cancellationToken)
    {
        await _writeGate.WaitAsync(cancellationToken);
        try
        {
            var serializedLines = new List<string>(batch.Count);
            foreach (var evt in batch)
            {
                serializedLines.Add(JsonSerializer.Serialize(evt, JsonOptions));
            }

            if (_emitToStdout)
            {
                foreach (var line in serializedLines)
                {
                    await Console.Out.WriteLineAsync(line.AsMemory(), cancellationToken);
                }

                await Console.Out.FlushAsync(cancellationToken);
            }

            if (_writeToFile)
            {
                EnsureDirectoryExists(_logFilePath);

                await using var stream = new FileStream(
                    _logFilePath,
                    FileMode.Append,
                    FileAccess.Write,
                    FileShare.ReadWrite,
                    bufferSize: 4096,
                    useAsync: true);

                await using var writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

                foreach (var line in serializedLines)
                {
                    await writer.WriteLineAsync(line.AsMemory(), cancellationToken);
                }

                await writer.FlushAsync(cancellationToken);
            }
        }
        finally
        {
            _writeGate.Release();
        }
    }

    private static void EnsureDirectoryExists(string filePath)
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(filePath));
        if (!string.IsNullOrWhiteSpace(directory) && !Directory.Exists(directory))
        {
            Directory.CreateDirectory(directory);
        }
    }
}
