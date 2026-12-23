namespace KestrelWard.Responder;

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Options;

/// <summary>Uma linha da trilha de auditoria.</summary>
public sealed record AuditEntry
{
    /// <summary>Sequência (começa em 1).</summary>
    [JsonPropertyName("seq")]
    public long Seq { get; init; }

    /// <summary>Instante (ISO 8601, UTC).</summary>
    [JsonPropertyName("ts")]
    public string Timestamp { get; init; } = string.Empty;

    /// <summary>Evento (ex.: <c>request_rejected</c>, <c>case_opened</c>, <c>isolated</c>, <c>released</c>).</summary>
    [JsonPropertyName("event")]
    public string Event { get; init; } = string.Empty;

    /// <summary>Quem causou: emissor, aprovador, <c>system</c> ou o IP remoto de uma tentativa recusada.</summary>
    [JsonPropertyName("actor")]
    public string Actor { get; init; } = string.Empty;

    /// <summary>Caso relacionado.</summary>
    [JsonPropertyName("case_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? CaseId { get; init; }

    /// <summary>Pedido relacionado.</summary>
    [JsonPropertyName("request_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RequestId { get; init; }

    /// <summary>Motivo curto (código estável).</summary>
    [JsonPropertyName("reason")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Reason { get; init; }

    /// <summary>Detalhes (sem segredos).</summary>
    [JsonPropertyName("details")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyDictionary<string, string>? Details { get; init; }

    /// <summary>SHA-256 (hex) da linha anterior, exatamente como gravada. <c>"0"*64</c> na primeira.</summary>
    [JsonPropertyName("prev_hash")]
    public string PrevHash { get; init; } = string.Empty;
}

/// <summary>
/// Trilha de auditoria append-only, encadeada por hash: cada linha carrega o SHA-256 dos bytes exatos da linha anterior.
/// Alterar ou apagar uma linha quebra a cadeia a partir dela (<see cref="Verify"/>). A cabeça da cadeia também vai ao
/// log do processo, que mora em outro armazenamento, para que truncar o fim do arquivo também seja percebido.
/// </summary>
public sealed class AuditLog : IDisposable
{
    /// <summary>Hash anterior da primeira linha.</summary>
    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = false };

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly string _path;
    private readonly TimeProvider _time;
    private readonly ILogger<AuditLog> _logger;
    private long _seq;
    private string _head = GenesisHash;

    /// <summary>Abre (ou cria) a trilha e retoma a cadeia do fim do arquivo.</summary>
    public AuditLog(IOptions<ResponderOptions> options, TimeProvider time, ILogger<AuditLog> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _path = Path.GetFullPath(options.Value.AuditLogPath);
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);

        if (File.Exists(_path))
        {
            var result = Verify(_path);
            _seq = result.Lines;
            _head = result.HeadHash;
            if (!result.Valid)
            {
                _logger.LogCritical("[Responder][AUDIT] Cadeia da auditoria QUEBRADA na linha {Line}: possível adulteração. Novos registros continuam a partir do fim.", result.FirstBrokenLine);
            }
        }
    }

    /// <summary>Hash da última linha gravada.</summary>
    public string HeadHash => _head;

    /// <summary>Grava uma entrada, encadeada à anterior.</summary>
    public async Task AppendAsync(string @event, string actor, string? caseId = null, string? requestId = null, string? reason = null,
        IReadOnlyDictionary<string, string>? details = null, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var entry = new AuditEntry
            {
                Seq = _seq + 1,
                Timestamp = _time.GetUtcNow().ToString("O"),
                Event = @event,
                Actor = Truncate(actor, 128),
                CaseId = caseId,
                RequestId = requestId is null ? null : Truncate(requestId, 64),
                Reason = reason,
                Details = details,
                PrevHash = _head,
            };

            var line = JsonSerializer.Serialize(entry, Json);
            var bytes = Encoding.UTF8.GetBytes(line + "\n");
            await using (var stream = new FileStream(_path, FileMode.Append, FileAccess.Write, FileShare.Read, 4096, useAsync: true))
            {
                await stream.WriteAsync(bytes, ct);
                await stream.FlushAsync(ct);
            }

            _seq = entry.Seq;
            _head = HashLine(line);
            _logger.LogInformation("[Responder][AUDIT] #{Seq} {Event} actor={Actor} case={Case} reason={Reason} head={Head}",
                entry.Seq, @event, entry.Actor, caseId, reason, _head[..16]);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Resultado da verificação da cadeia.</summary>
    /// <param name="Valid">Cadeia íntegra.</param>
    /// <param name="Lines">Linhas lidas.</param>
    /// <param name="HeadHash">Hash da última linha.</param>
    /// <param name="FirstBrokenLine">Primeira linha cuja ligação não confere (0 se íntegra).</param>
    public sealed record VerifyResult(bool Valid, long Lines, string HeadHash, long FirstBrokenLine);

    /// <summary>Confere a cadeia de um arquivo de auditoria.</summary>
    public static VerifyResult Verify(string path)
    {
        var prev = GenesisHash;
        long n = 0;
        long broken = 0;
        foreach (var raw in File.ReadLines(path, Encoding.UTF8))
        {
            if (raw.Length == 0)
            {
                continue;
            }

            n++;
            string? linked = null;
            try
            {
                using var doc = JsonDocument.Parse(raw);
                linked = doc.RootElement.TryGetProperty("prev_hash", out var p) ? p.GetString() : null;
            }
            catch (JsonException)
            {
                // linha corrompida: quebra a cadeia
            }

            if (broken == 0 && !string.Equals(linked, prev, StringComparison.Ordinal))
            {
                broken = n;
            }

            prev = HashLine(raw);
        }

        return new VerifyResult(broken == 0, n, prev, broken);
    }

    /// <summary>SHA-256 (hex minúsculo) dos bytes UTF-8 da linha, sem a quebra de linha.</summary>
    public static string HashLine(string line) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(line))).ToLowerInvariant();

    /// <inheritdoc />
    public void Dispose() => _gate.Dispose();

    private static string Truncate(string value, int max) => value.Length <= max ? value : value[..max];
}
