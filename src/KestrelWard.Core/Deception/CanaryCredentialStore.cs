namespace KestrelWard.Core.Deception;

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Configuration;

/// <summary>
/// Registro de auditoria de uma Canary Credential emitida por uma rota isca.
/// </summary>
public sealed class CanaryTokenRecord
{
    /// <summary>
    /// Valor completo da credencial isca rastreável.
    /// </summary>
    public required string Token { get; init; }

    /// <summary>
    /// Identificador curto da chave isca (ex.: <c>KW-KEY-A1B2C3D4</c>).
    /// </summary>
    public required string KeyId { get; init; }

    /// <summary>
    /// Identificador da regra YAML que gerou esta credencial.
    /// </summary>
    public required string RuleId { get; init; }

    /// <summary>
    /// Rota isca originalmente acessada pelo atacante.
    /// </summary>
    public required string TriggerPath { get; init; }

    /// <summary>
    /// IP de origem que disparou a emissão da credencial isca.
    /// </summary>
    public required string IssuedToIp { get; init; }

    /// <summary>
    /// Momento UTC de emissão.
    /// </summary>
    public DateTimeOffset IssuedAtUtc { get; init; }

    /// <summary>
    /// Momento UTC de expiração do rastreamento em memória.
    /// </summary>
    public DateTimeOffset ExpiresAtUtc { get; init; }

    /// <summary>
    /// Quantidade de tentativas de reuso desta credencial detectadas em outros endpoints.
    /// </summary>
    public int ReuseCount => Volatile.Read(ref _reuseCount);

    private int _reuseCount;

    /// <summary>
    /// Incrementa de forma thread-safe o contador de reuso da credencial isca.
    /// </summary>
    public int IncrementReuse() => Interlocked.Increment(ref _reuseCount);
}

/// <summary>
/// Contrato de armazenamento, emissão, detecção de reuso e bloqueio ativo de Canary Credentials.
/// </summary>
public interface ICanaryCredentialStore
{
    /// <summary>
    /// Emite uma nova Canary Credential criptograficamente aleatória e a registra para rastreamento.
    /// </summary>
    CanaryTokenRecord IssueToken(string ruleId, string triggerPath, string sourceIp);

    /// <summary>
    /// Verifica se o token fornecido corresponde a uma Canary Credential ativa (ou com prefixo isca).
    /// </summary>
    bool TryMatchToken(string candidateToken, out CanaryTokenRecord? record);

    /// <summary>
    /// Inspeciona cabeçalhos, cookies, query string e corpo compacto da requisição procurando
    /// qualquer Canary Credential reutilizada.
    /// </summary>
    Task<(bool Found, string? Token, string? Carrier, CanaryTokenRecord? Record)> TryExtractFromRequestAsync(
        HttpRequest request,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Registra o bloqueio temporário de um IP após detecção de reuso de credencial isca.
    /// </summary>
    void BlockIp(string ipAddress);

    /// <summary>
    /// Indica se o IP informado encontra-se atualmente bloqueado por violação de Canary Credential.
    /// </summary>
    bool IsIpBlocked(string ipAddress);
}

/// <summary>
/// Contrato de <b>estado distribuível</b> do cofre de Canary Credentials: persistência dos registros de token
/// emitidos e da blocklist de IPs. É a única parte que precisa ser compartilhada entre réplicas (ex.: Cloud Run
/// com múltiplas instâncias) para que a contenção de IP funcione de forma consistente. Todo o parsing de requisições
/// permanece no <see cref="CanaryCredentialStore"/>, no Core, sem duplicação.
/// </summary>
/// <remarks>
/// <b>Hot-path:</b> as leituras (<see cref="TryGetToken"/>, <see cref="IsIpBlocked"/>) são chamadas a cada requisição
/// e DEVEM resolver apenas a partir de memória. Implementações backed por banco (ex.: Postgres) usam cache
/// write-through + sincronização em background, nunca I/O de rede síncrono no hot-path (regra do CLAUDE.md).
/// </remarks>
public interface ICanaryStateStore
{
    /// <summary>Persiste um registro de Canary Credential recém-emitido.</summary>
    void SaveToken(CanaryTokenRecord record);

    /// <summary>Recupera (de memória) um registro de token ativo, se existir e não estiver expirado.</summary>
    bool TryGetToken(string token, out CanaryTokenRecord? record);

    /// <summary>Registra o bloqueio de um IP até o instante informado.</summary>
    void BlockIp(string ipAddress, DateTimeOffset untilUtc);

    /// <summary>Indica (de memória) se o IP está atualmente bloqueado.</summary>
    bool IsIpBlocked(string ipAddress);
}

/// <summary>
/// Implementação em memória, thread-safe, do estado de Canary Credentials, com proteção contra exaustão de
/// memória (poda por TTL) e expiração automática. É o backend padrão (instância única / desenvolvimento) e também
/// serve de cache local para backends distribuídos.
/// </summary>
public sealed class InMemoryCanaryStateStore : ICanaryStateStore
{
    private const int MaxStoredTokens = 25_000;

    private readonly ConcurrentDictionary<string, CanaryTokenRecord> _tokens = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _blockedIps = new(StringComparer.Ordinal);
    private readonly TimeProvider _timeProvider;

    /// <summary>Inicializa o estado em memória.</summary>
    public InMemoryCanaryStateStore(TimeProvider? timeProvider = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public void SaveToken(CanaryTokenRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        if (_tokens.Count >= MaxStoredTokens)
        {
            PruneExpired(_timeProvider.GetUtcNow());
        }
        _tokens[record.Token] = record;
    }

    /// <inheritdoc />
    public bool TryGetToken(string token, out CanaryTokenRecord? record)
    {
        record = null;
        if (string.IsNullOrWhiteSpace(token))
        {
            return false;
        }

        if (_tokens.TryGetValue(token, out var stored))
        {
            if (stored.ExpiresAtUtc >= _timeProvider.GetUtcNow())
            {
                record = stored;
                return true;
            }
            _tokens.TryRemove(token, out _);
        }
        return false;
    }

    /// <inheritdoc />
    public void BlockIp(string ipAddress, DateTimeOffset untilUtc)
    {
        if (string.IsNullOrWhiteSpace(ipAddress) || ipAddress == "unknown")
        {
            return;
        }
        _blockedIps[ipAddress] = untilUtc;
    }

    /// <inheritdoc />
    public bool IsIpBlocked(string ipAddress)
    {
        if (string.IsNullOrWhiteSpace(ipAddress))
        {
            return false;
        }

        if (_blockedIps.TryGetValue(ipAddress, out var expiresAt))
        {
            if (expiresAt >= _timeProvider.GetUtcNow())
            {
                return true;
            }
            _blockedIps.TryRemove(ipAddress, out _);
        }
        return false;
    }

    private void PruneExpired(DateTimeOffset now)
    {
        foreach (var kv in _tokens)
        {
            if (kv.Value.ExpiresAtUtc < now)
            {
                _tokens.TryRemove(kv.Key, out _);
            }
        }
    }
}

/// <summary>
/// Cofre de Canary Credentials: emite tokens isca indistinguíveis de credenciais reais, inspeciona requisições
/// (cabeçalhos, cookies, query string e corpo compacto) em busca de reuso e aplica contenção de IP. Delega a
/// persistência do estado compartilhável a um <see cref="ICanaryStateStore"/> injetado (em memória por padrão,
/// ou backend distribuído como Postgres), mantendo todo o parsing centralizado no Core (DRY).
/// </summary>
/// <remarks>
/// <para>
/// <b>Papel na Arquitetura:</b> Núcleo de Cyber Deception (Goal Displacement) com detecção de reuso a 0% de falso
/// positivo, inclusive entre réplicas e após restart — qualquer token com o prefixo criptográfico isca é
/// intrinsecamente malicioso, independentemente de o registro estar presente no estado local.
/// </para>
/// <para>
/// <b>Padrão de Projeto / Princípio:</b> Repository / Honeytoken Registry (MITRE Engage — Lures &amp; Canary Tokens).
/// </para>
/// </remarks>
public sealed class CanaryCredentialStore : ICanaryCredentialStore
{
    private const int MaxInspectableBodyBytes = 16 * 1024;

    private static readonly string[] CandidateHeaders =
    [
        "Authorization",
        "X-API-Key",
        "X-Auth-Token",
        "X-Admin-Token",
        "X-Service-Token",
        "Api-Key"
    ];

    private readonly ICanaryStateStore _state;
    private readonly IOptions<KestrelWardOptions> _options;
    private readonly TimeProvider _timeProvider;

    /// <summary>
    /// Inicializa o cofre de Canary Credentials sobre o estado informado.
    /// </summary>
    public CanaryCredentialStore(
        ICanaryStateStore state,
        IOptions<KestrelWardOptions> options,
        TimeProvider? timeProvider = null)
    {
        _state = state ?? throw new ArgumentNullException(nameof(state));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public CanaryTokenRecord IssueToken(string ruleId, string triggerPath, string sourceIp)
    {
        var opts = _options.Value;
        var now = _timeProvider.GetUtcNow();

        var prefix = string.IsNullOrWhiteSpace(opts.CanaryTokenPrefix) ? "kw_canary_" : opts.CanaryTokenPrefix;
        var randomHex = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        var token = string.Concat(prefix, randomHex);
        var keyId = string.Concat("KW-KEY-", randomHex[..8].ToUpperInvariant());

        var record = new CanaryTokenRecord
        {
            Token = token,
            KeyId = keyId,
            RuleId = ruleId,
            TriggerPath = triggerPath,
            IssuedToIp = sourceIp,
            IssuedAtUtc = now,
            ExpiresAtUtc = now.AddMinutes(Math.Max(1, opts.CanaryTokenTtlMinutes))
        };

        _state.SaveToken(record);
        return record;
    }

    /// <inheritdoc />
    public bool TryMatchToken(string candidateToken, out CanaryTokenRecord? record)
    {
        record = null;
        if (string.IsNullOrWhiteSpace(candidateToken))
        {
            return false;
        }

        var trimmed = candidateToken.Trim();

        if (_state.TryGetToken(trimmed, out var stored))
        {
            record = stored;
            return true;
        }

        // Mesmo entre réplicas ou após restart, qualquer token carregando o prefixo criptográfico isca é intrinsecamente malicioso
        var prefix = string.IsNullOrWhiteSpace(_options.Value.CanaryTokenPrefix)
            ? "kw_canary_"
            : _options.Value.CanaryTokenPrefix;

        return trimmed.StartsWith(prefix, StringComparison.Ordinal) && trimmed.Length >= prefix.Length + 16;
    }

    /// <inheritdoc />
    public async Task<(bool Found, string? Token, string? Carrier, CanaryTokenRecord? Record)> TryExtractFromRequestAsync(
        HttpRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var prefix = string.IsNullOrWhiteSpace(_options.Value.CanaryTokenPrefix)
            ? "kw_canary_"
            : _options.Value.CanaryTokenPrefix;

        // 1. Cabeçalhos de autenticação / API keys
        foreach (var headerName in CandidateHeaders)
        {
            if (!request.Headers.TryGetValue(headerName, out var values))
            {
                continue;
            }

            foreach (var rawValue in values)
            {
                if (string.IsNullOrWhiteSpace(rawValue))
                {
                    continue;
                }

                var candidate = ExtractTokenFromHeaderValue(rawValue, prefix);
                if (candidate is not null && TryMatchToken(candidate, out var record))
                {
                    return (true, candidate, $"header:{headerName}", record);
                }
            }
        }

        // 2. Cookies
        foreach (var cookie in request.Cookies)
        {
            if (!string.IsNullOrWhiteSpace(cookie.Value) &&
                cookie.Value.Contains(prefix, StringComparison.Ordinal))
            {
                var candidate = ExtractEmbeddedToken(cookie.Value, prefix);
                if (candidate is not null && TryMatchToken(candidate, out var record))
                {
                    return (true, candidate, $"cookie:{cookie.Key}", record);
                }
            }
        }

        // 3. Query string
        foreach (var kv in request.Query)
        {
            foreach (var val in kv.Value)
            {
                if (!string.IsNullOrWhiteSpace(val) &&
                    val.Contains(prefix, StringComparison.Ordinal))
                {
                    var candidate = ExtractEmbeddedToken(val, prefix);
                    if (candidate is not null && TryMatchToken(candidate, out var record))
                    {
                        return (true, candidate, $"query:{kv.Key}", record);
                    }
                }
            }
        }

        // 4. Corpo compacto (JSON/form <= 16 KB) com buffering seguro para não quebrar o downstream
        if (request.ContentLength is > 0 and <= MaxInspectableBodyBytes &&
            (request.ContentType?.Contains("json", StringComparison.OrdinalIgnoreCase) == true ||
             request.ContentType?.Contains("form", StringComparison.OrdinalIgnoreCase) == true ||
             request.ContentType?.Contains("text", StringComparison.OrdinalIgnoreCase) == true))
        {
            request.EnableBuffering();
            request.Body.Position = 0;

            using var reader = new StreamReader(request.Body, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
            var body = await reader.ReadToEndAsync(cancellationToken);
            request.Body.Position = 0;

            if (body.Contains(prefix, StringComparison.Ordinal))
            {
                var candidate = ExtractEmbeddedToken(body, prefix);
                if (candidate is not null && TryMatchToken(candidate, out var record))
                {
                    return (true, candidate, "body", record);
                }
            }
        }

        return (false, null, null, null);
    }

    /// <inheritdoc />
    public void BlockIp(string ipAddress)
    {
        if (string.IsNullOrWhiteSpace(ipAddress) || ipAddress == "unknown")
        {
            return;
        }

        var until = _timeProvider.GetUtcNow().AddMinutes(Math.Max(1, _options.Value.IpBlockMinutes));
        _state.BlockIp(ipAddress, until);
    }

    /// <inheritdoc />
    public bool IsIpBlocked(string ipAddress) => _state.IsIpBlocked(ipAddress);

    private static string? ExtractTokenFromHeaderValue(string rawValue, string prefix)
    {
        var trimmed = rawValue.Trim();

        if (trimmed.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return trimmed["Bearer ".Length..].Trim();
        }

        if (trimmed.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(trimmed["Basic ".Length..].Trim()));
                return ExtractEmbeddedToken(decoded, prefix);
            }
            catch (FormatException)
            {
                return null;
            }
        }

        return ExtractEmbeddedToken(trimmed, prefix);
    }

    private static string? ExtractEmbeddedToken(string text, string prefix)
    {
        var idx = text.IndexOf(prefix, StringComparison.Ordinal);
        if (idx < 0)
        {
            return null;
        }

        var end = idx + prefix.Length;
        while (end < text.Length && IsTokenChar(text[end]))
        {
            end++;
        }

        return text[idx..end];
    }

    private static bool IsTokenChar(char ch) =>
        char.IsAsciiLetterOrDigit(ch) || ch is '_' or '-';
}
