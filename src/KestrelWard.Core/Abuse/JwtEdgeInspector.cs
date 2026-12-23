namespace KestrelWard.Core.Abuse;

using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using KestrelWard.Core.Configuration;

/// <summary>Resultado da inspeção estrutural de um JWT na borda.</summary>
public sealed record JwtInspection
{
    /// <summary>Nenhum JWT na requisição.</summary>
    public static readonly JwtInspection None = new();

    /// <summary>A requisição trouxe um token com formato de JWT (<c>eyJ...</c>).</summary>
    public bool IsJwt { get; init; }

    /// <summary>Algoritmo declarado no cabeçalho (ex.: <c>RS256</c>), quando legível.</summary>
    public string? Algorithm { get; init; }

    /// <summary>Chave do token para correlação em memória: SHA-256 truncado. O token em si nunca é guardado nem registrado.</summary>
    public string? TokenKey { get; init; }

    /// <summary>O <c>exp</c> já passou.</summary>
    public bool Expired { get; init; }

    /// <summary>Sinais estruturais encontrados (vazio quando o token parece íntegro).</summary>
    public IReadOnlyList<AbuseSignal> Signals { get; init; } = Array.Empty<AbuseSignal>();
}

/// <summary>
/// Inspeção estrutural de JWT (Etapa 10): sem chave e sem validar assinatura, procura o que nunca aparece em tráfego
/// legítimo (<c>alg=none</c>, chave injetada, <c>kid</c> com injeção, datas impossíveis, algoritmo inesperado).
/// </summary>
/// <remarks>
/// <para>
/// <b>Por que não validar a assinatura aqui:</b> a chave pertence ao IdP/backend, e a borda (o Gateway, por exemplo)
/// não deve conhecê-la. A rejeição de assinatura é inferida depois, pelo <c>401</c> do backend
/// (ver <see cref="AuthAbuseDetector"/>).
/// </para>
/// <para><b>Custo:</b> só memória, com teto de tamanho do token; nenhuma alocação quando não há <c>Authorization: Bearer</c>.</para>
/// </remarks>
public static class JwtEdgeInspector
{
    private const int MaxTokenLength = 16 * 1024;
    private static readonly string[] KidInjectionMarkers =
    {
        "..", "\\", "'", "\"", ";", "|", "`", "$(", "\0", "%", "<", ">", " ", "/dev/", "/etc/", "/proc/",
    };

    /// <summary>Extrai e inspeciona o token de um valor de cabeçalho <c>Authorization</c>.</summary>
    /// <param name="authorization">Valor bruto do cabeçalho (pode ser vazio).</param>
    /// <param name="options">Opções de abuso de autenticação.</param>
    /// <param name="nowUtc">Instante de referência.</param>
    public static JwtInspection InspectAuthorizationHeader(string? authorization, AuthAbuseOptions options, DateTimeOffset nowUtc)
    {
        if (string.IsNullOrEmpty(authorization) || !authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return JwtInspection.None;
        }

        var token = authorization.AsSpan(7).Trim();
        return token.StartsWith("eyJ", StringComparison.Ordinal) ? Inspect(token.ToString(), options, nowUtc) : JwtInspection.None;
    }

    /// <summary>Inspeciona um token compacto (<c>header.payload.signature</c>).</summary>
    public static JwtInspection Inspect(string token, AuthAbuseOptions options, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrEmpty(token))
        {
            return JwtInspection.None;
        }

        var key = TokenKeyOf(token);
        if (token.Length > MaxTokenLength)
        {
            return Malformed(key);
        }

        var parts = token.Split('.');
        if (parts.Length == 5)
        {
            // JWE (cifrado): o conteúdo não é legível na borda.
            return new JwtInspection { IsJwt = true, TokenKey = key };
        }

        if (parts.Length != 3)
        {
            return Malformed(key);
        }

        var header = DecodeJson(parts[0]);
        var payload = DecodeJson(parts[1]);
        if (header is null || payload is null)
        {
            return Malformed(key);
        }

        var signals = new List<AbuseSignal>(2);
        var alg = header.Value.TryGetProperty("alg", out var algEl) && algEl.ValueKind == JsonValueKind.String
            ? algEl.GetString()
            : null;

        if (string.IsNullOrWhiteSpace(alg) || alg.Equals("none", StringComparison.OrdinalIgnoreCase) || parts[2].Length == 0)
        {
            signals.Add(AuthAbuseSignals.JwtNone);
        }
        else if (options.ExpectedJwtAlgorithms.Count > 0 &&
                 !options.ExpectedJwtAlgorithms.Contains(alg, StringComparer.OrdinalIgnoreCase))
        {
            signals.Add(AuthAbuseSignals.JwtAlgConfusion);
        }

        if (header.Value.TryGetProperty("kid", out var kidEl) && kidEl.ValueKind == JsonValueKind.String &&
            IsSuspiciousKid(kidEl.GetString()))
        {
            signals.Add(AuthAbuseSignals.JwtKidInjection);
        }

        if (HasInjectedKey(header.Value, options))
        {
            signals.Add(AuthAbuseSignals.JwtKeyInjection);
        }

        var now = nowUtc.ToUnixTimeSeconds();
        var expired = false;
        if (TryGetUnix(payload.Value, "exp", out var exp))
        {
            expired = exp < now;
            if (now - exp > Math.Max(1, options.StaleJwtDays) * 86_400L)
            {
                signals.Add(AuthAbuseSignals.JwtStale);
            }
        }

        if ((TryGetUnix(payload.Value, "iat", out var iat) && iat - now > 86_400L) ||
            (TryGetUnix(payload.Value, "nbf", out var nbf) && nbf - now > 365L * 86_400L))
        {
            signals.Add(AuthAbuseSignals.JwtTimeForged);
        }

        return new JwtInspection
        {
            IsJwt = true,
            Algorithm = alg is { Length: <= 16 } ? alg : null,
            TokenKey = key,
            Expired = expired,
            Signals = signals,
        };
    }

    private static JwtInspection Malformed(string key) =>
        new() { IsJwt = true, TokenKey = key, Signals = new[] { AuthAbuseSignals.JwtMalformed } };

    private static bool IsSuspiciousKid(string? kid)
    {
        if (string.IsNullOrEmpty(kid))
        {
            return false;
        }

        foreach (var marker in KidInjectionMarkers)
        {
            if (kid.Contains(marker, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasInjectedKey(JsonElement header, AuthAbuseOptions options)
    {
        if (header.TryGetProperty("jwk", out _))
        {
            return true;
        }

        foreach (var name in new[] { "jku", "x5u" })
        {
            if (!header.TryGetProperty(name, out var el))
            {
                continue;
            }

            if (el.ValueKind != JsonValueKind.String ||
                !Uri.TryCreate(el.GetString(), UriKind.Absolute, out var uri) ||
                uri.Scheme != Uri.UriSchemeHttps ||
                !options.TrustedJwksHosts.Contains(uri.Host, StringComparer.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryGetUnix(JsonElement payload, string name, out long value)
    {
        value = 0;
        if (!payload.TryGetProperty(name, out var el) || el.ValueKind != JsonValueKind.Number)
        {
            return false;
        }

        if (el.TryGetInt64(out value))
        {
            return true;
        }

        if (el.TryGetDouble(out var d) && double.IsFinite(d))
        {
            value = (long)Math.Clamp(d, long.MinValue / 2, long.MaxValue / 2);
            return true;
        }

        return false;
    }

    private static JsonElement? DecodeJson(string segment)
    {
        if (segment.Length == 0 || segment.Length > MaxTokenLength)
        {
            return null;
        }

        // Base64url -> Base64 padrão (net8 não tem System.Buffers.Text.Base64Url).
        var padded = (segment.Length + 3) & ~3;
        var chars = ArrayPool<char>.Shared.Rent(padded);
        var bytes = ArrayPool<byte>.Shared.Rent(padded);
        try
        {
            for (var i = 0; i < segment.Length; i++)
            {
                var c = segment[i];
                chars[i] = c switch { '-' => '+', '_' => '/', _ => c };
            }

            for (var i = segment.Length; i < padded; i++)
            {
                chars[i] = '=';
            }

            if (!Convert.TryFromBase64Chars(chars.AsSpan(0, padded), bytes, out var written))
            {
                return null;
            }

            using var doc = JsonDocument.Parse(bytes.AsMemory(0, written), new JsonDocumentOptions { MaxDepth = 16 });
            return doc.RootElement.ValueKind == JsonValueKind.Object ? doc.RootElement.Clone() : null;
        }
        catch (JsonException)
        {
            return null;
        }
        finally
        {
            ArrayPool<char>.Shared.Return(chars);
            ArrayPool<byte>.Shared.Return(bytes);
        }
    }

    private static string TokenKeyOf(string token)
    {
        Span<byte> hash = stackalloc byte[32];
        var max = Encoding.UTF8.GetMaxByteCount(Math.Min(token.Length, MaxTokenLength));
        var buffer = ArrayPool<byte>.Shared.Rent(max);
        try
        {
            var n = Encoding.UTF8.GetBytes(token.AsSpan(0, Math.Min(token.Length, MaxTokenLength)), buffer);
            SHA256.HashData(buffer.AsSpan(0, n), hash);
            return Convert.ToHexString(hash[..16]);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}
