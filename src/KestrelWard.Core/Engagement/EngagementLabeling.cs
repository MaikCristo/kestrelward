namespace KestrelWard.Core.Engagement;

using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Telemetry;

/// <summary>
/// Rótulo de engajamento resolvido para uma requisição: indica se um token de engajamento foi
/// apresentado (<see cref="Present"/>) e se sua assinatura foi criptograficamente verificada
/// (<see cref="Verified"/>), além do identificador reivindicado do engajamento.
/// </summary>
/// <remarks>
/// É <b>somente telemetria</b>: ver <see cref="Configuration.EngagementLabelingOptions"/>. Nunca deve
/// ser usado para alterar decisões de bloqueio/deception.
/// </remarks>
public sealed record EngagementLabel(bool Present, bool Verified, string? EngagementId)
{
    /// <summary>Ausência de qualquer claim de engajamento (tráfego real não rotulado).</summary>
    public static readonly EngagementLabel None = new(Present: false, Verified: false, EngagementId: null);

    /// <summary>Chave usada para propagar o rótulo via <see cref="HttpContext.Items"/> entre middleware e handler.</summary>
    public const string HttpContextItemKey = "__KestrelWard.EngagementLabel";

    /// <summary>
    /// Verdadeiro apenas quando o claim está presente <b>e</b> verificado — o rótulo confiável do dataset
    /// (ground-truth de "tráfego de simulação de ataque autorizada").
    /// </summary>
    public bool IsAuthorizedTest => Present && Verified;

    /// <summary>Projeta o rótulo para o bloco OCSF, ou <c>null</c> quando não há claim (tráfego não rotulado).</summary>
    public OcsfEngagement? ToOcsf() =>
        Present ? new OcsfEngagement(Present, Verified, EngagementId, IsAuthorizedTest) : null;

    /// <summary>Recupera o rótulo previamente resolvido e propagado via <see cref="HttpContext.Items"/>.</summary>
    public static EngagementLabel FromContext(HttpContext context)
    {
        if (context?.Items is not null &&
            context.Items.TryGetValue(HttpContextItemKey, out var value) &&
            value is EngagementLabel label)
        {
            return label;
        }

        return None;
    }
}

/// <summary>
/// Contrato do resolvedor de rótulo de engajamento a partir da requisição HTTP.
/// </summary>
public interface IEngagementLabeler
{
    /// <summary>Resolve o rótulo de engajamento da requisição atual (nunca lança; retorna <see cref="EngagementLabel.None"/> no pior caso).</summary>
    EngagementLabel Resolve(HttpContext context);
}

/// <summary>
/// Resolvedor padrão baseado em token assinado com HMAC-SHA256 e expiração.
/// </summary>
/// <remarks>
/// <para>
/// <b>Formato do token</b> (header <c>X-KestrelWard-Engagement</c>): <c>v1.&lt;id&gt;.&lt;expiryUnix&gt;.&lt;b64url(hmac)&gt;</c>,
/// onde a assinatura cobre exatamente <c>v1.&lt;id&gt;.&lt;expiryUnix&gt;</c>. O <c>&lt;id&gt;</c> não contém pontos
/// (restrito a <c>[A-Za-z0-9_-]</c>), tornando a separação inequívoca.
/// </para>
/// <para>
/// <b>Fail-safe:</b> qualquer formato inválido, assinatura divergente, token expirado ou chave não configurada
/// resulta em um rótulo <b>presente porém não verificado</b> (ou <see cref="EngagementLabel.None"/> se ausente) —
/// nunca uma exceção no hot-path. A comparação de assinatura é de tempo constante.
/// </para>
/// </remarks>
public sealed class HmacEngagementLabeler : IEngagementLabeler
{
    private const string TokenVersion = "v1";
    private readonly IOptions<KestrelWardOptions> _options;

    /// <summary>Inicializa o resolvedor com as opções do KestrelWard.</summary>
    public HmacEngagementLabeler(IOptions<KestrelWardOptions> options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    /// <inheritdoc />
    public EngagementLabel Resolve(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var cfg = _options.Value.Engagement;
        if (!cfg.Enabled)
        {
            return EngagementLabel.None;
        }

        var raw = context.Request.Headers[cfg.HeaderName].FirstOrDefault();
        if (string.IsNullOrWhiteSpace(raw))
        {
            return EngagementLabel.None;
        }

        // Claim presente a partir daqui.
        var parts = raw.Split('.');
        if (parts.Length != 4 || !string.Equals(parts[0], TokenVersion, StringComparison.Ordinal))
        {
            return new EngagementLabel(Present: true, Verified: false, EngagementId: null);
        }

        var engagementId = SanitizeId(parts[1], cfg.MaxEngagementIdLength);

        // Sem chave configurada: nunca é possível verificar (presente, não verificado).
        if (string.IsNullOrEmpty(cfg.SigningKey))
        {
            return new EngagementLabel(Present: true, Verified: false, EngagementId: engagementId);
        }

        if (!long.TryParse(parts[2], out var expiryUnix))
        {
            return new EngagementLabel(Present: true, Verified: false, EngagementId: engagementId);
        }

        var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (expiryUnix < nowUnix - cfg.ClockSkewSeconds)
        {
            // Token expirado: evita rotular tráfego não relacionado com um token antigo reaproveitado.
            return new EngagementLabel(Present: true, Verified: false, EngagementId: engagementId);
        }

        var signingInput = $"{parts[0]}.{parts[1]}.{parts[2]}";
        var expectedSig = ComputeHmacBase64Url(cfg.SigningKey, signingInput);
        var verified = FixedTimeStringEquals(expectedSig, parts[3]);

        return new EngagementLabel(Present: true, Verified: verified, EngagementId: engagementId);
    }

    private static string SanitizeId(string raw, int maxLen)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return "unknown";
        }

        var cap = Math.Max(1, maxLen);
        var sb = new StringBuilder(Math.Min(raw.Length, cap));
        foreach (var ch in raw)
        {
            if (sb.Length >= cap)
            {
                break;
            }

            if (char.IsLetterOrDigit(ch) || ch is '-' or '_')
            {
                sb.Append(ch);
            }
        }

        return sb.Length == 0 ? "unknown" : sb.ToString();
    }

    private static string ComputeHmacBase64Url(string key, string message)
    {
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(key));
        var hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(message));
        return Convert.ToBase64String(hash).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private static bool FixedTimeStringEquals(string a, string b)
    {
        var ba = Encoding.UTF8.GetBytes(a);
        var bb = Encoding.UTF8.GetBytes(b);
        return CryptographicOperations.FixedTimeEquals(ba, bb);
    }
}
