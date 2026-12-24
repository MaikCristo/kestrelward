namespace KestrelWard.Core.Abuse;

using Microsoft.AspNetCore.Http;
using KestrelWard.Core.Configuration;

/// <summary>
/// Heurística de CSRF na borda (Etapa 17): uma mutação (<c>POST</c>/<c>PUT</c>/<c>PATCH</c>/<c>DELETE</c>) que carrega
/// cookie de sessão e cuja origem declarada (<c>Origin</c>, ou o <c>Referer</c> na falta dele) não bate com a origem da
/// aplicação é a forma clássica de CSRF.
/// </summary>
/// <remarks>
/// <para>
/// <b>Honestidade do escopo.</b> Isto é um sinal de <b>visibilidade</b>, não uma defesa: a defesa real é o cookie
/// <c>SameSite</c> e o token antiforgery do app. O sinal é <b>só de alerta</b> (<see cref="AbuseSignal.AlertOnly"/>),
/// porque a requisição parte do navegador da <i>vítima</i> — pontuar ou bloquear a origem seria punir quem foi atacado.
/// </para>
/// <para>
/// <b>Por que exigir cookie.</b> O CSRF explora credenciais que o navegador anexa sozinho (cookie de sessão). Uma API
/// que só aceita <c>Authorization: Bearer</c> não é alvo de CSRF, porque o site do atacante não consegue forjar esse
/// cabeçalho; por isso requisições sem cookie são ignoradas, o que evita ruído em APIs puras.
/// </para>
/// <para>
/// <b>Comparação por host.</b> Compara apenas o host (ignora esquema e porta) para não gerar falso positivo atrás de um
/// proxy que termina TLS (onde o <c>Origin</c> diz <c>https</c> e a borda vê <c>http</c>), ainda pegando o caso real de
/// CSRF, em que o atacante está num domínio totalmente diferente. Origens legítimas em outro domínio (um SPA separado)
/// devem ser listadas em <see cref="AuthAbuseOptions.CsrfTrustedOrigins"/>.
/// </para>
/// </remarks>
public static class CsrfEdgeInspector
{
    private static readonly string[] SafeMethods = { "GET", "HEAD", "OPTIONS", "TRACE" };

    /// <summary>
    /// Avalia a requisição e devolve <see cref="AuthAbuseSignals.Csrf"/> quando ela parece uma mutação cross-origin com
    /// cookie de sessão, ou <c>null</c> caso contrário.
    /// </summary>
    /// <param name="request">A requisição HTTP em avaliação.</param>
    /// <param name="cfg">Configuração da seção <c>KestrelWard:AuthAbuse</c>.</param>
    public static AbuseSignal? Inspect(HttpRequest request, AuthAbuseOptions cfg)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(cfg);

        if (!cfg.CsrfDetectionEnabled || IsSafeMethod(request.Method))
        {
            return null;
        }

        // CSRF ataca sessões por cookie; sem cookie, o site do atacante não teria credencial para anexar.
        if (request.Cookies.Count == 0)
        {
            return null;
        }

        var selfHost = request.Host.Host;
        if (string.IsNullOrEmpty(selfHost))
        {
            // Sem Host não dá para saber a origem da aplicação; não arrisca falso positivo.
            return null;
        }

        var claimedHost = HostOf(request.Headers["Origin"].ToString())
            ?? HostOf(request.Headers["Referer"].ToString());

        if (claimedHost is null)
        {
            // Nem Origin nem Referer: muitos clientes legítimos os omitem; só marca se explicitamente pedido.
            return cfg.CsrfFlagMissingOriginReferer ? AuthAbuseSignals.Csrf : null;
        }

        if (HostEquals(claimedHost, selfHost))
        {
            return null;
        }

        foreach (var trusted in cfg.CsrfTrustedOrigins)
        {
            var trustedHost = HostOf(trusted) ?? trusted;
            if (HostEquals(claimedHost, trustedHost))
            {
                return null;
            }
        }

        return AuthAbuseSignals.Csrf;
    }

    private static bool IsSafeMethod(string method)
    {
        foreach (var safe in SafeMethods)
        {
            if (string.Equals(method, safe, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Extrai só o host de um valor de <c>Origin</c>, <c>Referer</c> ou de uma origem confiável configurada. Aceita a
    /// forma completa (<c>https://app.exemplo.com:8443/x</c>) e o host nu (<c>app.exemplo.com</c>). O <c>Origin: null</c>
    /// (origem opaca) devolve o literal <c>"null"</c>, que não casa com nenhum host e, portanto, é tratado como suspeito.
    /// </summary>
    private static string? HostOf(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        value = value.Trim();
        if (Uri.TryCreate(value, UriKind.Absolute, out var uri))
        {
            return uri.Host;
        }

        if (string.Equals(value, "null", StringComparison.OrdinalIgnoreCase))
        {
            return "null";
        }

        // Host nu (com porta e/ou caminho eventuais): corta no primeiro '/', ':' ou whitespace.
        var end = value.IndexOfAny(new[] { '/', ':', ' ', '\t' });
        var host = end >= 0 ? value[..end] : value;
        return host.Length == 0 ? null : host;
    }

    private static bool HostEquals(string a, string b) =>
        string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
}
