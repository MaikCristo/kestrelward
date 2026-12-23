namespace KestrelWard.Core.Detection;

using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Inspetor de VAZAMENTOS na resposta (Etapa 17): detecta stack-trace / mensagens de erro internas, formatos de
/// segredo e cabeçalhos perigosos (CORS curinga com credenciais, divulgação de versão) que estejam <b>saindo</b> para
/// o cliente.
/// </summary>
/// <remarks>
/// <para><b>Somente alerta:</b> a resposta já foi gerada pelo backend; este inspetor <b>não a altera nem bloqueia</b>.
/// Ele só emite achados (<c>response_findings</c>) para a telemetria, para o operador corrigir a origem.</para>
/// <para><b>Honestidade:</b> os padrões são de <b>alta precisão</b> (poucos falsos-positivos) e, por isso, de recall
/// limitado — não substituem revisão de código nem gestão de segredos. O corpo é inspecionado apenas nos primeiros
/// bytes capturados (ver <c>MaxResponseInspectionBytes</c>); vazamentos no fim de respostas grandes podem escapar.</para>
/// <para><b>Privacidade:</b> os achados carregam só o <b>código</b> do indicador — nunca o segredo ou o texto casado.</para>
/// </remarks>
public static class ResponseLeakInspector
{
    /// <summary>Stack-trace / erro interno (.NET, Java, Python, Node) ou erro de SGBD vazado na resposta.</summary>
    public const string StackTrace = "KW-RESP-STACKTRACE";

    /// <summary>Formato de segredo (chave de API, chave privada, string de conexão) na resposta.</summary>
    public const string SecretLeak = "KW-RESP-SECRET";

    /// <summary>CORS curinga (<c>*</c>) combinado com credenciais — configuração perigosa.</summary>
    public const string CorsWildcardWithCredentials = "KW-RESP-CORS-WILDCARD-CREDS";

    /// <summary>Divulgação de versão/stack via cabeçalho (<c>Server</c>, <c>X-Powered-By</c>, <c>X-AspNet-Version</c>).</summary>
    public const string InfoDisclosureHeader = "KW-RESP-INFO-DISCLOSURE";

    private static readonly RegexOptions Opts =
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    private static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(50);

    // Marcadores literais de stack-trace/erro interno (baratos, sem regex).
    private static readonly string[] StackTraceMarkers =
    {
        "   at ",                 // .NET / Java stack frame
        ".cs:line ",              // .NET source line
        "stacktrace",
        "traceback (most recent call last)", // Python
        "at java.",
        "java.lang.",
        "org.springframework.",
        "system.nullreferenceexception",
        "system.data.sqlclient",
        "microsoft.data.sqlclient",
        "npgsql.",
        "you have an error in your sql syntax", // MySQL
        "unclosed quotation mark after the character string", // MSSQL
        "psqlexception",
        "at object.<anonymous>",  // Node
        "node:internal/",
    };

    // Formatos de segredo de alta precisão. O VALOR nunca é retornado — só o código do achado.
    private static readonly Regex[] SecretPatterns =
    {
        new(@"AKIA[0-9A-Z]{16}", Opts, Timeout),                                   // AWS access key id
        new(@"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----", Opts, Timeout), // chave privada
        new(@"AIza[0-9A-Za-z_\-]{35}", Opts, Timeout),                             // Google API key
        new(@"xox[baprs]-[0-9A-Za-z\-]{10,}", Opts, Timeout),                      // Slack token
        new(@"gh[pousr]_[0-9A-Za-z]{36}", Opts, Timeout),                          // GitHub token
        new(@"eyJ[0-9A-Za-z_\-]{10,}\.eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}", Opts, Timeout), // JWT
        new(@"(?:password|senha|pwd)\s*=\s*[^\s;""']{3,}\s*;?\s*(?:server|host|data source|database)\s*=", Opts, Timeout), // connstring
    };

    /// <summary>Inspeciona cabeçalhos e (opcionalmente) o corpo capturado; retorna os códigos de achado, sem duplicatas.</summary>
    public static IReadOnlyList<string> Inspect(IHeaderDictionary? responseHeaders, string? capturedBody)
    {
        List<string>? findings = null;

        InspectHeaders(responseHeaders, ref findings);

        if (!string.IsNullOrEmpty(capturedBody))
        {
            if (HasStackTrace(capturedBody))
            {
                Add(ref findings, StackTrace);
            }

            if (HasSecret(capturedBody))
            {
                Add(ref findings, SecretLeak);
            }
        }

        return findings is null ? Array.Empty<string>() : findings;
    }

    private static void InspectHeaders(IHeaderDictionary? headers, ref List<string>? findings)
    {
        if (headers is null)
        {
            return;
        }

        var acao = headers["Access-Control-Allow-Origin"].ToString();
        var acac = headers["Access-Control-Allow-Credentials"].ToString();
        if (acao == "*" && string.Equals(acac, "true", StringComparison.OrdinalIgnoreCase))
        {
            Add(ref findings, CorsWildcardWithCredentials);
        }

        if (HasVersionDisclosure(headers["Server"].ToString())
            || headers.ContainsKey("X-Powered-By")
            || headers.ContainsKey("X-AspNet-Version")
            || headers.ContainsKey("X-AspNetMvc-Version"))
        {
            Add(ref findings, InfoDisclosureHeader);
        }
    }

    // "Server: Kestrel" sozinho não divulga versão; "Server: Apache/2.4.41" sim.
    private static bool HasVersionDisclosure(string server) =>
        !string.IsNullOrEmpty(server) && server.Contains('/') && server.Any(char.IsDigit);

    private static bool HasStackTrace(string body)
    {
        foreach (var marker in StackTraceMarkers)
        {
            if (body.Contains(marker, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasSecret(string body)
    {
        foreach (var pattern in SecretPatterns)
        {
            try
            {
                if (pattern.IsMatch(body))
                {
                    return true;
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // Entrada patológica: ignora este padrão, não impacta a resposta.
            }
        }

        return false;
    }

    private static void Add(ref List<string>? findings, string code)
    {
        findings ??= new List<string>(1);
        if (!findings.Contains(code))
        {
            findings.Add(code);
        }
    }
}
