namespace KestrelWard.Core.Abuse;

/// <summary>
/// Sinal comportamental de abuso de autenticação ou de API (Etapa 10), entregue ao motor de resposta graduada.
/// </summary>
/// <param name="Id">Identificador estável do sinal (ex.: <c>KW-AUTH-BRUTEFORCE</c>).</param>
/// <param name="SeverityId">Severidade OCSF (1–5). Define os pontos somados ao ator, na mesma escala das assinaturas.</param>
/// <param name="MayBlock">
/// O sinal pode contar para o bloqueio desta requisição. Sinais de contexto (ex.: JWT malformado) só somam ao ator.
/// </param>
/// <param name="AlertOnly">
/// O sinal não pontua nenhum ator e só gera alerta. Usado quando a borda não sabe quem é o atacante (sessão usada de
/// várias origens, ataque distribuído a uma conta, onda global de falhas de login).
/// </param>
/// <param name="Cwe">CWE associado.</param>
/// <param name="MitreAttackId">Técnica MITRE ATT&amp;CK associada.</param>
/// <param name="Title">Descrição curta, legível pelo SOC.</param>
public sealed record AbuseSignal(
    string Id,
    int SeverityId,
    bool MayBlock,
    bool AlertOnly,
    string Cwe,
    string MitreAttackId,
    string Title);

/// <summary>
/// Catálogo dos sinais de abuso de autenticação/API emitidos pelo <see cref="AuthAbuseDetector"/>.
/// </summary>
/// <remarks>
/// A severidade segue o grau de certeza: um <c>alg=none</c> não acontece por acidente (5), enquanto um JWT
/// malformado pode ser bug de cliente (2). Sinais que a borda não consegue atribuir a um ator são só de alerta.
/// </remarks>
public static class AuthAbuseSignals
{
    private static readonly Lazy<IReadOnlyDictionary<string, AbuseSignal>> Index = new(() =>
        typeof(AuthAbuseSignals)
            .GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
            .Where(f => f.FieldType == typeof(AbuseSignal))
            .Select(f => (AbuseSignal)f.GetValue(null)!)
            .ToDictionary(s => s.Id, StringComparer.Ordinal));

    /// <summary>Todos os sinais do catálogo, por id.</summary>
    public static IReadOnlyDictionary<string, AbuseSignal> ById => Index.Value;

    /// <summary>JWT sem assinatura (<c>alg=none</c> ou segmento de assinatura vazio).</summary>
    public static readonly AbuseSignal JwtNone = new(
        "KW-AUTH-JWT-NONE", 5, MayBlock: true, AlertOnly: false, "CWE-347", "T1606",
        "JWT sem assinatura (alg=none): tentativa de forjar identidade");

    /// <summary>Algoritmo do JWT fora da lista esperada (ex.: HS256 contra uma API RS256).</summary>
    public static readonly AbuseSignal JwtAlgConfusion = new(
        "KW-AUTH-JWT-ALG-CONFUSION", 4, MayBlock: true, AlertOnly: false, "CWE-327", "T1606",
        "Algoritmo de JWT inesperado: possível confusão de algoritmo (RS256→HS256)");

    /// <summary>Cabeçalho <c>kid</c> com travessia de caminho ou metacaracteres de injeção.</summary>
    public static readonly AbuseSignal JwtKidInjection = new(
        "KW-AUTH-JWT-KID-INJECTION", 5, MayBlock: true, AlertOnly: false, "CWE-22", "T1606",
        "Injeção no cabeçalho kid do JWT (travessia de caminho/SQL/comando)");

    /// <summary>JWT que traz a própria chave de verificação (<c>jwk</c>) ou aponta para uma (<c>jku</c>/<c>x5u</c>) não confiável.</summary>
    public static readonly AbuseSignal JwtKeyInjection = new(
        "KW-AUTH-JWT-KEY-INJECTION", 5, MayBlock: true, AlertOnly: false, "CWE-347", "T1606",
        "JWT com chave de verificação injetada (jwk embutido ou jku/x5u não confiável)");

    /// <summary>Datas do JWT impossíveis (<c>iat</c>/<c>nbf</c> no futuro distante).</summary>
    public static readonly AbuseSignal JwtTimeForged = new(
        "KW-AUTH-JWT-TIME-FORGED", 4, MayBlock: true, AlertOnly: false, "CWE-345", "T1606",
        "JWT com datas forjadas (emitido no futuro)");

    /// <summary>JWT vencido há muito tempo sendo reapresentado.</summary>
    public static readonly AbuseSignal JwtStale = new(
        "KW-AUTH-JWT-STALE", 3, MayBlock: false, AlertOnly: false, "CWE-613", "T1550.001",
        "JWT vencido há muito tempo reapresentado (token antigo ou vazado)");

    /// <summary>Token com formato de JWT, mas malformado.</summary>
    public static readonly AbuseSignal JwtMalformed = new(
        "KW-AUTH-JWT-MALFORMED", 2, MayBlock: false, AlertOnly: false, "CWE-20", "T1606",
        "JWT malformado (adulteração ou fuzzing de token)");

    /// <summary>Vários JWTs distintos, ainda válidos, rejeitados pelo backend para o mesmo ator.</summary>
    public static readonly AbuseSignal TokenForgery = new(
        "KW-AUTH-TOKEN-FORGERY", 4, MayBlock: true, AlertOnly: false, "CWE-347", "T1606",
        "Vários JWTs válidos no formato, mas rejeitados pelo backend: forja ou adulteração de token");

    /// <summary>O mesmo JWT, ainda não vencido e já rejeitado, reapresentado várias vezes.</summary>
    public static readonly AbuseSignal TokenReplay = new(
        "KW-AUTH-TOKEN-REPLAY", 3, MayBlock: false, AlertOnly: false, "CWE-294", "T1550.001",
        "Replay de token rejeitado (revogado ou roubado)");

    /// <summary>O mesmo token aceito a partir de muitas origens distintas.</summary>
    public static readonly AbuseSignal TokenMultiOrigin = new(
        "KW-AUTH-TOKEN-MULTI-ORIGIN", 4, MayBlock: false, AlertOnly: true, "CWE-384", "T1550.001",
        "Mesmo token aceito de muitas origens: possível sequestro ou compartilhamento de sessão");

    /// <summary>Força bruta: muitas falhas de login do mesmo ator.</summary>
    public static readonly AbuseSignal BruteForce = new(
        "KW-AUTH-BRUTEFORCE", 4, MayBlock: true, AlertOnly: false, "CWE-307", "T1110.001",
        "Força bruta de login a partir do mesmo ator");

    /// <summary>Login bem-sucedido logo após uma rajada de falhas do mesmo ator: a força bruta pode ter funcionado.</summary>
    public static readonly AbuseSignal BruteForceSuccess = new(
        "KW-AUTH-BRUTEFORCE-SUCCESS", 5, MayBlock: false, AlertOnly: false, "CWE-307", "T1078",
        "Login bem-sucedido após rajada de falhas: possível conta comprometida");

    /// <summary>Credential stuffing: falhas em muitas contas distintas a partir do mesmo ator.</summary>
    public static readonly AbuseSignal CredentialStuffing = new(
        "KW-AUTH-STUFFING", 5, MayBlock: true, AlertOnly: false, "CWE-307", "T1110.004",
        "Credential stuffing: falhas de login em muitas contas a partir do mesmo ator");

    /// <summary>Uma conta com falhas a partir de muitos atores.</summary>
    public static readonly AbuseSignal TargetedAccount = new(
        "KW-AUTH-ACCOUNT-TARGETED", 4, MayBlock: false, AlertOnly: true, "CWE-307", "T1110.003",
        "Ataque distribuído a uma conta (falhas a partir de muitos atores)");

    /// <summary>Onda global de falhas de login.</summary>
    public static readonly AbuseSignal StuffingWave = new(
        "KW-AUTH-STUFFING-WAVE", 4, MayBlock: false, AlertOnly: true, "CWE-307", "T1110.004",
        "Onda de falhas de login acima do normal (credential stuffing distribuído)");

    /// <summary>Enumeração de objetos com predominância de respostas negadas (IDOR/BOLA).</summary>
    public static readonly AbuseSignal ApiEnumeration = new(
        "KW-API-ENUM", 4, MayBlock: true, AlertOnly: false, "CWE-639", "T1190",
        "Enumeração de IDs na API com respostas negadas (tentativa de IDOR/BOLA)");

    /// <summary>Varredura de objetos em volume, mesmo com sucesso (possível BOLA explorado).</summary>
    public static readonly AbuseSignal ApiScrape = new(
        "KW-API-SCRAPE", 3, MayBlock: false, AlertOnly: false, "CWE-639", "T1119",
        "Varredura de objetos em volume na mesma rota (possível BOLA explorado ou scraping)");

    /// <summary>
    /// Corrida de IDs <b>consecutivos</b> na mesma rota com respostas negadas: sondagem deliberada de IDOR/BOLA, mais
    /// específica que a enumeração por volume (<see cref="ApiEnumeration"/>). Pontua o ator, mas não bloqueia sozinho.
    /// </summary>
    public static readonly AbuseSignal ApiBola = new(
        "KW-API-BOLA", 4, MayBlock: false, AlertOnly: false, "CWE-639", "T1190",
        "Varredura de IDs sequenciais com respostas negadas: sondagem de IDOR/BOLA");

    /// <summary>
    /// Mutação <c>cross-origin</c> portando cookie de sessão, com <c>Origin</c>/<c>Referer</c> fora da origem da
    /// aplicação: forma clássica de CSRF. <b>Só alerta</b>: a requisição parte do navegador da vítima, então a borda
    /// nunca pontua nem bloqueia esse ator (seria punir a vítima). O SameSite do cookie e o antiforgery do app
    /// continuam sendo a defesa real; este sinal só dá visibilidade.
    /// </summary>
    public static readonly AbuseSignal Csrf = new(
        "KW-AUTH-CSRF", 3, MayBlock: false, AlertOnly: true, "CWE-352", "T1189",
        "Mutação cross-origin com cookie de sessão e Origin/Referer não confiável: possível CSRF");
}
