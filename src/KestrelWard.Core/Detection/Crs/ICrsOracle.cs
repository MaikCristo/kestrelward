namespace KestrelWard.Core.Detection.Crs;

using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Requisição a avaliar pelo oráculo CRS externo (o sidecar em Go). Carrega só o necessário para a avaliação de WAF.
/// </summary>
/// <param name="Method">Método HTTP (ex.: <c>GET</c>).</param>
/// <param name="Uri">Caminho + query crus (ex.: <c>/busca?q=...</c>).</param>
/// <param name="Headers">Cabeçalhos relevantes (ex.: <c>User-Agent</c>). Nunca inclua segredos/credenciais reais.</param>
/// <param name="Body">Corpo da requisição, se houver.</param>
public sealed record CrsOracleRequest(
    string Method,
    string Uri,
    IReadOnlyDictionary<string, string> Headers,
    string? Body);

/// <summary>
/// Veredito do oráculo CRS externo para uma requisição.
/// </summary>
/// <param name="Available">
/// <c>true</c> se o sidecar respondeu; <c>false</c> quando ele está indisponível (timeout, erro, desligado) e o veredito
/// é o <b>fallback fail-open</b> — o KestrelWard segue com o motor local, nunca derruba a requisição por indisponibilidade.
/// </param>
/// <param name="Blocked">Se o motor CRS do sidecar bloquearia a requisição.</param>
/// <param name="AnomalyScore">Score de anomalia do CRS (quando o sidecar o expõe; 0 caso contrário).</param>
/// <param name="MatchedRuleIds">Ids das regras do CRS que dispararam (ex.: <c>942100</c>, <c>libinjection-sqli</c>).</param>
/// <param name="Messages">Mensagens das regras (diagnóstico; nunca carregam valores sensíveis da requisição).</param>
public sealed record CrsOracleVerdict(
    bool Available,
    bool Blocked,
    int AnomalyScore,
    IReadOnlyList<string> MatchedRuleIds,
    IReadOnlyList<string> Messages)
{
    /// <summary>Veredito de indisponibilidade (fail-open): o sidecar não respondeu.</summary>
    public static CrsOracleVerdict Unavailable { get; } =
        new(false, false, 0, Array.Empty<string>(), Array.Empty<string>());
}

/// <summary>
/// Oráculo CRS: a visão do Core sobre o <b>serviço satélite em Go</b> (libinjection e, adiante, Coraza) que roda a
/// detecção de WAF com paridade plena. O Core consulta este oráculo mas permanece leve e offline por padrão; a
/// integração é <b>opt-in</b> e, quando ligada, <b>monitor-only</b> até ser explicitamente habilitada a bloquear
/// (ADR 029). Implementações nunca lançam na avaliação — em erro, devolvem <see cref="CrsOracleVerdict.Unavailable"/>.
/// </summary>
public interface ICrsOracle
{
    /// <summary>Se há um sidecar configurado (do contrário, o Core nem tenta consultar).</summary>
    bool Enabled { get; }

    /// <summary>Avalia a requisição. Fail-open: em erro/timeout devolve <see cref="CrsOracleVerdict.Unavailable"/>.</summary>
    ValueTask<CrsOracleVerdict> EvaluateAsync(CrsOracleRequest request, CancellationToken cancellationToken = default);
}
