namespace KestrelWard.Core.Detection;

using System.Buffers;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Configuration;

/// <summary>
/// Contrato do inspetor de assinaturas de ataque sobre a requisição.
/// </summary>
public interface IRequestSignatureInspector
{
    /// <summary>Inspeciona o caminho+query e retorna as famílias de assinatura detectadas (sem duplicatas).</summary>
    IReadOnlyList<RequestSignatureMatch> Inspect(string pathAndQuery);

    /// <summary>
    /// Inspeciona caminho+query e o <c>User-Agent</c> (Etapa 8). A implementação padrão ignora o User-Agent,
    /// preservando a compatibilidade de implementações externas da Etapa 5.
    /// </summary>
    IReadOnlyList<RequestSignatureMatch> InspectRequest(string pathAndQuery, string? userAgent) => Inspect(pathAndQuery);

    /// <summary>
    /// Inspeciona o <b>corpo</b> da requisição (Etapa 17) com as regras de conteúdo (as de alvo <c>Url</c>) mais as de
    /// alvo <c>Body</c> (ex.: injeção de prompt). <b>Somente monitoramento</b>: o chamador não deve usar o resultado
    /// para bloquear por si só. A implementação padrão retorna vazio (compatibilidade com implementações externas).
    /// </summary>
    IReadOnlyList<RequestSignatureMatch> InspectBody(string? body) => Array.Empty<RequestSignatureMatch>();
}

/// <summary>
/// Ajustes do inspetor de assinaturas (independentes do <c>IOptions</c>, para uso programático e em testes).
/// </summary>
public sealed class SignatureInspectorSettings
{
    /// <summary>Nível de paranoia ativo (1..4). Regras com <c>pl</c> maior são ignoradas. Padrão: 1.</summary>
    public int ParanoiaLevel { get; init; } = 1;

    /// <summary>Ids de regras (ex.: <c>KW-SIG-RECON-0001</c>) ou de famílias inteiras (ex.: <c>KW-SIG-RECON</c>) desativadas — ajuste fino de falso-positivo.</summary>
    public IReadOnlyCollection<string> DisabledRuleIds { get; init; } = Array.Empty<string>();

    /// <summary>Máximo de caracteres de caminho+query inspecionados (o Kestrel limita a linha a 8 KiB por padrão).</summary>
    public int MaxUrlLength { get; init; } = 8192;

    /// <summary>Máximo de caracteres do User-Agent inspecionados.</summary>
    public int MaxUserAgentLength { get; init; } = 1024;

    /// <summary>Máximo de caracteres do corpo inspecionados (Etapa 17). Padrão: 64&#160;KiB.</summary>
    public int MaxBodyLength { get; init; } = 64 * 1024;
}

/// <summary>
/// Inspetor de assinaturas dirigido por catálogo (Etapa 8): 1000+ regras YAML mapeadas a OWASP Top 10/CWE/MITRE,
/// casadas por Aho-Corasick (frases) + regex <see cref="RegexOptions.NonBacktracking"/> com pré-filtro literal.
/// </summary>
/// <remarks>
/// <para><b>Papel na Arquitetura:</b> complementa a heurística de entropia com detecções <b>nomeadas e
/// explicáveis</b>. Não é um WAF completo nem uma porta do OWASP CRS/Coraza; é uma linha de triagem de baixa
/// latência no hot-path. O nome da classe é mantido da Etapa 5 por compatibilidade.</para>
/// <para><b>Anti-ReDoS:</b> toda regex roda em modo não-backtracking (tempo linear garantido) e ainda tem timeout de
/// 50&#160;ms; em estouro, a regra é tratada como "não casada" (fail-open local) — nunca propaga exceção.
/// A entrada é truncada em <see cref="SignatureInspectorSettings.MaxUrlLength"/>.</para>
/// <para><b>Custo:</b> frases custam uma passada linear por variante normalizada, independente do tamanho do
/// catálogo; regexes com pré-filtro só rodam quando o literal aparece.</para>
/// <para>Somente detecção/telemetria: não bloqueia por si só.</para>
/// </remarks>
public sealed class RegexRequestSignatureInspector : IRequestSignatureInspector
{
    private const int MaxRuleIdsPerFamily = 16;

    private readonly TargetIndex _url;
    private readonly TargetIndex _path;
    private readonly TargetIndex _userAgent;
    private readonly TargetIndex _body;
    private readonly SignatureInspectorSettings _settings;

    /// <summary>Usa o catálogo embutido com paranoia 1.</summary>
    public RegexRequestSignatureInspector()
        : this(SignatureCatalog.BuiltIn, new SignatureInspectorSettings())
    {
    }

    /// <summary>Construtor de DI: compõe o catálogo (embutido + arquivos do operador) a partir das opções.</summary>
    /// <exception cref="SignatureCatalogException">Catálogo do operador inválido (falha no startup, nunca no hot-path).</exception>
    public RegexRequestSignatureInspector(IOptions<KestrelWardOptions> options)
        : this(BuildCatalog(options), BuildSettings(options))
    {
    }

    /// <summary>Construtor explícito com catálogo e ajustes.</summary>
    public RegexRequestSignatureInspector(SignatureCatalog catalog, SignatureInspectorSettings settings)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(settings);
        _settings = settings;

        var disabled = new HashSet<string>(settings.DisabledRuleIds, StringComparer.OrdinalIgnoreCase);
        var active = catalog.Rules
            .Where(r => r.ParanoiaLevel <= settings.ParanoiaLevel && !disabled.Contains(r.Id) && !disabled.Contains(r.Family))
            .ToArray();

        ActiveRuleCount = active.Length;
        _url = new TargetIndex(active.Where(r => r.Target == SignatureTarget.Url));
        _path = new TargetIndex(active.Where(r => r.Target == SignatureTarget.Path));
        _userAgent = new TargetIndex(active.Where(r => r.Target == SignatureTarget.UserAgent));
        _body = new TargetIndex(active.Where(r => r.Target == SignatureTarget.Body));
    }

    /// <summary>Número de regras ativas após filtro de paranoia e desativações.</summary>
    public int ActiveRuleCount { get; }

    /// <inheritdoc />
    public IReadOnlyList<RequestSignatureMatch> Inspect(string pathAndQuery) => InspectRequest(pathAndQuery, null);

    /// <inheritdoc />
    public IReadOnlyList<RequestSignatureMatch> InspectRequest(string pathAndQuery, string? userAgent)
    {
        List<SignatureRule>? hits = null;

        if (!string.IsNullOrEmpty(pathAndQuery))
        {
            var url = Truncate(pathAndQuery, _settings.MaxUrlLength);
            _url.Collect(url, ref hits);

            if (_path.HasRules)
            {
                var q = url.IndexOf('?', StringComparison.Ordinal);
                _path.Collect(q < 0 ? url : url[..q], ref hits);
            }
        }

        if (!string.IsNullOrEmpty(userAgent) && _userAgent.HasRules)
        {
            _userAgent.Collect(Truncate(userAgent, _settings.MaxUserAgentLength), ref hits);
        }

        return hits is null ? Array.Empty<RequestSignatureMatch>() : Aggregate(hits);
    }

    /// <inheritdoc />
    public IReadOnlyList<RequestSignatureMatch> InspectBody(string? body)
    {
        if (string.IsNullOrEmpty(body))
        {
            return Array.Empty<RequestSignatureMatch>();
        }

        List<SignatureRule>? hits = null;
        var text = Truncate(body, _settings.MaxBodyLength);

        // As regras de conteúdo (alvo Url) valem igualmente para o corpo — os mesmos payloads (SQLi/XSS/etc.) chegam
        // por query OU por body. As regras de alvo Body (ex.: injeção de prompt) só fazem sentido no corpo.
        _url.Collect(text, ref hits);
        if (_body.HasRules)
        {
            _body.Collect(text, ref hits);
        }

        return hits is null ? Array.Empty<RequestSignatureMatch>() : Aggregate(hits);
    }

    private static SignatureCatalog BuildCatalog(IOptions<KestrelWardOptions> options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var o = options.Value;
        return o.IncludeBuiltInSignatureCatalog && o.SignatureCatalogPaths.Count == 0
            ? SignatureCatalog.BuiltIn
            : SignatureCatalog.Compose(o.IncludeBuiltInSignatureCatalog, o.SignatureCatalogPaths);
    }

    private static SignatureInspectorSettings BuildSettings(IOptions<KestrelWardOptions> options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return new SignatureInspectorSettings
        {
            ParanoiaLevel = Math.Clamp(options.Value.SignatureParanoiaLevel, 1, 4),
            DisabledRuleIds = options.Value.DisabledSignatureRules,
            MaxBodyLength = Math.Clamp(options.Value.MaxBodyInspectionBytes, 1024, 1024 * 1024),
        };
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max];

    private static IReadOnlyList<RequestSignatureMatch> Aggregate(List<SignatureRule> hits) =>
        hits.GroupBy(h => h.Family, StringComparer.Ordinal)
            .Select(g =>
            {
                var top = g.OrderByDescending(r => r.SeverityId).ThenBy(r => r.Id, StringComparer.Ordinal).First();
                return new RequestSignatureMatch(g.Key, top.Category, top.MitreAttackId, top.SeverityId)
                {
                    RuleIds = g.Select(r => r.Id).Distinct(StringComparer.Ordinal)
                        .OrderBy(id => id, StringComparer.Ordinal).Take(MaxRuleIdsPerFamily).ToArray(),
                    Cwe = top.Cwe,
                    Owasp = top.Owasp,
                };
            })
            .OrderByDescending(m => m.SeverityId)
            .ThenBy(m => m.SignatureId, StringComparer.Ordinal)
            .ToArray();

    /// <summary>Índice compilado das regras de um alvo (frases + regexes com pré-filtro).</summary>
    private sealed class TargetIndex
    {
        private readonly AhoCorasickMatcher? _matcher;
        private readonly List<SignatureRule>?[] _phraseRulesByKey;
        private readonly (SignatureRule Rule, Regex Pattern, int PrefilterKey)[] _regexRules;

        public TargetIndex(IEnumerable<SignatureRule> rules)
        {
            var keys = new List<string>();
            var keyIndex = new Dictionary<string, int>(StringComparer.Ordinal);
            var phraseByKey = new List<List<SignatureRule>?>();
            var regexRules = new List<(SignatureRule, Regex, int)>();

            int KeyOf(string literal)
            {
                if (!keyIndex.TryGetValue(literal, out var idx))
                {
                    idx = keys.Count;
                    keys.Add(literal);
                    keyIndex[literal] = idx;
                    phraseByKey.Add(null);
                }

                return idx;
            }

            foreach (var rule in rules)
            {
                if (rule.Phrase is not null)
                {
                    var k = KeyOf(rule.Phrase);
                    (phraseByKey[k] ??= new List<SignatureRule>()).Add(rule);
                }
                else if (rule.Regex is not null)
                {
                    var pre = rule.Prefilter is null ? -1 : KeyOf(rule.Prefilter);
                    regexRules.Add((rule, SignatureCatalog.GetOrCompile(rule.Regex), pre));
                }
            }

            _matcher = keys.Count > 0 ? new AhoCorasickMatcher(keys) : null;
            _phraseRulesByKey = phraseByKey.ToArray();
            _regexRules = regexRules.ToArray();
        }

        public bool HasRules => _matcher is not null || _regexRules.Length > 0;

        public void Collect(string input, ref List<SignatureRule>? hits)
        {
            if (!HasRules)
            {
                return;
            }

            var variants = SignatureNormalizer.Variants(input);
            var keyCount = _matcher?.KeyCount ?? 0;
            var rented = keyCount > 0 ? ArrayPool<bool>.Shared.Rent(keyCount) : Array.Empty<bool>();
            try
            {
                var found = rented.AsSpan(0, keyCount);
                found.Clear();
                if (_matcher is not null)
                {
                    foreach (var v in variants)
                    {
                        _matcher.MarkMatches(v, found);
                    }

                    for (var k = 0; k < keyCount; k++)
                    {
                        if (found[k] && _phraseRulesByKey[k] is { } phraseRules)
                        {
                            (hits ??= new List<SignatureRule>()).AddRange(phraseRules);
                        }
                    }
                }

                foreach (var (rule, pattern, pre) in _regexRules)
                {
                    if (pre >= 0 && !found[pre])
                    {
                        continue;
                    }

                    foreach (var v in variants)
                    {
                        if (SafeIsMatch(pattern, v))
                        {
                            (hits ??= new List<SignatureRule>()).Add(rule);
                            break;
                        }
                    }
                }
            }
            finally
            {
                if (keyCount > 0)
                {
                    ArrayPool<bool>.Shared.Return(rented);
                }
            }
        }

        private static bool SafeIsMatch(Regex pattern, string input)
        {
            try
            {
                return pattern.IsMatch(input);
            }
            catch (RegexMatchTimeoutException)
            {
                // Entrada patológica: trata como não casada para não impactar o hot-path.
                return false;
            }
        }
    }
}
