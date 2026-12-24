namespace KestrelWard.Core.Detection;

using System.Collections.Concurrent;
using System.Reflection;
using System.Text.RegularExpressions;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

/// <summary>
/// Onde, na requisição, uma regra de assinatura é aplicada.
/// </summary>
public enum SignatureTarget
{
    /// <summary>Caminho + query string (padrão).</summary>
    Url = 0,

    /// <summary>Somente o caminho (antes do <c>?</c>) — usado por regras de reconhecimento/endpoints conhecidos.</summary>
    Path = 1,

    /// <summary>Cabeçalho <c>User-Agent</c> — fingerprint de ferramentas de varredura.</summary>
    UserAgent = 2,

    /// <summary>
    /// Corpo da requisição (Etapa 17) — payloads enviados no body (ex.: injeção de prompt em endpoints de IA,
    /// SQLi/XSS em JSON/form). Inspecionado <b>somente em modo monitor</b> e apenas quando
    /// <c>BodyInspectionEnabled</c> está ligado; nunca entra sozinho na decisão de bloqueio.
    /// </summary>
    Body = 3,
}

/// <summary>
/// Uma regra do catálogo de assinaturas (Etapa 8): um indicador nomeado, mapeado a OWASP/CWE/MITRE.
/// </summary>
/// <remarks>
/// <para>Uma regra é <b>ou</b> uma <see cref="Phrase"/> (substring literal, casada em O(n) por Aho-Corasick sobre as
/// formas normalizadas da entrada) <b>ou</b> uma <see cref="Regex"/> (compilada em modo
/// <see cref="RegexOptions.NonBacktracking"/>, tempo linear garantido — anti-ReDoS por construção).</para>
/// <para>Uma regra regex pode declarar um <see cref="Prefilter"/> literal: a regex só é avaliada se o literal estiver
/// presente na entrada (técnica de pré-filtro estilo Hyperscan/CRS), mantendo o custo do hot-path proporcional ao
/// tráfego suspeito e não ao tamanho do catálogo.</para>
/// </remarks>
/// <param name="Id">Identificador estável (ex.: <c>KW-SIG-SQLI-0001</c>).</param>
/// <param name="Family">Família/categoria estável (ex.: <c>KW-SIG-SQLI</c>), compatível com as assinaturas da Etapa 5.</param>
/// <param name="Category">Nome legível da família (ex.: <c>SQL Injection</c>).</param>
/// <param name="Name">Descrição curta do indicador.</param>
/// <param name="Phrase">Literal em minúsculas (regra de frase) ou <c>null</c>.</param>
/// <param name="Regex">Padrão regex (regra de expressão) ou <c>null</c>.</param>
/// <param name="Prefilter">Literal em minúsculas que precisa estar presente para a regex ser avaliada (opcional).</param>
/// <param name="Sample">Exemplo de entrada maliciosa que DEVE disparar a regra (obrigatório para regex; auto-teste).</param>
/// <param name="ParanoiaLevel">Nível de paranoia 1..4 (estilo OWASP CRS): 1 = quase-zero falso-positivo; 4 = agressivo.</param>
/// <param name="SeverityId">Severidade OCSF 1..5.</param>
/// <param name="Cwe">CWE associado (ex.: <c>CWE-89</c>).</param>
/// <param name="MitreAttackId">Técnica MITRE ATT&amp;CK (ex.: <c>T1190</c>).</param>
/// <param name="Owasp">Categoria OWASP Top 10 (ex.: <c>A03:2021</c>).</param>
/// <param name="Target">Parte da requisição inspecionada.</param>
/// <param name="References">Referências externas opcionais (ex.: CVE).</param>
public sealed record SignatureRule(
    string Id,
    string Family,
    string Category,
    string Name,
    string? Phrase,
    string? Regex,
    string? Prefilter,
    string? Sample,
    int ParanoiaLevel,
    int SeverityId,
    string Cwe,
    string MitreAttackId,
    string Owasp,
    SignatureTarget Target,
    IReadOnlyList<string> References);

/// <summary>
/// Erro de carga/validação de um catálogo de assinaturas (id duplicado, regex inválida ou incompatível com o modo
/// não-backtracking, campo obrigatório ausente etc.).
/// </summary>
public sealed class SignatureCatalogException : Exception
{
    /// <summary>Cria a exceção com a lista de problemas encontrados.</summary>
    public SignatureCatalogException(string source, IReadOnlyList<string> errors)
        : base($"Catálogo de assinaturas inválido ({source}): {errors.Count} erro(s). " + string.Join(" | ", errors.Take(20)))
    {
        Errors = errors;
    }

    /// <summary>Problemas encontrados (um por linha).</summary>
    public IReadOnlyList<string> Errors { get; }
}

/// <summary>
/// Catálogo extensível de assinaturas de ataque (Etapa 8): carregado de YAML — o catálogo embutido no
/// <c>KestrelWard.Core</c> (OWASP Top 10 + CWE + MITRE) e, opcionalmente, arquivos do operador.
/// </summary>
/// <remarks>
/// <para><b>Papel na Arquitetura:</b> separa <i>dados</i> (indicadores) de <i>motor</i>
/// (<see cref="RegexRequestSignatureInspector"/>). Novas detecções entram como YAML revisável, sem recompilar
/// o motor — e cada regra carrega o próprio exemplo (<c>sample</c>), permitindo provar que ela dispara.</para>
/// <para><b>Fail-fast:</b> um catálogo malformado lança <see cref="SignatureCatalogException"/> na carga
/// (startup), nunca no hot-path.</para>
/// <para><b>Honestidade:</b> é um catálogo curado e explicável, não o OWASP CRS completo nem um WAF.</para>
/// </remarks>
public sealed class SignatureCatalog
{
    private const string EmbeddedPrefix = "KestrelWard.Core.Detection.Catalog.";

    private static readonly Regex IdPattern = new(@"^KW-SIG-[A-Z0-9]+-\d{4}$", RegexOptions.CultureInvariant);
    private static readonly Regex CwePattern = new(@"^CWE-\d+$", RegexOptions.CultureInvariant);
    private static readonly Regex MitrePattern = new(@"^T\d{4}(\.\d{3})?$", RegexOptions.CultureInvariant);

    private static readonly ConcurrentDictionary<string, Regex> RegexCache = new(StringComparer.Ordinal);

    private static readonly Lazy<SignatureCatalog> BuiltInLazy =
        new(LoadBuiltIn, LazyThreadSafetyMode.ExecutionAndPublication);

    private SignatureCatalog(IReadOnlyList<SignatureRule> rules)
    {
        Rules = rules;
    }

    /// <summary>Tempo máximo de avaliação de uma regex do catálogo (defesa extra além do modo não-backtracking).</summary>
    public static TimeSpan MatchTimeout { get; } = TimeSpan.FromMilliseconds(50);

    /// <summary>Catálogo embutido no pacote (carregado uma vez por processo).</summary>
    public static SignatureCatalog BuiltIn => BuiltInLazy.Value;

    /// <summary>Todas as regras do catálogo, em ordem de carga.</summary>
    public IReadOnlyList<SignatureRule> Rules { get; }

    /// <summary>Famílias presentes no catálogo (ex.: <c>KW-SIG-SQLI</c>), ordenadas.</summary>
    public IReadOnlyList<string> Families =>
        Rules.Select(r => r.Family).Distinct(StringComparer.Ordinal).OrderBy(f => f, StringComparer.Ordinal).ToArray();

    /// <summary>
    /// Compõe um catálogo: o embutido (opcional) mais arquivos YAML do operador. Ids repetidos entre fontes são erro.
    /// </summary>
    /// <param name="includeBuiltIn">Inclui o catálogo embutido.</param>
    /// <param name="filePaths">Arquivos YAML adicionais (formato documentado em <c>docs/SIGNATURE-CATALOG.md</c>).</param>
    /// <exception cref="SignatureCatalogException">Catálogo inválido.</exception>
    public static SignatureCatalog Compose(bool includeBuiltIn, IEnumerable<string>? filePaths)
    {
        var rules = new List<SignatureRule>();
        if (includeBuiltIn)
        {
            rules.AddRange(BuiltIn.Rules);
        }

        foreach (var path in filePaths ?? Array.Empty<string>())
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                continue;
            }

            var resolved = Path.IsPathRooted(path) ? path : Path.Combine(AppContext.BaseDirectory, path);
            if (!File.Exists(resolved) && File.Exists(path))
            {
                resolved = Path.GetFullPath(path);
            }

            if (!File.Exists(resolved))
            {
                throw new SignatureCatalogException(path, new[] { $"arquivo não encontrado: '{path}'" });
            }

            rules.AddRange(Parse(File.ReadAllText(resolved), resolved));
        }

        EnsureUniqueIds(rules, "composição");
        return new SignatureCatalog(rules);
    }

    /// <summary>Carrega um catálogo a partir de um ou mais documentos YAML em memória (útil para testes/ferramentas).</summary>
    /// <exception cref="SignatureCatalogException">Catálogo inválido.</exception>
    public static SignatureCatalog FromYaml(params string[] yamlDocuments)
    {
        ArgumentNullException.ThrowIfNull(yamlDocuments);
        var rules = new List<SignatureRule>();
        for (var i = 0; i < yamlDocuments.Length; i++)
        {
            rules.AddRange(Parse(yamlDocuments[i], $"yaml[{i}]"));
        }

        EnsureUniqueIds(rules, "yaml");
        return new SignatureCatalog(rules);
    }

    /// <summary>
    /// Compõe um catálogo a partir de regras já construídas em código — tipicamente regras importadas de outra fonte
    /// (ex.: <see cref="Crs.CrsSecLangImporter"/> traduzindo o OWASP CRS). Diferente do caminho YAML, <b>não</b> exige
    /// <c>sample</c> por regra: a fonte já validou as regex (o importador recusa o que não compila em NonBacktracking),
    /// e regras sem exemplo são apenas puladas pelo <see cref="SelfTest"/>. Ids repetidos continuam sendo erro.
    /// </summary>
    /// <param name="rules">Regras a carregar.</param>
    /// <exception cref="SignatureCatalogException">Ids repetidos.</exception>
    public static SignatureCatalog FromRules(IEnumerable<SignatureRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        var list = rules.ToList();
        EnsureUniqueIds(list, "regras");
        return new SignatureCatalog(list);
    }

    /// <summary>
    /// Auto-teste do catálogo: verifica que o <c>sample</c> de cada regra (ou a própria frase) dispara exatamente
    /// essa regra no inspetor com paranoia máxima. Retorna os ids que falharam (vazio = catálogo provado).
    /// </summary>
    public IReadOnlyList<string> SelfTest()
    {
        var inspector = new RegexRequestSignatureInspector(this, new SignatureInspectorSettings { ParanoiaLevel = 4 });
        var failures = new List<string>();
        foreach (var rule in Rules)
        {
            // Regra regex sem 'sample' (ex.: importada do CRS) não tem oráculo próprio — não dá para auto-testar.
            // É carregável (FromRules), mas a sua fidelidade é medida por fora (suíte FTW), não aqui.
            if (rule.Regex is not null && string.IsNullOrEmpty(rule.Sample))
            {
                continue;
            }

            IReadOnlyList<RequestSignatureMatch> matches;
            if (rule.Target == SignatureTarget.Body)
            {
                matches = inspector.InspectBody(rule.Sample ?? rule.Phrase ?? string.Empty);
            }
            else
            {
                var (url, ua) = BuildSample(rule);
                matches = inspector.InspectRequest(url, ua);
            }

            if (!matches.Any(m => m.RuleIds.Contains(rule.Id, StringComparer.Ordinal)))
            {
                failures.Add(rule.Id);
            }
        }

        return failures;
    }

    /// <summary>Constrói a requisição de exemplo (URL, User-Agent) que deve disparar a regra.</summary>
    public static (string PathAndQuery, string? UserAgent) BuildSample(SignatureRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var sample = rule.Sample ?? rule.Phrase ?? string.Empty;
        return rule.Target switch
        {
            SignatureTarget.UserAgent => ("/", sample),
            SignatureTarget.Path => (sample.StartsWith('/') ? sample : "/" + sample, null),
            _ => (rule.Sample is not null ? rule.Sample : "/probe?q=" + sample, null),
        };
    }

    internal static Regex GetOrCompile(string pattern) =>
        RegexCache.GetOrAdd(pattern, static p => new Regex(
            p,
            RegexOptions.NonBacktracking | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
            MatchTimeout));

    private static SignatureCatalog LoadBuiltIn()
    {
        var assembly = typeof(SignatureCatalog).Assembly;
        var names = assembly.GetManifestResourceNames()
            .Where(n => n.StartsWith(EmbeddedPrefix, StringComparison.Ordinal)
                        && n.EndsWith(".yaml", StringComparison.Ordinal))
            .OrderBy(n => n, StringComparer.Ordinal)
            .ToArray();

        var rules = new List<SignatureRule>();
        foreach (var name in names)
        {
            rules.AddRange(Parse(ReadResource(assembly, name), name));
        }

        EnsureUniqueIds(rules, "catálogo embutido");
        return new SignatureCatalog(rules);
    }

    private static string ReadResource(Assembly assembly, string name)
    {
        using var stream = assembly.GetManifestResourceStream(name)
            ?? throw new SignatureCatalogException(name, new[] { "recurso embutido ausente" });
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    private static void EnsureUniqueIds(List<SignatureRule> rules, string source)
    {
        var dupes = rules.GroupBy(r => r.Id, StringComparer.Ordinal)
            .Where(g => g.Count() > 1)
            .Select(g => $"id duplicado: {g.Key}")
            .ToArray();
        if (dupes.Length > 0)
        {
            throw new SignatureCatalogException(source, dupes);
        }
    }

    private static List<SignatureRule> Parse(string yaml, string source)
    {
        var deserializer = new DeserializerBuilder()
            .WithNamingConvention(UnderscoredNamingConvention.Instance)
            .Build();

        CatalogFileDto? doc;
        try
        {
            doc = deserializer.Deserialize<CatalogFileDto>(yaml);
        }
        catch (Exception ex) when (ex is YamlDotNet.Core.YamlException or InvalidOperationException)
        {
            throw new SignatureCatalogException(source, new[] { $"YAML inválido: {ex.Message}" });
        }

        var errors = new List<string>();
        if (doc is null || string.IsNullOrWhiteSpace(doc.Family))
        {
            throw new SignatureCatalogException(source, new[] { "campo 'family' obrigatório" });
        }

        // Portão de aprovação humana (Etapa 13): uma família proposta por threat-intel NÃO entra no motor vivo.
        // Só um humano promovendo a proposta — mudando 'status' para 'approved' ou removendo o campo — a libera.
        if (!string.IsNullOrWhiteSpace(doc.Status) &&
            !doc.Status.Equals("approved", StringComparison.OrdinalIgnoreCase))
        {
            throw new SignatureCatalogException(source, new[]
            {
                $"família '{doc.Family}' tem status '{doc.Status}': uma proposta de threat-intel não pode ser " +
                "carregada no catálogo vivo antes da aprovação humana (promova para 'approved' ou remova o campo)."
            });
        }

        if (doc.CatalogVersion != 1)
        {
            errors.Add($"catalog_version não suportada: {doc.CatalogVersion} (esperado 1)");
        }

        var rules = new List<SignatureRule>();
        foreach (var r in doc.Rules ?? new List<RuleDto>())
        {
            var id = r.Id ?? "(sem id)";
            var family = doc.Family!;

            if (r.Id is null || !IdPattern.IsMatch(r.Id) || !r.Id.StartsWith(family + "-", StringComparison.Ordinal))
            {
                errors.Add($"{id}: id deve seguir '{family}-NNNN'");
            }

            var hasPhrase = !string.IsNullOrEmpty(r.Phrase);
            var hasRegex = !string.IsNullOrEmpty(r.Regex);
            if (hasPhrase == hasRegex)
            {
                errors.Add($"{id}: informe exatamente um de 'phrase' ou 'regex'");
            }

            if (hasPhrase && !IsValidLiteral(r.Phrase!))
            {
                errors.Add($"{id}: 'phrase' deve estar em minúsculas, sem espaços duplos e ter >= 3 caracteres");
            }

            if (r.Prefilter is not null && !IsValidLiteral(r.Prefilter, minLength: 1))
            {
                errors.Add($"{id}: 'prefilter' deve estar em minúsculas e não vazio");
            }

            if (hasRegex)
            {
                if (string.IsNullOrEmpty(r.Sample))
                {
                    errors.Add($"{id}: regra regex exige 'sample'");
                }

                try
                {
                    _ = GetOrCompile(r.Regex!);
                }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
                {
                    errors.Add($"{id}: regex inválida/incompatível com NonBacktracking: {ex.Message}");
                }
            }

            var pl = r.Pl ?? 1;
            var severity = r.Severity ?? doc.Severity;
            var cwe = r.Cwe ?? doc.Cwe ?? string.Empty;
            var mitre = r.Mitre ?? doc.Mitre ?? string.Empty;
            if (pl is < 1 or > 4)
            {
                errors.Add($"{id}: 'pl' deve estar entre 1 e 4");
            }

            if (severity is < 1 or > 5)
            {
                errors.Add($"{id}: 'severity' deve estar entre 1 e 5");
            }

            if (!CwePattern.IsMatch(cwe))
            {
                errors.Add($"{id}: 'cwe' inválido ('{cwe}')");
            }

            if (!MitrePattern.IsMatch(mitre))
            {
                errors.Add($"{id}: 'mitre' inválido ('{mitre}')");
            }

            if (!TryParseTarget(r.Target ?? doc.Target, out var target))
            {
                errors.Add($"{id}: 'target' deve ser url, path, user_agent ou body");
            }

            rules.Add(new SignatureRule(
                Id: id,
                Family: family,
                Category: doc.Category ?? family,
                Name: r.Name ?? r.Phrase ?? id,
                Phrase: hasPhrase ? r.Phrase : null,
                Regex: hasRegex ? r.Regex : null,
                Prefilter: r.Prefilter,
                Sample: r.Sample,
                ParanoiaLevel: pl,
                SeverityId: severity,
                Cwe: cwe,
                MitreAttackId: mitre,
                Owasp: r.Owasp ?? doc.Owasp ?? string.Empty,
                Target: target,
                References: (IReadOnlyList<string>?)r.References ?? Array.Empty<string>()));
        }

        if (errors.Count > 0)
        {
            throw new SignatureCatalogException(source, errors);
        }

        return rules;
    }

    private static bool IsValidLiteral(string value, int minLength = 3) =>
        value.Length >= minLength
        && string.Equals(value, value.ToLowerInvariant(), StringComparison.Ordinal)
        && !value.Contains("  ", StringComparison.Ordinal);

    private static bool TryParseTarget(string? raw, out SignatureTarget target)
    {
        switch ((raw ?? "url").Trim().ToLowerInvariant())
        {
            case "url":
                target = SignatureTarget.Url;
                return true;
            case "path":
                target = SignatureTarget.Path;
                return true;
            case "user_agent":
                target = SignatureTarget.UserAgent;
                return true;
            case "body":
                target = SignatureTarget.Body;
                return true;
            default:
                target = SignatureTarget.Url;
                return false;
        }
    }

    // DTOs de desserialização YAML (snake_case via UnderscoredNamingConvention).
    private sealed class CatalogFileDto
    {
        public int CatalogVersion { get; set; }
        public string? Status { get; set; }
        public string? Family { get; set; }
        public string? Category { get; set; }
        public string? Owasp { get; set; }
        public string? Cwe { get; set; }
        public string? Mitre { get; set; }
        public int Severity { get; set; } = 3;
        public string? Target { get; set; }
        public List<RuleDto>? Rules { get; set; }
    }

    private sealed class RuleDto
    {
        public string? Id { get; set; }
        public string? Name { get; set; }
        public string? Phrase { get; set; }
        public string? Regex { get; set; }
        public string? Prefilter { get; set; }
        public string? Sample { get; set; }
        public int? Pl { get; set; }
        public int? Severity { get; set; }
        public string? Cwe { get; set; }
        public string? Mitre { get; set; }
        public string? Owasp { get; set; }
        public string? Target { get; set; }
        public List<string>? References { get; set; }
    }
}
