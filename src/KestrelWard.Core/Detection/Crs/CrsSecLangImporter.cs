namespace KestrelWard.Core.Detection.Crs;

using System.Text;
using System.Text.RegularExpressions;

/// <summary>
/// Motivo pelo qual uma regra SecLang do OWASP CRS <b>não</b> foi traduzida para o catálogo do KestrelWard.
/// São constantes estáveis para agregar a cobertura de forma determinística (ver <see cref="CrsCoverage"/>).
/// </summary>
/// <remarks>
/// A honestidade da Etapa 19 mora aqui: o KestrelWard consome um <b>subconjunto traduzível</b> do CRS, não o ModSecurity
/// inteiro. Cada regra pulada é contada com o seu motivo, para que a paridade nunca seja superestimada.
/// </remarks>
public static class CrsSkipReason
{
    /// <summary><c>SecAction</c> (configuração/setvar), não é uma regra de detecção.</summary>
    public const string SecAction = "secaction_setup";

    /// <summary>Regra encadeada (<c>chain</c>): múltiplas condições que o nosso modelo de regra única não representa.</summary>
    public const string Chained = "regra_encadeada";

    /// <summary>Operador negado (<c>!@...</c>): o nosso inspetor só casa positivamente.</summary>
    public const string NegatedOperator = "operador_negado";

    /// <summary>Operador que depende de libinjection (<c>@detectSQLi</c>/<c>@detectXSS</c>), não é regex.</summary>
    public const string Libinjection = "libinjection_nao_suportado";

    /// <summary>Operador que lê um arquivo externo (<c>@pmFromFile</c>): fora de um import autocontido.</summary>
    public const string PmFromFile = "pmfromfile_externo";

    /// <summary>Operador sem mapeamento para frase/regex (<c>@eq</c>, <c>@ipMatch</c>, <c>@validateByteRange</c>…).</summary>
    public const string UnmappedOperator = "operador_nao_mapeado";

    /// <summary>A regex usa construção não suportada pelo motor <c>NonBacktracking</c> (lookaround, backreference…).</summary>
    public const string RegexIncompatible = "regex_incompativel_nonbacktracking";

    /// <summary>
    /// A regex casa com entrada obviamente benigna (ex.: <c>.</c>, <c>\w</c>, <c>.*</c>): ampla demais para virar
    /// assinatura fora do contexto do ModSecurity (onde ela se apoiava em transformações, variável específica e regras
    /// encadeadas). Importada como está, dispararia em qualquer requisição.
    /// </summary>
    public const string OverBroad = "regex_ampla_demais";

    /// <summary>Nenhuma das variáveis-alvo mapeia para uma parte da requisição que o KestrelWard inspeciona.</summary>
    public const string UnmappedVariable = "variavel_nao_mapeada";

    /// <summary>A linha diz ser <c>SecRule</c> mas não tem a forma <c>SecRule ALVOS "OP" "AÇÕES"</c>.</summary>
    public const string Malformed = "sintaxe_invalida";
}

/// <summary>Opções do importador de SecLang do CRS.</summary>
/// <param name="FamilyPrefix">Prefixo dos ids e famílias geradas. Padrão <c>KW-CRS</c>.</param>
/// <param name="IncludePhraseMatch">Se expande <c>@pm</c>/<c>@contains</c> em regras de frase. Padrão <c>true</c>.</param>
public sealed record CrsImportOptions(string FamilyPrefix = "KW-CRS", bool IncludePhraseMatch = true);

/// <summary>Uma regra do CRS que foi pulada, com o id de origem e o motivo (<see cref="CrsSkipReason"/>).</summary>
/// <param name="CrsId">Id da regra no CRS (ex.: <c>942100</c>), ou <c>(sem-id)</c>.</param>
/// <param name="Reason">Motivo estável (uma constante de <see cref="CrsSkipReason"/>, possivelmente com detalhe após <c>:</c>).</param>
public sealed record CrsSkippedRule(string CrsId, string Reason);

/// <summary>Cobertura agregada de um import: quantas regras entraram e quantas foram puladas, por motivo.</summary>
/// <param name="SecRulesSeen">Total de diretivas <c>SecRule</c>/<c>SecAction</c> encontradas.</param>
/// <param name="Imported">Quantas regras do catálogo KestrelWard foram produzidas (uma regra CRS pode virar mais de uma, por alvo).</param>
/// <param name="CrsRulesImported">Quantas regras CRS distintas contribuíram com ao menos uma regra do catálogo.</param>
/// <param name="SkippedByReason">Histograma de regras CRS puladas, por motivo-base (sem o detalhe após <c>:</c>).</param>
public sealed record CrsCoverage(
    int SecRulesSeen,
    int Imported,
    int CrsRulesImported,
    IReadOnlyDictionary<string, int> SkippedByReason)
{
    /// <summary>Fração de regras CRS traduzidas (0..1): <see cref="CrsRulesImported"/> sobre o total avaliado.</summary>
    public double TranslatedFraction
    {
        get
        {
            var skipped = SkippedByReason.Values.Sum();
            var total = CrsRulesImported + skipped;
            return total == 0 ? 0.0 : (double)CrsRulesImported / total;
        }
    }
}

/// <summary>Resultado de um import: as regras traduzidas, as puladas e a cobertura.</summary>
/// <param name="Rules">Regras do catálogo KestrelWard produzidas (prontas para <see cref="SignatureRule"/>).</param>
/// <param name="Skipped">Regras CRS que não foram traduzidas, com o motivo.</param>
/// <param name="Coverage">Cobertura agregada.</param>
public sealed record CrsImportResult(
    IReadOnlyList<SignatureRule> Rules,
    IReadOnlyList<CrsSkippedRule> Skipped,
    CrsCoverage Coverage);

/// <summary>
/// Importa um subconjunto <b>traduzível</b> das regras SecLang do OWASP CRS (ModSecurity) para o modelo de
/// <see cref="SignatureRule"/> do KestrelWard (Etapa 19). Cada <c>@rx</c> é validado contra o motor real
/// <see cref="RegexOptions.NonBacktracking"/> — o mesmo que o inspetor usa — então o que entra é garantidamente
/// executável em tempo linear; o que não é (lookaround, backreference, operadores de libinjection, regras encadeadas)
/// é <b>pulado e contado</b>, nunca silenciado. Não é o ModSecurity: é uma ponte honesta, com cobertura medida.
/// </summary>
public static class CrsSecLangImporter
{
    private static readonly RegexOptions NonBacktrackingProbe =
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture;

    // Alvos SecLang → parte da requisição inspecionada. Variáveis ausentes aqui tornam a regra "variavel_nao_mapeada".
    private static readonly Dictionary<string, SignatureTarget> UrlVariables = new(StringComparer.OrdinalIgnoreCase)
    {
        ["REQUEST_URI"] = SignatureTarget.Url,
        ["REQUEST_URI_RAW"] = SignatureTarget.Url,
        ["REQUEST_LINE"] = SignatureTarget.Url,
        ["QUERY_STRING"] = SignatureTarget.Url,
        ["ARGS"] = SignatureTarget.Url,
        ["ARGS_GET"] = SignatureTarget.Url,
        ["ARGS_NAMES"] = SignatureTarget.Url,
        ["ARGS_GET_NAMES"] = SignatureTarget.Url,
        ["REQUEST_FILENAME"] = SignatureTarget.Url,
    };

    private static readonly Dictionary<string, SignatureTarget> BodyVariables = new(StringComparer.OrdinalIgnoreCase)
    {
        ["REQUEST_BODY"] = SignatureTarget.Body,
        ["ARGS_POST"] = SignatureTarget.Body,
        ["ARGS_POST_NAMES"] = SignatureTarget.Body,
    };

    // Famílias CRS (tag attack-*) → metadados do nosso catálogo. O que não bate vai para KW-CRS-OTHER.
    private static readonly Dictionary<string, (string Slug, string Category, string Owasp, string Cwe, string Mitre)> Families =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["attack-sqli"] = ("SQLI", "SQL Injection (CRS)", "A03:2021", "CWE-89", "T1190"),
            ["attack-xss"] = ("XSS", "Cross-Site Scripting (CRS)", "A03:2021", "CWE-79", "T1059.007"),
            ["attack-rce"] = ("RCE", "Remote Command Execution (CRS)", "A03:2021", "CWE-77", "T1059"),
            ["attack-lfi"] = ("LFI", "Local File Inclusion (CRS)", "A01:2021", "CWE-22", "T1083"),
            ["attack-rfi"] = ("RFI", "Remote File Inclusion (CRS)", "A03:2021", "CWE-98", "T1190"),
            ["attack-injection-php"] = ("PHP", "PHP Injection (CRS)", "A03:2021", "CWE-94", "T1059"),
            ["attack-injection-generic"] = ("INJECTION", "Generic Injection (CRS)", "A03:2021", "CWE-74", "T1190"),
            ["attack-protocol"] = ("PROTOCOL", "Protocol Attack (CRS)", "A03:2021", "CWE-444", "T1190"),
            ["attack-fixation"] = ("FIXATION", "Session Fixation (CRS)", "A07:2021", "CWE-384", "T1539"),
            ["attack-disclosure"] = ("DISCLOSURE", "Information Disclosure (CRS)", "A01:2021", "CWE-200", "T1592"),
            ["attack-reputation-scanner"] = ("SCANNER", "Scanner (CRS)", "A05:2021", "CWE-200", "T1595"),
        };

    private static readonly (string Slug, string Category, string Owasp, string Cwe, string Mitre) OtherFamily =
        ("OTHER", "OWASP CRS (não classificada)", "A03:2021", "CWE-74", "T1190");

    /// <summary>Traduz o texto de um ou mais arquivos SecLang do CRS, concatenados.</summary>
    /// <param name="seclang">Conteúdo SecLang (diretivas <c>SecRule</c>/<c>SecAction</c>, comentários e continuações <c>\</c>).</param>
    /// <param name="options">Opções do import (prefixo, expansão de <c>@pm</c>).</param>
    /// <returns>As regras traduzidas, as puladas e a cobertura.</returns>
    public static CrsImportResult Import(string seclang, CrsImportOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(seclang);
        options ??= new CrsImportOptions();

        var rules = new List<SignatureRule>();
        var skipped = new List<CrsSkippedRule>();
        var crsImported = new HashSet<string>(StringComparer.Ordinal);
        var seen = 0;

        foreach (var line in JoinContinuations(seclang))
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed[0] == '#')
            {
                continue;
            }

            if (trimmed.StartsWith("SecAction", StringComparison.OrdinalIgnoreCase))
            {
                seen++;
                skipped.Add(new CrsSkippedRule(IdFromActions(trimmed), CrsSkipReason.SecAction));
                continue;
            }

            if (!trimmed.StartsWith("SecRule", StringComparison.OrdinalIgnoreCase) ||
                (trimmed.Length > 7 && !char.IsWhiteSpace(trimmed[7])))
            {
                // Outra diretiva (SecMarker, SecDefaultAction, SecComponentSignature, Include…): não é regra.
                continue;
            }

            seen++;
            var countBefore = rules.Count;
            var crsId = ImportSecRule(trimmed[7..].TrimStart(), options, rules, skipped);
            if (rules.Count > countBefore && crsId is not null)
            {
                crsImported.Add(crsId);
            }
        }

        var histogram = skipped
            .GroupBy(s => BaseReason(s.Reason), StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);

        return new CrsImportResult(rules, skipped, new CrsCoverage(seen, rules.Count, crsImported.Count, histogram));
    }

    private static string? ImportSecRule(string body, CrsImportOptions options, List<SignatureRule> rules, List<CrsSkippedRule> skipped)
    {
        // Forma: ALVOS "OPERADOR" "AÇÕES". ALVOS é o 1º token; depois duas strings entre aspas duplas.
        var ws = IndexOfWhitespace(body);
        if (ws < 0)
        {
            skipped.Add(new CrsSkippedRule("(sem-id)", CrsSkipReason.Malformed));
            return null;
        }

        var targetsToken = body[..ws];
        var rest = body[ws..];
        if (!TryReadQuoted(rest, out var op, out var afterOp) ||
            !TryReadQuoted(afterOp, out var actionsRaw, out _))
        {
            skipped.Add(new CrsSkippedRule("(sem-id)", CrsSkipReason.Malformed));
            return null;
        }

        var actions = ParseActions(actionsRaw);
        var crsId = actions.Id ?? "(sem-id)";

        if (actions.Chained)
        {
            skipped.Add(new CrsSkippedRule(crsId, CrsSkipReason.Chained));
            return crsId;
        }

        op = op.Trim();
        if (op.StartsWith('!'))
        {
            skipped.Add(new CrsSkippedRule(crsId, CrsSkipReason.NegatedOperator));
            return crsId;
        }

        var (opName, opArg) = SplitOperator(op);
        var targets = MapTargets(targetsToken);
        if (targets.Count == 0)
        {
            skipped.Add(new CrsSkippedRule(crsId, CrsSkipReason.UnmappedVariable));
            return crsId;
        }

        var meta = ResolveFamily(actions.Tags, options.FamilyPrefix);
        var severity = MapSeverity(actions.Severity);
        var paranoia = actions.ParanoiaLevel;
        var references = BuildReferences(crsId, actions.Message);

        switch (opName.ToLowerInvariant())
        {
            case "@rx":
                if (!IsNonBacktrackingCompatible(opArg, out var why))
                {
                    skipped.Add(new CrsSkippedRule(crsId, CrsSkipReason.RegexIncompatible + ":" + why));
                    return crsId;
                }

                if (IsOverBroadRegex(opArg))
                {
                    skipped.Add(new CrsSkippedRule(crsId, CrsSkipReason.OverBroad));
                    return crsId;
                }

                EmitPerTarget(targets, meta, crsId, severity, paranoia, references, phrase: null, regex: opArg, rules);
                return crsId;

            case "@pm":
            case "@contains":
            case "@within":
                if (!options.IncludePhraseMatch)
                {
                    skipped.Add(new CrsSkippedRule(crsId, CrsSkipReason.UnmappedOperator + ":" + opName));
                    return crsId;
                }

                var phrases = opName.Equals("@pm", StringComparison.OrdinalIgnoreCase)
                    ? opArg.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)
                    : new[] { opArg.Trim() };
                var emitted = false;
                foreach (var phrase in phrases)
                {
                    var p = phrase.ToLowerInvariant();
                    if (p.Length == 0)
                    {
                        continue;
                    }

                    EmitPerTarget(targets, meta, crsId, severity, paranoia, references, phrase: p, regex: null, rules);
                    emitted = true;
                }

                if (!emitted)
                {
                    skipped.Add(new CrsSkippedRule(crsId, CrsSkipReason.UnmappedOperator + ":" + opName));
                }

                return crsId;

            case "@pmfromfile":
            case "@pmf":
                skipped.Add(new CrsSkippedRule(crsId, CrsSkipReason.PmFromFile));
                return crsId;

            case "@detectsqli":
            case "@detectxss":
                skipped.Add(new CrsSkippedRule(crsId, CrsSkipReason.Libinjection));
                return crsId;

            default:
                skipped.Add(new CrsSkippedRule(crsId, CrsSkipReason.UnmappedOperator + ":" + opName));
                return crsId;
        }
    }

    private static void EmitPerTarget(
        IReadOnlyList<SignatureTarget> targets,
        (string Family, string Slug, string Category, string Owasp, string Cwe, string Mitre) meta,
        string crsId, int severity, int paranoia, IReadOnlyList<string> references,
        string? phrase, string? regex, List<SignatureRule> rules)
    {
        var multi = targets.Count > 1;
        foreach (var target in targets)
        {
            var suffix = multi ? "-" + TargetSuffix(target) : string.Empty;
            rules.Add(new SignatureRule(
                Id: $"{meta.Family}-{crsId}{suffix}",
                Family: meta.Family,
                Category: meta.Category,
                Name: $"CRS {crsId}",
                Phrase: phrase,
                Regex: regex,
                Prefilter: null,
                Sample: null,
                ParanoiaLevel: paranoia,
                SeverityId: severity,
                Cwe: meta.Cwe,
                MitreAttackId: meta.Mitre,
                Owasp: meta.Owasp,
                Target: target,
                References: references));
        }
    }

    /// <summary>Compila o padrão com as mesmas opções do inspetor; se falhar, não é importável.</summary>
    private static bool IsNonBacktrackingCompatible(string pattern, out string why)
    {
        why = string.Empty;
        if (string.IsNullOrEmpty(pattern))
        {
            why = "vazio";
            return false;
        }

        try
        {
            _ = new Regex(pattern, NonBacktrackingProbe, TimeSpan.FromMilliseconds(100));
            return true;
        }
        catch (Exception ex) when (ex is RegexParseException or ArgumentException or NotSupportedException)
        {
            why = ex.GetType().Name;
            return false;
        }
    }

    // Entradas claramente benignas, avaliadas do MESMO jeito que o inspetor (URL inteira, normalizada). Além de tokens
    // triviais (pega '.', '\w'), inclui URLs benignas estruturalmente ricas, um User-Agent de navegador e um corpo JSON
    // — para pegar as regras do CRS que contam caracteres/delimitadores ('&', '=', '%', '/') e que, fora do contexto
    // do ModSecurity (avaliação por valor de ARGS + transformações), disparam em qualquer requisição normal.
    private static readonly string[] BenignProbes =
    {
        "a", "1", "0", "abc123", "hello", "test", "user", "name",
        "/search?q=hello+world&page=2&sort=asc&lang=en-us&ref=homepage",
        "/api/v1/users/12345/orders?status=open&from=2024-01-01&to=2024-12-31&limit=50",
        "/products/list?color=red&size=large&min_price=10&max_price=99&in_stock=true",
        "/blog/2024/01/my-first-post?utm_source=newsletter&utm_medium=email&id=42",
        "/download?file=report%20final.pdf&token=abc123def456&expires=1700000000",
        "/profile?name=john.doe%40example.com&theme=dark&notify=true",
        "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/120.0 safari/537.36",
        "{\"name\":\"john\",\"age\":30,\"email\":\"john@example.com\",\"active\":true}",
    };

    private static readonly string[][] BenignVariants = BenignProbes.Select(SignatureNormalizer.Variants).ToArray();

    /// <summary>
    /// Verdadeiro se a regex casa com alguma <see cref="BenignProbes">entrada benigna</see> (avaliada como o inspetor
    /// avalia, com as mesmas variantes normalizadas) — sinal de que ela é ampla demais para virar assinatura sem o
    /// contexto do ModSecurity: regex degenerada (<c>.</c>, <c>\w</c>) ou contador de caracteres/delimitadores do CRS
    /// (ex.: 942430, 920230, 932190) que dispararia em qualquer requisição normal.
    /// </summary>
    private static bool IsOverBroadRegex(string pattern)
    {
        try
        {
            var rx = new Regex(pattern, NonBacktrackingProbe, TimeSpan.FromMilliseconds(100));
            return BenignVariants.Any(variants => variants.Any(rx.IsMatch));
        }
        catch (Exception ex) when (ex is RegexParseException or ArgumentException or NotSupportedException or RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private static IReadOnlyList<SignatureTarget> MapTargets(string targetsToken)
    {
        var result = new List<SignatureTarget>();
        foreach (var raw in targetsToken.Split('|', StringSplitOptions.RemoveEmptyEntries))
        {
            // Remove modificadores (!, &) e seletor (:campo); "REQUEST_HEADERS:User-Agent" é tratado à parte.
            var token = raw.TrimStart('!', '&');
            var colon = token.IndexOf(':');
            var name = colon >= 0 ? token[..colon] : token;
            var selector = colon >= 0 ? token[(colon + 1)..].Trim('\'', '"') : null;

            SignatureTarget? mapped = null;
            if (name.Equals("REQUEST_HEADERS", StringComparison.OrdinalIgnoreCase))
            {
                if (selector is not null && selector.Equals("User-Agent", StringComparison.OrdinalIgnoreCase))
                {
                    mapped = SignatureTarget.UserAgent;
                }
            }
            else if (UrlVariables.TryGetValue(name, out var url))
            {
                mapped = url;
            }
            else if (BodyVariables.TryGetValue(name, out var bodyTarget))
            {
                mapped = bodyTarget;
            }

            if (mapped is { } t && !result.Contains(t))
            {
                result.Add(t);
            }
        }

        return result;
    }

    private static (string Family, string Slug, string Category, string Owasp, string Cwe, string Mitre) ResolveFamily(
        IReadOnlyList<string> tags, string prefix)
    {
        foreach (var tag in tags)
        {
            if (Families.TryGetValue(tag, out var fam))
            {
                return ($"{prefix}-{fam.Slug}", fam.Slug, fam.Category, fam.Owasp, fam.Cwe, fam.Mitre);
            }
        }

        return ($"{prefix}-{OtherFamily.Slug}", OtherFamily.Slug, OtherFamily.Category, OtherFamily.Owasp, OtherFamily.Cwe, OtherFamily.Mitre);
    }

    private static int MapSeverity(string? crsSeverity) => (crsSeverity ?? string.Empty).Trim('\'', '"').ToUpperInvariant() switch
    {
        "CRITICAL" => 5,
        "ERROR" => 4,
        "WARNING" => 3,
        "NOTICE" => 2,
        "INFO" or "DEBUG" => 1,
        // CRS numérico: 0=EMERGENCY..7=DEBUG (menor = mais severo).
        _ when int.TryParse(crsSeverity, out var n) => n switch { <= 2 => 5, 3 => 4, 4 => 3, 5 => 2, _ => 1 },
        _ => 3,
    };

    private static IReadOnlyList<string> BuildReferences(string crsId, string? message)
    {
        var refs = new List<string> { $"OWASP-CRS:{crsId}" };
        if (!string.IsNullOrWhiteSpace(message))
        {
            refs.Add(message.Trim());
        }

        return refs;
    }

    private static (string Name, string Arg) SplitOperator(string op)
    {
        if (!op.StartsWith('@'))
        {
            // Sem operador explícito, o CRS assume @rx.
            return ("@rx", op);
        }

        var ws = IndexOfWhitespace(op);
        return ws < 0 ? (op, string.Empty) : (op[..ws], op[(ws + 1)..].TrimStart());
    }

    private readonly record struct ParsedActions(
        string? Id, string? Message, string? Severity, int ParanoiaLevel, bool Chained, IReadOnlyList<string> Tags);

    private static ParsedActions ParseActions(string actionsRaw)
    {
        string? id = null, msg = null, severity = null;
        var paranoia = 1;
        var chained = false;
        var tags = new List<string>();

        foreach (var part in SplitTopLevel(actionsRaw, ','))
        {
            var token = part.Trim();
            if (token.Length == 0)
            {
                continue;
            }

            if (token.Equals("chain", StringComparison.OrdinalIgnoreCase))
            {
                chained = true;
                continue;
            }

            var colon = token.IndexOf(':');
            var key = (colon >= 0 ? token[..colon] : token).Trim();
            var value = colon >= 0 ? token[(colon + 1)..].Trim().Trim('\'', '"') : string.Empty;

            switch (key.ToLowerInvariant())
            {
                case "id":
                    id = value;
                    break;
                case "msg":
                    msg = value;
                    break;
                case "severity":
                    severity = value;
                    break;
                case "tag":
                    tags.Add(value);
                    if (value.StartsWith("paranoia-level/", StringComparison.OrdinalIgnoreCase) &&
                        int.TryParse(value.AsSpan("paranoia-level/".Length), out var pl))
                    {
                        paranoia = Math.Clamp(pl, 1, 4);
                    }

                    break;
            }
        }

        return new ParsedActions(id, msg, severity, paranoia, chained, tags);
    }

    private static string IdFromActions(string line)
    {
        if (TryReadQuoted(line, out var actions, out _))
        {
            return ParseActions(actions).Id ?? "(sem-id)";
        }

        return "(sem-id)";
    }

    // ---- utilitários de parsing ----

    private static IEnumerable<string> JoinContinuations(string text)
    {
        var sb = new StringBuilder();
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            if (line.EndsWith('\\'))
            {
                sb.Append(line, 0, line.Length - 1).Append(' ');
                continue;
            }

            sb.Append(line);
            yield return sb.ToString();
            sb.Clear();
        }

        if (sb.Length > 0)
        {
            yield return sb.ToString();
        }
    }

    private static int IndexOfWhitespace(string s)
    {
        for (var i = 0; i < s.Length; i++)
        {
            if (char.IsWhiteSpace(s[i]))
            {
                return i;
            }
        }

        return -1;
    }

    /// <summary>Lê a próxima string entre aspas duplas (respeitando <c>\"</c>) e devolve o resto após ela.</summary>
    private static bool TryReadQuoted(string s, out string value, out string remainder)
    {
        value = string.Empty;
        remainder = string.Empty;
        var start = s.IndexOf('"');
        if (start < 0)
        {
            return false;
        }

        var sb = new StringBuilder();
        for (var i = start + 1; i < s.Length; i++)
        {
            var c = s[i];
            if (c == '\\' && i + 1 < s.Length)
            {
                var next = s[i + 1];
                if (next == '"')
                {
                    sb.Append('"');
                    i++;
                    continue;
                }

                sb.Append(c);
                continue;
            }

            if (c == '"')
            {
                value = sb.ToString();
                remainder = s[(i + 1)..];
                return true;
            }

            sb.Append(c);
        }

        return false;
    }

    /// <summary>Divide por <paramref name="sep"/> ignorando separadores dentro de aspas simples ou duplas.</summary>
    private static IEnumerable<string> SplitTopLevel(string s, char sep)
    {
        var sb = new StringBuilder();
        var quote = '\0';
        foreach (var c in s)
        {
            if (quote != '\0')
            {
                if (c == quote)
                {
                    quote = '\0';
                }

                sb.Append(c);
                continue;
            }

            if (c is '\'' or '"')
            {
                quote = c;
                sb.Append(c);
                continue;
            }

            if (c == sep)
            {
                yield return sb.ToString();
                sb.Clear();
                continue;
            }

            sb.Append(c);
        }

        yield return sb.ToString();
    }

    private static string BaseReason(string reason)
    {
        var colon = reason.IndexOf(':');
        return colon < 0 ? reason : reason[..colon];
    }

    private static string TargetSuffix(SignatureTarget target) => target switch
    {
        SignatureTarget.Url => "URL",
        SignatureTarget.Path => "PATH",
        SignatureTarget.UserAgent => "UA",
        SignatureTarget.Body => "BODY",
        _ => "X",
    };
}
