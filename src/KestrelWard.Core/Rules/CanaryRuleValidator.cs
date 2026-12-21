namespace KestrelWard.Core.Rules;

using System.Text.RegularExpressions;

/// <summary>
/// Severidade de um achado de validação de regra Canary Trap.
/// </summary>
public enum RuleFindingSeverity
{
    /// <summary>Degrada a eficácia da deception, mas não quebra o mecanismo.</summary>
    Warning,

    /// <summary>Quebra o mecanismo de deception/defesa ativa — a regra não funcionará como esperado.</summary>
    Error
}

/// <summary>
/// Um problema identificado em uma regra de Cyber Deception durante a validação.
/// </summary>
public sealed record RuleValidationFinding(string RuleId, RuleFindingSeverity Severity, string Code, string Message);

/// <summary>
/// Resultado agregado da validação do catálogo de Canary Traps.
/// </summary>
public sealed class RuleValidationReport
{
    /// <summary>Inicializa o relatório com a lista de achados.</summary>
    public RuleValidationReport(IReadOnlyList<RuleValidationFinding> findings)
    {
        Findings = findings ?? throw new ArgumentNullException(nameof(findings));
    }

    /// <summary>Todos os achados (erros e avisos), na ordem em que foram detectados.</summary>
    public IReadOnlyList<RuleValidationFinding> Findings { get; }

    /// <summary>Quantidade de achados de severidade <see cref="RuleFindingSeverity.Error"/>.</summary>
    public int ErrorCount => Findings.Count(f => f.Severity == RuleFindingSeverity.Error);

    /// <summary>Quantidade de achados de severidade <see cref="RuleFindingSeverity.Warning"/>.</summary>
    public int WarningCount => Findings.Count(f => f.Severity == RuleFindingSeverity.Warning);

    /// <summary>Indica se há ao menos um erro (mecanismo de deception comprometido).</summary>
    public bool HasErrors => ErrorCount > 0;

    /// <summary>Indica que nenhum problema (erro ou aviso) foi encontrado.</summary>
    public bool IsValid => Findings.Count == 0;
}

/// <summary>
/// Contrato do validador estático de regras de Cyber Deception (Canary Traps).
/// </summary>
public interface ICanaryRuleValidator
{
    /// <summary>Valida o catálogo de regras e retorna um relatório estruturado de problemas.</summary>
    RuleValidationReport Validate(IReadOnlyList<CanaryRule> rules);
}

/// <summary>
/// Validador estático e autoritativo das regras de Cyber Deception. Fecha o <b>ciclo de validação</b>:
/// detecta, antes do deploy (CI) e no startup, regras que silenciosamente falhariam em enganar ou em
/// alimentar a defesa ativa (ex.: isca sem Canary Credential rastreável, regra sombreada por outra, caminho
/// malformado), transformando erros de configuração mudos em feedback explícito.
/// </summary>
/// <remarks>
/// <para><b>Papel na Arquitetura:</b> oráculo de qualidade do catálogo declarativo de armadilhas. Reutiliza o
/// mesmo motor de correspondência (<see cref="YamlCanaryRuleProvider.Match(string, string)"/>) para detectar
/// sombreamento, garantindo que a validação reflita o comportamento real do middleware.</para>
/// <para><b>Padrão de Projeto / Princípio:</b> Specification / Validator &amp; Single Source of Truth (reuso do matcher).</para>
/// </remarks>
public sealed class CanaryRuleValidator : ICanaryRuleValidator
{
    private const string CanaryPlaceholder = "{{CANARY_TOKEN}}";
    private const int MiddlewareDelayCapMs = 3000;

    private static readonly HashSet<string> KnownMethods =
        new(StringComparer.OrdinalIgnoreCase) { "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS" };

    // Técnica MITRE ATT&CK: Txxxx ou Txxxx.yyy
    private static readonly Regex MitreRegex = new(@"^T\d{4}(\.\d{3})?$", RegexOptions.Compiled);

    /// <inheritdoc />
    public RuleValidationReport Validate(IReadOnlyList<CanaryRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);

        var findings = new List<RuleValidationFinding>();
        var seenIds = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        for (var i = 0; i < rules.Count; i++)
        {
            var rule = rules[i];
            var id = string.IsNullOrWhiteSpace(rule.Id) ? $"<índice {i}>" : rule.Id.Trim();

            ValidateId(findings, rule, id, i, seenIds);
            ValidateName(findings, rule, id);
            ValidatePaths(findings, rule, id);
            ValidateMethods(findings, rule, id);
            ValidateCanaryPlaceholder(findings, rule, id);
            ValidateStatusCode(findings, rule, id);
            ValidateSeverity(findings, rule, id);
            ValidateMitre(findings, rule, id);
            ValidateDelay(findings, rule, id);
        }

        DetectShadowing(findings, rules);

        return new RuleValidationReport(findings);
    }

    private static void Err(List<RuleValidationFinding> f, string id, string code, string msg) =>
        f.Add(new RuleValidationFinding(id, RuleFindingSeverity.Error, code, msg));

    private static void Warn(List<RuleValidationFinding> f, string id, string code, string msg) =>
        f.Add(new RuleValidationFinding(id, RuleFindingSeverity.Warning, code, msg));

    private static void ValidateId(List<RuleValidationFinding> f, CanaryRule rule, string id, int index, Dictionary<string, int> seenIds)
    {
        if (string.IsNullOrWhiteSpace(rule.Id))
        {
            Err(f, id, "KW-RULEVAL-EMPTY-ID", "Regra sem 'id'. Todo Canary Trap precisa de um identificador único para rastreio OCSF/SOC.");
            return;
        }

        if (seenIds.TryGetValue(rule.Id, out var firstIndex))
        {
            Err(f, id, "KW-RULEVAL-DUP-ID", $"'id' duplicado: já utilizado pela regra no índice {firstIndex}. IDs devem ser únicos.");
        }
        else
        {
            seenIds[rule.Id] = index;
        }
    }

    private static void ValidateName(List<RuleValidationFinding> f, CanaryRule rule, string id)
    {
        if (string.IsNullOrWhiteSpace(rule.Name))
        {
            Warn(f, id, "KW-RULEVAL-NO-NAME", "Regra sem 'name' legível (prejudica relatórios SOC/MCP).");
        }
    }

    private static void ValidatePaths(List<RuleValidationFinding> f, CanaryRule rule, string id)
    {
        if (rule.Paths is null || rule.Paths.Count == 0)
        {
            Err(f, id, "KW-RULEVAL-NO-PATHS", "Regra sem 'paths'. Nunca será acionada.");
            return;
        }

        foreach (var p in rule.Paths)
        {
            if (string.IsNullOrWhiteSpace(p))
            {
                Err(f, id, "KW-RULEVAL-BAD-PATH", "Caminho vazio em 'paths'.");
                continue;
            }

            if (!p.StartsWith('/'))
            {
                Err(f, id, "KW-RULEVAL-BAD-PATH", $"Caminho '{p}' deve começar com '/'.");
            }

            var star = p.IndexOf('*');
            if (star >= 0 && !p.EndsWith("/*", StringComparison.Ordinal))
            {
                Err(f, id, "KW-RULEVAL-BAD-PATH", $"Curinga inválido em '{p}'. Apenas o sufixo de prefixo '/*' é suportado pelo matcher.");
            }
        }

        var duplicatesWithinRule = rule.Paths
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .GroupBy(x => x.TrimEnd('/'), StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Count() > 1)
            .Select(g => g.Key);

        foreach (var dup in duplicatesWithinRule)
        {
            Warn(f, id, "KW-RULEVAL-DUP-PATH", $"Caminho '{dup}' repetido dentro da mesma regra.");
        }
    }

    private static void ValidateMethods(List<RuleValidationFinding> f, CanaryRule rule, string id)
    {
        if (rule.Methods is null)
        {
            return;
        }

        foreach (var m in rule.Methods)
        {
            if (!string.IsNullOrWhiteSpace(m) && !KnownMethods.Contains(m.Trim()))
            {
                Warn(f, id, "KW-RULEVAL-METHOD", $"Método HTTP não reconhecido: '{m}'.");
            }
        }
    }

    private static void ValidateCanaryPlaceholder(List<RuleValidationFinding> f, CanaryRule rule, string id)
    {
        if (string.IsNullOrEmpty(rule.ResponseBody) ||
            !rule.ResponseBody.Contains(CanaryPlaceholder, StringComparison.Ordinal))
        {
            Err(f, id, "KW-RULEVAL-NO-CANARY",
                $"'response_body' não contém o placeholder {CanaryPlaceholder}. Sem uma Canary Credential rastreável, " +
                "o reuso não poderá ser bloqueado — a defesa ativa (403) quebra para esta regra.");
        }
    }

    private static void ValidateStatusCode(List<RuleValidationFinding> f, CanaryRule rule, string id)
    {
        if (rule.StatusCode is < 200 or > 299)
        {
            Warn(f, id, "KW-RULEVAL-STATUS",
                $"'status_code' {rule.StatusCode} não é 2xx. Uma isca crível (Goal Displacement) normalmente responde 200.");
        }
    }

    private static void ValidateSeverity(List<RuleValidationFinding> f, CanaryRule rule, string id)
    {
        if (rule.SeverityId is < 1 or > 5)
        {
            Warn(f, id, "KW-RULEVAL-SEVERITY", $"'severity_id' {rule.SeverityId} fora do intervalo OCSF 1..5.");
        }
    }

    private static void ValidateMitre(List<RuleValidationFinding> f, CanaryRule rule, string id)
    {
        if (string.IsNullOrWhiteSpace(rule.MitreAttackId) || !MitreRegex.IsMatch(rule.MitreAttackId.Trim()))
        {
            Warn(f, id, "KW-RULEVAL-MITRE",
                $"'mitre_attack_id' ausente ou em formato inesperado: '{rule.MitreAttackId}'. Esperado ex.: T1552.001.");
        }
    }

    private static void ValidateDelay(List<RuleValidationFinding> f, CanaryRule rule, string id)
    {
        if (rule.DelayMs < 0)
        {
            Warn(f, id, "KW-RULEVAL-DELAY", "'delay_ms' negativo será ignorado pelo middleware.");
        }
        else if (rule.DelayMs > MiddlewareDelayCapMs)
        {
            Warn(f, id, "KW-RULEVAL-DELAY",
                $"'delay_ms' {rule.DelayMs} excede o teto de {MiddlewareDelayCapMs}ms do middleware; será limitado.");
        }
    }

    /// <summary>
    /// Detecta regras "mortas": um caminho/método de uma regra posterior já é capturado por uma regra anterior
    /// (a ordem importa no <see cref="YamlCanaryRuleProvider.Match(string, string)"/>, que retorna o primeiro match).
    /// Reutiliza o próprio motor de correspondência para refletir o comportamento real em produção.
    /// </summary>
    private static void DetectShadowing(List<RuleValidationFinding> findings, IReadOnlyList<CanaryRule> rules)
    {
        for (var i = 1; i < rules.Count; i++)
        {
            var rule = rules[i];
            if (rule.Paths is null || rule.Paths.Count == 0)
            {
                continue;
            }

            var earlierMatcher = YamlCanaryRuleProvider.FromRules(rules.Take(i));
            var methods = rule.Methods is { Count: > 0 } ? rule.Methods : new List<string> { "GET" };
            var id = string.IsNullOrWhiteSpace(rule.Id) ? $"<índice {i}>" : rule.Id.Trim();

            foreach (var p in rule.Paths)
            {
                if (string.IsNullOrWhiteSpace(p) || !p.StartsWith('/'))
                {
                    continue;
                }

                // Deriva um caminho literal representativo (para curingas '/*', sonda o prefixo).
                var literal = p.EndsWith("/*", StringComparison.Ordinal)
                    ? string.Concat(p.AsSpan(0, p.Length - 2), "/kw-shadow-probe")
                    : p;

                foreach (var m in methods)
                {
                    var earlier = earlierMatcher.Match(literal, m);
                    if (earlier is not null)
                    {
                        Warn(findings, id, "KW-RULEVAL-SHADOWED",
                            $"Caminho '{p}' (método {m}) já é capturado antes pela regra '{earlier.Id}'. " +
                            "Esta regra fica inacessível (a ordem das regras importa).");
                        break;
                    }
                }
            }
        }
    }
}
