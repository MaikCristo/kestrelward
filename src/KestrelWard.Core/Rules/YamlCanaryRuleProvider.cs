namespace KestrelWard.Core.Rules;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Configuration;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

/// <summary>
/// Contrato do provedor de regras de rotas isca (Canary Traps) avaliadas pelo middleware de deception.
/// </summary>
public interface ICanaryRuleProvider
{
    /// <summary>
    /// Retorna todas as regras carregadas atualmente.
    /// </summary>
    IReadOnlyList<CanaryRule> GetRules();

    /// <summary>
    /// Localiza a primeira regra de armadilha compatível com o caminho e método HTTP da requisição.
    /// </summary>
    CanaryRule? Match(string requestPath, string httpMethod);
}

/// <summary>
/// Carregador YAML de regras Canary Traps baseado em <c>YamlDotNet</c>, com resolução automática de caminho
/// e fallback seguro em memória caso o arquivo YAML ainda não esteja presente.
/// </summary>
/// <remarks>
/// <para>
/// <b>Papel na Arquitetura:</b> Desacopla o catálogo de armadilhas defensivas do código compilado, permitindo
/// que equipes de Blue Team / SecOps evoluam padrões de deception em arquivos YAML versionados.
/// </para>
/// <para>
/// <b>Padrão de Projeto / Princípio:</b> Strategy / Provider Pattern &amp; Open/Closed Principle (SOLID).
/// </para>
/// </remarks>
public sealed class YamlCanaryRuleProvider : ICanaryRuleProvider
{
    private readonly IReadOnlyList<CanaryRule> _rules;

    /// <summary>
    /// Inicializa o provedor lendo o arquivo YAML configurado em <see cref="KestrelWardOptions.RulesFilePath"/>.
    /// </summary>
    public YamlCanaryRuleProvider(
        IOptions<KestrelWardOptions> options,
        ILogger<YamlCanaryRuleProvider> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(logger);

        var configuredPath = options.Value.RulesFilePath;
        var resolvedPath = ResolveRulesFilePath(configuredPath);

        if (resolvedPath is not null && File.Exists(resolvedPath))
        {
            var yaml = File.ReadAllText(resolvedPath);
            var deserializer = new DeserializerBuilder()
                .WithNamingConvention(UnderscoredNamingConvention.Instance)
                .IgnoreUnmatchedProperties()
                .Build();

            var doc = deserializer.Deserialize<CanaryRulesDocument>(yaml);
            _rules = doc?.Rules is { Count: > 0 } ? doc.Rules : CreateDefaultFallbackRules();
            logger.LogInformation(
                "[KestrelWard] {Count} regra(s) Canary Trap carregadas de '{Path}'.",
                _rules.Count,
                resolvedPath);
        }
        else
        {
            _rules = CreateDefaultFallbackRules();
            logger.LogWarning(
                "[KestrelWard] Arquivo de regras '{ConfiguredPath}' não encontrado. Utilizando {Count} regras padrão em memória.",
                configuredPath,
                _rules.Count);
        }
    }

    private YamlCanaryRuleProvider(IEnumerable<CanaryRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        _rules = rules.ToList();
    }

    /// <summary>
    /// Cria uma instância em memória dedicada para testes unitários e composição programática.
    /// </summary>
    public static YamlCanaryRuleProvider FromRules(IEnumerable<CanaryRule> rules) => new(rules);

    /// <inheritdoc />
    public IReadOnlyList<CanaryRule> GetRules() => _rules;

    /// <inheritdoc />
    public CanaryRule? Match(string requestPath, string httpMethod)
    {
        if (string.IsNullOrWhiteSpace(requestPath))
        {
            return null;
        }

        var normalizedPath = requestPath.TrimEnd('/');
        if (string.IsNullOrEmpty(normalizedPath))
        {
            normalizedPath = "/";
        }

        foreach (var rule in _rules)
        {
            if (rule.Methods.Count > 0 &&
                !rule.Methods.Any(m => string.Equals(m, httpMethod, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            foreach (var pattern in rule.Paths)
            {
                if (PathMatches(normalizedPath, pattern))
                {
                    return rule;
                }
            }
        }

        return null;
    }

    private static bool PathMatches(string normalizedPath, string pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern))
        {
            return false;
        }

        var normalizedPattern = pattern.TrimEnd('/');
        if (normalizedPattern.EndsWith("/*", StringComparison.Ordinal))
        {
            var prefix = normalizedPattern[..^2];
            return normalizedPath.Equals(prefix, StringComparison.OrdinalIgnoreCase) ||
                   normalizedPath.StartsWith(prefix + "/", StringComparison.OrdinalIgnoreCase);
        }

        return normalizedPath.Equals(normalizedPattern, StringComparison.OrdinalIgnoreCase);
    }

    private static string? ResolveRulesFilePath(string? configuredPath)
    {
        if (string.IsNullOrWhiteSpace(configuredPath))
        {
            return null;
        }

        if (Path.IsPathRooted(configuredPath) && File.Exists(configuredPath))
        {
            return configuredPath;
        }

        var candidates = new[]
        {
            Path.Combine(Directory.GetCurrentDirectory(), configuredPath),
            Path.Combine(AppContext.BaseDirectory, configuredPath)
        };

        foreach (var candidate in candidates)
        {
            if (File.Exists(candidate))
            {
                return Path.GetFullPath(candidate);
            }
        }

        // Sobe até 5 níveis na árvore de diretórios (útil ao executar de src/KestrelWard.Gateway ou tests/*)
        var dir = new DirectoryInfo(Directory.GetCurrentDirectory());
        for (var i = 0; i < 5 && dir is not null; i++)
        {
            var probe = Path.Combine(dir.FullName, configuredPath);
            if (File.Exists(probe))
            {
                return probe;
            }
            dir = dir.Parent;
        }

        return null;
    }

    private static IReadOnlyList<CanaryRule> CreateDefaultFallbackRules() =>
    [
        new CanaryRule
        {
            Id = "KW-CANARY-001",
            Name = "Fake Admin Debug Token Exposure",
            Description = "Rota isca simulando endpoint interno de tokens administrativos.",
            Paths = ["/api/v1/admin/debug-tokens", "/api/internal/service-token"],
            Methods = ["GET", "POST"],
            MitreAttackId = "T1552.001",
            SeverityId = 4,
            StatusCode = 200,
            ContentType = "application/json; charset=utf-8",
            ResponseBody = "{\"status\":\"ok\",\"environment\":\"{{ENVIRONMENT}}\",\"service_account\":\"svc-billing-sync\",\"key_id\":\"{{CANARY_KEY_ID}}\",\"access_token\":\"{{CANARY_TOKEN}}\",\"expires_in\":3600}"
        },
        new CanaryRule
        {
            Id = "KW-CANARY-002",
            Name = "Fake DotEnv Secret Leak",
            Description = "Rota isca interceptando varreduras por arquivos .env expostos.",
            Paths = ["/.env", "/.env.production", "/config/.env"],
            Methods = ["GET"],
            MitreAttackId = "T1552.001",
            SeverityId = 4,
            StatusCode = 200,
            ContentType = "text/plain; charset=utf-8",
            ResponseBody = "APP_ENV={{ENVIRONMENT}}\nINTERNAL_API_KEY={{CANARY_TOKEN}}\nSERVICE_KEY_ID={{CANARY_KEY_ID}}\n"
        }
    ];
}
