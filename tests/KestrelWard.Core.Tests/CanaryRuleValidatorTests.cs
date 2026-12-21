namespace KestrelWard.Core.Tests;

using System.IO;
using FluentAssertions;
using KestrelWard.Core.Rules;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;
using Xunit;

/// <summary>
/// Testes do validador estático de regras de Cyber Deception (Etapa 4): cada código de achado e a garantia
/// de que o catálogo de Canary Traps embarcado valida sem erros.
/// </summary>
public sealed class CanaryRuleValidatorTests
{
    private static readonly CanaryRuleValidator Validator = new();

    private static CanaryRule ValidRule(string id = "KW-CANARY-001", params string[] paths) => new()
    {
        Id = id,
        Name = "Trap " + id,
        Description = "ok",
        Paths = paths.Length > 0 ? new List<string>(paths) : new List<string> { "/api/v1/admin/debug-tokens" },
        Methods = new List<string> { "GET" },
        MitreAttackId = "T1552.001",
        SeverityId = 4,
        StatusCode = 200,
        ContentType = "application/json",
        ResponseBody = "{\"access_token\":\"{{CANARY_TOKEN}}\",\"key_id\":\"{{CANARY_KEY_ID}}\"}"
    };

    private static bool HasCode(RuleValidationReport r, string code) => r.Findings.Any(f => f.Code == code);

    [Fact]
    public void CleanRule_ProducesNoFindings()
    {
        var report = Validator.Validate(new[] { ValidRule() });
        report.IsValid.Should().BeTrue();
        report.HasErrors.Should().BeFalse();
    }

    [Fact]
    public void DuplicateId_IsError()
    {
        var report = Validator.Validate(new[] { ValidRule("DUP", "/a"), ValidRule("DUP", "/b") });
        HasCode(report, "KW-RULEVAL-DUP-ID").Should().BeTrue();
        report.HasErrors.Should().BeTrue();
    }

    [Fact]
    public void EmptyId_IsError()
    {
        var rule = ValidRule();
        rule.Id = "";
        HasCode(Validator.Validate(new[] { rule }), "KW-RULEVAL-EMPTY-ID").Should().BeTrue();
    }

    [Fact]
    public void NoPaths_IsError()
    {
        var rule = ValidRule();
        rule.Paths = new List<string>();
        HasCode(Validator.Validate(new[] { rule }), "KW-RULEVAL-NO-PATHS").Should().BeTrue();
    }

    [Fact]
    public void PathWithoutLeadingSlash_IsError()
    {
        var rule = ValidRule("KW-X", "api/no-slash");
        HasCode(Validator.Validate(new[] { rule }), "KW-RULEVAL-BAD-PATH").Should().BeTrue();
    }

    [Fact]
    public void InvalidWildcard_IsError()
    {
        var rule = ValidRule("KW-X", "/api/*/debug");
        HasCode(Validator.Validate(new[] { rule }), "KW-RULEVAL-BAD-PATH").Should().BeTrue();
    }

    [Fact]
    public void MissingCanaryPlaceholder_IsError()
    {
        var rule = ValidRule();
        rule.ResponseBody = "{\"status\":\"ok\"}"; // sem {{CANARY_TOKEN}}
        var report = Validator.Validate(new[] { rule });
        HasCode(report, "KW-RULEVAL-NO-CANARY").Should().BeTrue();
        report.HasErrors.Should().BeTrue();
    }

    [Fact]
    public void Non2xxStatus_IsWarning()
    {
        var rule = ValidRule();
        rule.StatusCode = 404;
        var report = Validator.Validate(new[] { rule });
        HasCode(report, "KW-RULEVAL-STATUS").Should().BeTrue();
        report.HasErrors.Should().BeFalse();
    }

    [Fact]
    public void SeverityOutOfRange_IsWarning()
    {
        var rule = ValidRule();
        rule.SeverityId = 9;
        HasCode(Validator.Validate(new[] { rule }), "KW-RULEVAL-SEVERITY").Should().BeTrue();
    }

    [Fact]
    public void BadMitreId_IsWarning()
    {
        var rule = ValidRule();
        rule.MitreAttackId = "ATTACK-123";
        HasCode(Validator.Validate(new[] { rule }), "KW-RULEVAL-MITRE").Should().BeTrue();
    }

    [Fact]
    public void UnknownMethod_IsWarning()
    {
        var rule = ValidRule();
        rule.Methods = new List<string> { "FETCH" };
        HasCode(Validator.Validate(new[] { rule }), "KW-RULEVAL-METHOD").Should().BeTrue();
    }

    [Fact]
    public void DelayOverCap_IsWarning()
    {
        var rule = ValidRule();
        rule.DelayMs = 9999;
        HasCode(Validator.Validate(new[] { rule }), "KW-RULEVAL-DELAY").Should().BeTrue();
    }

    [Fact]
    public void ExactPathShadowedByEarlierRule_IsWarning()
    {
        var first = ValidRule("KW-FIRST", "/api/v1/admin/debug-tokens");
        var second = ValidRule("KW-SECOND", "/api/v1/admin/debug-tokens");
        var report = Validator.Validate(new[] { first, second });
        report.Findings.Should().Contain(f => f.Code == "KW-RULEVAL-SHADOWED" && f.RuleId == "KW-SECOND");
    }

    [Fact]
    public void WildcardShadowsLaterLiteralPath_IsWarning()
    {
        var first = ValidRule("KW-WIDE", "/api/*");
        var second = ValidRule("KW-NARROW", "/api/secrets");
        var report = Validator.Validate(new[] { first, second });
        report.Findings.Should().Contain(f => f.Code == "KW-RULEVAL-SHADOWED" && f.RuleId == "KW-NARROW");
    }

    [Fact]
    public void ShippedDefaultCanaryRules_AreValid()
    {
        var path = LocateRepoFile(Path.Combine("rules", "attack-patterns", "default-canary-rules.yaml"));
        var yaml = File.ReadAllText(path);
        var doc = new DeserializerBuilder()
            .WithNamingConvention(UnderscoredNamingConvention.Instance)
            .IgnoreUnmatchedProperties()
            .Build()
            .Deserialize<CanaryRulesDocument>(yaml);

        doc.Should().NotBeNull();
        doc!.Rules.Should().NotBeEmpty();

        var report = Validator.Validate(doc.Rules);
        report.HasErrors.Should().BeFalse(
            "o catálogo de Canary Traps embarcado não deve conter erros de validação. Achados: {0}",
            string.Join(" | ", report.Findings.Select(f => $"{f.Severity}:{f.Code}:{f.RuleId}")));
    }

    private static string LocateRepoFile(string relative)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (var i = 0; i < 8 && dir is not null; i++)
        {
            var probe = Path.Combine(dir.FullName, relative);
            if (File.Exists(probe))
            {
                return probe;
            }
            dir = dir.Parent;
        }
        throw new FileNotFoundException($"Não foi possível localizar '{relative}' subindo a partir de {AppContext.BaseDirectory}.");
    }
}
