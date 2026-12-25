namespace KestrelWard.Core.Tests;

using System;
using System.IO;
using System.Linq;
using FluentAssertions;
using KestrelWard.Core.Detection;
using KestrelWard.Core.Detection.Crs;
using Xunit;
using Xunit.Abstractions;

/// <summary>
/// Etapa 19 (incremento 3): mede a paridade com o OWASP CRS rodando a suíte FTW contra o nosso motor alimentado com as
/// regras do CRS traduzidas pelo <see cref="CrsSecLangImporter"/> (carregadas via <see cref="SignatureCatalog.FromRules"/>).
/// O teste sintético prova o instrumento offline; o número real sai do teste guiado por <c>KW_CRS_DIR</c>.
/// </summary>
public class FtwParityTests
{
    private readonly ITestOutputHelper _output;

    public FtwParityTests(ITestOutputHelper output) => _output = output;

    private const string PositiveDoc = """
        rule_id: 9001
        tests:
          - test_title: 9001-1
            stages:
              - input:
                  uri: "/?id=1;sleep(5)"
                  headers: { User-Agent: "ftw" }
                output:
                  log:
                    expect_ids: [9001]
        """;

    private const string NegativeDoc = """
        rule_id: 9001
        tests:
          - test_title: 9001-fp
            stages:
              - input:
                  uri: "/?id=42"
                output:
                  log:
                    no_expect_ids: [9001]
        """;

    // Formato antigo (stage aninhado, classificação por status) — robustez do parser.
    private const string LegacyStatusDoc = """
        rule_id: 9002
        tests:
          - test_title: 9002-1
            stages:
              - stage:
                  input:
                    uri: "/?id=1;sleep(9)"
                  output:
                    status: [403]
        """;

    [Fact]
    public void SyntheticSuite_AgreesWithEngineFedByImportedRules()
    {
        var import = CrsSecLangImporter.Import(
            "SecRule ARGS \"@rx (?i:sleep\\(\\d+\\))\" \"id:9001,phase:2,t:none,msg:'time sqli',severity:CRITICAL,tag:'attack-sqli'\"",
            null);
        import.Rules.Should().NotBeEmpty("a regra @rx deve ser traduzida");

        var inspector = new RegexRequestSignatureInspector(
            SignatureCatalog.FromRules(import.Rules),
            new SignatureInspectorSettings { ParanoiaLevel = 4 });

        var stages = FtwTestRunner.ParseFile(PositiveDoc)
            .Concat(FtwTestRunner.ParseFile(NegativeDoc))
            .Concat(FtwTestRunner.ParseFile(LegacyStatusDoc))
            .ToList();

        var report = FtwTestRunner.Run(stages, inspector);

        report.PositiveTotal.Should().Be(2);          // 9001-1 (expect_ids) + 9002-1 (status 403)
        report.PositiveDetected.Should().Be(2);        // ambas as URLs têm sleep(N) -> disparam
        report.NegativeTotal.Should().Be(1);           // 9001-fp (no_expect_ids)
        report.NegativeClean.Should().Be(1);           // /?id=42 não dispara
        report.Indeterminate.Should().Be(0);
        report.DetectionRate.Should().Be(1.0);
        report.CleanRate.Should().Be(1.0);
    }

    [Fact]
    public void FromRules_LoadsSamplelessRegexRules_AndSelfTestSkipsThem()
    {
        // Regras importadas do CRS não têm 'sample': precisam carregar e o SelfTest não pode reprová-las.
        var import = CrsSecLangImporter.Import(
            "SecRule ARGS \"@rx (?i:sleep\\(\\d+\\))\" \"id:9001,severity:CRITICAL,tag:'attack-sqli'\"",
            null);
        var catalog = SignatureCatalog.FromRules(import.Rules);

        catalog.Rules.Should().OnlyContain(r => string.IsNullOrEmpty(r.Sample));
        catalog.SelfTest().Should().BeEmpty("regra regex sem sample é pulada, não reprovada");
    }

    [Fact]
    public void RealCrsSuite_WhenDirProvided_ReportsParity()
    {
        // Pulado em CI. Para reproduzir o número real: clone o coreruleset e aponte KW_CRS_DIR para a raiz dele.
        var dir = Environment.GetEnvironmentVariable("KW_CRS_DIR");
        if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
        {
            _output.WriteLine("KW_CRS_DIR não definido — teste de paridade real pulado.");
            return;
        }

        var rulesDir = Path.Combine(dir, "rules");
        var seclang = string.Join("\n",
            Directory.EnumerateFiles(rulesDir, "*.conf").OrderBy(f => f, StringComparer.Ordinal).Select(File.ReadAllText));
        var import = CrsSecLangImporter.Import(seclang, null);
        var rules = import.Rules.GroupBy(r => r.Id, StringComparer.Ordinal).Select(g => g.First()).ToList();
        var catalog = SignatureCatalog.FromRules(rules);

        var testsDir = new[]
        {
            Path.Combine(dir, "tests", "regression", "tests"),
            Path.Combine(dir, "tests"),
        }.First(Directory.Exists);

        var stages = FtwTestRunner.LoadDirectory(testsDir);

        _output.WriteLine($"Regras CRS importadas: {rules.Count} (cobertura de tradução {import.Coverage.TranslatedFraction:P1})");
        _output.WriteLine($"Estágios FTW lidos: {stages.Count}");
        foreach (var pl in new[] { 1, 4 })
        {
            var inspector = new RegexRequestSignatureInspector(catalog, new SignatureInspectorSettings { ParanoiaLevel = pl });
            _output.WriteLine($"PL{pl} (qualquer regra):  {FtwTestRunner.Run(stages, inspector)}");
            _output.WriteLine($"PL{pl} (score CRS >=5):  {FtwTestRunner.Run(stages, inspector, anomalyThreshold: 5)}");
        }

        var report = FtwTestRunner.Run(stages, new RegexRequestSignatureInspector(catalog, new SignatureInspectorSettings { ParanoiaLevel = 1 }));
        stages.Should().NotBeEmpty();
        report.PositiveTotal.Should().BeGreaterThan(0);
    }
}
