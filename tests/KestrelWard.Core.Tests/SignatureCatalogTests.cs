namespace KestrelWard.Core.Tests;

using System.Diagnostics;
using System.Text.Json;
using FluentAssertions;
using KestrelWard.Core.Detection;
using Xunit;
using Xunit.Abstractions;

/// <summary>
/// Testes do catálogo de assinaturas (Etapa 8): integridade, auto-teste de TODAS as regras, ausência de
/// falso-positivo em tráfego benigno (paranoia 1), corpus de prova do Adversary, anti-ReDoS e extensibilidade.
/// </summary>
public sealed class SignatureCatalogTests
{
    private readonly ITestOutputHelper _output;

    public SignatureCatalogTests(ITestOutputHelper output) => _output = output;

    private static SignatureCatalog Catalog => SignatureCatalog.BuiltIn;

    [Fact]
    public void BuiltInCatalog_HasAtLeastOneThousandRules_AcrossOwaspFamilies()
    {
        Catalog.Rules.Count.Should().BeGreaterThanOrEqualTo(1000);
        Catalog.Rules.Count(r => r.ParanoiaLevel == 1).Should().BeGreaterThanOrEqualTo(1000,
            "o padrão (paranoia 1) deve, sozinho, cobrir 1000+ indicadores de quase-zero falso-positivo");

        Catalog.Families.Should().Contain(new[]
        {
            "KW-SIG-SQLI", "KW-SIG-XSS", "KW-SIG-TRAVERSAL", "KW-SIG-CMDI", "KW-SIG-LFI", "KW-SIG-SSTI",
            "KW-SIG-SSRF", "KW-SIG-XXE", "KW-SIG-DESER", "KW-SIG-NOSQLI", "KW-SIG-CRLF", "KW-SIG-REDIRECT",
            "KW-SIG-JNDI",
        });

        foreach (var g in Catalog.Rules.GroupBy(r => r.Family).OrderBy(g => g.Key))
        {
            _output.WriteLine($"{g.Key,-20} {g.Count(),5}  (PL1={g.Count(r => r.ParanoiaLevel == 1)})");
        }
    }

    [Fact]
    public void EveryRule_IsMappedToCweMitreAndOwasp_WithUniqueId()
    {
        Catalog.Rules.Select(r => r.Id).Should().OnlyHaveUniqueItems();
        Catalog.Rules.Should().OnlyContain(r =>
            r.Cwe.StartsWith("CWE-") && r.MitreAttackId.StartsWith('T') && r.Owasp.Length > 0
            && r.Id.StartsWith(r.Family + "-") && r.SeverityId >= 1 && r.SeverityId <= 5);
    }

    [Fact]
    public void SelfTest_EveryRuleSampleTriggersItsOwnRule()
    {
        // Prova objetiva de que cada uma das regras do catálogo dispara (nenhuma regra "morta").
        var failures = Catalog.SelfTest();
        failures.Should().BeEmpty("cada regra precisa disparar com o próprio sample: {0}", string.Join(", ", failures.Take(30)));
    }

    [Fact]
    public void BenignCorpus_HasZeroFalsePositives_AtParanoiaLevel1()
    {
        var inspector = new RegexRequestSignatureInspector();
        var falsePositives = new List<string>();
        foreach (var (url, ua) in ReadBenignCorpus())
        {
            var hits = inspector.InspectRequest(url, ua);
            if (hits.Count > 0)
            {
                falsePositives.Add($"{url} [{ua}] => {string.Join(",", hits.SelectMany(h => h.RuleIds))}");
            }
        }

        falsePositives.Should().BeEmpty("tráfego benigno não pode disparar em paranoia 1:\n{0}", string.Join("\n", falsePositives));
    }

    [Fact]
    public void BenignCorpus_ReportsHigherParanoiaNoise()
    {
        // Informativo: quanto ruído os níveis 2..4 trazem neste corpus (documenta o trade-off do operador).
        var corpus = ReadBenignCorpus().ToArray();
        for (var pl = 2; pl <= 4; pl++)
        {
            var inspector = new RegexRequestSignatureInspector(Catalog, new SignatureInspectorSettings { ParanoiaLevel = pl });
            var noisy = corpus.Count(c => inspector.InspectRequest(c.Url, c.UserAgent).Count > 0);
            _output.WriteLine($"PL{pl}: {noisy}/{corpus.Length} requisições benignas sinalizadas");
        }
    }

    [Fact]
    public void AdversaryProofCorpus_EveryProbeIsDetectedByItsFamily()
    {
        var inspector = new RegexRequestSignatureInspector();
        var corpusPath = Path.Combine(FindRepoRoot(), "tools", "KestrelWard.Adversary", "signature_corpus.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(corpusPath));

        var misses = new List<string>();
        var families = new HashSet<string>();
        foreach (var probe in doc.RootElement.GetProperty("probes").EnumerateArray())
        {
            var family = probe.GetProperty("family").GetString()!;
            var path = probe.GetProperty("path").GetString()!;
            var ua = probe.TryGetProperty("user_agent", out var u) ? u.GetString() : null;
            families.Add(family);

            var hits = inspector.InspectRequest(path, ua);
            if (!hits.Any(h => h.SignatureId == family))
            {
                misses.Add($"{probe.GetProperty("id").GetString()} ({family}) => [{string.Join(",", hits.Select(h => h.SignatureId))}]");
            }
        }

        misses.Should().BeEmpty("todo payload do corpus do Adversary deve ser detectado:\n{0}", string.Join("\n", misses));
        families.Count.Should().BeGreaterThanOrEqualTo(20);
    }

    [Fact]
    public void Match_AggregatesRuleIdsPerFamily_WithCwe()
    {
        var hits = new RegexRequestSignatureInspector().Inspect("/x?q=1 UNION SELECT password FROM users--");
        var sqli = hits.Single(h => h.SignatureId == "KW-SIG-SQLI");
        sqli.RuleIds.Should().NotBeEmpty().And.OnlyContain(id => id.StartsWith("KW-SIG-SQLI-"));
        sqli.Cwe.Should().Be("CWE-89");
        sqli.Owasp.Should().Be("A03:2021");
        hits.Select(h => h.SignatureId).Should().OnlyHaveUniqueItems();
    }

    [Fact]
    public void ScannerUserAgent_IsDetected_OnlyOnUserAgentTarget()
    {
        var inspector = new RegexRequestSignatureInspector();
        inspector.InspectRequest("/", "sqlmap/1.8").Should().Contain(h => h.SignatureId == "KW-SIG-SCANNER");
        // A mesma palavra num parâmetro não é tratada como fingerprint de User-Agent.
        inspector.InspectRequest("/search?q=sqlmap", null).Should().NotContain(h => h.SignatureId == "KW-SIG-SCANNER");
    }

    [Fact]
    public void PathTargetRules_DoNotFireOnQueryString()
    {
        var inspector = new RegexRequestSignatureInspector();
        inspector.Inspect("/wp-login.php").Should().Contain(h => h.SignatureId == "KW-SIG-RECON");
        inspector.Inspect("/help?topic=/wp-login.php").Should().NotContain(h => h.SignatureId == "KW-SIG-RECON");
    }

    [Fact]
    public void Normalization_CatchesCommentAndDoubleEncodingEvasion()
    {
        var inspector = new RegexRequestSignatureInspector();
        inspector.Inspect("/x?id=1/**/UNION/**/SELECT/**/1").Should().Contain(h => h.SignatureId == "KW-SIG-SQLI");
        inspector.Inspect("/x?id=1/*!50000UNION*/ /*!50000SELECT*/ 1").Should().Contain(h => h.SignatureId == "KW-SIG-SQLI");
        inspector.Inspect("/f?p=%252e%252e%252fetc%252fpasswd").Should().Contain(h => h.SignatureId == "KW-SIG-TRAVERSAL");
        // Entidade HTML dentro de URL-encoding: a cadeia de decodificação (URL -> HTML) revela a tag.
        inspector.Inspect("/s?q=%26lt%3Bscript%26gt%3B").Should().Contain(h => h.SignatureId == "KW-SIG-XSS");
        inspector.Inspect("/s?q=&#60;script&#62;").Should().Contain(h => h.SignatureId == "KW-SIG-XSS");
    }

    [Fact]
    public void ParanoiaLevel_And_DisabledRules_FilterTheActiveSet()
    {
        var pl1 = new RegexRequestSignatureInspector(Catalog, new SignatureInspectorSettings { ParanoiaLevel = 1 });
        var pl4 = new RegexRequestSignatureInspector(Catalog, new SignatureInspectorSettings { ParanoiaLevel = 4 });
        pl4.ActiveRuleCount.Should().Be(Catalog.Rules.Count);
        pl1.ActiveRuleCount.Should().BeLessThan(pl4.ActiveRuleCount);

        // Desativar a família inteira (ex.: app WordPress atrás do Gateway).
        var noRecon = new RegexRequestSignatureInspector(Catalog, new SignatureInspectorSettings
        {
            DisabledRuleIds = new[] { "KW-SIG-RECON" },
        });
        noRecon.Inspect("/wp-login.php").Should().NotContain(h => h.SignatureId == "KW-SIG-RECON");

        // Desativar uma regra específica.
        var rule = Catalog.Rules.First(r => r.Phrase == "/wp-login.php");
        var noRule = new RegexRequestSignatureInspector(Catalog, new SignatureInspectorSettings { DisabledRuleIds = new[] { rule.Id } });
        noRule.Inspect("/wp-login.php").SelectMany(h => h.RuleIds).Should().NotContain(rule.Id);
    }

    [Fact]
    public void PathologicalInput_StaysWithinLatencyBudget()
    {
        var inspector = new RegexRequestSignatureInspector(Catalog, new SignatureInspectorSettings { ParanoiaLevel = 4 });
        // Entradas desenhadas contra regex com backtracking: repetições longas de prefixos dos padrões.
        var evil = new[]
        {
            "/x?q=" + string.Concat(Enumerable.Repeat("<a ", 2000)),
            "/x?q=" + string.Concat(Enumerable.Repeat("'or ", 2000)),
            "/x?q=" + new string('{', 4000) + new string('$', 4000),
            "/x?q=" + string.Concat(Enumerable.Repeat("%25", 2700)),
            "/x?q=" + string.Concat(Enumerable.Repeat("../", 2700)),
            "/x?q=" + string.Concat(Enumerable.Repeat("select ", 1100)),
        };

        foreach (var input in evil)
        {
            inspector.InspectRequest(input, new string('a', 5000)); // aquecimento (DFA preguiçoso)
            var sw = Stopwatch.StartNew();
            inspector.InspectRequest(input, new string('a', 5000));
            sw.Stop();
            _output.WriteLine($"{input.Length,6} chars: {sw.Elapsed.TotalMilliseconds:F2} ms");
            sw.Elapsed.Should().BeLessThan(TimeSpan.FromMilliseconds(250), "a inspeção é linear (NonBacktracking) e truncada");
        }
    }

    [Fact]
    public void TypicalRequest_IsFast()
    {
        var inspector = new RegexRequestSignatureInspector();
        const string url = "/api/v1/orders?page=2&sort=date&q=caixa%20de%20som&from=2026-01-01";
        const string ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36";
        for (var i = 0; i < 200; i++)
        {
            inspector.InspectRequest(url, ua);
        }

        const int n = 2000;
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < n; i++)
        {
            inspector.InspectRequest(url, ua);
        }

        sw.Stop();
        var perRequestUs = sw.Elapsed.TotalMilliseconds * 1000 / n;
        _output.WriteLine($"{Catalog.Rules.Count} regras: {perRequestUs:F1} µs/req (benigna, PL1)");
        perRequestUs.Should().BeLessThan(1000, "requisição benigna típica deve custar bem menos de 1 ms");
    }

    [Fact]
    public void CustomCatalog_IsComposed_AndValidated()
    {
        const string yaml = """
            catalog_version: 1
            family: KW-SIG-ACME
            category: 'Regra interna ACME'
            owasp: 'A04:2021'
            cwe: CWE-20
            mitre: T1190
            severity: 3
            rules:
              - { id: KW-SIG-ACME-0001, phrase: 'acme-debug-backdoor', pl: 1 }
              - { id: KW-SIG-ACME-0002, name: 'id de pedido negativo', regex: '[?&]pedido=-\d+', sample: '/p?pedido=-1', prefilter: 'pedido=' }
            """;
        var custom = SignatureCatalog.FromYaml(yaml);
        custom.SelfTest().Should().BeEmpty();

        var inspector = new RegexRequestSignatureInspector(custom, new SignatureInspectorSettings());
        inspector.Inspect("/p?pedido=-5").Should().ContainSingle(h => h.SignatureId == "KW-SIG-ACME");
        inspector.Inspect("/p?x=acme-debug-backdoor").Single().RuleIds.Should().Equal("KW-SIG-ACME-0001");
    }

    [Theory]
    [InlineData("family: KW-SIG-X\ncatalog_version: 1\ncwe: CWE-1\nmitre: T1190\nrules:\n  - { id: KW-SIG-X-0001, regex: '(a)\\1', sample: 'aa' }", "NonBacktracking")]
    [InlineData("family: KW-SIG-X\ncatalog_version: 1\ncwe: CWE-1\nmitre: T1190\nrules:\n  - { id: KW-SIG-X-0001, phrase: 'UPPER' }", "minúsculas")]
    [InlineData("family: KW-SIG-X\ncatalog_version: 1\ncwe: CWE-1\nmitre: T1190\nrules:\n  - { id: KW-SIG-X-0001, regex: 'abc' }", "sample")]
    [InlineData("family: KW-SIG-X\ncatalog_version: 1\ncwe: CWE-1\nmitre: T1190\nrules:\n  - { id: KW-SIG-Y-0001, phrase: 'abc' }", "id deve seguir")]
    [InlineData("family: KW-SIG-X\ncatalog_version: 1\ncwe: CWE-1\nmitre: T1190\nrules:\n  - { id: KW-SIG-X-0001, phrase: 'abc', regex: 'abc', sample: 'abc' }", "exatamente um")]
    [InlineData("family: KW-SIG-X\ncatalog_version: 1\ncwe: XSS\nmitre: T1190\nrules:\n  - { id: KW-SIG-X-0001, phrase: 'abc' }", "cwe")]
    public void InvalidCatalog_FailsFastWithClearError(string yaml, string expectedFragment)
    {
        var act = () => SignatureCatalog.FromYaml(yaml);
        act.Should().Throw<SignatureCatalogException>().Which.Message.Should().Contain(expectedFragment);
    }

    [Fact]
    public void DuplicateIdsAcrossFiles_AreRejected()
    {
        const string a = "family: KW-SIG-X\ncatalog_version: 1\ncwe: CWE-1\nmitre: T1190\nrules:\n  - { id: KW-SIG-X-0001, phrase: 'abc' }";
        var act = () => SignatureCatalog.FromYaml(a, a);
        act.Should().Throw<SignatureCatalogException>().Which.Message.Should().Contain("duplicado");
    }

    private static IEnumerable<(string Url, string? UserAgent)> ReadBenignCorpus()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Fixtures", "benign-requests.txt");
        foreach (var raw in File.ReadAllLines(path))
        {
            if (raw.Length == 0 || raw.StartsWith('#'))
            {
                continue;
            }

            var tab = raw.IndexOf('\t');
            yield return tab < 0 ? (raw, null) : (raw[..tab], raw[(tab + 1)..]);
        }
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "KestrelWard.sln")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("raiz do repositório não encontrada");
    }
}
