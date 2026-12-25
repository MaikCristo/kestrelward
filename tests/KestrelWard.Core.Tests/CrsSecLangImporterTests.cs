namespace KestrelWard.Core.Tests;

using System.Linq;
using System.Text.RegularExpressions;
using FluentAssertions;
using KestrelWard.Core.Detection;
using KestrelWard.Core.Detection.Crs;
using Xunit;

/// <summary>
/// Etapa 19 (paridade OWASP CRS): o importador traduz um subconjunto do SecLang do CRS para <see cref="SignatureRule"/>,
/// validando cada <c>@rx</c> contra o mesmo motor <c>NonBacktracking</c> do inspetor, e conta honestamente o que não entra.
/// Os trechos aqui são SINTÉTICOS (imitam a forma do CRS); nenhum arquivo do CRS é vendorizado.
/// </summary>
public class CrsSecLangImporterTests
{
    [Fact]
    public void ImportsRxRuleOnArgs_AsUrlRegexRule_WithSeverityParanoiaAndFamily()
    {
        const string seclang =
            "SecRule ARGS \"@rx (?i:union\\s+select)\" \"id:942100,phase:2,block,msg:'SQLi',severity:'CRITICAL',tag:'attack-sqli',tag:'paranoia-level/2'\"";

        var result = CrsSecLangImporter.Import(seclang);

        result.Skipped.Should().BeEmpty();
        var rule = result.Rules.Should().ContainSingle().Subject;
        rule.Id.Should().Be("KW-CRS-SQLI-942100");
        rule.Family.Should().Be("KW-CRS-SQLI");
        rule.Target.Should().Be(SignatureTarget.Url);
        rule.Regex.Should().Be("(?i:union\\s+select)");
        rule.Phrase.Should().BeNull();
        rule.SeverityId.Should().Be(5);
        rule.ParanoiaLevel.Should().Be(2);
        rule.Owasp.Should().Be("A03:2021");
        rule.References.Should().Contain("OWASP-CRS:942100").And.Contain("SQLi");
        // O que entra é executável no motor real.
        var compile = () => new Regex(rule.Regex!, RegexOptions.NonBacktracking | RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture);
        compile.Should().NotThrow();
    }

    [Fact]
    public void MultiTargetRule_EmitsOneRulePerSupportedTarget_WithSuffix()
    {
        const string seclang =
            "SecRule ARGS|REQUEST_HEADERS:User-Agent \"@rx evil\" \"id:1,tag:'attack-xss',severity:'WARNING'\"";

        var ids = CrsSecLangImporter.Import(seclang).Rules.Select(r => (r.Id, r.Target)).ToList();

        ids.Should().BeEquivalentTo(new[]
        {
            ("KW-CRS-XSS-1-URL", SignatureTarget.Url),
            ("KW-CRS-XSS-1-UA", SignatureTarget.UserAgent),
        });
    }

    [Fact]
    public void DuplicateUrlVariables_CollapseToSingleRule()
    {
        const string seclang = "SecRule REQUEST_URI|ARGS|QUERY_STRING \"@rx evil\" \"id:7,tag:'attack-rce'\"";

        var rule = CrsSecLangImporter.Import(seclang).Rules.Should().ContainSingle().Subject;
        rule.Id.Should().Be("KW-CRS-RCE-7");
        rule.Target.Should().Be(SignatureTarget.Url);
    }

    [Fact]
    public void PmOperator_ExpandsIntoOnePhraseRulePerWord()
    {
        const string seclang = "SecRule ARGS \"@pm wget curl nc\" \"id:3,tag:'attack-rce'\"";

        var rules = CrsSecLangImporter.Import(seclang).Rules;

        rules.Select(r => r.Phrase).Should().BeEquivalentTo(new[] { "wget", "curl", "nc" });
        rules.Should().OnlyContain(r => r.Regex == null && r.Phrase != null);
    }

    [Fact]
    public void ContainsOperator_BecomesSinglePhrase_Lowercased()
    {
        const string seclang = "SecRule ARGS \"@contains ../\" \"id:4,tag:'attack-lfi'\"";

        var rule = CrsSecLangImporter.Import(seclang).Rules.Should().ContainSingle().Subject;
        rule.Phrase.Should().Be("../");
        rule.Family.Should().Be("KW-CRS-LFI");
    }

    [Theory]
    [InlineData("SecRule ARGS \"@rx foo(?=bar)\" \"id:1,tag:'attack-sqli'\"", CrsSkipReason.RegexIncompatible)]   // lookahead
    [InlineData("SecRule ARGS \"@rx (?<=x)y\" \"id:1,tag:'attack-sqli'\"", CrsSkipReason.RegexIncompatible)]      // lookbehind
    [InlineData("SecRule ARGS \"@rx (a)\\1\" \"id:1,tag:'attack-sqli'\"", CrsSkipReason.RegexIncompatible)]       // backreference
    [InlineData("SecRule ARGS \"@detectSQLi\" \"id:1,tag:'attack-sqli'\"", CrsSkipReason.Libinjection)]
    [InlineData("SecRule ARGS \"@detectXSS\" \"id:1,tag:'attack-xss'\"", CrsSkipReason.Libinjection)]
    [InlineData("SecRule ARGS \"@pmFromFile words.data\" \"id:1,tag:'attack-rce'\"", CrsSkipReason.PmFromFile)]
    [InlineData("SecRule ARGS \"@eq 0\" \"id:1,tag:'attack-protocol'\"", CrsSkipReason.UnmappedOperator)]
    [InlineData("SecRule ARGS \"!@rx safe\" \"id:1,tag:'attack-sqli'\"", CrsSkipReason.NegatedOperator)]
    [InlineData("SecRule REQUEST_COOKIES \"@rx evil\" \"id:1,tag:'attack-sqli'\"", CrsSkipReason.UnmappedVariable)]
    [InlineData("SecRule ARGS \"@rx evil\" \"id:1,chain,tag:'attack-sqli'\"", CrsSkipReason.Chained)]
    [InlineData("SecRule ARGS \"@rx .\" \"id:1,tag:'attack-rce'\"", CrsSkipReason.OverBroad)]            // casa qualquer caractere
    [InlineData("SecRule ARGS \"@rx \\w+\" \"id:1,tag:'attack-rce'\"", CrsSkipReason.OverBroad)]          // casa texto benigno
    [InlineData("SecRule ARGS \"@rx %[0-9a-fA-F]{2}\" \"id:1,tag:'attack-protocol'\"", CrsSkipReason.OverBroad)]  // contador de %-encoding: dispara em URL benigna
    public void UntranslatableRule_IsSkipped_WithTheRightReason(string seclang, string expectedReasonBase)
    {
        var result = CrsSecLangImporter.Import(seclang);

        result.Rules.Should().BeEmpty();
        var skip = result.Skipped.Should().ContainSingle().Subject;
        skip.Reason.Split(':')[0].Should().Be(expectedReasonBase);
    }

    [Fact]
    public void SecAction_IsSkippedAsSetup()
    {
        var result = CrsSecLangImporter.Import("SecAction \"id:900000,phase:1,pass,nolog,setvar:tx.paranoia_level=1\"");

        result.Rules.Should().BeEmpty();
        result.Skipped.Should().ContainSingle(s => s.Reason == CrsSkipReason.SecAction && s.CrsId == "900000");
    }

    [Fact]
    public void LineContinuationsAndComments_AreHandled()
    {
        const string seclang =
            "# comentário\n" +
            "SecRule ARGS \"@rx evil\" \\\n" +
            "    \"id:555,\\\n" +
            "    tag:'attack-sqli',severity:'ERROR'\"\n";

        var rule = CrsSecLangImporter.Import(seclang).Rules.Should().ContainSingle().Subject;
        rule.Id.Should().Be("KW-CRS-SQLI-555");
        rule.SeverityId.Should().Be(4);
    }

    [Fact]
    public void NumericCrsSeverity_MapsLowerIsMoreSevere()
    {
        // CRS: 2 = CRITICAL → 5; 4 = WARNING → 3.
        CrsSecLangImporter.Import("SecRule ARGS \"@rx evilpayload\" \"id:1,severity:2,tag:'attack-sqli'\"")
            .Rules[0].SeverityId.Should().Be(5);
        CrsSecLangImporter.Import("SecRule ARGS \"@rx evilpayload\" \"id:2,severity:4,tag:'attack-sqli'\"")
            .Rules[0].SeverityId.Should().Be(3);
    }

    [Fact]
    public void UnknownAttackTag_FallsBackToOtherFamily_NotSkipped()
    {
        var rule = CrsSecLangImporter.Import("SecRule ARGS \"@rx evil\" \"id:9,tag:'platform-tomcat'\"")
            .Rules.Should().ContainSingle().Subject;
        rule.Family.Should().Be("KW-CRS-OTHER");
    }

    [Fact]
    public void Coverage_CountsImportedAndSkipped_AndTranslatedFraction()
    {
        const string seclang =
            "SecRule ARGS \"@rx (?i:union\\s+select)\" \"id:1,tag:'attack-sqli'\"\n" +   // importa
            "SecRule ARGS \"@detectSQLi\" \"id:2,tag:'attack-sqli'\"\n" +                // pula libinjection
            "SecRule ARGS \"@rx foo(?=bar)\" \"id:3,tag:'attack-sqli'\"\n" +             // pula regex
            "SecAction \"id:900,pass\"\n";                                               // pula setup

        var cov = CrsSecLangImporter.Import(seclang).Coverage;

        cov.SecRulesSeen.Should().Be(4);
        cov.CrsRulesImported.Should().Be(1);
        cov.Imported.Should().Be(1);
        cov.SkippedByReason[CrsSkipReason.Libinjection].Should().Be(1);
        cov.SkippedByReason[CrsSkipReason.RegexIncompatible].Should().Be(1);
        cov.SkippedByReason[CrsSkipReason.SecAction].Should().Be(1);
        cov.TranslatedFraction.Should().BeApproximately(1.0 / 4.0, 0.001);
    }

    [Fact]
    public void ImportedRegexRules_AreAllCompilableByTheRealInspectorEngine()
    {
        const string seclang =
            "SecRule ARGS \"@rx (?i:\\bor\\b\\s+1=1)\" \"id:1,tag:'attack-sqli'\"\n" +
            "SecRule REQUEST_URI \"@rx (?i:<script[^>]*>)\" \"id:2,tag:'attack-xss'\"\n" +
            "SecRule ARGS \"@rx (?i:/etc/passwd)\" \"id:3,tag:'attack-lfi'\"\n";

        var rules = CrsSecLangImporter.Import(seclang).Rules;
        rules.Should().HaveCount(3);
        foreach (var rule in rules.Where(r => r.Regex is not null))
        {
            var compile = () => new Regex(rule.Regex!, RegexOptions.NonBacktracking | RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture);
            compile.Should().NotThrow("a regex importada {0} tem de rodar no motor real", rule.Id);
        }
    }
}
