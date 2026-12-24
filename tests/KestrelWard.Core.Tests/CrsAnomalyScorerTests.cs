namespace KestrelWard.Core.Tests;

using System.Linq;
using FluentAssertions;
using KestrelWard.Core.Detection;
using KestrelWard.Core.Detection.Crs;
using Xunit;

/// <summary>
/// Etapa 19 (incremento 2): scoring de anomalia por requisição compatível com o OWASP CRS — soma por severidade e
/// limiar de entrada. Funções puras, sem rede.
/// </summary>
public class CrsAnomalyScorerTests
{
    private static RequestSignatureMatch Match(string family, int severity, int ruleCount) =>
        new(family, family, "T1190", severity) { RuleIds = Enumerable.Range(1, ruleCount).Select(i => $"{family}-{i:0000}").ToArray() };

    [Fact]
    public void SingleFamily_ScoresSeverityTimesRuleCount()
    {
        var score = CrsAnomalyScorer.Score(new[] { Match("KW-SIG-SQLI", 4, 3) }, inboundThreshold: 5);

        score.InboundScore.Should().Be(12);
        score.Threshold.Should().Be(5);
        score.WouldBlock.Should().BeTrue();
        var c = score.Contributions.Should().ContainSingle().Subject;
        c.SignatureId.Should().Be("KW-SIG-SQLI");
        c.SeverityId.Should().Be(4);
        c.RuleCount.Should().Be(3);
        c.Points.Should().Be(12);
    }

    [Fact]
    public void MultipleFamilies_SumContributions()
    {
        var score = CrsAnomalyScorer.Score(
            new[] { Match("KW-SIG-XSS", 3, 1), Match("KW-SIG-CMDI", 5, 2) }, inboundThreshold: 5);

        score.InboundScore.Should().Be(3 + 10);
        score.Contributions.Should().HaveCount(2);
    }

    [Theory]
    [InlineData(5, 5, true)]   // igual ao limiar bloqueia (estilo CRS)
    [InlineData(4, 5, false)]
    [InlineData(6, 5, true)]
    public void WouldBlock_IsScoreAtOrAboveThreshold(int score, int threshold, bool expected)
    {
        // Uma família sev1 com N regras dá N pontos — jeito simples de fixar o score.
        var result = CrsAnomalyScorer.Score(new[] { Match("KW-SIG-X", 1, score) }, threshold);
        result.InboundScore.Should().Be(score);
        result.WouldBlock.Should().Be(expected);
    }

    [Fact]
    public void NoMatches_ScoreZero_AndNeverWouldBlock()
    {
        var score = CrsAnomalyScorer.Score(System.Array.Empty<RequestSignatureMatch>(), inboundThreshold: 5);
        score.InboundScore.Should().Be(0);
        score.WouldBlock.Should().BeFalse();
        score.Contributions.Should().BeEmpty();
    }

    [Fact]
    public void FamilyWithoutRuleIds_CountsAsOne()
    {
        var match = new RequestSignatureMatch("KW-SIG-X", "x", "T1190", 4); // RuleIds vazio
        CrsAnomalyScorer.Score(new[] { match }, 5).InboundScore.Should().Be(4);
    }

    [Fact]
    public void NonPositiveThreshold_IsSanitizedToOne()
    {
        CrsAnomalyScorer.Score(System.Array.Empty<RequestSignatureMatch>(), inboundThreshold: 0).Threshold.Should().Be(1);
    }
}
