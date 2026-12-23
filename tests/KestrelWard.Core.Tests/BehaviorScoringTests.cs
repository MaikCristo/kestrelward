namespace KestrelWard.Core.Tests;

using FluentAssertions;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Abuse;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Detection;
using KestrelWard.Core.Response;
using Xunit;

/// <summary>
/// Etapa 10: como o motor de resposta pontua os sinais comportamentais de abuso de autenticação/API.
/// </summary>
public sealed class BehaviorScoringTests
{
    private const string Attacker = "203.0.113.20";
    private readonly ManualTimeProvider _time = new(new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero));

    [Fact]
    public void BlockingBehaviorSignal_BlocksTheRequest_InEnforce()
    {
        var engine = Create();
        var decision = engine.Evaluate(Input(AuthAbuseSignals.BruteForce));

        decision.Action.Should().Be(ActiveResponseAction.BlockRequest);
        decision.ShouldBlock.Should().BeTrue();
        decision.Reasons.Should().Contain("KW-AUTH-BRUTEFORCE:sev4");
    }

    [Fact]
    public void NonBlockingSignal_OnlyAccumulates()
    {
        var engine = Create();
        var decision = engine.Evaluate(Input(AuthAbuseSignals.JwtMalformed));

        decision.ShouldBlock.Should().BeFalse("JWT malformado pode ser bug de cliente");
        decision.ActorScore.Should().Be(1);
    }

    [Fact]
    public void AfterResponseEvidence_NeverDecidesBlockRequest_ButCanContain()
    {
        var engine = Create();
        var first = engine.Evaluate(Input(AuthAbuseSignals.CredentialStuffing, afterResponse: true));
        first.Action.Should().Be(ActiveResponseAction.None, "a requisição já passou: não há o que bloquear");

        ActiveResponseDecision last = first;
        for (var i = 0; i < 2; i++)
        {
            last = engine.Evaluate(Input(AuthAbuseSignals.CredentialStuffing, afterResponse: true));
        }

        last.Action.Should().Be(ActiveResponseAction.ContainActor);
        engine.Evaluate(new ActiveResponseInput(Attacker, Array.Empty<RequestSignatureMatch>()))
            .Action.Should().Be(ActiveResponseAction.Contained);
    }

    [Fact]
    public void AlertOnlySignals_NeverScoreTheActor()
    {
        var engine = Create();
        engine.Evaluate(Input(AuthAbuseSignals.TokenMultiOrigin)).Should().BeSameAs(ActiveResponseDecision.NoneDecision);
    }

    [Fact]
    public void RepeatedSignalInTheSameRequest_CountsOnce()
    {
        var engine = Create();
        engine.Evaluate(Input(AuthAbuseSignals.JwtNone, AuthAbuseSignals.JwtNone)).RequestScore.Should().Be(10);
    }

    [Fact]
    public void SignatureAndBehavior_AreMultiFamily()
    {
        var engine = Create();
        var sqli = new RequestSignatureMatch("KW-SIG-SQLI", "SQL Injection", "T1190", 4) { RuleIds = new[] { "KW-SIG-SQLI-0001" } };
        var decision = engine.Evaluate(new ActiveResponseInput(Attacker, new[] { sqli }, Behavior: new[] { AuthAbuseSignals.JwtKidInjection }));

        decision.RequestScore.Should().Be(6 + 10 + 2);
        decision.Reasons.Should().Contain("multi_family:2");
    }

    [Fact]
    public void StandaloneAlert_RespectsGlobalCap_AndNeverBlocks()
    {
        var engine = Create(o => o.Response.MaxAlertsPerMinute = 2);
        var raised = Enumerable.Range(0, 5)
            .Select(_ => engine.RaiseStandaloneAlert(Attacker, "auth_token_multi_origin", new[] { "KW-AUTH-TOKEN-MULTI-ORIGIN" }))
            .ToList();

        raised.Count(d => d.RaiseAlert).Should().Be(2);
        raised.Should().OnlyContain(d => !d.ShouldBlock);
        engine.TakeSuppressedAlertCount().Should().Be(3);
    }

    private static ActiveResponseInput Input(AbuseSignal signal, bool afterResponse = false) =>
        new(Attacker, Array.Empty<RequestSignatureMatch>(), Behavior: new[] { signal }, AfterResponse: afterResponse);

    private static ActiveResponseInput Input(params AbuseSignal[] signals) =>
        new(Attacker, Array.Empty<RequestSignatureMatch>(), Behavior: signals);

    private ActiveResponseEngine Create(Action<KestrelWardOptions>? configure = null)
    {
        var opts = new KestrelWardOptions();
        opts.Response.Mode = ActiveResponseMode.Enforce;
        configure?.Invoke(opts);
        return new ActiveResponseEngine(Options.Create(opts), _time);
    }
}
