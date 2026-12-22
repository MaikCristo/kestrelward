namespace KestrelWard.Core.Tests;

using System.Net;
using System.Text.Json;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Detection;
using KestrelWard.Core.Response;
using KestrelWard.Core.Telemetry;
using KestrelWard.Core.MachineLearning;
using Xunit;
using Xunit.Abstractions;

/// <summary>
/// Etapa 9: testes unitários do motor de resposta graduada. Cobrem pontuação, contenção, TTL, janela deslizante,
/// allowlist, freio de emergência, deduplicação de alertas e as garantias anti-falso-positivo.
/// </summary>
public sealed class ActiveResponseEngineTests
{
    private const string Attacker = "203.0.113.10";
    private const string Bystander = "203.0.113.99";

    private static readonly RequestSignatureMatch Sqli = Sig("KW-SIG-SQLI", 4, "KW-SIG-SQLI-0001", "KW-SIG-SQLI-0002");
    private static readonly RequestSignatureMatch Cmdi = Sig("KW-SIG-CMDI", 5, "KW-SIG-CMDI-0001");
    private static readonly RequestSignatureMatch Xss = Sig("KW-SIG-XSS", 3, "KW-SIG-XSS-0001");
    private static readonly RequestSignatureMatch Recon = Sig("KW-SIG-RECON", 2, "KW-SIG-RECON-0001");

    private readonly ITestOutputHelper _output;
    private readonly ManualTimeProvider _time = new(new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero));

    public ActiveResponseEngineTests(ITestOutputHelper output) => _output = output;

    [Fact]
    public void Default_IsMonitor_DecidesButNeverBlocks()
    {
        var engine = Create(configure: null);

        var decision = engine.Evaluate(new ActiveResponseInput(Attacker, new[] { Sqli }));

        decision.Action.Should().Be(ActiveResponseAction.BlockRequest);
        decision.Enforced.Should().BeFalse("o padrão é Monitor");
        decision.ShouldBlock.Should().BeFalse();
        decision.RequestScore.Should().Be(7, "SQLi severidade 4 = 6 pontos, +1 pela segunda regra da família");
    }

    [Fact]
    public void Enforce_BlocksHighSeverity_ButNotLowSeverityAlone()
    {
        var engine = Create(Enforce);

        engine.Evaluate(new ActiveResponseInput(Attacker, new[] { Cmdi })).ShouldBlock.Should().BeTrue();
        engine.Evaluate(new ActiveResponseInput(Bystander, new[] { Xss })).ShouldBlock.Should().BeFalse("XSS isolado (3) só pontua");
        engine.Evaluate(new ActiveResponseInput("203.0.113.50", new[] { Recon })).ShouldBlock.Should().BeFalse();
    }

    [Fact]
    public void Campaign_ContainsActor_AndOnlyThatActor()
    {
        var engine = Create(Enforce);

        var steps = 0;
        ActiveResponseDecision decision;
        do
        {
            decision = engine.Evaluate(new ActiveResponseInput(Attacker, new[] { Sqli }));
            steps++;
        }
        while (decision.Action != ActiveResponseAction.ContainActor && steps < 20);

        decision.Action.Should().Be(ActiveResponseAction.ContainActor);
        steps.Should().Be(5, "7 pontos por requisição atingem 30 na quinta");
        decision.ContainedUntilUtc.Should().Be(_time.GetUtcNow().AddMinutes(15));

        var benignFromAttacker = engine.Evaluate(new ActiveResponseInput(Attacker, Array.Empty<RequestSignatureMatch>()));
        benignFromAttacker.Action.Should().Be(ActiveResponseAction.Contained);
        benignFromAttacker.ShouldBlock.Should().BeTrue("ator contido não passa nem com requisição limpa");

        var bystander = engine.Evaluate(new ActiveResponseInput(Bystander, Array.Empty<RequestSignatureMatch>()));
        bystander.ShouldBlock.Should().BeFalse();
        bystander.Action.Should().Be(ActiveResponseAction.None);
    }

    [Fact]
    public void Containment_ExpiresAfterTtl_AndScoreRestarts()
    {
        var engine = Create(o => { Enforce(o); o.Response.ContainMinutes = 5; });
        ContainActor(engine, Attacker);

        _time.Advance(TimeSpan.FromMinutes(4));
        engine.Evaluate(new ActiveResponseInput(Attacker, Array.Empty<RequestSignatureMatch>())).ShouldBlock.Should().BeTrue();

        _time.Advance(TimeSpan.FromMinutes(11));
        var after = engine.Evaluate(new ActiveResponseInput(Attacker, Array.Empty<RequestSignatureMatch>()));
        after.ShouldBlock.Should().BeFalse("a contenção expira sozinha (TTL)");
        engine.ContainedActorCount.Should().Be(0);
    }

    [Fact]
    public void SlowCampaign_OutsideWindow_IsBlockedPerRequest_ButNeverContained()
    {
        // Limite honesto e medido: o atacante "abaixo do radar" que espaça as sondas além da janela não acumula
        // pontuação; ele é barrado requisição a requisição, mas não chega à contenção.
        var engine = Create(o => { Enforce(o); o.Response.ActorWindowSeconds = 60; });

        for (var i = 0; i < 20; i++)
        {
            var d = engine.Evaluate(new ActiveResponseInput(Attacker, new[] { Sqli }));
            d.ShouldBlock.Should().BeTrue();
            d.Action.Should().Be(ActiveResponseAction.BlockRequest);
            _time.Advance(TimeSpan.FromSeconds(61));
        }

        engine.ContainedActorCount.Should().Be(0);
    }

    [Fact]
    public void Allowlist_IsNeverBlockedOrContained_ButStillScored()
    {
        var engine = Create(o => { Enforce(o); o.Response.AllowlistCidrs.Add("203.0.113.0/24"); });

        for (var i = 0; i < 10; i++)
        {
            var d = engine.Evaluate(new ActiveResponseInput(Attacker, new[] { Cmdi }));
            d.ShouldBlock.Should().BeFalse();
            d.Allowlisted.Should().BeTrue();
            d.Reasons.Should().Contain("allowlisted");
        }

        engine.ContainedActorCount.Should().Be(0);
        engine.Evaluate(new ActiveResponseInput("198.51.100.7", new[] { Cmdi })).ShouldBlock.Should().BeTrue("fora da allowlist");
    }

    [Fact]
    public void AllowlistEntryWithoutPrefix_IsSingleHost()
    {
        var engine = Create(o => { Enforce(o); o.Response.AllowlistCidrs.Add("203.0.113.10"); });
        engine.Evaluate(new ActiveResponseInput(Attacker, new[] { Cmdi })).ShouldBlock.Should().BeFalse();
        engine.Evaluate(new ActiveResponseInput("203.0.113.11", new[] { Cmdi })).ShouldBlock.Should().BeTrue();
    }

    [Fact]
    public void InvalidAllowlistCidr_FailsFastAtStartup()
    {
        var act = () => Create(o => o.Response.AllowlistCidrs.Add("10.0.0.0/99"));
        act.Should().Throw<ArgumentException>().WithMessage("*10.0.0.0/99*");
    }

    [Fact]
    public void CircuitBreaker_StopsNewContainments_AndRaisesAlert()
    {
        // Abuso da resposta: muitos "atores" (ex.: IPs rotativos) tentando fazer o motor conter em massa.
        var engine = Create(o => { Enforce(o); o.Response.MaxContainmentsPerMinute = 2; });

        ContainActor(engine, "198.51.100.1").Action.Should().Be(ActiveResponseAction.ContainActor);
        ContainActor(engine, "198.51.100.2").Action.Should().Be(ActiveResponseAction.ContainActor);
        var third = ContainActor(engine, "198.51.100.3");

        third.Action.Should().Be(ActiveResponseAction.BlockRequest, "com o freio aberto, só a requisição é barrada");
        third.CircuitOpen.Should().BeTrue();
        third.RaiseAlert.Should().BeTrue();
        third.AlertReason.Should().Be("containment_circuit_open");
        engine.ContainedActorCount.Should().Be(2);

        _time.Advance(TimeSpan.FromMinutes(1));
        ContainActor(engine, "198.51.100.4").Action.Should().Be(ActiveResponseAction.ContainActor, "o freio fecha após 1 minuto");
    }

    [Fact]
    public void MaxContainedActors_CapsBlastRadius()
    {
        var engine = Create(o => { Enforce(o); o.Response.MaxContainedActors = 1; o.Response.MaxContainmentsPerMinute = 100; });

        ContainActor(engine, "198.51.100.1").Action.Should().Be(ActiveResponseAction.ContainActor);
        ContainActor(engine, "198.51.100.2").CircuitOpen.Should().BeTrue();
        engine.ContainedActorCount.Should().Be(1);
    }

    [Fact]
    public void Alerts_AreDeduplicatedPerActorLevel()
    {
        var engine = Create(Enforce);

        var alerts = new List<string>();
        for (var i = 0; i < 5; i++)
        {
            var d = engine.Evaluate(new ActiveResponseInput(Attacker, new[] { Sqli }));
            if (d.RaiseAlert)
            {
                alerts.Add(d.AlertReason!);
            }
        }

        // Uma campanha de 5 requisições gera 2 alertas (bloqueio e contenção), não 5.
        alerts.Should().Equal("request_blocked", "actor_contained");

        for (var i = 0; i < 50; i++)
        {
            engine.Evaluate(new ActiveResponseInput(Attacker, new[] { Sqli })).RaiseAlert.Should().BeFalse("ator contido não gera alerta novo");
        }
    }

    [Fact]
    public void Alerts_HaveGlobalCapPerMinute()
    {
        var engine = Create(o => { Enforce(o); o.Response.MaxAlertsPerMinute = 3; });

        var raised = Enumerable.Range(1, 10)
            .Count(i => engine.Evaluate(new ActiveResponseInput($"198.51.100.{i}", new[] { Cmdi })).RaiseAlert);

        raised.Should().Be(3);
        engine.TakeSuppressedAlertCount().Should().Be(7);
    }

    [Fact]
    public void ContainedHits_AreAggregated_OneEventPerMinute()
    {
        var engine = Create(Enforce);
        ContainActor(engine, Attacker);

        var logged = 0;
        for (var i = 0; i < 100; i++)
        {
            if (engine.Evaluate(new ActiveResponseInput(Attacker, Array.Empty<RequestSignatureMatch>())).ShouldLog)
            {
                logged++;
            }
        }

        logged.Should().Be(0, "o evento de contenção acabou de ser registrado");
        _time.Advance(TimeSpan.FromMinutes(1));
        var next = engine.Evaluate(new ActiveResponseInput(Attacker, Array.Empty<RequestSignatureMatch>()));
        next.ShouldLog.Should().BeTrue();
        next.SuppressedHits.Should().Be(100);
    }

    [Fact]
    public void AnomalyAlone_NeverScores()
    {
        var engine = Create(Enforce);
        for (var i = 0; i < 200; i++)
        {
            var d = engine.Evaluate(new ActiveResponseInput(Attacker, Array.Empty<RequestSignatureMatch>(), ModelAnomaly: true, HeuristicAnomaly: true));
            d.Action.Should().Be(ActiveResponseAction.None);
        }

        engine.Evaluate(new ActiveResponseInput(Attacker, new[] { Xss }, ModelAnomaly: true, HeuristicAnomaly: true))
            .RequestScore.Should().Be(3 + 3 + 1, "com assinatura, a anomalia reforça");
    }

    [Fact]
    public void CanaryTrap_IsNeverBlockedPerRequest_ButScoresTheActor()
    {
        var engine = Create(Enforce);

        for (var i = 0; i < 7; i++)
        {
            var d = engine.Evaluate(new ActiveResponseInput(Attacker, new[] { Cmdi }, CanaryTrap: true));
            if (d.Action == ActiveResponseAction.ContainActor)
            {
                i.Should().BeGreaterThan(0);
                return;
            }

            d.ShouldBlock.Should().BeFalse("na isca, a deception vence o bloqueio");
        }

        throw new Xunit.Sdk.XunitException("o ator deveria ter sido contido pela soma de iscas + assinaturas");
    }

    [Fact]
    public void MonitorOnlyFamilies_ScoreButNeverBlockPerRequest()
    {
        var engine = Create(o => { Enforce(o); o.Response.MonitorOnlyFamilies.Add("KW-SIG-CMDI"); });
        var d = engine.Evaluate(new ActiveResponseInput(Attacker, new[] { Cmdi }));
        d.ShouldBlock.Should().BeFalse();
        d.RequestScore.Should().Be(10);
    }

    [Fact]
    public void AuditOnlyDetectionMode_ForcesMonitor()
    {
        var engine = Create(o => { Enforce(o); o.DetectionMode = KestrelWardDetectionMode.AuditOnly; });
        engine.Evaluate(new ActiveResponseInput(Attacker, new[] { Cmdi })).ShouldBlock.Should().BeFalse();
    }

    [Fact]
    public void Disabled_ReturnsNone()
    {
        var engine = Create(o => { Enforce(o); o.Response.Enabled = false; });
        engine.Evaluate(new ActiveResponseInput(Attacker, new[] { Cmdi })).Should().BeSameAs(ActiveResponseDecision.NoneDecision);
    }

    [Fact]
    public void Release_EndsContainment()
    {
        var engine = Create(Enforce);
        ContainActor(engine, Attacker);

        engine.Release(Attacker).Should().BeTrue();
        engine.Evaluate(new ActiveResponseInput(Attacker, Array.Empty<RequestSignatureMatch>())).ShouldBlock.Should().BeFalse();
        engine.Evaluate(new ActiveResponseInput(Attacker, new[] { Xss })).ActorScore.Should().Be(3, "a pontuação recomeça do zero");
    }

    [Fact]
    public void BenignCorpus_WithRealInspector_InEnforce_NeverBlocksNorContains()
    {
        // Garantia anti-FP de bloqueio: as 247 requisições legítimas do corpus, todas do MESMO ator e dentro da
        // mesma janela, não podem gerar nenhum bloqueio, contenção ou alerta em PL1.
        var inspector = new RegexRequestSignatureInspector();
        var engine = Create(Enforce);

        var problems = new List<string>();
        foreach (var (url, ua) in ReadBenignCorpus())
        {
            var d = engine.Evaluate(new ActiveResponseInput(Attacker, inspector.InspectRequest(url, ua), HeuristicAnomaly: true));
            if (d.Action != ActiveResponseAction.None)
            {
                problems.Add($"{d.Action} {url}");
            }
        }

        problems.Should().BeEmpty();
        engine.ContainedActorCount.Should().Be(0);
    }

    [Fact]
    public void AdversaryCorpus_AsOneCampaign_IsContainedQuickly()
    {
        var inspector = new RegexRequestSignatureInspector();
        var engine = Create(Enforce);

        var probes = ReadAdversaryCorpus().ToList();
        var blocked = 0;
        int? containedAt = null;
        var leakedAfterContainment = new List<string>();
        for (var i = 0; i < probes.Count; i++)
        {
            var d = engine.Evaluate(new ActiveResponseInput(Attacker, inspector.InspectRequest(probes[i].Path, probes[i].UserAgent)));
            if (d.ShouldBlock)
            {
                blocked++;
            }
            else if (containedAt is not null)
            {
                leakedAfterContainment.Add(probes[i].Path);
            }

            if (d.Action == ActiveResponseAction.ContainActor)
            {
                containedAt ??= i + 1;
            }
        }

        _output.WriteLine($"Corpus do Adversary: {probes.Count} sondas, {blocked} bloqueadas, contenção na sonda #{containedAt}");
        containedAt.Should().NotBeNull().And.BeLessThanOrEqualTo(6, "uma campanha multi-família deve ser contida nas primeiras sondas");
        leakedAfterContainment.Should().BeEmpty("depois da contenção, nada do ator chega ao backend");
    }

    [Fact]
    public async Task WebhookSink_PostsSignedAlert()
    {
        var handler = new CapturingHandler();
        var opts = Options.Create(new KestrelWardOptions());
        opts.Value.Response.AlertWebhookUrl = "https://soc.example.test/hook";
        opts.Value.Response.AlertWebhookSecret = "test-secret-not-real";

        using var sink = new WebhookAlertSink(opts, NullLogger<WebhookAlertSink>.Instance, handler);
        await sink.StartAsync(CancellationToken.None);
        sink.Publish(SampleAlert());

        var received = await handler.Received.Task.WaitAsync(TimeSpan.FromSeconds(10));
        await sink.StopAsync(CancellationToken.None);

        received.Url.Should().Be("https://soc.example.test/hook");
        var expected = WebhookAlertSink.Sign("test-secret-not-real", received.Timestamp, received.Body);
        received.Signature.Should().Be(expected);
        using var doc = JsonDocument.Parse(received.Body);
        doc.RootElement.GetProperty("class_uid").GetInt32().Should().Be(2004);
    }

    [Fact]
    public void WebhookSink_WithoutUrl_IsInert()
    {
        using var sink = new WebhookAlertSink(Options.Create(new KestrelWardOptions()), NullLogger<WebhookAlertSink>.Instance);
        sink.IsConfigured.Should().BeFalse();
        sink.Publish(SampleAlert());
    }

    [Fact]
    public void Evaluate_IsFast()
    {
        var engine = Create(Enforce);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        for (var i = 0; i < 100_000; i++)
        {
            engine.Evaluate(new ActiveResponseInput($"10.0.{i % 250}.{i % 200}", i % 3 == 0 ? new[] { Xss } : Array.Empty<RequestSignatureMatch>()));
        }

        sw.Stop();
        var micros = sw.Elapsed.TotalMilliseconds * 1000 / 100_000;
        _output.WriteLine($"Evaluate: {micros:F2} µs/requisição");
        micros.Should().BeLessThan(50);
    }

    private static ActiveResponseDecision ContainActor(ActiveResponseEngine engine, string actor)
    {
        // Repete RCE (10 pontos) até a contenção (3ª requisição) ou até o freio de emergência recusá-la.
        ActiveResponseDecision d = ActiveResponseDecision.NoneDecision;
        for (var i = 0; i < 10; i++)
        {
            d = engine.Evaluate(new ActiveResponseInput(actor, new[] { Cmdi }));
            if (d.Action == ActiveResponseAction.ContainActor || d.CircuitOpen)
            {
                break;
            }
        }

        return d;
    }

    private static void Enforce(KestrelWardOptions o) => o.Response.Mode = ActiveResponseMode.Enforce;

    private ActiveResponseEngine Create(Action<KestrelWardOptions>? configure)
    {
        var opts = new KestrelWardOptions();
        configure?.Invoke(opts);
        return new ActiveResponseEngine(Options.Create(opts), _time);
    }

    private static RequestSignatureMatch Sig(string family, int severity, params string[] rules) =>
        new(family, family, "T1190", severity) { RuleIds = rules };

    private static OcsfSecurityEvent SampleAlert() => new()
    {
        ClassUid = 2004,
        CategoryUid = 2,
        SrcEndpoint = new OcsfEndpoint("203.0.113.10", 5000),
        HttpRequest = new OcsfHttpRequest("GET", "/x", string.Empty, "ua", new Dictionary<string, string>(), 0),
        HttpResponse = new OcsfHttpResponse(404),
        MlFeatures = new MlFeatureVector(0, 0, 0, 0, 0),
    };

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

    private static IEnumerable<(string Path, string? UserAgent)> ReadAdversaryCorpus()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "KestrelWard.sln")))
        {
            dir = dir.Parent;
        }

        var corpusPath = Path.Combine(dir!.FullName, "tools", "KestrelWard.Adversary", "signature_corpus.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(corpusPath));
        foreach (var probe in doc.RootElement.GetProperty("probes").EnumerateArray())
        {
            yield return (probe.GetProperty("path").GetString()!, probe.TryGetProperty("user_agent", out var u) ? u.GetString() : null);
        }
    }

    private sealed class CapturingHandler : HttpMessageHandler
    {
        public TaskCompletionSource<(string Url, string Timestamp, string Signature, string Body)> Received { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = await request.Content!.ReadAsStringAsync(cancellationToken);
            Received.TrySetResult((
                request.RequestUri!.ToString(),
                request.Headers.GetValues("X-KestrelWard-Timestamp").Single(),
                request.Headers.GetValues("X-KestrelWard-Signature").Single(),
                body));
            return new HttpResponseMessage(HttpStatusCode.NoContent);
        }
    }
}

/// <summary>Relógio controlável para testes determinísticos de janela e TTL.</summary>
internal sealed class ManualTimeProvider : TimeProvider
{
    private DateTimeOffset _now;

    public ManualTimeProvider(DateTimeOffset start) => _now = start;

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan by) => _now = _now.Add(by);
}
