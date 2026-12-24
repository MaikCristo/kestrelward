namespace KestrelWard.Core.Tests;

using System.Net;
using System.Security.Cryptography;
using System.Text;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Response;
using KestrelWard.Core.Telemetry;
using KestrelWard.Core.Workload;
using Xunit;

/// <summary>
/// Etapa 11: regras de evidência de workload comprometido, contrato assinado, emissor e guarda de egress.
/// </summary>
public sealed class WorkloadDetectionTests
{
    private static readonly WorkloadOptions Defaults = new();

    [Theory]
    [InlineData("/uploads/shell.php", 200, true)]
    [InlineData("/uploads/2026/12/x.ASPX", 200, true)]
    [InlineData("/wp-content/uploads/a/b.phtml", 204, true)]
    [InlineData("/uploads/shell.php;.jpg", 200, true)]
    [InlineData("/uploads/shell.php/extra", 200, true)]
    [InlineData("/uploads/shell.php.", 200, true)]
    [InlineData("/uploads/photo.jpg", 200, false)]
    [InlineData("/uploads/.php", 200, false)]
    [InlineData("/uploads/shell.php", 404, false)]
    [InlineData("/uploads/shell.php", 403, false)]
    [InlineData("/api/report.php", 200, false)]
    [InlineData("/uploadsx/shell.php", 200, false)]
    [InlineData("/uploads/", 200, false)]
    public void WebShellHit_RequiresScriptUnderUploadsAndSuccess(string path, int status, bool expected) =>
        WorkloadEvidenceRules.IsWebShellHit(path, status, Defaults).Should().Be(expected);

    [Theory]
    [InlineData("10.1.2.3", true)]
    [InlineData("172.20.0.5", true)]
    [InlineData("192.168.10.9", true)]
    [InlineData("fd12::1", true)]
    [InlineData("::ffff:10.0.0.7", true)]
    [InlineData("127.0.0.1", false)]
    [InlineData("203.0.113.9", false)]
    [InlineData("172.32.0.1", false)]
    [InlineData("not-an-ip", false)]
    public void InternalNetworks_DefaultIsRfc1918AndUlaWithoutLoopback(string ip, bool expected) =>
        WorkloadEvidenceRules.IsInNetworks(ip, Defaults.InternalNetworks).Should().Be(expected);

    [Fact]
    public void Signing_RoundTrips_AndAnyByteChangeBreaksIt()
    {
        using var pair = new TestKeyPair();
        var body = ContainmentSigning.Serialize(NewRequest("app-a"));
        var header = ContainmentSigning.Sign(body, "app-a", pair.Key);

        ContainmentSigning.TryParseHeader(header, out var kid, out var sig).Should().BeTrue();
        kid.Should().Be("app-a");
        using var pub = ContainmentSigning.ImportKey(pair.PublicPem);
        ContainmentSigning.Verify(body, sig, pub).Should().BeTrue();

        var tampered = (byte[])body.Clone();
        tampered[^3] ^= 0x01;
        ContainmentSigning.Verify(tampered, sig, pub).Should().BeFalse();

        using var other = new TestKeyPair();
        using var otherPub = ContainmentSigning.ImportKey(other.PublicPem);
        ContainmentSigning.Verify(body, sig, otherPub).Should().BeFalse();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("kid=a,alg=HS256,sig=AAAA")]
    [InlineData("kid=a,alg=ES256")]
    [InlineData("kid=a,kid=b,alg=ES256,sig=AAAA")]
    [InlineData("kid=a,alg=ES256,sig=AAAA,extra=1")]
    [InlineData("alg=ES256,sig=AAAA")]
    [InlineData("kid=a,alg=ES256,sig=AAAA")]
    public void SignatureHeader_RejectsAnythingButExactEs256(string? header) =>
        ContainmentSigning.TryParseHeader(header, out _, out _).Should().BeFalse();

    [Fact]
    public void Contract_IsStrict_AndNeverCarriesSecrets()
    {
        var json = Encoding.UTF8.GetString(ContainmentSigning.Serialize(NewRequest("app-a")));
        json.Should().Contain("\"emitter_id\":\"app-a\"").And.Contain("\"target_kind\":\"self\"");
        json.Should().NotContain("canary_token\"").And.NotContain("password");

        ContainmentSigning.Deserialize(Encoding.UTF8.GetBytes("{\"version\":\"1\"}")).Should().BeNull("número como texto não é aceito");
        ContainmentSigning.Deserialize(Encoding.UTF8.GetBytes("{\"version\":1}")).Should().BeNull("campos obrigatórios ausentes");
        ContainmentSigning.Deserialize(Encoding.UTF8.GetBytes("not json")).Should().BeNull();
    }

    [Fact]
    public void Emitter_SignsVerifiableRequest_DedupesAndAlerts()
    {
        using var pair = new TestKeyPair();
        var (emitter, ocsf, _) = CreateEmitter(o =>
        {
            o.Workload.ResponderUrl = "http://127.0.0.1:5999";
            o.Workload.EmitterId = "app-a";
            o.Workload.SigningKeyPem = pair.PrivatePem;
            o.Workload.InstanceId = "app-a-00042-xyz";
        });

        emitter.ContainmentConfigured.Should().BeTrue();
        var evidence = new WorkloadEvidence(WorkloadSignals.WebShell, ContainmentTargetKinds.Self, "203.0.113.5",
            new ContainmentEvidence { Path = "/uploads/shell.php", HttpStatus = 200 });

        emitter.Report(evidence).Should().Be(WorkloadReportOutcome.Requested);
        emitter.Report(evidence).Should().Be(WorkloadReportOutcome.Suppressed, "mesmo sinal e alvo dentro do intervalo");
        emitter.RequestsQueued.Should().Be(1);

        var alert = ocsf.Events.Should().ContainSingle().Subject;
        alert.ClassUid.Should().Be(2004);
        alert.FindingInfo!.RuleId.Should().Be("KW-WORKLOAD-WEBSHELL");
        alert.Workload!.ContainmentRequested.Should().BeTrue();
        alert.Workload.EmitterId.Should().Be("app-a");
    }

    [Fact]
    public async Task Emitter_PostsSignedRequestToResponder()
    {
        using var pair = new TestKeyPair();
        var responder = new RecordingHandler(_ => (HttpStatusCode.Accepted, "{\"code\":\"accepted\"}"));
        var (emitter, _, _) = CreateEmitter(o =>
        {
            o.Workload.ResponderUrl = "http://127.0.0.1:5999/";
            o.Workload.EmitterId = "app-a";
            o.Workload.SigningKeyPem = pair.PrivatePem;
            o.Workload.InstanceId = "rev-1";
        }, responder);

        using var cts = new CancellationTokenSource();
        await emitter.StartAsync(cts.Token);
        emitter.Report(new WorkloadEvidence(WorkloadSignals.EgressCanary, ContainmentTargetKinds.Self, null,
            new ContainmentEvidence { EgressHost = "attacker.example" }));

        for (var i = 0; i < 100 && responder.Requests.IsEmpty; i++)
        {
            await Task.Delay(20);
        }

        await emitter.StopAsync(CancellationToken.None);
        var sent = responder.Requests.Should().ContainSingle().Subject;
        sent.PathAndQuery.Should().Be("/v1/containment-requests");
        ContainmentSigning.TryParseHeader(sent.Headers[ContainmentSigning.HeaderName], out var kid, out var sig).Should().BeTrue();
        kid.Should().Be("app-a");
        using var pub = ContainmentSigning.ImportKey(pair.PublicPem);
        ContainmentSigning.Verify(Encoding.UTF8.GetBytes(sent.Body), sig, pub).Should().BeTrue();
        var request = ContainmentSigning.Deserialize(Encoding.UTF8.GetBytes(sent.Body))!;
        request.InstanceHint.Should().Be("rev-1");
        request.ExpiresAt.Should().Be(request.IssuedAt + 300);
    }

    [Theory]
    [InlineData(null, "app-a", true, "sem URL: só alerta")]
    [InlineData("http://responder.example.com", "app-a", true, "HTTP fora de loopback é recusado")]
    [InlineData("https://responder.example.com", null, true, "sem emissor")]
    [InlineData("https://responder.example.com", "app-a", false, "chave pública não assina")]
    public void Emitter_WithoutValidConfig_OnlyAlerts(string? url, string? emitterId, bool usePrivate, string because)
    {
        using var pair = new TestKeyPair();
        var (emitter, ocsf, _) = CreateEmitter(o =>
        {
            o.Workload.ResponderUrl = url;
            o.Workload.EmitterId = emitterId;
            o.Workload.SigningKeyPem = usePrivate ? pair.PrivatePem : pair.PublicPem;
        });

        emitter.ContainmentConfigured.Should().BeFalse(because);
        emitter.Report(new WorkloadEvidence(WorkloadSignals.WebShell, ContainmentTargetKinds.Self, null, new ContainmentEvidence()))
            .Should().Be(WorkloadReportOutcome.AlertOnly);
        ocsf.Events.Should().ContainSingle().Which.Workload!.ContainmentRequested.Should().BeFalse();
    }

    [Fact]
    public void Emitter_InvalidPem_DoesNotThrow()
    {
        var (emitter, _, _) = CreateEmitter(o =>
        {
            o.Workload.ResponderUrl = "https://responder.example.com";
            o.Workload.EmitterId = "app-a";
            o.Workload.SigningKeyPem = "-----BEGIN PRIVATE KEY-----\nnão é chave\n-----END PRIVATE KEY-----"; // gitleaks:allow — placeholder sintético
        });

        emitter.ContainmentConfigured.Should().BeFalse();
    }

    [Fact]
    public void Emitter_Disabled_DoesNothing()
    {
        var (emitter, ocsf, _) = CreateEmitter(o => o.Workload.Enabled = false);
        emitter.Report(new WorkloadEvidence(WorkloadSignals.WebShell, ContainmentTargetKinds.Self, null, new ContainmentEvidence()))
            .Should().Be(WorkloadReportOutcome.Disabled);
        ocsf.Events.Should().BeEmpty();
    }

    [Fact]
    public void Emitter_CooldownExpires_ReportsAgain()
    {
        var time = new ManualTimeProvider(new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero));
        var (emitter, _, _) = CreateEmitter(o => o.Workload.CooldownSeconds = 60, time: time);
        var evidence = new WorkloadEvidence(WorkloadSignals.CanaryInternalReuse, ContainmentTargetKinds.SourceIp, "10.0.0.8", new ContainmentEvidence());

        emitter.Report(evidence).Should().Be(WorkloadReportOutcome.AlertOnly);
        emitter.Report(evidence with { SourceIp = "10.0.0.9" }).Should().Be(WorkloadReportOutcome.AlertOnly, "outro IP é outro alvo");
        time.Advance(TimeSpan.FromSeconds(61));
        emitter.Report(evidence).Should().Be(WorkloadReportOutcome.AlertOnly);
    }

    [Theory]
    [InlineData("http://169.254.169.254/latest/meta-data/iam/", true)]
    [InlineData("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token", true)]
    [InlineData("http://METADATA.GOOGLE.INTERNAL./x", true)]
    [InlineData("http://[fd00:ec2::254]/latest", true)]
    [InlineData("http://169.254.170.2/v2/credentials", true)]
    [InlineData("http://2852039166/latest/meta-data/", true)]
    [InlineData("https://api.example.com/v1/orders", false)]
    [InlineData("http://10.0.0.5/internal", false)]
    public void EgressInspector_FlagsMetadataService(string url, bool expected)
    {
        var finding = EgressInspector.Inspect(new HttpRequestMessage(HttpMethod.Get, url), new KestrelWardOptions());
        (finding?.Signal.Id == WorkloadSignals.EgressMetadata.Id).Should().Be(expected);
    }

    [Fact]
    public void EgressInspector_FlagsCanaryPrefixAndPlantedDecoy()
    {
        var opts = new KestrelWardOptions();
        var decoy = "AKIA" + Convert.ToHexString(RandomNumberGenerator.GetBytes(8));
        opts.Workload.PlantedDecoySha256.Add(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(decoy))));

        var withPrefix = new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/x");
        withPrefix.Headers.TryAddWithoutValidation("Authorization", "Bearer kw_canary_0123456789abcdef");
        EgressInspector.Inspect(withPrefix, opts)!.Value.Signal.Id.Should().Be(WorkloadSignals.EgressCanary.Id);

        var withDecoyInQuery = new HttpRequestMessage(HttpMethod.Get, $"https://s3.example.com/?AWSAccessKeyId={decoy}&x=1");
        EgressInspector.Inspect(withDecoyInQuery, opts)!.Value.Host.Should().Be("s3.example.com");

        var withDecoyHeader = new HttpRequestMessage(HttpMethod.Get, "https://s3.example.com/");
        withDecoyHeader.Headers.TryAddWithoutValidation("X-Api-Key", decoy);
        EgressInspector.Inspect(withDecoyHeader, opts).Should().NotBeNull();

        var clean = new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/v1?q=hello");
        clean.Headers.TryAddWithoutValidation("Authorization", "Bearer real-looking-but-not-a-decoy");
        EgressInspector.Inspect(clean, opts).Should().BeNull();
    }

    [Fact]
    public async Task EgressGuard_Monitor_ReportsAndLetsCallThrough()
    {
        var (emitter, ocsf, options) = CreateEmitter(_ => { });
        var inner = new RecordingHandler(_ => (HttpStatusCode.OK, "{}"));
        using var client = new HttpClient(new EgressGuardHandler(emitter, options) { InnerHandler = inner });

        var response = await client.GetAsync("http://169.254.169.254/latest/meta-data/");
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        inner.Requests.Should().ContainSingle();
        var alert = ocsf.Events.Should().ContainSingle().Subject;
        alert.FindingInfo!.RuleId.Should().Be("KW-WORKLOAD-EGRESS-METADATA");
        alert.Workload!.EgressHost.Should().Be("169.254.169.254");
        alert.Workload.EgressBlocked.Should().BeFalse();
        alert.HttpRequest.HttpMethod.Should().Be("EGRESS");
    }

    [Fact]
    public async Task EgressGuard_Enforce_BlocksWithoutSending()
    {
        var (emitter, ocsf, options) = CreateEmitter(o => o.Workload.EgressGuardMode = EgressGuardMode.Enforce);
        var inner = new RecordingHandler(_ => (HttpStatusCode.OK, "{}"));
        using var client = new HttpClient(new EgressGuardHandler(emitter, options) { InnerHandler = inner });

        var response = await client.GetAsync("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token");
        response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
        inner.Requests.Should().BeEmpty("a chamada não sai");
        ocsf.Events.Single().Workload!.EgressBlocked.Should().BeTrue();

        (await client.GetAsync("https://api.example.com/ok")).StatusCode.Should().Be(HttpStatusCode.OK);
        inner.Requests.Should().ContainSingle();
    }

    [Fact]
    public async Task ResolvedAddressGuard_CatchesLiteralMetadataIp_AndBlocksInEnforce()
    {
        var (emitter, ocsf, options) = CreateEmitter(o => o.Workload.EgressGuardMode = EgressGuardMode.Enforce);
        var act = () => EgressGuard.ResolveAllowedAsync("169.254.169.254", emitter, options.Value, CancellationToken.None);
        await act.Should().ThrowAsync<HttpRequestException>();
        ocsf.Events.Should().ContainSingle();

        var allowed = await EgressGuard.ResolveAllowedAsync("203.0.113.10", emitter, options.Value, CancellationToken.None);
        allowed.Should().ContainSingle().Which.Should().Be(IPAddress.Parse("203.0.113.10"));
    }

    private static ContainmentRequest NewRequest(string emitter) => new()
    {
        RequestId = Guid.NewGuid().ToString("N"),
        EmitterId = emitter,
        TargetKind = ContainmentTargetKinds.Self,
        InstanceHint = "rev-1",
        Signals = new[] { new ContainmentSignal("KW-WORKLOAD-WEBSHELL", 5, "T1505.003", "CWE-434") },
        SeverityId = 5,
        IssuedAt = 1_800_000_000,
        ExpiresAt = 1_800_000_300,
        Nonce = ContainmentSigning.NewNonce(),
    };

    internal static (WorkloadContainmentEmitter Emitter, CapturingOcsfLogger Ocsf, IOptions<KestrelWardOptions> Options) CreateEmitter(
        Action<KestrelWardOptions> configure, HttpMessageHandler? handler = null, TimeProvider? time = null)
    {
        var opts = new KestrelWardOptions();
        configure(opts);
        var options = Options.Create(opts);
        var ocsf = new CapturingOcsfLogger();
        var alerts = new HighFidelityAlertPublisher(ocsf, Array.Empty<IHighFidelityAlertSink>(), NullLogger<HighFidelityAlertPublisher>.Instance);
        var emitter = new WorkloadContainmentEmitter(options, alerts, NullLogger<WorkloadContainmentEmitter>.Instance, time ?? TimeProvider.System, handler);
        return (emitter, ocsf, options);
    }
}

/// <summary>Logger OCSF que guarda os eventos em memória.</summary>
internal sealed class CapturingOcsfLogger : IOcsfSecurityLogger
{
    public List<OcsfSecurityEvent> Events { get; } = new();

    public void Enqueue(OcsfSecurityEvent securityEvent)
    {
        lock (Events)
        {
            Events.Add(securityEvent);
        }
    }

    public Task FlushAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
}
