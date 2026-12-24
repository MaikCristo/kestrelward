namespace KestrelWard.Core.Tests;

using System.Net;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using KestrelWard.Core.Runtime;
using KestrelWard.Core.Workload;
using KestrelWard.Responder;
using KestrelWard.Responder.Adapters;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>
/// Etapa 18, laço purple-team de runtime: os eventos do corpus Red (<c>runtime_corpus.json</c>) atravessam o caminho
/// REAL (parser, monitor, emissor que assina, Responder que verifica e audita). Só a rede e a plataforma são falsas.
/// Com <c>KW_RUNTIME_PROOF_DIR</c> definida, grava os artefatos que <c>runtime_proof.py</c> confere.
/// </summary>
public sealed class RuntimePurpleTeamTests : IDisposable
{
    private const string EmitterId = "app-a";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "kw_runtime_" + Guid.NewGuid().ToString("N"));
    private readonly ManualTimeProvider _time = new(new DateTimeOffset(2026, 12, 24, 12, 0, 0, TimeSpan.Zero));
    private readonly TestKeyPair _key = new();
    private readonly CountingAdapter _adapter = new();

    public void Dispose()
    {
        _key.Dispose();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    [Fact]
    public async Task RedCorpus_EveryEventReachesItsExpectedOutcome_AndNothingIsIsolated()
    {
        using var corpus = JsonDocument.Parse(File.ReadAllText(CorpusPath()));
        var events = corpus.RootElement.GetProperty("events").EnumerateArray().ToArray();
        var decisions = new List<Decision>();
        var ocsfLines = new List<string>();
        var bodies = new List<string>();

        using (var service = CreateService(o => o.ExecutionMode = ResponderExecutionMode.Enforce))
        {
            foreach (var item in events)
            {
                decisions.Add(await RunAsync(service, item, ocsfLines, bodies));
            }
        }

        var auditPath = Path.Combine(_dir, "audit.jsonl");
        ExportArtifacts(decisions, ocsfLines, auditPath);

        var expected = events.Select(e => (
            e.GetProperty("id").GetString()!,
            e.GetProperty("expected_signal").GetString(),
            e.GetProperty("expected_outcome").GetString()!));
        decisions.Select(d => (d.EventId, d.Signal, d.Outcome)).Should().Equal(expected);

        _adapter.Calls.Should().Be(0, "mesmo em Enforce, sem aprovação humana a plataforma não é tocada");
        AuditLog.Verify(auditPath).Valid.Should().BeTrue();
        foreach (var canary in corpus.RootElement.GetProperty("privacy_canaries").EnumerateArray().Select(c => c.GetString()!))
        {
            string.Join('\n', ocsfLines).Should().NotContain(canary);
            string.Join('\n', bodies).Should().NotContain(canary, "a evidência assinada leva o binário, nunca os argumentos");
        }
    }

    [Fact]
    public async Task RuntimeSignal_NeverExecutesAutomatically_ButWorkloadEvidenceStillDoes()
    {
        using var service = CreateService(o =>
        {
            o.ExecutionMode = ResponderExecutionMode.Enforce;
            o.Approval = ResponderApprovalMode.Automatic;
            o.Emitters[0].AllowAutomatic = true;
        });

        var runtime = await SubmitAsync(service, "KW-RUNTIME-PROCESS-SPAWN");
        runtime.Code.Should().Be("accepted");
        runtime.Case!.Status.Should().Be(CaseStatus.PendingApproval);
        _adapter.Calls.Should().Be(0);

        // Um caso só de runtime já aberto não pode atrasar a execução automática de uma evidência de workload.
        var webshell = await SubmitAsync(service, "KW-WORKLOAD-WEBSHELL");
        webshell.Case!.Id.Should().Be(runtime.Case.Id);
        webshell.Case.Status.Should().Be(CaseStatus.Isolated);
        _adapter.Isolated.Should().Be(1);
    }

    [Fact]
    public async Task HumanApproval_IsolatesRuntimeCase()
    {
        using var service = CreateService(o => o.ExecutionMode = ResponderExecutionMode.Enforce);
        var opened = await SubmitAsync(service, "KW-RUNTIME-PRIVESC");
        opened.Code.Should().Be("accepted");
        (await service.ApproveAsync(opened.Case!.Id, "alice")).Code.Should().Be("isolated");
        _adapter.Isolated.Should().Be(1);
    }

    [Fact]
    public async Task LoweringResponderMinSeverity_TurnsSeverityFourIntoCase()
    {
        using var service = CreateService(o => o.MinSeverity = 4);
        (await SubmitAsync(service, "KW-RUNTIME-EGRESS")).Code.Should().Be("accepted");
        (await SubmitAsync(service, "KW-RUNTIME-ANOMALY")).Code.Should().Be("below_min_severity");
    }

    [Fact]
    public void Falco_MetadataConnections_WithDifferentEphemeralPorts_AreDeduplicated()
    {
        var (emitter, ocsf, options) = WorkloadDetectionTests.CreateEmitter(_ => { }, time: _time);
        using (emitter)
        {
            var monitor = new RuntimeSignalMonitor(new ChannelRuntimeSignalSource(), emitter, options, NullLogger<RuntimeSignalMonitor>.Instance);
            foreach (var port in new[] { "41000", "41001", "41002" })
            {
                var json = """
                {"priority":"Critical","rule":"Contact cloud metadata service from container","output_fields":{"fd.name":"172.17.0.2:PORT->169.254.169.254:80"}}
                """.Replace("PORT", port);
                monitor.Process(FalcoEventParser.ParseLine(json)!).Should().BeTrue();
            }

            ocsf.Events.Should().ContainSingle();
        }
    }

    private async Task<Decision> RunAsync(ContainmentService service, JsonElement item, List<string> ocsfLines, List<string> bodies)
    {
        var id = item.GetProperty("id").GetString()!;
        // O pod do evento é o do próprio emissor (InstanceId = id); eventos de outros pods são descartados.
        var raw = item.GetProperty("event").GetRawText().Replace("kw-lab-app", id);
        var signal = item.GetProperty("sensor").GetString() == "falco" ? FalcoEventParser.ParseLine(raw) : TetragonEventParser.ParseLine(raw);
        if (signal is null)
        {
            return new Decision(id, null, "filtered", null, null);
        }

        // Um emissor e uma instância por evento: cada evento vira um caso próprio, correlacionável por instance_hint.
        var bridge = new ResponderBridge(service);
        var (emitter, ocsf, options) = WorkloadDetectionTests.CreateEmitter(o =>
        {
            o.RuntimeSensor.Enabled = true;
            o.Workload.ResponderUrl = "http://127.0.0.1:5099";
            o.Workload.EmitterId = EmitterId;
            o.Workload.SigningKeyPem = _key.PrivatePem;
            o.Workload.InstanceId = id;
        }, bridge, _time);
        using (emitter)
        {
            var monitor = new RuntimeSignalMonitor(new ChannelRuntimeSignalSource(), emitter, options, NullLogger<RuntimeSignalMonitor>.Instance);
            if (!monitor.Process(signal))
            {
                return new Decision(id, null, "filtered", null, null);
            }

            await emitter.StartAsync(CancellationToken.None);
            var result = await bridge.Result.WaitAsync(TimeSpan.FromSeconds(10));
            await emitter.StopAsync(CancellationToken.None);

            bodies.Add(bridge.Body);
            ocsfLines.AddRange(ocsf.Events.Select(e => JsonSerializer.Serialize(e)));
            var outcome = result.Code switch
            {
                "accepted" when result.Case!.Status == CaseStatus.PendingApproval => "pending_approval",
                "below_min_severity" => "alert_only",
                _ => "unexpected:" + result.Code,
            };
            return new Decision(id, ocsf.Events.Single().FindingInfo!.RuleId, outcome, result.Code, result.Case?.Id);
        }
    }

    private static void ExportArtifacts(List<Decision> decisions, List<string> ocsfLines, string auditPath)
    {
        var target = Environment.GetEnvironmentVariable("KW_RUNTIME_PROOF_DIR");
        if (string.IsNullOrWhiteSpace(target))
        {
            return;
        }

        Directory.CreateDirectory(target);
        File.WriteAllLines(Path.Combine(target, "decisions.jsonl"), decisions.Select(d => JsonSerializer.Serialize(new
        {
            event_id = d.EventId,
            signal = d.Signal,
            outcome = d.Outcome,
            responder_code = d.ResponderCode,
            case_id = d.CaseId,
        })));
        File.WriteAllLines(Path.Combine(target, "ocsf.jsonl"), ocsfLines);
        File.Copy(auditPath, Path.Combine(target, "audit.jsonl"), overwrite: true);
    }

    private ContainmentService CreateService(Action<ResponderOptions>? configure = null)
    {
        Directory.CreateDirectory(_dir);
        var opts = new ResponderOptions
        {
            AuditLogPath = Path.Combine(_dir, "audit.jsonl"),
            Emitters =
            {
                new EmitterPolicy
                {
                    Id = EmitterId,
                    PublicKeyPem = _key.PublicPem,
                    Platform = Platforms.CloudRun,
                    Service = "projects/p/locations/r/services/s",
                },
            },
        };
        configure?.Invoke(opts);
        var options = Options.Create(opts);
        return new ContainmentService(options, new AuditLog(options, _time, NullLogger<AuditLog>.Instance),
            new IWorkloadAdapter[] { _adapter }, _time, NullLogger<ContainmentService>.Instance);
    }

    private Task<ResponderResult> SubmitAsync(ContainmentService service, string signalId)
    {
        var now = _time.GetUtcNow().ToUnixTimeSeconds();
        var body = ContainmentSigning.Serialize(new ContainmentRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            EmitterId = EmitterId,
            TargetKind = ContainmentTargetKinds.Self,
            InstanceHint = "rev-1",
            Signals = new[] { new ContainmentSignal(signalId, 5, "T1059", "CWE-77") },
            SeverityId = 5,
            IssuedAt = now,
            ExpiresAt = now + 300,
            Nonce = ContainmentSigning.NewNonce(),
        });
        return service.SubmitAsync(body, ContainmentSigning.Sign(body, EmitterId, _key.Key), "10.0.0.2");
    }

    private static string CorpusPath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "KestrelWard.sln")))
        {
            dir = dir.Parent;
        }

        return Path.Combine(dir!.FullName, "tools", "KestrelWard.Adversary", "runtime_corpus.json");
    }

    private sealed record Decision(string EventId, string? Signal, string Outcome, string? ResponderCode, string? CaseId);

    /// <summary>Entrega o pedido HTTP do emissor ao Responder real, em memória.</summary>
    private sealed class ResponderBridge : HttpMessageHandler
    {
        private readonly ContainmentService _service;
        private readonly TaskCompletionSource<ResponderResult> _result = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public ResponderBridge(ContainmentService service) => _service = service;

        public Task<ResponderResult> Result => _result.Task;

        public string Body { get; private set; } = string.Empty;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = await request.Content!.ReadAsByteArrayAsync(cancellationToken);
            Body = Encoding.UTF8.GetString(body);
            var signature = request.Headers.GetValues(ContainmentSigning.HeaderName).Single();
            var result = await _service.SubmitAsync(body, signature, "127.0.0.1", cancellationToken);
            _result.TrySetResult(result);
            return new HttpResponseMessage((HttpStatusCode)result.StatusCode);
        }
    }

    /// <summary>Plataforma falsa: conta tudo o que o Responder tentou fazer.</summary>
    private sealed class CountingAdapter : IWorkloadAdapter
    {
        public int Calls { get; private set; }

        public int Isolated { get; private set; }

        public string Platform => Platforms.CloudRun;

        public Task<IsolationPlan> PlanAsync(IsolationTarget target, CancellationToken ct)
        {
            Calls++;
            return Task.FromResult(new IsolationPlan { Allowed = true, ResolvedTarget = target.InstanceHint, Description = "isolar" });
        }

        public Task<AdapterResult> IsolateAsync(IsolationPlan plan, CancellationToken ct)
        {
            Calls++;
            Isolated++;
            return Task.FromResult(new AdapterResult(true, "ok"));
        }

        public Task<AdapterResult> ReleaseAsync(IReadOnlyDictionary<string, string> state, CancellationToken ct)
        {
            Calls++;
            return Task.FromResult(new AdapterResult(true, "ok"));
        }
    }
}
