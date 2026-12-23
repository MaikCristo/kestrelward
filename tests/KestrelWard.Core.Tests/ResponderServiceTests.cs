namespace KestrelWard.Core.Tests;

using System.Security.Cryptography;
using System.Text;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Workload;
using KestrelWard.Responder;
using KestrelWard.Responder.Adapters;
using Xunit;

/// <summary>
/// Etapa 11: o núcleo do Responder. Cada teste tenta fazer o Responder agir quando não devia (pedido forjado,
/// adulterado, repetido, vencido, de outro emissor, fora da política, acima do teto, sem aprovação, com o freio ligado)
/// e confirma que nada chega ao adaptador. Os poucos caminhos felizes confirmam que, quando deve, ele age e desfaz.
/// </summary>
public sealed class ResponderServiceTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "kw_responder_" + Guid.NewGuid().ToString("N"));
    private readonly ManualTimeProvider _time = new(new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero));
    private readonly TestKeyPair _emitterKey = new();
    private readonly TestKeyPair _otherKey = new();
    private readonly FakeAdapter _adapter = new();

    public void Dispose()
    {
        _emitterKey.Dispose();
        _otherKey.Dispose();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    [Fact]
    public async Task ValidRequest_OpensPendingCase_DefaultIsHumanApprovalAndDryRun()
    {
        using var service = CreateService();
        var result = await SubmitAsync(service, NewRequest());

        result.StatusCode.Should().Be(202);
        result.Code.Should().Be("accepted");
        result.Case!.Status.Should().Be(CaseStatus.PendingApproval);

        var approved = await service.ApproveAsync(result.Case.Id, "alice");
        approved.Code.Should().Be("dry_run_planned");
        _adapter.Planned.Should().Be(1);
        _adapter.Isolated.Should().Be(0, "DryRun nunca altera a plataforma");
    }

    [Fact]
    public async Task Enforce_Approve_Isolates_ThenTtlReleases()
    {
        using var service = CreateService(o => o.ExecutionMode = ResponderExecutionMode.Enforce);
        var opened = await SubmitAsync(service, NewRequest());
        var approved = await service.ApproveAsync(opened.Case!.Id, "alice");

        approved.Code.Should().Be("isolated");
        approved.Case!.ApprovedBy.Should().Be("alice");
        approved.Case.ReleaseAt.Should().Be(_time.GetUtcNow().AddMinutes(60));
        approved.Case.ManualNextSteps.Should().NotBeEmpty();
        _adapter.Isolated.Should().Be(1);

        _time.Advance(TimeSpan.FromMinutes(59));
        await service.RunMaintenanceAsync();
        _adapter.Released.Should().Be(0);

        _time.Advance(TimeSpan.FromMinutes(2));
        await service.RunMaintenanceAsync();
        _adapter.Released.Should().Be(1);
        service.Get(opened.Case.Id)!.Status.Should().Be(CaseStatus.Released);
    }

    [Fact]
    public async Task UnknownEmitter_AndBadSignature_LookTheSame()
    {
        using var service = CreateService();
        var body = ContainmentSigning.Serialize(NewRequest());

        var forged = await service.SubmitAsync(body, ContainmentSigning.Sign(body, "app-a", _otherKey.Key), "203.0.113.1");
        var unknown = await service.SubmitAsync(body, ContainmentSigning.Sign(body, "ghost", _otherKey.Key), "203.0.113.1");
        var missing = await service.SubmitAsync(body, null, "203.0.113.1");

        foreach (var r in new[] { forged, unknown, missing })
        {
            r.StatusCode.Should().Be(401);
            r.Code.Should().Be("invalid_signature");
        }

        service.List().Should().BeEmpty();
    }

    [Fact]
    public async Task TamperedBody_IsRejected()
    {
        using var service = CreateService();
        var body = ContainmentSigning.Serialize(NewRequest());
        var signature = ContainmentSigning.Sign(body, "app-a", _emitterKey.Key);
        var tampered = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(body).Replace("rev-good-1", "rev-other-9"));

        (await service.SubmitAsync(tampered, signature, "203.0.113.1")).Code.Should().Be("invalid_signature");
    }

    [Fact]
    public async Task Replay_IsRejected()
    {
        using var service = CreateService();
        var body = ContainmentSigning.Serialize(NewRequest());
        var signature = ContainmentSigning.Sign(body, "app-a", _emitterKey.Key);

        (await service.SubmitAsync(body, signature, "10.0.0.2")).StatusCode.Should().Be(202);
        var replay = await service.SubmitAsync(body, signature, "203.0.113.9");
        replay.StatusCode.Should().Be(409);
        replay.Code.Should().Be("replay");
    }

    [Theory]
    [InlineData(-400, -100, "vencido")]
    [InlineData(120, 400, "emitido no futuro")]
    [InlineData(0, 7200, "validade longa demais")]
    [InlineData(0, 0, "expira no ato")]
    public async Task OutsideValidityWindow_IsRejected(int issuedOffset, int expiresOffset, string because)
    {
        using var service = CreateService();
        var now = _time.GetUtcNow().ToUnixTimeSeconds();
        var result = await SubmitAsync(service, NewRequest() with { IssuedAt = now + issuedOffset, ExpiresAt = now + expiresOffset });
        result.Code.Should().Be("expired_or_not_yet_valid", because);
    }

    [Fact]
    public async Task EmitterCannotSpeakForAnotherEmitter()
    {
        using var service = CreateService(o => o.Emitters.Add(Policy("app-b", _otherKey.PublicPem)));
        // Assinado com a chave de app-a (kid=app-a), mas o corpo diz ser de app-b.
        var result = await SubmitAsync(service, NewRequest() with { EmitterId = "app-b" });
        result.Code.Should().Be("emitter_mismatch");
    }

    [Theory]
    [InlineData("KW-SIG-SQLI", "sinal fora do catálogo de workload")]
    [InlineData("KW-AUTH-BRUTEFORCE", "sinal de borda não justifica isolar workload")]
    public async Task SignalsOutsideWorkloadCatalog_AreRejected(string signal, string because)
    {
        using var service = CreateService();
        var result = await SubmitAsync(service, NewRequest() with
        {
            Signals = new[] { new ContainmentSignal(signal, 5, "T1190", "CWE-89") },
        });
        result.Code.Should().Be("signal_not_allowed", because);
    }

    [Fact]
    public async Task PolicyCanRestrictSignalsPerEmitter()
    {
        using var service = CreateService(o => o.Emitters[0].AllowedSignals.Add("KW-WORKLOAD-WEBSHELL"));
        var result = await SubmitAsync(service, NewRequest() with
        {
            Signals = new[] { new ContainmentSignal("KW-WORKLOAD-EGRESS-METADATA", 5, "T1552.005", "CWE-918") },
        });
        result.Code.Should().Be("signal_not_allowed");
    }

    [Fact]
    public async Task SeverityComesFromCatalog_NotFromRequest()
    {
        using var service = CreateService(o => o.MinSeverity = 6);
        var result = await SubmitAsync(service, NewRequest() with { SeverityId = 99 });
        result.Code.Should().Be("below_min_severity", "o pedido diz 99, o catálogo diz 5");
    }

    [Theory]
    [InlineData(false, "10.0.0.8", "target_kind_not_allowed", "política não permite alvo por IP")]
    [InlineData(true, "8.8.8.8", "target_kind_not_allowed", "IP público não é workload interno")]
    [InlineData(true, "não-é-ip", "target_kind_not_allowed", "IP inválido")]
    public async Task SourceIpTargets_NeedPolicyAndPrivateIp(bool allow, string ip, string code, string because)
    {
        using var service = CreateService(o => o.Emitters[0].AllowSourceIpTargets = allow);
        var result = await SubmitAsync(service, NewRequest() with { TargetKind = "source_ip", InstanceHint = null, SourceIp = ip });
        result.Code.Should().Be(code, because);
    }

    [Fact]
    public async Task UnknownTargetKind_IsRejected()
    {
        using var service = CreateService();
        (await SubmitAsync(service, NewRequest() with { TargetKind = "everything" })).Code.Should().Be("target_kind_not_allowed");
    }

    [Fact]
    public async Task SameTarget_IsMergedIntoOneCase()
    {
        using var service = CreateService();
        var first = await SubmitAsync(service, NewRequest());
        var second = await SubmitAsync(service, NewRequest() with
        {
            Signals = new[] { new ContainmentSignal("KW-WORKLOAD-EGRESS-CANARY", 5, "T1552.001", "CWE-522") },
        });

        second.Code.Should().Be("merged");
        second.Case!.Id.Should().Be(first.Case!.Id);
        service.List().Should().ContainSingle().Which.Signals.Should().HaveCount(2);
    }

    [Fact]
    public async Task RateCeiling_OneIsolationPerHour()
    {
        using var service = CreateService(o => o.ExecutionMode = ResponderExecutionMode.Enforce);
        var a = await SubmitAsync(service, NewRequest());
        var b = await SubmitAsync(service, NewRequest() with { InstanceHint = "rev-good-2" });

        (await service.ApproveAsync(a.Case!.Id, "alice")).Code.Should().Be("isolated");
        var second = await service.ApproveAsync(b.Case!.Id, "alice");
        second.StatusCode.Should().Be(429);
        second.Code.Should().Be("rate_ceiling");
        service.Get(b.Case.Id)!.Status.Should().Be(CaseStatus.PendingApproval, "continua aguardando; o humano decide depois");
        _adapter.Isolated.Should().Be(1);
    }

    [Fact]
    public async Task KillSwitch_BlocksExecution()
    {
        using var service = CreateService(o =>
        {
            o.ExecutionMode = ResponderExecutionMode.Enforce;
            o.KillSwitchPath = Path.Combine(_dir, "KILL_SWITCH");
        });
        File.WriteAllText(Path.Combine(_dir, "KILL_SWITCH"), "on");
        var opened = await SubmitAsync(service, NewRequest());

        var result = await service.ApproveAsync(opened.Case!.Id, "alice");
        result.StatusCode.Should().Be(503);
        _adapter.Planned.Should().Be(0);
        _adapter.Isolated.Should().Be(0);
    }

    [Fact]
    public async Task AdapterRefusal_LastHealthyReplica_NothingChanges()
    {
        _adapter.RefuseWith = "last_healthy_replica";
        using var service = CreateService(o => o.ExecutionMode = ResponderExecutionMode.Enforce);
        var opened = await SubmitAsync(service, NewRequest());
        var result = await service.ApproveAsync(opened.Case!.Id, "alice");

        result.Code.Should().Be("last_healthy_replica");
        service.Get(opened.Case.Id)!.Status.Should().Be(CaseStatus.Refused);
        _adapter.Isolated.Should().Be(0);
    }

    [Fact]
    public async Task Automatic_OnlyWhenPolicyAllows()
    {
        using (var strict = CreateService(o =>
               {
                   o.ExecutionMode = ResponderExecutionMode.Enforce;
                   o.Approval = ResponderApprovalMode.Automatic;
               }))
        {
            (await SubmitAsync(strict, NewRequest())).Case!.Status.Should().Be(CaseStatus.PendingApproval,
                "modo automático global não basta: o emissor precisa de AllowAutomatic");
            _adapter.Isolated.Should().Be(0);
        }

        using var allowed = CreateService(o =>
        {
            o.ExecutionMode = ResponderExecutionMode.Enforce;
            o.Approval = ResponderApprovalMode.Automatic;
            o.Emitters[0].AllowAutomatic = true;
            o.AuditLogPath = Path.Combine(_dir, "audit2.jsonl");
        });
        var result = await SubmitAsync(allowed, NewRequest());
        result.Code.Should().Be("accepted_isolated");
        result.Case!.ApprovedBy.Should().Be("automatic");
        _adapter.Isolated.Should().Be(1);
    }

    [Fact]
    public async Task PendingCase_Expires_AndCannotBeApprovedLater()
    {
        using var service = CreateService(o => o.ExecutionMode = ResponderExecutionMode.Enforce);
        var opened = await SubmitAsync(service, NewRequest());
        _time.Advance(TimeSpan.FromMinutes(31));
        await service.RunMaintenanceAsync();

        service.Get(opened.Case!.Id)!.Status.Should().Be(CaseStatus.Expired);
        (await service.ApproveAsync(opened.Case.Id, "alice")).StatusCode.Should().Be(409);
        _adapter.Isolated.Should().Be(0);
    }

    [Fact]
    public async Task Rejected_CaseNeverExecutes()
    {
        using var service = CreateService(o => o.ExecutionMode = ResponderExecutionMode.Enforce);
        var opened = await SubmitAsync(service, NewRequest());
        (await service.RejectCaseAsync(opened.Case!.Id, "bob")).Code.Should().Be("rejected");
        (await service.ApproveAsync(opened.Case.Id, "alice")).StatusCode.Should().Be(409);
        _adapter.Isolated.Should().Be(0);
    }

    [Fact]
    public async Task ReleaseWithDrift_DoesNotOverwriteHumanChange()
    {
        using var service = CreateService(o => o.ExecutionMode = ResponderExecutionMode.Enforce);
        var opened = await SubmitAsync(service, NewRequest());
        await service.ApproveAsync(opened.Case!.Id, "alice");
        _adapter.ReleaseDrift = true;

        var release = await service.ReleaseAsync(opened.Case.Id, "alice");
        release.Code.Should().Be("release_skipped_drift");
        service.Get(opened.Case.Id)!.Status.Should().Be(CaseStatus.ReleaseSkippedDrift);
    }

    [Fact]
    public async Task EmitterFlood_IsRateLimited_AndPendingQueueIsBounded()
    {
        using var service = CreateService(o =>
        {
            o.SubmissionsPerEmitterPerMinute = 3;
            o.MaxPendingCases = 2;
        });

        var codes = new List<string>();
        for (var i = 0; i < 5; i++)
        {
            codes.Add((await SubmitAsync(service, NewRequest() with { InstanceHint = $"rev-good-{i}" })).Code);
        }

        codes.Should().Equal("accepted", "accepted", "pending_queue_full", "emitter_rate_limited", "emitter_rate_limited");
        service.List().Should().HaveCount(2);
    }

    [Fact]
    public async Task ApproverAuth_ConstantTimeHash_AndBruteForceIsThrottled()
    {
        var token = "approver-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        using var service = CreateService(o =>
        {
            o.FailedApproverAuthPerMinute = 3;
            o.Approvers.Add(new ApproverOptions { Name = "alice", TokenSha256 = Sha256Hex(token) });
        });

        service.AuthenticateApprover("Bearer " + token, "10.0.0.5").Approver.Should().Be("alice");
        service.AuthenticateApprover(null, "10.0.0.5").Approver.Should().BeNull();

        for (var i = 0; i < 3; i++)
        {
            service.AuthenticateApprover($"Bearer wrong-token-attempt-{i:D4}", "203.0.113.66").Approver.Should().BeNull();
        }

        var limited = service.AuthenticateApprover("Bearer " + token, "203.0.113.66");
        limited.RateLimited.Should().BeTrue("mesmo o token certo espera depois de 3 falhas daquele IP");
        service.AuthenticateApprover("Bearer " + token, "10.0.0.5").Approver.Should().Be("alice", "outro IP não é afetado");

        _time.Advance(TimeSpan.FromMinutes(1));
        service.AuthenticateApprover("Bearer " + token, "203.0.113.66").Approver.Should().Be("alice");
    }

    [Fact]
    public async Task AuditTrail_IsHashChained_AndDetectsTampering()
    {
        var auditPath = Path.Combine(_dir, "audit.jsonl");
        using (var service = CreateService(o => o.ExecutionMode = ResponderExecutionMode.Enforce))
        {
            var opened = await SubmitAsync(service, NewRequest());
            await service.ApproveAsync(opened.Case!.Id, "alice");
            await service.SubmitAsync(Encoding.UTF8.GetBytes("{}"), "kid=x,alg=ES256,sig=bad", "203.0.113.1");
        }

        var ok = AuditLog.Verify(auditPath);
        ok.Valid.Should().BeTrue();
        ok.Lines.Should().Be(3);
        var lines = File.ReadAllLines(auditPath);
        lines[0].Should().Contain("\"case_opened\"");
        lines[1].Should().Contain("\"isolated\"").And.Contain("alice");
        lines[2].Should().Contain("\"request_rejected\"").And.Contain("invalid_signature");

        lines[1] = lines[1].Replace("alice", "mallory");
        File.WriteAllLines(auditPath, lines);
        var broken = AuditLog.Verify(auditPath);
        broken.Valid.Should().BeFalse();
        broken.FirstBrokenLine.Should().Be(3, "a linha 2 adulterada não bate com o prev_hash gravado na 3");
    }

    [Fact]
    public async Task ActiveIsolation_SurvivesRestart_AndStillRollsBack()
    {
        var statePath = Path.Combine(_dir, "state.json");
        string caseId;
        using (var first = CreateService(o =>
               {
                   o.ExecutionMode = ResponderExecutionMode.Enforce;
                   o.StatePath = statePath;
               }))
        {
            var opened = await SubmitAsync(first, NewRequest());
            caseId = opened.Case!.Id;
            await first.ApproveAsync(caseId, "alice");
        }

        using var second = CreateService(o =>
        {
            o.ExecutionMode = ResponderExecutionMode.Enforce;
            o.StatePath = statePath;
        });
        second.Get(caseId)!.Status.Should().Be(CaseStatus.Isolated);
        second.Get(caseId)!.RollbackState.Should().ContainKey("fake");

        _time.Advance(TimeSpan.FromMinutes(61));
        await second.RunMaintenanceAsync();
        _adapter.Released.Should().Be(1);
    }

    private ContainmentService CreateService(Action<ResponderOptions>? configure = null)
    {
        Directory.CreateDirectory(_dir);
        var opts = new ResponderOptions
        {
            AuditLogPath = Path.Combine(_dir, "audit.jsonl"),
            Emitters = { Policy("app-a", _emitterKey.PublicPem) },
        };
        configure?.Invoke(opts);
        var options = Options.Create(opts);
        var audit = new AuditLog(options, _time, NullLogger<AuditLog>.Instance);
        return new ContainmentService(options, audit, new IWorkloadAdapter[] { _adapter }, _time, NullLogger<ContainmentService>.Instance);
    }

    private static EmitterPolicy Policy(string id, string publicPem) => new()
    {
        Id = id,
        PublicKeyPem = publicPem,
        Platform = Platforms.CloudRun,
        Service = "projects/p/locations/r/services/s",
    };

    private ContainmentRequest NewRequest()
    {
        var now = _time.GetUtcNow().ToUnixTimeSeconds();
        return new ContainmentRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            EmitterId = "app-a",
            TargetKind = ContainmentTargetKinds.Self,
            InstanceHint = "rev-good-1",
            Signals = new[] { new ContainmentSignal("KW-WORKLOAD-WEBSHELL", 5, "T1505.003", "CWE-434") },
            SeverityId = 5,
            IssuedAt = now,
            ExpiresAt = now + 300,
            Nonce = ContainmentSigning.NewNonce(),
        };
    }

    private Task<ResponderResult> SubmitAsync(ContainmentService service, ContainmentRequest request)
    {
        var body = ContainmentSigning.Serialize(request);
        return service.SubmitAsync(body, ContainmentSigning.Sign(body, "app-a", _emitterKey.Key), "10.0.0.2");
    }

    private static string Sha256Hex(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value))).ToLowerInvariant();

    /// <summary>Adaptador falso: conta as chamadas e permite simular recusa e deriva.</summary>
    private sealed class FakeAdapter : IWorkloadAdapter
    {
        public int Planned;
        public int Isolated;
        public int Released;

        public string? RefuseWith { get; set; }

        public bool ReleaseDrift { get; set; }

        public string Platform => Platforms.CloudRun;

        public Task<IsolationPlan> PlanAsync(IsolationTarget target, CancellationToken ct)
        {
            Interlocked.Increment(ref Planned);
            return Task.FromResult(RefuseWith is not null
                ? IsolationPlan.Refuse(RefuseWith, "recusado pelo adaptador")
                : new IsolationPlan
                {
                    Allowed = true,
                    ResolvedTarget = target.InstanceHint,
                    Description = "isolar " + target.InstanceHint,
                    State = new Dictionary<string, string> { ["fake"] = target.InstanceHint ?? string.Empty },
                    ManualNextSteps = new[] { "rotacionar segredos" },
                });
        }

        public Task<AdapterResult> IsolateAsync(IsolationPlan plan, CancellationToken ct)
        {
            Interlocked.Increment(ref Isolated);
            return Task.FromResult(new AdapterResult(true, "ok"));
        }

        public Task<AdapterResult> ReleaseAsync(IReadOnlyDictionary<string, string> state, CancellationToken ct)
        {
            if (ReleaseDrift)
            {
                return Task.FromResult(new AdapterResult(false, "changed", Drift: true));
            }

            Interlocked.Increment(ref Released);
            return Task.FromResult(new AdapterResult(true, "ok"));
        }
    }
}
