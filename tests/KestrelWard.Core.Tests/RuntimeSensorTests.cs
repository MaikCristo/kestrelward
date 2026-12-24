namespace KestrelWard.Core.Tests;

using System.Collections.Generic;
using System.Linq;
using FluentAssertions;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Runtime;
using KestrelWard.Core.Telemetry;
using KestrelWard.Core.Workload;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

public class RuntimeSensorTests
{
    private sealed class RecordingEmitter : IWorkloadContainmentEmitter
    {
        public List<WorkloadEvidence> Reports { get; } = new();
        public bool ContainmentConfigured => false;

        public WorkloadReportOutcome Report(WorkloadEvidence evidence, OcsfSecurityEvent? trafficEvent = null, bool egressBlocked = false)
        {
            Reports.Add(evidence);
            return WorkloadReportOutcome.AlertOnly;
        }
    }

    private static RuntimeSignalMonitor Monitor(RecordingEmitter emitter, RuntimeSensorOptions? cfg = null)
    {
        var options = Options.Create(new KestrelWardOptions { RuntimeSensor = cfg ?? new RuntimeSensorOptions { Enabled = true, MinSeverity = 3 } });
        var source = new ChannelRuntimeSignalSource();
        return new RuntimeSignalMonitor(source, emitter, options, NullLogger<RuntimeSignalMonitor>.Instance);
    }

    // ---------------- Falco ----------------

    [Fact]
    public void Falco_TerminalShell_MapsToProcessSpawn()
    {
        var json = """
        {"priority":"Warning","rule":"Terminal shell in container","output_fields":{"proc.cmdline":"bash -i","proc.exepath":"/bin/bash","container.name":"web"}}
        """;
        var sig = FalcoEventParser.ParseLine(json);
        sig.Should().NotBeNull();
        sig!.Kind.Should().Be(RuntimeSignalKind.ProcessSpawn);
        sig.Source.Should().Be("falco");
        sig.Workload.Should().Be("web");
        sig.SeverityHint.Should().Be(3);
    }

    [Fact]
    public void Falco_SensitiveFileRead_MapsToSensitiveFileAccess()
    {
        var json = """
        {"priority":"Error","rule":"Read sensitive file","output_fields":{"fd.name":"/etc/shadow","container.name":"api"}}
        """;
        var sig = FalcoEventParser.ParseLine(json);
        sig!.Kind.Should().Be(RuntimeSignalKind.SensitiveFileAccess);
        sig.Path.Should().Be("/etc/shadow");
        sig.SeverityHint.Should().Be(4);
    }

    [Fact]
    public void Falco_EgressToMetadata_MapsToSuspiciousEgress()
    {
        var json = """
        {"priority":"Critical","rule":"Outbound connection","output_fields":{"fd.rip":"169.254.169.254","container.name":"api"}}
        """;
        var sig = FalcoEventParser.ParseLine(json);
        sig!.Kind.Should().Be(RuntimeSignalKind.SuspiciousEgress);
        sig.EgressHost.Should().Be("169.254.169.254");
        sig.SeverityHint.Should().Be(5);
    }

    [Fact]
    public void Falco_PrivilegeEscalationRule_MapsToPrivEsc()
    {
        var json = """
        {"priority":"Warning","rule":"Privilege escalation via setuid","output_fields":{"proc.exepath":"/usr/bin/sudo"}}
        """;
        FalcoEventParser.ParseLine(json)!.Kind.Should().Be(RuntimeSignalKind.PrivilegeEscalation);
    }

    [Fact]
    public void Falco_InvalidJson_ReturnsNull()
    {
        FalcoEventParser.ParseLine("not json").Should().BeNull();
        FalcoEventParser.ParseLine("").Should().BeNull();
    }

    [Theory]
    [InlineData("10.0.0.2:5000->169.254.169.254:80", "169.254.169.254")]
    [InlineData("fd00::2:5000->fd00:ec2::254:80", "fd00:ec2::254")]
    [InlineData("169.254.169.254", "169.254.169.254")]
    [InlineData("fd00:ec2::254", "fd00:ec2::254")]
    [InlineData("/etc/shadow", "/etc/shadow")]
    [InlineData(null, null)]
    public void RemoteHost_ExtractsDestinationFromFalcoTuple(string? value, string? expected) =>
        RuntimeHeuristics.RemoteHost(value).Should().Be(expected);

    [Theory]
    [InlineData("sh -c secret", "sh")]
    [InlineData("  /bin/bash\t-i", "/bin/bash")]
    [InlineData("  ", null)]
    public void BinaryOf_DropsArguments(string value, string? expected) =>
        RuntimeHeuristics.BinaryOf(value).Should().Be(expected);

    // ---------------- Tetragon ----------------

    [Fact]
    public void Tetragon_ExecShell_MapsToProcessSpawn()
    {
        var json = """
        {"process_exec":{"process":{"binary":"/bin/sh","arguments":"-c id","pod":{"namespace":"default","name":"web-abc"}}}}
        """;
        var sig = TetragonEventParser.ParseLine(json);
        sig!.Kind.Should().Be(RuntimeSignalKind.ProcessSpawn);
        sig.Source.Should().Be("tetragon");
        sig.Workload.Should().Be("web-abc");
        sig.Path.Should().Be("/bin/sh");
    }

    [Fact]
    public void Tetragon_KprobeSensitiveFile_MapsToSensitiveFileAccess()
    {
        var json = """
        {"process_kprobe":{"process":{"binary":"/usr/bin/cat","pod":{"name":"api-1"}},"policy_name":"file-monitoring","function_name":"security_file_permission","args":[{"file_arg":{"path":"/var/run/secrets/kubernetes.io/serviceaccount/token"}}]}}
        """;
        var sig = TetragonEventParser.ParseLine(json);
        sig!.Kind.Should().Be(RuntimeSignalKind.SensitiveFileAccess);
        sig.RuleName.Should().Be("file-monitoring");
    }

    [Fact]
    public void Tetragon_KprobeEgress_MapsToSuspiciousEgress()
    {
        var json = """
        {"process_kprobe":{"process":{"binary":"/app/worker","pod":{"name":"api-1"}},"function_name":"tcp_connect","args":[{"sock_arg":{"daddr":"169.254.169.254","dport":80}}]}}
        """;
        var sig = TetragonEventParser.ParseLine(json);
        sig!.Kind.Should().Be(RuntimeSignalKind.SuspiciousEgress);
        sig.EgressHost.Should().Be("169.254.169.254");
    }

    [Fact]
    public void Tetragon_UnknownEvent_ReturnsNull()
    {
        TetragonEventParser.ParseLine("""{"process_exit":{"process":{"binary":"/bin/true"}}}""").Should().BeNull();
    }

    // ---------------- Mapper + signals ----------------

    [Fact]
    public void Mapper_TargetsSelf_AndCarriesPathAndEgress()
    {
        var sig = new RuntimeSignal { Kind = RuntimeSignalKind.SuspiciousEgress, Source = "falco", RuleName = "r", EgressHost = "169.254.169.254" };
        var ev = RuntimeSignalMapper.ToEvidence(sig);
        ev.Signal.Id.Should().Be("KW-RUNTIME-EGRESS");
        ev.TargetKind.Should().Be(ContainmentTargetKinds.Self);
        ev.Details.EgressHost.Should().Be("169.254.169.254");
    }

    [Fact]
    public void Signals_ForKind_AndIndex()
    {
        RuntimeSensorSignals.ForKind(RuntimeSignalKind.ProcessSpawn).Id.Should().Be("KW-RUNTIME-PROCESS-SPAWN");
        RuntimeSensorSignals.ForKind(RuntimeSignalKind.Unknown).Id.Should().Be("KW-RUNTIME-ANOMALY");
        RuntimeSensorSignals.ById.Should().HaveCount(5);
        RuntimeSensorSignals.ById.Values.Should().OnlyContain(s => s.MayBlock == false && s.AlertOnly == false);
    }

    // ---------------- Monitor gating ----------------

    [Fact]
    public void Monitor_ForwardsSignalAboveThreshold()
    {
        var emitter = new RecordingEmitter();
        var monitor = Monitor(emitter);
        var forwarded = monitor.Process(new RuntimeSignal { Kind = RuntimeSignalKind.ProcessSpawn, Source = "falco", RuleName = "shell", SeverityHint = 5 });
        forwarded.Should().BeTrue();
        emitter.Reports.Should().ContainSingle();
        emitter.Reports[0].Signal.Id.Should().Be("KW-RUNTIME-PROCESS-SPAWN");
        monitor.Forwarded.Should().Be(1);
    }

    [Fact]
    public void Monitor_FiltersBelowMinSeverity()
    {
        var emitter = new RecordingEmitter();
        var monitor = Monitor(emitter, new RuntimeSensorOptions { Enabled = true, MinSeverity = 4 });
        monitor.Process(new RuntimeSignal { Kind = RuntimeSignalKind.Unknown, Source = "falco", RuleName = "noise", SeverityHint = 2 }).Should().BeFalse();
        emitter.Reports.Should().BeEmpty();
        monitor.Filtered.Should().Be(1);
    }

    [Theory]
    [InlineData(RuntimeSignalKind.ProcessSpawn, true)]
    [InlineData(RuntimeSignalKind.Unknown, false)]
    public void Monitor_LowSensorPriority_OnlyFiltersUnrecognizedSignals(RuntimeSignalKind kind, bool forwarded)
    {
        var monitor = Monitor(new RecordingEmitter());
        monitor.Process(new RuntimeSignal { Kind = kind, Source = "falco", RuleName = "r", SeverityHint = 2 }).Should().Be(forwarded);
    }

    [Fact]
    public void Monitor_FiltersIgnoredRule()
    {
        var emitter = new RecordingEmitter();
        var monitor = Monitor(emitter, new RuntimeSensorOptions { Enabled = true, MinSeverity = 1, IgnoredRuleNames = new List<string> { "known-benign" } });
        monitor.Process(new RuntimeSignal { Kind = RuntimeSignalKind.ProcessSpawn, Source = "falco", RuleName = "known-benign", SeverityHint = 5 }).Should().BeFalse();
        emitter.Reports.Should().BeEmpty();
    }

    [Fact]
    public async System.Threading.Tasks.Task ChannelSource_PublishesAndReads()
    {
        var source = new ChannelRuntimeSignalSource();
        source.Publish(new RuntimeSignal { Kind = RuntimeSignalKind.ProcessSpawn, Source = "falco", RuleName = "r" }).Should().BeTrue();
        using var cts = new System.Threading.CancellationTokenSource();
        await foreach (var sig in source.ReadAsync(cts.Token))
        {
            sig.RuleName.Should().Be("r");
            cts.Cancel();
            break;
        }
    }
}
