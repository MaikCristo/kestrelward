namespace KestrelWard.Core.Tests;

using System.Text.Json;
using FluentAssertions;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Runtime;
using KestrelWard.Core.Telemetry;
using KestrelWard.Core.Workload;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>
/// Etapa 18: eventos REAIS do Falco 0.45 e do Tetragon 1.8, gravados num k3s de laboratório
/// (<c>tools/KestrelWard.Adversary/k8s-lab</c>). O sensor é um por nó, então a gravação traz também os eventos de um
/// pod vizinho e a atividade normal dos contêineres.
/// </summary>
public class RuntimeLabRecordingTests
{
    [Fact]
    public void Falco_RealEvents_ReportOnlyOwnPod()
    {
        var reports = Replay("falco.jsonl", FalcoEventParser.ParseLine);

        reports.Should().BeEquivalentTo(new[]
        {
            ("KW-RUNTIME-PROCESS-SPAWN", "/usr/bin/bash"),
            ("KW-RUNTIME-SENSITIVE-FILE", "/etc/shadow"),
            ("KW-RUNTIME-EGRESS", "169.254.169.254"),
            ("KW-RUNTIME-ANOMALY", "/tmp/kw-synthetic-bin"),
            ("KW-RUNTIME-PRIVESC", "/usr/bin/perl"),
        });
    }

    [Fact]
    public void Tetragon_RealEvents_ReportOnlyOwnPod_AndIgnoreOrdinaryProcesses()
    {
        var reports = Replay("tetragon.jsonl", TetragonEventParser.ParseLine).Distinct();

        reports.Should().BeEquivalentTo(new[]
        {
            ("KW-RUNTIME-PROCESS-SPAWN", "/usr/bin/bash"),
            ("KW-RUNTIME-PROCESS-SPAWN", "/usr/bin/sh"),
            ("KW-RUNTIME-PROCESS-SPAWN", "/usr/bin/perl"),
            ("KW-RUNTIME-SENSITIVE-FILE", "/etc/shadow"),
            ("KW-RUNTIME-SENSITIVE-FILE", "/run/secrets/kubernetes.io/serviceaccount/token"),
            ("KW-RUNTIME-EGRESS", "169.254.169.254"),
            ("KW-RUNTIME-PRIVESC", "/usr/bin/perl"),
        });
    }

    internal static string LabPath(string file) => Path.Combine(RepoRoot(), "tools", "KestrelWard.Adversary", "k8s-lab", file);

    private static List<(string Signal, string? Subject)> Replay(string file, Func<string, RuntimeSignal?> parse)
    {
        var lines = File.ReadAllLines(LabPath(Path.Combine("recorded", file)));
        var emitter = new RecordingEmitter();
        var options = Options.Create(new KestrelWardOptions());
        options.Value.RuntimeSensor.Enabled = true;
        options.Value.Workload.InstanceId = OwnPod();
        var monitor = new RuntimeSignalMonitor(new ChannelRuntimeSignalSource(), emitter, options, NullLogger<RuntimeSignalMonitor>.Instance);
        foreach (var signal in lines.Select(parse).OfType<RuntimeSignal>())
        {
            monitor.Process(signal);
        }

        return emitter.Reports.Select(r => (r.Signal.Id, r.Details.EgressHost ?? r.Details.Path)).ToList();
    }

    /// <summary>O pod do app é o que não é o vizinho.</summary>
    private static string OwnPod() => File.ReadAllLines(LabPath("recorded/falco.jsonl"))
        .Select(l => JsonDocument.Parse(l).RootElement.GetProperty("output_fields").GetProperty("k8s.pod.name").GetString()!)
        .First(p => p != "kw-lab-neighbor");

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "KestrelWard.sln")))
        {
            dir = dir.Parent;
        }

        return dir!.FullName;
    }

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
}
