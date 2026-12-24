namespace KestrelWard.Core.Tests;

using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using KestrelWard.Core.Runtime;
using KestrelWard.Responder;
using KestrelWard.Responder.Adapters;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>
/// Etapa 18, ponta a ponta num cluster REAL de laboratório: eventos recém-capturados do Falco → parser → monitor →
/// pedido assinado por HTTP → Responder com o adaptador Kubernetes real → aprovação → pod sem rede → liberação.
/// Só roda pelo <c>tools/KestrelWard.Adversary/k8s-lab/run.sh</c>, que define as variáveis; fora dele aparece como ignorado.
/// </summary>
public class RuntimeK8sLabTests
{
    private const string Ns = "kw-lab";

    private sealed class LabFactAttribute : FactAttribute
    {
        public LabFactAttribute()
        {
            if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("KW_K8S_LAB_DIR")))
            {
                Skip = "Exige o cluster de laboratório (tools/KestrelWard.Adversary/k8s-lab/run.sh).";
            }
        }
    }

    [Fact]
    public void KubernetesAdapter_LoadsClusterCa_WithoutPrivateKey()
    {
        // O ca.crt montado no pod só tem certificados: exigir a chave impedia o Responder de subir em qualquer cluster.
        using var rsa = RSA.Create(2048);
        using var ca = new CertificateRequest("CN=kw-lab-ca", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, ca.ExportCertificatePem() + "\n" + ca.ExportCertificatePem());
            var options = Options.Create(new ResponderOptions { Kubernetes = { CaPath = path } });
            var create = () => new KubernetesAdapter(options, NullLogger<KubernetesAdapter>.Instance).Dispose();
            create.Should().NotThrow();
        }
        finally
        {
            File.Delete(path);
        }
    }

    [LabFact]
    public async Task FalcoEvents_IsolateOnlyTheAttackedPod_AfterHumanApproval_AndReleaseRestoresIt()
    {
        var dir = Env("KW_K8S_LAB_DIR");
        var api = new Uri(Env("KW_K8S_LAB_API"));
        IsPrivate(api.Host).Should().BeTrue("o laboratório só aponta para endereço privado");

        var lines = await File.ReadAllLinesAsync(Path.Combine(dir, "falco.jsonl"));
        var signals = lines.Select(FalcoEventParser.ParseLine).OfType<RuntimeSignal>().ToList();
        var target = signals.First(s => s.PodName!.StartsWith("kw-lab-app-", StringComparison.Ordinal)).PodName!;
        signals.Should().Contain(s => s.PodName == "kw-lab-neighbor", "a captura precisa trazer eventos de outro pod");

        using var key = new TestKeyPair();
        const string token = "kw-lab-approver-synthetic";
        await using var app = ResponderApp.Create(new[]
        {
            "--urls", "http://127.0.0.1:0",
            "--Responder:ExecutionMode", "Enforce",
            "--Responder:AuditLogPath", Path.Combine(dir, "audit.jsonl"),
            "--Responder:Kubernetes:ApiBaseUrl", api.ToString(),
            "--Responder:Kubernetes:TokenPath", Path.Combine(dir, "token"),
            "--Responder:Kubernetes:CaPath", Path.Combine(dir, "ca.crt"),
            "--Responder:Emitters:0:Id", "kw-lab",
            "--Responder:Emitters:0:PublicKeyPem", key.PublicPem,
            "--Responder:Emitters:0:Platform", "kubernetes",
            "--Responder:Emitters:0:Namespace", Ns,
            "--Responder:Emitters:0:Selector", "app=kw-lab-app",
            "--Responder:Approvers:0:Name", "lab",
            "--Responder:Approvers:0:TokenSha256", Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token))).ToLowerInvariant(),
        });
        await app.StartAsync();
        var url = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        var service = app.Services.GetRequiredService<ContainmentService>();

        var (emitter, ocsf, options) = WorkloadDetectionTests.CreateEmitter(o =>
        {
            o.RuntimeSensor.Enabled = true;
            o.RuntimeSensor.PodNamespace = Ns;
            o.Workload.ResponderUrl = url;
            o.Workload.EmitterId = "kw-lab";
            o.Workload.SigningKeyPem = key.PrivatePem;
            o.Workload.InstanceId = target;
        });
        using (emitter)
        {
            await emitter.StartAsync(CancellationToken.None);
            var monitor = new RuntimeSignalMonitor(new ChannelRuntimeSignalSource(), emitter, options, NullLogger<RuntimeSignalMonitor>.Instance);
            signals.ForEach(s => monitor.Process(s));
            monitor.Foreign.Should().BeGreaterThan(0);
            await UntilAsync(() => Task.FromResult(service.List().Any(c => c.Signals.Count >= 2)), "o Responder abre o caso com os dois sinais de severidade 5");
            await emitter.StopAsync(CancellationToken.None);
        }

        var opened = service.List().Should().ContainSingle().Subject;
        opened.Status.Should().Be(CaseStatus.PendingApproval);
        opened.InstanceHint.Should().Be(target);
        var neighborIp = Kubectl($"get pod kw-lab-neighbor -n {Ns} -o jsonpath={{.status.podIP}}");
        var targetIp = Kubectl($"get pod {target} -n {Ns} -o jsonpath={{.status.podIP}}");
        Reaches(target, neighborIp).Should().BeTrue("antes da aprovação nada muda");
        Reaches("kw-lab-neighbor", targetIp).Should().BeTrue();

        using var http = new HttpClient { BaseAddress = new Uri(url) };
        (await http.PostAsync($"/v1/cases/{opened.Id}/approve", null)).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        var approval = await http.PostAsync($"/v1/cases/{opened.Id}/approve", null);
        var approvalBody = await approval.Content.ReadAsStringAsync();
        approvalBody.Should().Contain("\"code\":\"isolated\"");

        var clock = Stopwatch.StartNew();
        await UntilAsync(() => Task.FromResult(!Reaches(target, neighborIp)), "o pod isolado perde a saída");
        var cutAfter = clock.Elapsed;
        Reaches("kw-lab-neighbor", targetIp).Should().BeFalse("a entrada também é cortada");
        Kubectl($"get pod {target} -n {Ns} -o jsonpath={{.status.phase}}").Should().Be("Running", "o pod fica vivo para perícia");
        Kubectl($"get endpointslices -n {Ns} -l kubernetes.io/service-name=kw-lab-app -o jsonpath={{..addresses}}").Should().NotContain($"\"{targetIp}\"");
        await UntilAsync(() => Task.FromResult(Kubectl($"get deploy kw-lab-app -n {Ns} -o jsonpath={{.status.readyReplicas}}") == "3"), "o ReplicaSet repõe a réplica");
        Kubectl($"get pod kw-lab-neighbor -n {Ns} -o jsonpath={{.metadata.labels}}").Should().NotContain("quarantine", "o vizinho atacado não era deste emissor");

        var release = await http.PostAsync($"/v1/cases/{opened.Id}/release", null);
        (await release.Content.ReadAsStringAsync()).Should().Contain("\"code\":\"released\"");
        Kubectl($"get pod {target} -n {Ns} -o jsonpath={{.metadata.labels}}").Should().Contain("kw-lab-app").And.NotContain("quarantine");
        await UntilAsync(() => Task.FromResult(Reaches(target, neighborIp)), "a liberação devolve a rede ao pod");
        await app.StopAsync();
        var audit = AuditLog.Verify(Path.Combine(dir, "audit.jsonl"));
        audit.Valid.Should().BeTrue();

        await File.WriteAllTextAsync(Path.Combine(dir, "result.json"), JsonSerializer.Serialize(new
        {
            events = signals.Count,
            foreign_discarded = signals.Count(s => s.PodName != target),
            ocsf_alerts = ocsf.Events.Select(e => e.FindingInfo!.RuleId).ToArray(),
            case_signals = opened.Signals,
            network_cut_seconds = Math.Round(cutAfter.TotalSeconds, 1),
            audit_lines = audit.Lines,
        }));
    }

    /// <summary>Se o pod alcança o IP. Só aceita um veredito do próprio curl: falha do kubectl não conta como rede cortada.</summary>
    private static bool Reaches(string pod, string ip)
    {
        var code = Kubectl($"exec -n {Ns} {pod} -- curl -s -m 2 -o /dev/null -w %{{http_code}} http://{ip}/", check: false);
        code.Should().MatchRegex("^(000|[1-5][0-9]{2})", "o curl precisa ter rodado dentro do pod");
        return code.StartsWith("200", StringComparison.Ordinal);
    }

    private static async Task UntilAsync(Func<Task<bool>> condition, string because)
    {
        var clock = Stopwatch.StartNew();
        while (!await condition())
        {
            clock.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(30), because);
            await Task.Delay(300);
        }
    }

    /// <summary>Roda o kubectl do laboratório; o prefixo vem separado por <c>|</c> (ex.: <c>multipass|exec|vm|--|kubectl</c>).</summary>
    private static string Kubectl(string args, bool check = true)
    {
        var prefix = Env("KW_K8S_LAB_KUBECTL").Split('|');
        var info = new ProcessStartInfo(prefix[0]) { RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true };
        foreach (var arg in prefix.Skip(1).Concat(args.Split(' ')))
        {
            info.ArgumentList.Add(arg);
        }

        using var process = Process.Start(info)!;
        process.StandardInput.Close();
        var error = process.StandardError.ReadToEndAsync();
        var output = process.StandardOutput.ReadToEnd().Trim();
        process.WaitForExit();
        if (check)
        {
            process.ExitCode.Should().Be(0, "kubectl {0}: {1}", args, error.Result);
        }

        return output;
    }

    private static bool IsPrivate(string host) =>
        IPAddress.TryParse(host, out var ip) && ip.GetAddressBytes() is { Length: 4 } b &&
        (IPAddress.IsLoopback(ip) || b[0] == 10 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168));

    private static string Env(string name) =>
        Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException($"defina {name}");
}
