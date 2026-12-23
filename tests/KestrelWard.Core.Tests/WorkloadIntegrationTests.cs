namespace KestrelWard.Core.Tests;

using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Extensions;
using KestrelWard.Core.Response;
using KestrelWard.Core.Telemetry;
using KestrelWard.Core.Workload;
using Xunit;

/// <summary>
/// Etapa 11: ponta a ponta (<see cref="TestServer"/>) da evidência de workload comprometido. O backend de teste "serve"
/// um script na pasta de uploads (web shell simulada); um Responder falso registra os pedidos assinados.
/// </summary>
public sealed class WorkloadIntegrationTests : IAsyncLifetime
{
    private const string TestRemoteIpHeader = "X-Test-Remote-Ip";
    private const string Attacker = "198.51.100.70";

    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "kw_workload_" + Guid.NewGuid().ToString("N"));
    private readonly TestKeyPair _keys = new();
    private readonly RecordingHandler _responder = new(_ => (HttpStatusCode.Accepted, "{\"code\":\"accepted\"}"));
    private IHost _host = null!;
    private HttpClient _client = null!;
    private int _shellHits;

    public Task InitializeAsync() => StartAsync(_ => { });

    public async Task DisposeAsync()
    {
        _client.Dispose();
        await _host.StopAsync();
        _host.Dispose();
        _keys.Dispose();
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task WebShellHit_AlertsRequestsSelfContainment_AndRepeatedUseContainsActor()
    {
        // Um comando explícito na URL (?cmd=id) já é barrado pelas assinaturas antes do backend. A evidência de workload
        // cobre o caso difícil: a shell chamada sem payload reconhecível (POST cifrado, parâmetro inócuo).
        (await GetAsync("/uploads/2026/kw-synthetic-shell.php?cmd=id", Attacker)).StatusCode.Should().Be(HttpStatusCode.NotFound);
        _shellHits.Should().Be(0);

        (await GetAsync("/uploads/2026/kw-synthetic-shell.php?p=a1b2", Attacker)).StatusCode.Should().Be(HttpStatusCode.OK,
            "a primeira execução já passou quando a borda vê o 200: a evidência vem da resposta");

        var sent = await WaitForResponderAsync(1);
        var request = ContainmentSigning.Deserialize(Encoding.UTF8.GetBytes(sent[0].Body))!;
        request.TargetKind.Should().Be(ContainmentTargetKinds.Self);
        request.InstanceHint.Should().Be("app-rev-00007-abc");
        request.Signals.Should().ContainSingle(s => s.Id == "KW-WORKLOAD-WEBSHELL");
        request.Evidence!.Path.Should().Be("/uploads/2026/kw-synthetic-shell.php");
        sent[0].Body.Should().NotContain("a1b2", "a query não vai ao Responder");

        ContainmentSigning.TryParseHeader(sent[0].Headers[ContainmentSigning.HeaderName], out _, out var sig).Should().BeTrue();
        using (var pub = ContainmentSigning.ImportKey(_keys.PublicPem))
        {
            ContainmentSigning.Verify(Encoding.UTF8.GetBytes(sent[0].Body), sig, pub).Should().BeTrue();
        }

        var events = await ReadEventsAsync();
        var alert = events.Should().ContainSingle(e => e.GetProperty("class_uid").GetInt32() == 2004 &&
            e.GetProperty("finding_info").GetProperty("rule_id").GetString() == "KW-WORKLOAD-WEBSHELL").Subject;
        alert.GetProperty("workload").GetProperty("containment_requested").GetBoolean().Should().BeTrue();
        var traffic = events.Single(e => e.GetProperty("class_uid").GetInt32() == 4002 && e.TryGetProperty("workload", out _));
        traffic.GetProperty("workload").GetProperty("signals")[0].GetString().Should().Be("KW-WORKLOAD-WEBSHELL");
        traffic.GetProperty("severity_id").GetInt32().Should().Be(5);

        // Uso repetido da shell: o ator já tinha 10 pontos (o ?cmd=id barrado) e cada sucesso soma mais 10. Com 30 ele é
        // contido, e a próxima chamada não chega mais ao backend.
        (await GetAsync("/uploads/2026/kw-synthetic-shell.php", Attacker)).StatusCode.Should().Be(HttpStatusCode.OK);
        (await GetAsync("/uploads/2026/kw-synthetic-shell.php", Attacker)).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await GetAsync("/api/ok", Attacker)).StatusCode.Should().Be(HttpStatusCode.NotFound, "contido: até rota comum fica bloqueada");
        _shellHits.Should().Be(2);
        (await GetAsync("/api/ok", "198.51.100.71")).StatusCode.Should().Be(HttpStatusCode.OK, "outro ator segue normal");

        _responder.Requests.Count.Should().Be(1, "o pedido ao Responder é deduplicado pelo intervalo de cooldown");
    }

    [Fact]
    public async Task CanaryReusedFromInternalNetwork_RequestsContainmentOfSourceWorkload()
    {
        var token = await GetCanaryTokenAsync("198.51.100.80");

        using var reuse = new HttpRequestMessage(HttpMethod.Get, "/api/ok");
        reuse.Headers.Add(TestRemoteIpHeader, "10.20.30.40");
        reuse.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        (await _client.SendAsync(reuse)).StatusCode.Should().Be(HttpStatusCode.Forbidden);

        var sent = await WaitForResponderAsync(1);
        var request = ContainmentSigning.Deserialize(Encoding.UTF8.GetBytes(sent[0].Body))!;
        request.TargetKind.Should().Be(ContainmentTargetKinds.SourceIp);
        request.SourceIp.Should().Be("10.20.30.40");
        request.InstanceHint.Should().BeNull("o alvo é o dono do IP, não o emissor");
        request.Evidence!.CanaryKeyId.Should().StartWith("KW-KEY-");
        sent[0].Body.Should().NotContain(token, "o valor da isca nunca sai do app");

        var alert = (await ReadEventsAsync()).Single(e => e.GetProperty("class_uid").GetInt32() == 2004 &&
            e.GetProperty("finding_info").GetProperty("rule_id").GetString()!.StartsWith("KW-WORKLOAD-", StringComparison.Ordinal));
        alert.GetProperty("finding_info").GetProperty("rule_id").GetString().Should().Be("KW-WORKLOAD-CANARY-INTERNAL");
        (!alert.GetProperty("finding_info").TryGetProperty("canary_token", out var leaked) || leaked.ValueKind == JsonValueKind.Null)
            .Should().BeTrue("o alerta de workload não repete o valor da isca");
    }

    [Fact]
    public async Task CanaryReusedFromInternet_IsEdgeEvidenceOnly_NoWorkloadRequest()
    {
        var token = await GetCanaryTokenAsync("198.51.100.81");
        using var reuse = new HttpRequestMessage(HttpMethod.Get, "/api/ok");
        reuse.Headers.Add(TestRemoteIpHeader, "203.0.113.44");
        reuse.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        (await _client.SendAsync(reuse)).StatusCode.Should().Be(HttpStatusCode.Forbidden);

        await Task.Delay(150);
        _responder.Requests.Should().BeEmpty();
        (await ReadEventsAsync()).Should().NotContain(e => e.GetProperty("class_uid").GetInt32() == 2004 &&
            e.GetProperty("finding_info").GetProperty("rule_id").GetString()!.StartsWith("KW-WORKLOAD-"));
    }

    [Fact]
    public async Task ScriptThatFailsOrNormalUpload_IsNotEvidence()
    {
        (await GetAsync("/uploads/missing.php", Attacker)).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await GetAsync("/uploads/avatar.png", Attacker)).StatusCode.Should().Be(HttpStatusCode.OK);
        await Task.Delay(150);
        _responder.Requests.Should().BeEmpty();
    }

    [Fact]
    public async Task WorkloadDisabled_NoEvidenceNoRequest()
    {
        await RestartAsync(o => o.Workload.Enabled = false);
        (await GetAsync("/uploads/2026/kw-synthetic-shell.php", Attacker)).StatusCode.Should().Be(HttpStatusCode.OK);
        await Task.Delay(150);
        _responder.Requests.Should().BeEmpty();
    }

    private async Task<string> GetCanaryTokenAsync(string ip)
    {
        using var lure = new HttpRequestMessage(HttpMethod.Get, "/api/v1/admin/debug-tokens");
        lure.Headers.Add(TestRemoteIpHeader, ip);
        var response = await _client.SendAsync(lure);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return doc.RootElement.GetProperty("access_token").GetString()!;
    }

    private async Task<List<RecordedRequest>> WaitForResponderAsync(int count)
    {
        for (var i = 0; i < 200 && _responder.Requests.Count < count; i++)
        {
            await Task.Delay(20);
        }

        _responder.Requests.Count.Should().BeGreaterThanOrEqualTo(count);
        return _responder.Requests.ToList();
    }

    private async Task<HttpResponseMessage> GetAsync(string path, string ip)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add(TestRemoteIpHeader, ip);
        return await _client.SendAsync(request);
    }

    private async Task<List<JsonElement>> ReadEventsAsync()
    {
        await _host.Services.GetRequiredService<IOcsfSecurityLogger>().FlushAsync();
        var path = Path.Combine(_tempDir, "ocsf.jsonl");
        return File.Exists(path)
            ? (await File.ReadAllLinesAsync(path)).Select(l => JsonDocument.Parse(l).RootElement).ToList()
            : new List<JsonElement>();
    }

    private async Task RestartAsync(Action<KestrelWardOptions> configure)
    {
        _client.Dispose();
        await _host.StopAsync();
        _host.Dispose();
        _shellHits = 0;
        await StartAsync(configure);
    }

    private async Task StartAsync(Action<KestrelWardOptions> configure)
    {
        Directory.CreateDirectory(_tempDir);
        _host = await new HostBuilder()
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.ConfigureServices(services =>
                {
                    services.AddRouting();
                    // Registrado ANTES de AddKestrelWard: o TryAdd do Core mantém este emissor, com o Responder falso.
                    services.AddSingleton(sp => new WorkloadContainmentEmitter(
                        sp.GetRequiredService<IOptions<KestrelWardOptions>>(),
                        sp.GetRequiredService<HighFidelityAlertPublisher>(),
                        NullLogger<WorkloadContainmentEmitter>.Instance,
                        TimeProvider.System,
                        _responder));
                    services.AddKestrelWard(o =>
                    {
                        o.RulesFilePath = LocateRulesYaml();
                        o.OcsfLogFilePath = Path.Combine(_tempDir, "ocsf.jsonl");
                        o.TrustForwardedForHeader = false;
                        o.Response.Mode = ActiveResponseMode.Enforce;
                        o.Workload.ResponderUrl = "http://127.0.0.1:5998";
                        o.Workload.EmitterId = "app-test";
                        o.Workload.SigningKeyPem = _keys.PrivatePem;
                        o.Workload.InstanceId = "app-rev-00007-abc";
                        configure(o);
                    });
                });
                web.Configure(app =>
                {
                    app.Use(async (ctx, next) =>
                    {
                        if (ctx.Request.Headers.TryGetValue(TestRemoteIpHeader, out var ip))
                        {
                            ctx.Connection.RemoteIpAddress = IPAddress.Parse(ip.ToString());
                        }

                        await next();
                    });
                    app.UseKestrelWard();
                    app.UseRouting();
                    app.UseEndpoints(e =>
                    {
                        e.MapGet("/uploads/2026/kw-synthetic-shell.php", ctx =>
                        {
                            Interlocked.Increment(ref _shellHits);
                            ctx.Response.StatusCode = 200;
                            return ctx.Response.WriteAsync("uid=0(synthetic)");
                        });
                        e.MapGet("/uploads/avatar.png", ctx =>
                        {
                            ctx.Response.StatusCode = 200;
                            return Task.CompletedTask;
                        });
                        e.MapGet("/api/ok", ctx =>
                        {
                            ctx.Response.StatusCode = 200;
                            return Task.CompletedTask;
                        });
                    });
                });
            })
            .StartAsync();

        _client = _host.GetTestClient();
    }

    private static string LocateRulesYaml()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "rules", "attack-patterns", "default-canary-rules.yaml");
            if (File.Exists(candidate))
            {
                return candidate;
            }

            dir = dir.Parent;
        }

        throw new FileNotFoundException("default-canary-rules.yaml não encontrado.");
    }
}
