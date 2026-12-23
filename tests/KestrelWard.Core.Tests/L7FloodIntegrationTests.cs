namespace KestrelWard.Core.Tests;

using System.Net;
using System.Text.Json;
using FluentAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Extensions;
using KestrelWard.Core.Telemetry;
using Xunit;

/// <summary>
/// Etapa 12: ponta a ponta (<see cref="TestServer"/>) da detecção de flood L7 alimentando o motor de resposta. O
/// backend de teste responde 200 em qualquer rota e conta quantas requisições chegam de fato.
/// </summary>
public sealed class L7FloodIntegrationTests : IAsyncLifetime
{
    private const string IpHeader = "X-Test-Remote-Ip";
    private const string Flooder = "198.51.100.10";
    private const string Bystander = "203.0.113.200";

    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "kw_flood_" + Guid.NewGuid().ToString("N"));
    private IHost _host = null!;
    private HttpClient _client = null!;
    private int _backendHits;

    public Task InitializeAsync() => StartAsync(_ => { });

    public async Task DisposeAsync()
    {
        _client.Dispose();
        await _host.StopAsync();
        _host.Dispose();
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task SustainedFlood_FromOneActor_ContainsActor_BystanderUnaffected()
    {
        HttpResponseMessage last = null!;
        for (var i = 0; i < 40; i++)
        {
            last = await GetAsync("/produtos", Flooder);
        }

        last.StatusCode.Should().Be(HttpStatusCode.NotFound, "o flooder acaba contido (resposta silenciosa 404)");
        _backendHits.Should().BeLessThan(40, "depois de contido, as requisições não chegam mais ao backend");

        // Um terceiro, com uma requisição normal, não é afetado.
        var hitsBefore = _backendHits;
        (await GetAsync("/produtos", Bystander)).StatusCode.Should().Be(HttpStatusCode.OK);
        _backendHits.Should().Be(hitsBefore + 1);

        var events = await ReadEventsAsync();
        events.Should().Contain(e => L7Signals(e).Contains("KW-L7-BURST"));
        events.Should().Contain(e => e.GetProperty("class_uid").GetInt32() == 2004);
    }

    [Fact]
    public async Task DistributedFloodOnExpensiveRoute_AlertsOnly_BlocksNobody()
    {
        for (var i = 0; i < 6; i++)
        {
            (await GetAsync("/api/reports/vendas", $"198.51.100.{20 + i}")).StatusCode.Should().Be(HttpStatusCode.OK);
        }

        _backendHits.Should().Be(6, "flood distribuído é só alerta: ninguém é bloqueado");

        var alerts = (await ReadEventsAsync()).Where(e => e.GetProperty("class_uid").GetInt32() == 2004).ToList();
        // O alerta autônomo é publicado com o prefixo KW-RESPONSE-; o bloco l7_flood guarda o id original do sinal.
        alerts.Should().Contain(a =>
            a.GetProperty("finding_info").GetProperty("rule_id").GetString() == "KW-RESPONSE-L7-DISTRIBUTED" &&
            a.GetProperty("finding_info").GetProperty("mitre_attack_id").GetString() == "T1498.001" &&
            L7Signals(a).Contains("KW-L7-DISTRIBUTED"));
    }

    [Fact]
    public async Task MonitorMode_RecordsButNeverBlocks()
    {
        await RestartAsync(o => o.Response.Mode = ActiveResponseMode.Monitor);

        for (var i = 0; i < 40; i++)
        {
            (await GetAsync("/produtos", Flooder)).StatusCode.Should().Be(HttpStatusCode.OK);
        }

        _backendHits.Should().Be(40, "em Monitor nada é bloqueado");
        var events = await ReadEventsAsync();
        events.Should().Contain(e => L7Signals(e).Contains("KW-L7-BURST"));
    }

    [Fact]
    public async Task FloodDisabled_RateAloneDoesNotContain()
    {
        await RestartAsync(o => o.Flood.Enabled = false);

        for (var i = 0; i < 40; i++)
        {
            (await GetAsync("/produtos", Flooder)).StatusCode.Should().Be(HttpStatusCode.OK);
        }

        _backendHits.Should().Be(40);
        (await ReadEventsAsync()).Should().NotContain(e => L7Signals(e).Count > 0);
    }

    private static IReadOnlyList<string?> L7Signals(JsonElement e) =>
        e.TryGetProperty("l7_flood", out var f)
            ? f.GetProperty("signals").EnumerateArray().Select(x => x.GetString()).ToList()
            : Array.Empty<string?>();

    private async Task<HttpResponseMessage> GetAsync(string url, string ip)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Add(IpHeader, ip);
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
        await DisposeAsync();
        _backendHits = 0;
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
                    services.AddKestrelWard(o =>
                    {
                        o.RulesFilePath = LocateRulesYaml();
                        o.OcsfLogFilePath = Path.Combine(_tempDir, "ocsf.jsonl");
                        o.TrustForwardedForHeader = false;
                        o.Response.Mode = ActiveResponseMode.Enforce;
                        // Limiares baixos + sem cooldown para a prova ser rápida e determinística.
                        o.Flood.BurstRequestsPerWindow = 5;
                        o.Flood.SignalCooldownSeconds = 0;
                        o.Flood.DistinctActorsPerExpensiveRoute = 5;
                        o.Flood.GlobalSurgeDetection = true;
                        o.Flood.ExpensiveRoutePrefixes = new List<string> { "/api/reports" };
                        configure(o);
                    });
                });
                web.Configure(app =>
                {
                    app.Use(async (ctx, next) =>
                    {
                        if (ctx.Request.Headers.TryGetValue(IpHeader, out var ip))
                        {
                            ctx.Connection.RemoteIpAddress = IPAddress.Parse(ip.ToString());
                        }

                        await next();
                    });
                    app.UseKestrelWard();
                    app.Run(ctx =>
                    {
                        Interlocked.Increment(ref _backendHits);
                        ctx.Response.StatusCode = 200;
                        return Task.CompletedTask;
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

        throw new FileNotFoundException("default-canary-rules.yaml não encontrado a partir de " + AppContext.BaseDirectory);
    }
}
