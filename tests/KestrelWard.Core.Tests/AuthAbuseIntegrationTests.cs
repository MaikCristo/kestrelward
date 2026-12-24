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
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Extensions;
using KestrelWard.Core.Telemetry;
using Xunit;

/// <summary>
/// Etapa 10: ponta a ponta (<see cref="TestServer"/>) da detecção de abuso de autenticação/API alimentando o motor de
/// resposta. O backend de teste tem um login que só aceita uma credencial sintética, uma rota de pedidos em que só os
/// IDs múltiplos de 10 "pertencem" ao usuário e uma rota que aceita qualquer JWT bem formado.
/// </summary>
public sealed class AuthAbuseIntegrationTests : IAsyncLifetime
{
    private const string TestRemoteIpHeader = "X-Test-Remote-Ip";
    private const string Attacker = "198.51.100.60";
    private const string Victim = "198.51.100.61";
    // Gerada por execução: nada de credencial literal no código, nem sintética.
    private static readonly string SyntheticPassword = "kw-test-" + Guid.NewGuid().ToString("N");

    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "kw_auth_" + Guid.NewGuid().ToString("N"));
    private IHost _host = null!;
    private HttpClient _client = null!;
    private int _loginHits;
    private int _orderHits;
    private int _meHits;
    private int _transferHits;
    private string? _lastLoginBody;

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
    public async Task BruteForce_IsStoppedBeforeBackend_AndEscalatesToContainment_VictimUnaffected()
    {
        for (var i = 0; i < 10; i++)
        {
            (await LoginAsync(Attacker, "victim@example.test", $"guess-{i}")).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        }

        _loginHits.Should().Be(10);

        // A partir daqui o ator está em força bruta: as tentativas não chegam mais ao backend (silencioso, 404).
        for (var i = 0; i < 6; i++)
        {
            (await LoginAsync(Attacker, "victim@example.test", $"more-{i}")).StatusCode.Should().Be(HttpStatusCode.NotFound);
        }

        _loginHits.Should().Be(10, "nenhum palpite além do limiar alcançou o backend");

        // A insistência leva à contenção: até uma rota comum fica bloqueada para o atacante.
        (await GetAsync("/api/orders/20", Attacker)).StatusCode.Should().Be(HttpStatusCode.NotFound);

        // A vítima, de outro IP, entra normalmente com a senha correta.
        (await LoginAsync(Victim, "victim@example.test", SyntheticPassword)).StatusCode.Should().Be(HttpStatusCode.OK);

        var events = await ReadEventsAsync();
        var traffic = events.Where(e => e.GetProperty("class_uid").GetInt32() == 4002).ToList();
        traffic.Should().Contain(e => Signals(e).Contains("KW-AUTH-BRUTEFORCE") && e.GetProperty("action").GetString() == "Blocked");
        traffic.Select(ResponseAction).Should().Contain("contain_actor");
        events.Where(e => e.GetProperty("class_uid").GetInt32() == 2004)
            .Select(e => e.GetProperty("finding_info").GetProperty("rule_id").GetString())
            .Should().Contain("KW-RESPONSE-ACTOR-CONTAINED");
        traffic.Where(e => e.GetProperty("src_endpoint").GetProperty("ip").GetString() == Victim)
            .Should().NotContain(e => e.GetProperty("action").GetString() == "Blocked", "a vítima nunca é bloqueada");
    }

    [Fact]
    public async Task Telemetry_NeverContainsAccountPasswordOrToken()
    {
        for (var i = 0; i < 12; i++)
        {
            await LoginAsync(Attacker, "private.person@example.test", "secret-synthetic-" + i);
        }

        var token = AuthAbuseDetectorTests.ValidToken("telemetry-subject");
        await GetAsync("/api/me", Attacker, bearer: token);

        await _host.Services.GetRequiredService<IOcsfSecurityLogger>().FlushAsync();
        var raw = await File.ReadAllTextAsync(Path.Combine(_tempDir, "ocsf.jsonl"));
        raw.Should().NotContain("private.person").And.NotContain("secret-synthetic").And.NotContain(token);

        var events = await ReadEventsAsync();
        events.Where(e => e.TryGetProperty("auth_abuse", out _))
            .Select(e => e.GetProperty("auth_abuse"))
            .Select(a => a.TryGetProperty("account_ref", out var r) ? r.GetString() : null)
            .Should().Contain(r => r != null && r.Length == 12);
    }

    [Fact]
    public async Task LoginBody_StillReachesBackendIntact()
    {
        (await LoginAsync(Victim, "victim@example.test", SyntheticPassword)).StatusCode.Should().Be(HttpStatusCode.OK);
        _lastLoginBody.Should().Contain(SyntheticPassword, "ler a conta não pode consumir o corpo antes do backend");
    }

    [Fact]
    public async Task UnsignedJwt_IsBlockedBeforeBackend()
    {
        var unsigned = JwtEdgeInspectorTests.Jwt("{\"alg\":\"none\",\"typ\":\"JWT\"}",
            "{\"sub\":\"admin\",\"role\":\"admin\"}", signature: "");

        (await GetAsync("/api/me", Attacker, bearer: unsigned)).StatusCode.Should().Be(HttpStatusCode.NotFound);
        _meHits.Should().Be(0);

        var blocked = (await ReadEventsAsync()).Single(e => e.GetProperty("class_uid").GetInt32() == 4002);
        Signals(blocked).Should().Contain("KW-AUTH-JWT-NONE");
        blocked.GetProperty("finding_info").GetProperty("rule_id").GetString().Should().Be("KW-AUTH-JWT-NONE");
        blocked.GetProperty("auth_abuse").GetProperty("jwt_alg").GetString().Should().Be("none");
    }

    [Fact]
    public async Task LegitimateJwt_PassesUntouched()
    {
        (await GetAsync("/api/me", Victim, bearer: AuthAbuseDetectorTests.ValidToken("legit"))).StatusCode.Should().Be(HttpStatusCode.OK);
        _meHits.Should().Be(1);
    }

    [Fact]
    public async Task Enumeration_IsStoppedOnTheEnumeratedRoute()
    {
        for (var id = 101; id <= 125; id++)
        {
            await GetAsync($"/api/orders/{id}", Attacker);
        }

        var hitsAfterProbe = _orderHits;
        (await GetAsync("/api/orders/999", Attacker)).StatusCode.Should().Be(HttpStatusCode.NotFound);
        _orderHits.Should().Be(hitsAfterProbe, "a enumeração marcada é cortada antes do backend");

        var events = await ReadEventsAsync();
        events.Should().Contain(e => e.GetProperty("class_uid").GetInt32() == 4002 && Signals(e).Contains("KW-API-ENUM"));
    }

    [Fact]
    public async Task Bola_SequentialDeniedIds_AreFlagged_WithoutBlockingTheProbe()
    {
        for (var id = 101; id <= 106; id++) // consecutivos, nenhum múltiplo de 10: todos 403
        {
            (await GetAsync($"/api/orders/{id}", Attacker)).StatusCode.Should().Be(HttpStatusCode.Forbidden);
        }

        _orderHits.Should().Be(6, "o BOLA pontua o ator, mas não bloqueia a própria sondagem (MayBlock=false)");

        var traffic = (await ReadEventsAsync()).Where(e => e.GetProperty("class_uid").GetInt32() == 4002).ToList();
        traffic.Should().Contain(e => Signals(e).Contains("KW-API-BOLA"));
        traffic.Should().NotContain(e => e.GetProperty("action").GetString() == "Blocked", "uma corrida curta não contém o ator");
    }

    [Fact]
    public async Task Csrf_CrossOriginMutationWithCookie_Alerts_ButBlocksNobody()
    {
        // Em Enforce: a requisição parte do navegador da vítima; a borda jamais a bloqueia, só dá visibilidade.
        for (var i = 0; i < 6; i++)
        {
            (await PostAsync("/api/transfer", Victim, cookie: "session=synthetic", origin: "https://evil.example.test"))
                .StatusCode.Should().Be(HttpStatusCode.OK);
        }

        _transferHits.Should().Be(6, "nenhuma mutação cross-origin foi bloqueada: CSRF é só alerta");

        var events = await ReadEventsAsync();
        events.Where(e => e.GetProperty("class_uid").GetInt32() == 4002)
            .Should().Contain(e => Signals(e).Contains("KW-AUTH-CSRF"));
        events.Where(e => e.GetProperty("class_uid").GetInt32() == 2004)
            .Should().Contain(a =>
                a.GetProperty("finding_info").GetProperty("rule_id").GetString() == "KW-RESPONSE-AUTH-CSRF" &&
                a.GetProperty("finding_info").GetProperty("mitre_attack_id").GetString() == "T1189");
        events.Where(e => e.GetProperty("src_endpoint").GetProperty("ip").GetString() == Victim)
            .Should().NotContain(e => e.GetProperty("action").GetString() == "Blocked", "a vítima do CSRF nunca é bloqueada");
    }

    [Fact]
    public async Task SharedToken_FromManyOrigins_RaisesAlert_ButBlocksNobody()
    {
        var token = AuthAbuseDetectorTests.ValidToken("shared-session");
        for (var i = 0; i < 5; i++)
        {
            (await GetAsync("/api/me", $"203.0.113.{80 + i}", bearer: token)).StatusCode.Should().Be(HttpStatusCode.OK);
        }

        _meHits.Should().Be(5);
        var alerts = (await ReadEventsAsync()).Where(e => e.GetProperty("class_uid").GetInt32() == 2004).ToList();
        alerts.Should().ContainSingle(a =>
            a.GetProperty("finding_info").GetProperty("rule_id").GetString() == "KW-RESPONSE-AUTH-TOKEN-MULTI-ORIGIN" &&
            a.GetProperty("finding_info").GetProperty("mitre_attack_id").GetString() == "T1550.001");
    }

    [Fact]
    public async Task MonitorMode_RecordsButNeverBlocksLogins()
    {
        await RestartAsync(o => o.Response.Mode = ActiveResponseMode.Monitor);

        for (var i = 0; i < 20; i++)
        {
            (await LoginAsync(Attacker, "victim@example.test", $"guess-{i}")).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        }

        _loginHits.Should().Be(20);
        var events = await ReadEventsAsync();
        events.Should().Contain(e => e.GetProperty("class_uid").GetInt32() == 4002 && e.GetProperty("action").GetString() == "WouldBlock");
    }

    [Fact]
    public async Task AuthAbuseDisabled_LeavesLoginsAlone()
    {
        await RestartAsync(o => o.AuthAbuse.Enabled = false);

        for (var i = 0; i < 15; i++)
        {
            (await LoginAsync(Attacker, "victim@example.test", $"guess-{i}")).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        }

        _loginHits.Should().Be(15);
    }

    private static string? ResponseAction(JsonElement e) =>
        e.TryGetProperty("response", out var r) ? r.GetProperty("action").GetString() : null;

    private static IReadOnlyList<string?> Signals(JsonElement e) =>
        e.TryGetProperty("auth_abuse", out var a)
            ? a.GetProperty("signals").EnumerateArray().Select(x => x.GetString()).ToList()
            : Array.Empty<string?>();

    private async Task<HttpResponseMessage> LoginAsync(string ip, string email, string password)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/api/auth/login")
        {
            Content = new StringContent(
                JsonSerializer.Serialize(new { email, password }), Encoding.UTF8, "application/json"),
        };
        request.Headers.Add(TestRemoteIpHeader, ip);
        return await _client.SendAsync(request);
    }

    private async Task<HttpResponseMessage> GetAsync(string url, string ip, string? bearer = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Add(TestRemoteIpHeader, ip);
        if (bearer is not null)
        {
            request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + bearer);
        }

        return await _client.SendAsync(request);
    }

    private async Task<HttpResponseMessage> PostAsync(string url, string ip, string? cookie = null, string? origin = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent("{}", Encoding.UTF8, "application/json"),
        };
        request.Headers.Add(TestRemoteIpHeader, ip);
        if (cookie is not null)
        {
            request.Headers.TryAddWithoutValidation("Cookie", cookie);
        }

        if (origin is not null)
        {
            request.Headers.TryAddWithoutValidation("Origin", origin);
        }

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
        _loginHits = _orderHits = _meHits = _transferHits = 0;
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
                        e.MapPost("/api/auth/login", async ctx =>
                        {
                            Interlocked.Increment(ref _loginHits);
                            using var reader = new StreamReader(ctx.Request.Body);
                            _lastLoginBody = await reader.ReadToEndAsync();
                            ctx.Response.StatusCode = _lastLoginBody.Contains(SyntheticPassword, StringComparison.Ordinal) ? 200 : 401;
                        });
                        e.MapGet("/api/orders/{id:long}", ctx =>
                        {
                            Interlocked.Increment(ref _orderHits);
                            var id = long.Parse((string)ctx.Request.RouteValues["id"]!);
                            ctx.Response.StatusCode = id % 10 == 0 ? 200 : 403;
                            return Task.CompletedTask;
                        });
                        e.MapGet("/api/me", ctx =>
                        {
                            Interlocked.Increment(ref _meHits);
                            ctx.Response.StatusCode = 200;
                            return Task.CompletedTask;
                        });
                        e.MapPost("/api/transfer", ctx =>
                        {
                            Interlocked.Increment(ref _transferHits);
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
