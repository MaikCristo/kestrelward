namespace KestrelWard.Core.Tests;

using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Detection.Crs;
using KestrelWard.Core.Extensions;
using KestrelWard.Core.Response;
using KestrelWard.Core.Telemetry;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;

/// <summary>
/// Etapa 20 (wiring) ponta a ponta (<see cref="TestServer"/>): o veredito do oráculo CRS externo é <b>monitor-only</b>
/// e <b>fail-open</b>. Mesmo em <c>Enforce</c> e com o oráculo dizendo <c>blocked=true</c>, a requisição <b>não é
/// bloqueada</b>; se o oráculo falha, a requisição segue; e o canal respeita a política "Equilibrada" (envia corpo +
/// cabeçalhos seguros, nunca <c>Authorization</c>/<c>Cookie</c>).
/// </summary>
public sealed class CrsOracleWiringIntegrationTests
{
    /// <summary>Oráculo de teste: veredito programável e captura da última requisição enviada pelo Core.</summary>
    private sealed class StubCrsOracle : ICrsOracle
    {
        private readonly CrsOracleVerdict _verdict;
        private readonly bool _throw;

        public StubCrsOracle(bool enabled, CrsOracleVerdict? verdict = null, bool shouldThrow = false)
        {
            Enabled = enabled;
            _verdict = verdict ?? CrsOracleVerdict.Unavailable;
            _throw = shouldThrow;
        }

        public bool Enabled { get; }

        public CrsOracleRequest? LastRequest { get; private set; }

        public ValueTask<CrsOracleVerdict> EvaluateAsync(CrsOracleRequest request, CancellationToken cancellationToken = default)
        {
            LastRequest = request;
            if (_throw)
            {
                throw new HttpRequestException("falha simulada do sidecar");
            }

            return ValueTask.FromResult(_verdict);
        }
    }

    [Fact]
    public async Task OracleBlocks_ButRequestIsNotBlocked_AndVerdictIsEmitted()
    {
        var oracle = new StubCrsOracle(
            enabled: true,
            verdict: new CrsOracleVerdict(
                Available: true, Blocked: true, AnomalyScore: 15,
                MatchedRuleIds: new[] { "libinjection-sqli", "942100" },
                Messages: new[] { "SQL injection" }));

        using var ctx = await TestContext.StartAsync(oracle);

        // Monitor-only: o oráculo diz "bloquear", mas em Enforce a requisição ainda passa (200).
        var res = await ctx.Client.GetAsync("/?q=hello");
        res.StatusCode.Should().Be(HttpStatusCode.OK);

        var ocsf = await ctx.ReadOcsfAsync();
        ocsf.Should().Contain("\"crs_oracle\"");
        ocsf.Should().Contain("\"available\":true");
        ocsf.Should().Contain("\"blocked\":true");
        ocsf.Should().Contain("libinjection-sqli");
    }

    [Fact]
    public async Task WhenBlockOnVerdict_AndEnforce_RequestIsBlocked()
    {
        var oracle = new StubCrsOracle(
            enabled: true,
            verdict: new CrsOracleVerdict(
                Available: true, Blocked: true, AnomalyScore: 15,
                MatchedRuleIds: new[] { "942100" }, Messages: new[] { "SQL Injection Attack Detected via libinjection" }));

        using var ctx = await TestContext.StartAsync(oracle, o =>
        {
            o.CrsOracle.BlockOnVerdict = true;                       // opt-in explícito
            o.Response.BlockStyle = ActiveResponseBlockStyle.Forbidden; // 403 claro no teste
        });

        // Com o modo de bloqueio ligado e em Enforce, o veredito do oráculo barra a requisição.
        var res = await ctx.Client.GetAsync("/?q=hello");
        res.StatusCode.Should().Be(HttpStatusCode.Forbidden);

        var ocsf = await ctx.ReadOcsfAsync();
        ocsf.Should().Contain("\"crs_oracle\"");
        ocsf.Should().Contain("KW-CRS-ORACLE-BLOCK", "o motivo do bloqueio nomeia o sinal do oráculo");
    }

    [Fact]
    public async Task WhenBlockOnVerdict_ButMonitorMode_IsNotBlocked()
    {
        var oracle = new StubCrsOracle(
            enabled: true,
            verdict: new CrsOracleVerdict(true, Blocked: true, 15, new[] { "942100" }, new[] { "SQL Injection" }));

        using var ctx = await TestContext.StartAsync(oracle, o =>
        {
            o.CrsOracle.BlockOnVerdict = true;
            o.Response.Mode = ActiveResponseMode.Monitor; // sobrepõe o Enforce padrão do TestContext
        });

        // Em Monitor, nem o veredito do oráculo bloqueia — só telemetria.
        (await ctx.Client.GetAsync("/?q=hello")).StatusCode.Should().Be(HttpStatusCode.OK);
        (await ctx.ReadOcsfAsync()).Should().Contain("\"crs_oracle\"");
    }

    [Fact]
    public async Task WhenBlockOnVerdict_ButVerdictUnavailable_FailsOpen()
    {
        // Fail-open mesmo com o bloqueio ligado: o sidecar caiu, então nenhum sinal de bloqueio é emitido.
        var oracle = new StubCrsOracle(enabled: true, shouldThrow: true);

        using var ctx = await TestContext.StartAsync(oracle, o =>
        {
            o.CrsOracle.BlockOnVerdict = true;
            o.Response.BlockStyle = ActiveResponseBlockStyle.Forbidden;
        });

        (await ctx.Client.GetAsync("/?q=hello")).StatusCode.Should().Be(HttpStatusCode.OK);
        (await ctx.ReadOcsfAsync()).Should().Contain("\"available\":false");
    }

    [Fact]
    public async Task WhenBlockOnVerdict_ButScoreBelowThreshold_IsNotBlocked()
    {
        var oracle = new StubCrsOracle(
            enabled: true,
            verdict: new CrsOracleVerdict(true, Blocked: true, AnomalyScore: 15, new[] { "942100" }, new[] { "msg" }));

        using var ctx = await TestContext.StartAsync(oracle, o =>
        {
            o.CrsOracle.BlockOnVerdict = true;
            o.CrsOracle.BlockMinAnomalyScore = 20; // exige mais confiança do que o veredito trouxe (15)
            o.Response.BlockStyle = ActiveResponseBlockStyle.Forbidden;
        });

        // Score 15 < limiar 20: o veredito ainda enriquece a telemetria, mas não entra no bloqueio.
        (await ctx.Client.GetAsync("/?q=hello")).StatusCode.Should().Be(HttpStatusCode.OK);
        (await ctx.ReadOcsfAsync()).Should().Contain("\"crs_oracle\"");
    }

    [Fact]
    public async Task WhenOracleDisabled_NoCrsOracleFieldIsEmitted()
    {
        var oracle = new StubCrsOracle(enabled: false);
        using var ctx = await TestContext.StartAsync(oracle);

        (await ctx.Client.GetAsync("/?q=hello")).StatusCode.Should().Be(HttpStatusCode.OK);

        var ocsf = await ctx.ReadOcsfAsync();
        ocsf.Should().NotContain("crs_oracle");
        oracle.LastRequest.Should().BeNull("o oráculo desligado nunca é consultado");
    }

    [Fact]
    public async Task WhenOracleThrows_RequestProceeds_FailOpen()
    {
        var oracle = new StubCrsOracle(enabled: true, shouldThrow: true);
        using var ctx = await TestContext.StartAsync(oracle);

        // Fail-open: a exceção do oráculo nunca derruba a requisição.
        var res = await ctx.Client.GetAsync("/?q=hello");
        res.StatusCode.Should().Be(HttpStatusCode.OK);

        var ocsf = await ctx.ReadOcsfAsync();
        ocsf.Should().Contain("\"crs_oracle\"");
        ocsf.Should().Contain("\"available\":false", "o veredito de fallback marca o oráculo indisponível");
    }

    [Fact]
    public async Task BalancedPolicy_SendsBodyAndSafeHeaders_ButNeverCredentials()
    {
        var oracle = new StubCrsOracle(
            enabled: true,
            verdict: new CrsOracleVerdict(true, false, 0, System.Array.Empty<string>(), System.Array.Empty<string>()));
        using var ctx = await TestContext.StartAsync(oracle);

        var req = new HttpRequestMessage(HttpMethod.Post, "/submit?id=7")
        {
            Content = new StringContent("user=admin&note=hello", System.Text.Encoding.UTF8, "application/x-www-form-urlencoded"),
        };
        req.Headers.TryAddWithoutValidation("User-Agent", "KW-Test-Agent/1.0");
        req.Headers.TryAddWithoutValidation("Authorization", "Bearer kw-test-fake-token"); // gitleaks:allow (valor sintético)
        req.Headers.TryAddWithoutValidation("Cookie", "session=kw-test-fake; csrf=kw-test"); // gitleaks:allow (valor sintético)
        req.Headers.TryAddWithoutValidation("Referer", "https://app.example.test/page");

        (await ctx.Client.SendAsync(req)).StatusCode.Should().Be(HttpStatusCode.OK);

        var sent = oracle.LastRequest;
        sent.Should().NotBeNull();
        sent!.Method.Should().Be("POST");
        sent.Uri.Should().Be("/submit?id=7");
        sent.Body.Should().Be("user=admin&note=hello", "a política Equilibrada envia o corpo para a detecção");

        sent.Headers.Should().ContainKey("User-Agent");
        sent.Headers.Should().ContainKey("Referer");
        // Credenciais NUNCA vão ao canal do oráculo.
        sent.Headers.Keys.Should().NotContain(k => string.Equals(k, "Authorization", System.StringComparison.OrdinalIgnoreCase));
        sent.Headers.Keys.Should().NotContain(k => string.Equals(k, "Cookie", System.StringComparison.OrdinalIgnoreCase));
    }

    private sealed class TestContext : System.IDisposable
    {
        private readonly string _tempDir;
        private IHost _host = null!;

        private TestContext(string tempDir) => _tempDir = tempDir;

        public HttpClient Client { get; private set; } = null!;

        public static async Task<TestContext> StartAsync(ICrsOracle oracle, System.Action<KestrelWardOptions>? configure = null)
        {
            var tempDir = Path.Combine(Path.GetTempPath(), "kw_crsoracle_" + System.Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            var ctx = new TestContext(tempDir);

            ctx._host = await new HostBuilder()
                .ConfigureWebHost(web =>
                {
                    web.UseTestServer();
                    web.ConfigureServices(services =>
                    {
                        services.AddRouting();
                        services.AddKestrelWard(o =>
                        {
                            o.OcsfLogFilePath = Path.Combine(tempDir, "ocsf.jsonl");
                            o.LogAllRequests = true;
                            o.Response.Mode = ActiveResponseMode.Enforce;
                            configure?.Invoke(o);
                        });
                        // Sobrepõe o ICrsOracle registrado por AddKestrelWard (a última inscrição vence).
                        services.AddSingleton<ICrsOracle>(oracle);
                    });
                    web.Configure(app =>
                    {
                        app.UseKestrelWard();
                        app.UseRouting();
                        app.UseEndpoints(e =>
                        {
                            e.MapGet("/", c => { c.Response.StatusCode = 200; return Task.CompletedTask; });
                            e.MapPost("/submit", c => { c.Response.StatusCode = 200; return Task.CompletedTask; });
                        });
                    });
                })
                .StartAsync();

            ctx.Client = ctx._host.GetTestClient();
            return ctx;
        }

        public async Task<string> ReadOcsfAsync()
        {
            await _host.Services.GetRequiredService<IOcsfSecurityLogger>().FlushAsync();
            var path = Path.Combine(_tempDir, "ocsf.jsonl");
            return File.Exists(path) ? await File.ReadAllTextAsync(path) : string.Empty;
        }

        public void Dispose()
        {
            Client.Dispose();
            _host.Dispose();
            try { Directory.Delete(_tempDir, recursive: true); } catch { /* best-effort */ }
        }
    }
}
