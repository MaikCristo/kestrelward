namespace KestrelWard.Core.Tests;

using System.Net;
using System.Net.Http;
using System.Text.RegularExpressions;
using FluentAssertions;
using KestrelWard.Core.Configuration;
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
/// Etapa 19 (incremento 2) ponta a ponta (<see cref="TestServer"/>): o score de anomalia estilo CRS é <b>telemetria</b>.
/// Mesmo em <c>Enforce</c> e com o limiar CRS em 1 (<c>crs_would_block=true</c>), uma requisição cuja pontuação por ator
/// fica abaixo do limiar de bloqueio <b>não é bloqueada</b> — o score CRS nunca entra na decisão.
/// </summary>
public sealed class CrsAnomalyScoringIntegrationTests : IAsyncLifetime
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "kw_crs_" + Guid.NewGuid().ToString("N"));
    private IHost _host = null!;
    private HttpClient _client = null!;

    // XSS (sev3) numa query: 3 pontos de ator < BlockRequestScore (6) → não bloqueia; mas gera score CRS >= 3.
    private const string XssPath = "/?q=<script>alert(1)</script>";

    public Task InitializeAsync() => StartAsync(o =>
    {
        o.CrsAnomalyScoringEnabled = true;
        o.CrsInboundAnomalyThreshold = 1;
    });

    public async Task DisposeAsync()
    {
        _client.Dispose();
        _host.Dispose();
        try { await Task.Run(() => Directory.Delete(_tempDir, recursive: true)); } catch { /* best-effort */ }
    }

    [Fact]
    public async Task CrsScore_IsEmittedAsTelemetry_ButNeverBlocks()
    {
        var res = await _client.GetAsync(XssPath);

        // Monitor-only: não bloqueia, mesmo com crs_would_block=true e o motor em Enforce.
        res.StatusCode.Should().Be(HttpStatusCode.OK);

        var ocsf = await ReadOcsfAsync();
        ocsf.Should().Contain("KW-SIG-XSS", "a detecção da assinatura continua funcionando");
        ocsf.Should().Contain("\"crs_would_block\":true");

        var scores = Regex.Matches(ocsf, "\"crs_anomaly_score\":(\\d+)").Select(m => int.Parse(m.Groups[1].Value)).ToList();
        scores.Should().NotBeEmpty();
        scores.Max().Should().BeGreaterThanOrEqualTo(3, "XSS é severidade 3, peso 3 no estilo CRS");
    }

    [Fact]
    public async Task WhenDisabled_NoCrsFieldsAreEmitted_ButDetectionStillWorks()
    {
        await Restart(o => o.CrsAnomalyScoringEnabled = false);

        (await _client.GetAsync(XssPath)).StatusCode.Should().Be(HttpStatusCode.OK);

        var ocsf = await ReadOcsfAsync();
        ocsf.Should().Contain("KW-SIG-XSS");
        ocsf.Should().NotContain("crs_anomaly_score");
        ocsf.Should().NotContain("crs_would_block");
    }

    private async Task<string> ReadOcsfAsync()
    {
        await _host.Services.GetRequiredService<IOcsfSecurityLogger>().FlushAsync();
        var path = Path.Combine(_tempDir, "ocsf.jsonl");
        return File.Exists(path) ? await File.ReadAllTextAsync(path) : string.Empty;
    }

    private async Task Restart(Action<KestrelWardOptions> configure)
    {
        _client.Dispose();
        _host.Dispose();
        try { Directory.Delete(_tempDir, recursive: true); } catch { /* best-effort */ }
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
                        o.OcsfLogFilePath = Path.Combine(_tempDir, "ocsf.jsonl");
                        o.LogAllRequests = true;
                        o.Response.Mode = ActiveResponseMode.Enforce;
                        configure(o);
                    });
                });
                web.Configure(app =>
                {
                    app.UseKestrelWard();
                    app.UseRouting();
                    app.UseEndpoints(e => e.MapGet("/", ctx =>
                    {
                        ctx.Response.StatusCode = 200;
                        return Task.CompletedTask;
                    }));
                });
            })
            .StartAsync();

        _client = _host.GetTestClient();
    }
}
