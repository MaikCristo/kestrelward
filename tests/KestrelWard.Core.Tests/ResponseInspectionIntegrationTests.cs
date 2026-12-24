namespace KestrelWard.Core.Tests;

using System.Net;
using System.Net.Http;
using FluentAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Extensions;
using KestrelWard.Core.Response;
using KestrelWard.Core.Telemetry;
using Xunit;

/// <summary>
/// Etapa 17: inspeção de resposta ponta a ponta (<see cref="TestServer"/>). Prova a postura <b>alerta-apenas</b>:
/// um stack-trace vazando no corpo é <b>registrado</b> (<c>response_findings</c>) mas a resposta chega ao cliente
/// <b>inalterada</b> — o conteúdo nunca é modificado nem bloqueado.
/// </summary>
public sealed class ResponseInspectionIntegrationTests : IAsyncLifetime
{
    private const string LeakyBody =
        "System.InvalidOperationException: boom\n   at App.Handler.Do() in C:\\app\\Handler.cs:line 7";

    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "kw_resp_" + Guid.NewGuid().ToString("N"));
    private IHost _host = null!;
    private HttpClient _client = null!;

    public Task InitializeAsync() => StartAsync(o => o.ResponseInspectionEnabled = true);

    public Task DisposeAsync()
    {
        _client.Dispose();
        _host.Dispose();
        try { Directory.Delete(_tempDir, recursive: true); } catch { /* best-effort */ }
        return Task.CompletedTask;
    }

    [Fact]
    public async Task StackTraceInResponse_IsFlagged_ButResponseReachesClientUnchanged()
    {
        var res = await _client.GetAsync("/boom");

        // A resposta NÃO é alterada: status e corpo chegam exatamente como o backend os produziu.
        res.StatusCode.Should().Be(HttpStatusCode.InternalServerError);
        (await res.Content.ReadAsStringAsync()).Should().Be(LeakyBody);

        // O achado vai só para a telemetria.
        (await ReadOcsfAsync()).Should().Contain("\"response_findings\"").And.Contain("KW-RESP-STACKTRACE");
    }

    [Fact]
    public async Task DangerousCorsHeaders_AreFlagged()
    {
        await _client.GetAsync("/cors");
        (await ReadOcsfAsync()).Should().Contain("KW-RESP-CORS-WILDCARD-CREDS");
    }

    [Fact]
    public async Task ResponseInspectionDisabled_WritesNoFindings_AndResponseIntact()
    {
        await Restart(o => o.ResponseInspectionEnabled = false);

        var res = await _client.GetAsync("/boom");

        (await res.Content.ReadAsStringAsync()).Should().Be(LeakyBody);
        (await ReadOcsfAsync()).Should().NotContain("KW-RESP-STACKTRACE");
    }

    private async Task<string> ReadOcsfAsync()
    {
        await _host.Services.GetRequiredService<IOcsfSecurityLogger>().FlushAsync();
        var path = Path.Combine(_tempDir, "ocsf.jsonl");
        return File.Exists(path) ? await File.ReadAllTextAsync(path) : string.Empty;
    }

    private async Task Restart(Action<KestrelWardOptions> configure)
    {
        await DisposeAsync();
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
                    app.UseEndpoints(e =>
                    {
                        e.MapGet("/boom", async ctx =>
                        {
                            ctx.Response.StatusCode = 500;
                            ctx.Response.ContentType = "text/plain";
                            await ctx.Response.WriteAsync(LeakyBody);
                        });
                        e.MapGet("/cors", ctx =>
                        {
                            ctx.Response.Headers["Access-Control-Allow-Origin"] = "*";
                            ctx.Response.Headers["Access-Control-Allow-Credentials"] = "true";
                            ctx.Response.StatusCode = 200;
                            return Task.CompletedTask;
                        });
                    });
                });
            })
            .StartAsync();

        _client = _host.GetTestClient();
    }
}
