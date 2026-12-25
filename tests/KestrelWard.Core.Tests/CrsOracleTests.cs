namespace KestrelWard.Core.Tests;

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Detection.Crs;
using KestrelWard.Core.Extensions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

/// <summary>
/// Etapa 20 (ADR 029): fundação .NET do oráculo CRS externo. Prova o contrato e a postura <b>fail-open</b> contra um
/// sidecar falso (um <see cref="HttpMessageHandler"/> de teste); o sidecar real em Go é validado quando houver toolchain.
/// </summary>
public class CrsOracleTests
{
    private static readonly CrsOracleRequest SampleRequest = new(
        "GET", "/busca?q=1%27%20or%201=1", new Dictionary<string, string> { ["User-Agent"] = "ftw" }, Body: null);

    private static HttpCrsOracle Oracle(StubHandler stub, int timeoutMs = 2000) =>
        new(new CrsOracleOptions { Enabled = true, Endpoint = "http://sidecar.local/evaluate", TimeoutMs = timeoutMs },
            NullLogger<HttpCrsOracle>.Instance,
            new HttpClient(stub));

    [Fact]
    public async Task Null_IsDisabled_AndAlwaysUnavailable()
    {
        NullCrsOracle.Instance.Enabled.Should().BeFalse();
        var v = await NullCrsOracle.Instance.EvaluateAsync(SampleRequest);
        v.Should().Be(CrsOracleVerdict.Unavailable);
        v.Available.Should().BeFalse();
    }

    [Fact]
    public async Task Http_ParsesVerdict_AndSendsContractFields()
    {
        var stub = new StubHandler
        {
            ResponseJson = """
                {"blocked":true,"anomaly_score":10,"matched_rule_ids":["942100","libinjection-sqli"],"messages":["SQL Injection"]}
                """,
        };

        var verdict = await Oracle(stub).EvaluateAsync(SampleRequest);

        verdict.Available.Should().BeTrue();
        verdict.Blocked.Should().BeTrue();
        verdict.AnomalyScore.Should().Be(10);
        verdict.MatchedRuleIds.Should().Contain(new[] { "942100", "libinjection-sqli" });
        verdict.Messages.Should().ContainSingle().Which.Should().Be("SQL Injection");

        // Contrato: o corpo enviado traz method/uri/headers (camelCase do System.Text.Json web).
        stub.CapturedBody.Should().Contain("\"method\":\"GET\"");
        stub.CapturedBody.Should().Contain("\"uri\":\"/busca?q=1%27%20or%201=1\"");
        stub.CapturedBody.Should().Contain("\"headers\":");
    }

    [Fact]
    public async Task Http_FailsOpen_OnServerError()
    {
        var verdict = await Oracle(new StubHandler { Status = HttpStatusCode.InternalServerError }).EvaluateAsync(SampleRequest);
        verdict.Should().Be(CrsOracleVerdict.Unavailable);
    }

    [Fact]
    public async Task Http_FailsOpen_OnTimeout()
    {
        var stub = new StubHandler { DelayMs = 500, ResponseJson = "{\"blocked\":false,\"anomaly_score\":0}" };
        var verdict = await Oracle(stub, timeoutMs: 10).EvaluateAsync(SampleRequest);
        verdict.Available.Should().BeFalse();
    }

    [Fact]
    public void Di_ResolvesNull_WhenDisabled_AndHttp_WhenEnabled()
    {
        using (var sp = Build(o => { }))
        {
            sp.GetRequiredService<ICrsOracle>().Should().BeOfType<NullCrsOracle>();
        }

        using (var sp = Build(o => o.CrsOracle.Enabled = true))
        {
            sp.GetRequiredService<ICrsOracle>().Should().BeOfType<HttpCrsOracle>();
        }
    }

    private static ServiceProvider Build(Action<KestrelWardOptions> configure)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddKestrelWard(configure);
        return services.BuildServiceProvider();
    }

    private sealed class StubHandler : HttpMessageHandler
    {
        public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
        public string ResponseJson { get; set; } = "{\"blocked\":false,\"anomaly_score\":0,\"matched_rule_ids\":[],\"messages\":[]}";
        public int DelayMs { get; set; }
        public string? CapturedBody { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Content is not null)
            {
                CapturedBody = await request.Content.ReadAsStringAsync(cancellationToken);
            }

            if (DelayMs > 0)
            {
                await Task.Delay(DelayMs, cancellationToken);
            }

            return new HttpResponseMessage(Status)
            {
                Content = new StringContent(ResponseJson, Encoding.UTF8, "application/json"),
            };
        }
    }
}
