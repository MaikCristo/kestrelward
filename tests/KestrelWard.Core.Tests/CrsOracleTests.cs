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
/// sidecar falso (um <see cref="HttpMessageHandler"/> de teste). Há ainda um teste ponta a ponta contra o <b>sidecar
/// real em Go</b>, ligado pela variável <c>KW_CRS_ORACLE_URL</c> (ignorado na CI, onde o sidecar não está no ar).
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

    [Theory]
    [InlineData(false, true, true, 15, 0, false)]  // monitor-only (padrão): nunca emite sinal
    [InlineData(true, true, true, 15, 0, true)]     // bloqueio ligado + disponível + blocked => emite
    [InlineData(true, false, true, 15, 0, false)]   // indisponível (fail-open) => nunca emite
    [InlineData(true, true, false, 15, 0, false)]   // CRS não bloquearia => nada
    [InlineData(true, true, true, 15, 20, false)]   // score 15 < limiar 20 => nada
    [InlineData(true, true, true, 20, 20, true)]     // score atinge o limiar => emite
    public void Signals_FromVerdict_RespectsPolicy(
        bool blockOnVerdict, bool available, bool blocked, int score, int minScore, bool expectSignal)
    {
        var verdict = new CrsOracleVerdict(available, blocked, score,
            new[] { "942100" }, new[] { "msg" });
        var options = new CrsOracleOptions { BlockOnVerdict = blockOnVerdict, BlockMinAnomalyScore = minScore };

        var signals = CrsOracleSignals.FromVerdict(verdict, options);

        if (expectSignal)
        {
            signals.Should().ContainSingle().Which.Id.Should().Be("KW-CRS-ORACLE-BLOCK");
            signals[0].MayBlock.Should().BeTrue();
            signals[0].AlertOnly.Should().BeFalse();
        }
        else
        {
            signals.Should().BeEmpty();
        }
    }

    [Fact]
    public void Signals_FromVerdict_NullVerdict_IsEmpty() =>
        CrsOracleSignals.FromVerdict(null, new CrsOracleOptions { BlockOnVerdict = true }).Should().BeEmpty();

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

    /// <summary>
    /// Ponta a ponta contra o sidecar Go REAL, <b>agnóstico de motor</b> (vale para <c>libinjection</c> e para o
    /// <c>coraza</c> com o CRS completo — ADR 029). Ligue com o container no ar e
    /// <c>KW_CRS_ORACLE_URL=http://127.0.0.1:8099/evaluate</c>. Sem a variável, é ignorado (CI). Prova que o
    /// <see cref="HttpCrsOracle"/> serializa o contrato que o sidecar entende e desserializa o veredito dele.
    /// </summary>
    [Fact]
    public async Task Http_AgainstRealGoSidecar_DetectsSqli_AndPassesBenign()
    {
        // Pulado na CI (sidecar não está no ar). Para reproduzir: suba o container e exporte
        // KW_CRS_ORACLE_URL=http://127.0.0.1:8099/evaluate (opcional: -e CRS_ORACLE_ENGINE=coraza).
        var url = Environment.GetEnvironmentVariable("KW_CRS_ORACLE_URL");
        if (string.IsNullOrWhiteSpace(url))
        {
            return;
        }

        var oracle = new HttpCrsOracle(
            new CrsOracleOptions { Enabled = true, Endpoint = url!, TimeoutMs = 2000 },
            NullLogger<HttpCrsOracle>.Instance);

        var sqli = await oracle.EvaluateAsync(new CrsOracleRequest(
            "POST", "/login", new Dictionary<string, string>(), Body: "user=admin'--&pass=x"));
        sqli.Available.Should().BeTrue("o sidecar real respondeu");
        sqli.Blocked.Should().BeTrue("SQLi no corpo deve ser detectado (per-ARG), seja libinjection ou CRS/coraza");
        sqli.AnomalyScore.Should().BeGreaterThanOrEqualTo(5, "ataque de alta confiança pesa ao menos CRITICAL");
        sqli.MatchedRuleIds.Should().NotBeEmpty("o sidecar deve nomear a(s) regra(s) que casaram (ex.: libinjection-sqli ou 942100)");

        var benign = await oracle.EvaluateAsync(new CrsOracleRequest(
            "GET", "/products?category=books&sort=price",
            new Dictionary<string, string> { ["User-Agent"] = "Mozilla/5.0" }, Body: null));
        benign.Available.Should().BeTrue();
        benign.Blocked.Should().BeFalse("tráfego benigno não pode ser bloqueado");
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
