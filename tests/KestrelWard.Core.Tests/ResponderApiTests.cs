namespace KestrelWard.Core.Tests;

using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using KestrelWard.Core.Workload;
using KestrelWard.Responder;
using KestrelWard.Responder.Adapters;
using Xunit;

/// <summary>
/// Etapa 11: contrato HTTP do Responder (o que o emissor e o aprovador veem). O emissor recebe só o código e o id do
/// caso; plano, alvo resolvido e política ficam para quem tem token de aprovador.
/// </summary>
public sealed class ResponderApiTests : IAsyncLifetime
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "kw_responder_api_" + Guid.NewGuid().ToString("N"));
    private readonly TestKeyPair _emitter = new();
    private readonly string _approverToken = "tok-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    private WebApplication _app = null!;
    private HttpClient _client = null!;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(_approverToken))).ToLowerInvariant();
        _app = ResponderApp.Create(Array.Empty<string>(), builder =>
        {
            builder.WebHost.UseTestServer();
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Responder:AuditLogPath"] = Path.Combine(_dir, "audit.jsonl"),
                ["Responder:Emitters:0:Id"] = "app-a",
                ["Responder:Emitters:0:Platform"] = "cloudrun",
                ["Responder:Emitters:0:Service"] = "projects/p/locations/r/services/s",
                ["Responder:Emitters:0:PublicKeyPem"] = _emitter.PublicPem,
                ["Responder:Approvers:0:Name"] = "alice",
                ["Responder:Approvers:0:TokenSha256"] = hash,
            });
            builder.Services.RemoveAll<IWorkloadAdapter>();
            builder.Services.AddSingleton<IWorkloadAdapter, PlanOnlyAdapter>();
        });
        await _app.StartAsync();
        _client = _app.GetTestClient();
    }

    public async Task DisposeAsync()
    {
        _client.Dispose();
        await _app.StopAsync();
        await _app.DisposeAsync();
        _emitter.Dispose();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    [Fact]
    public async Task Health_RevealsNothingAboutModeOrPolicy()
    {
        var body = await _client.GetStringAsync("/healthz");
        body.Should().Be("{\"status\":\"ok\"}");
    }

    [Fact]
    public async Task UnsignedOrGarbage_Is401_AndAudited()
    {
        using var content = new StringContent("{\"version\":1}", Encoding.UTF8, "application/json");
        var response = await _client.PostAsync("/v1/containment-requests", content);
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        (await response.Content.ReadAsStringAsync()).Should().Contain("invalid_signature");
        File.ReadAllText(Path.Combine(_dir, "audit.jsonl")).Should().Contain("request_rejected");
    }

    [Fact]
    public async Task OversizedBody_Is413()
    {
        using var content = new ByteArrayContent(new byte[20_000]);
        (await _client.PostAsync("/v1/containment-requests", content)).StatusCode.Should().Be(HttpStatusCode.RequestEntityTooLarge);
    }

    [Fact]
    public async Task EmitterSeesOnlyCodeAndCaseId_ApproverSeesPlan()
    {
        var submit = await SubmitAsync();
        submit.StatusCode.Should().Be(HttpStatusCode.Accepted);
        using var doc = JsonDocument.Parse(await submit.Content.ReadAsStringAsync());
        doc.RootElement.EnumerateObject().Select(p => p.Name).Should().BeEquivalentTo("code", "case_id");
        var caseId = doc.RootElement.GetProperty("case_id").GetString()!;

        (await _client.GetAsync($"/v1/cases/{caseId}")).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        using (var stolen = Authorized(HttpMethod.Post, $"/v1/cases/{caseId}/approve", "tok-not-the-right-one-000000"))
        {
            (await _client.SendAsync(stolen)).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        }

        using var approve = Authorized(HttpMethod.Post, $"/v1/cases/{caseId}/approve", _approverToken);
        var approved = await _client.SendAsync(approve);
        approved.StatusCode.Should().Be(HttpStatusCode.OK);
        var json = await approved.Content.ReadAsStringAsync();
        json.Should().Contain("dry_run_planned").And.Contain("\"approved_by\":\"alice\"").And.Contain("\"plan\":");

        using var status = Authorized(HttpMethod.Get, "/v1/status", _approverToken);
        (await (await _client.SendAsync(status)).Content.ReadAsStringAsync()).Should().Contain("\"mode\":\"DryRun\"");

        AuditLog.Verify(Path.Combine(_dir, "audit.jsonl")).Valid.Should().BeTrue();
    }

    [Fact]
    public async Task ApproverBruteForce_GetsThrottled()
    {
        HttpStatusCode last = HttpStatusCode.OK;
        for (var i = 0; i < 12; i++)
        {
            using var request = Authorized(HttpMethod.Get, "/v1/cases", $"tok-guess-{i:D20}");
            last = (await _client.SendAsync(request)).StatusCode;
        }

        last.Should().Be(HttpStatusCode.TooManyRequests);
    }

    private async Task<HttpResponseMessage> SubmitAsync()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var body = ContainmentSigning.Serialize(new ContainmentRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            EmitterId = "app-a",
            TargetKind = ContainmentTargetKinds.Self,
            InstanceHint = "s-00001-abc",
            Signals = new[] { new ContainmentSignal("KW-WORKLOAD-WEBSHELL", 5, "T1505.003", "CWE-434") },
            SeverityId = 5,
            IssuedAt = now,
            ExpiresAt = now + 300,
            Nonce = ContainmentSigning.NewNonce(),
        });
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/containment-requests") { Content = new ByteArrayContent(body) };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        request.Headers.TryAddWithoutValidation(ContainmentSigning.HeaderName, ContainmentSigning.Sign(body, "app-a", _emitter.Key));
        return await _client.SendAsync(request);
    }

    private static HttpRequestMessage Authorized(HttpMethod method, string path, string token)
    {
        var request = new HttpRequestMessage(method, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return request;
    }

    /// <summary>Adaptador que só planeja (o teste da API não depende de plataforma).</summary>
    private sealed class PlanOnlyAdapter : IWorkloadAdapter
    {
        public string Platform => Platforms.CloudRun;

        public Task<IsolationPlan> PlanAsync(IsolationTarget target, CancellationToken ct) => Task.FromResult(new IsolationPlan
        {
            Allowed = true,
            ResolvedTarget = target.InstanceHint,
            Description = "tirar " + target.InstanceHint + " do tráfego",
        });

        public Task<AdapterResult> IsolateAsync(IsolationPlan plan, CancellationToken ct) => Task.FromResult(new AdapterResult(true, "ok"));

        public Task<AdapterResult> ReleaseAsync(IReadOnlyDictionary<string, string> state, CancellationToken ct) =>
            Task.FromResult(new AdapterResult(true, "ok"));
    }
}
