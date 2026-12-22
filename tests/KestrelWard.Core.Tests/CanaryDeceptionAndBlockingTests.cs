namespace KestrelWard.Core.Tests;

using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using FluentAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using KestrelWard.Core.Extensions;
using KestrelWard.Core.Telemetry;
using Xunit;

/// <summary>
/// Testes de integração em memória (<see cref="TestServer"/>) validando o ciclo completo de
/// Cyber Deception (Canary Trap -> Goal Displacement -> OCSF Log -> Bloqueio 403 no Reuso -> Contenção de IP).
/// </summary>
public sealed class CanaryDeceptionAndBlockingTests : IAsyncLifetime
{
    private readonly string _tempDir;
    private readonly string _logFilePath;
    private IHost _host = null!;
    private HttpClient _client = null!;
    private int _downstreamHits;

    public CanaryDeceptionAndBlockingTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "kestrelward_tests_" + Guid.NewGuid().ToString("N"));
        _logFilePath = Path.Combine(_tempDir, "ocsf.jsonl");
    }

    public async Task InitializeAsync()
    {
        var rulesPath = LocateRulesYaml();

        _host = await new HostBuilder()
            .ConfigureWebHost(webBuilder =>
            {
                webBuilder.UseTestServer();
                webBuilder.ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddKestrelWard(opts =>
                    {
                        opts.EnvironmentName = "SEC";
                        opts.RulesFilePath = rulesPath;
                        opts.OcsfLogFilePath = _logFilePath;
                        opts.LogAllRequests = true;
                        opts.BlockIpOnCanaryReuse = true;
                        // Estes testes simulam uma borda confiável que define X-Forwarded-For; habilitado explicitamente.
                        opts.TrustForwardedForHeader = true;
                    });
                });
                webBuilder.Configure(app =>
                {
                    app.UseKestrelWard();
                    app.UseRouting();
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints.MapGet("/api/v1/orders", async ctx =>
                        {
                            Interlocked.Increment(ref _downstreamHits);
                            ctx.Response.ContentType = "application/json";
                            await ctx.Response.WriteAsync("{\"orders\":[{\"id\":101,\"total\":99.90}]}");
                        });
                    });
                });
            })
            .StartAsync();

        _client = _host.GetTestClient();
    }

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
    public async Task AcessoARotaIsca_DeveGerarLogOcsfComCanaryCredential_EReusoDeveBloquearCom403()
    {
        // 1. Atacante acessa rota isca definida no YAML (/api/v1/admin/debug-tokens)
        var lureRequest = new HttpRequestMessage(HttpMethod.Get, "/api/v1/admin/debug-tokens");
        lureRequest.Headers.Add("X-Forwarded-For", "198.51.100.25");

        var lureResponse = await _client.SendAsync(lureRequest);
        lureResponse.StatusCode.Should().Be(HttpStatusCode.OK, "Goal Displacement deve devolver resposta 200 verossímil");

        var lureJson = await lureResponse.Content.ReadAsStringAsync();
        using var lureDoc = JsonDocument.Parse(lureJson);
        var canaryToken = lureDoc.RootElement.GetProperty("access_token").GetString();
        var canaryKeyId = lureDoc.RootElement.GetProperty("key_id").GetString();

        canaryToken.Should().NotBeNullOrWhiteSpace();
        canaryToken!.Should().StartWith("kw_canary_");
        canaryKeyId.Should().StartWith("KW-KEY-");

        // 2. Atacante tenta reutilizar a Canary Credential em endpoint real protegido (/api/v1/orders)
        var reuseRequest = new HttpRequestMessage(HttpMethod.Get, "/api/v1/orders");
        reuseRequest.Headers.Add("X-Forwarded-For", "198.51.100.25");
        reuseRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", canaryToken);

        var reuseResponse = await _client.SendAsync(reuseRequest);

        reuseResponse.StatusCode.Should().Be(HttpStatusCode.Forbidden, "reuso de Canary Credential deve ser bloqueado imediatamente com 403");
        reuseResponse.Headers.GetValues("X-KestrelWard-Action").Should().Contain("Blocked");
        _downstreamHits.Should().Be(0, "a requisição com credencial isca jamais pode alcançar o backend protegido");

        // 3. Próxima requisição do mesmo IP (mesmo sem token) é contida automaticamente por BlockIpOnCanaryReuse
        var followUpRequest = new HttpRequestMessage(HttpMethod.Get, "/api/v1/orders");
        followUpRequest.Headers.Add("X-Forwarded-For", "198.51.100.25");
        var followUpResponse = await _client.SendAsync(followUpRequest);
        followUpResponse.StatusCode.Should().Be(HttpStatusCode.Forbidden);
        _downstreamHits.Should().Be(0);

        // 4. Drena o canal assíncrono do OcsfSecurityLogger e valida os eventos gravados em .jsonl
        var ocsfLogger = _host.Services.GetRequiredService<IOcsfSecurityLogger>();
        await ocsfLogger.FlushAsync();

        File.Exists(_logFilePath).Should().BeTrue();
        var lines = await File.ReadAllLinesAsync(_logFilePath);
        lines.Should().HaveCountGreaterThanOrEqualTo(3);

        var events = lines.Select(l => JsonDocument.Parse(l).RootElement).ToList();

        // Verifica evento de Deception (Canary Trap acionada)
        var deceptionEvent = events.FirstOrDefault(e => e.GetProperty("action").GetString() == "Deceived");
        deceptionEvent.ValueKind.Should().Be(JsonValueKind.Object);
        deceptionEvent.GetProperty("class_uid").GetInt32().Should().Be(4002);
        deceptionEvent.GetProperty("finding_info").GetProperty("rule_id").GetString().Should().Be("KW-CANARY-001");
        deceptionEvent.GetProperty("finding_info").GetProperty("canary_token").GetString().Should().Be(canaryToken);
        deceptionEvent.GetProperty("ml_features").GetProperty("is_canary_triggered").GetInt32().Should().Be(1);

        // Verifica evento Crítico de Bloqueio (reuso da Canary Credential)
        var reuseBlockEvent = events.FirstOrDefault(e =>
            e.GetProperty("action").GetString() == "Blocked" &&
            e.GetProperty("severity_id").GetInt32() == 5);
        reuseBlockEvent.ValueKind.Should().Be(JsonValueKind.Object);
        reuseBlockEvent.GetProperty("http_response").GetProperty("code").GetInt32().Should().Be(403);
        reuseBlockEvent.GetProperty("finding_info").GetProperty("mitre_attack_id").GetString().Should().Be("T1078");
        reuseBlockEvent.GetProperty("finding_info").GetProperty("canary_token").GetString().Should().Be(canaryToken);
        reuseBlockEvent.GetProperty("finding_info").GetProperty("canary_carrier").GetString().Should().Be("header:Authorization");
    }

    [Fact]
    public async Task ReusoDeCanaryCredentialViaQueryOuApiKey_TambemDeveBloquearCom403()
    {
        var lureReq = new HttpRequestMessage(HttpMethod.Get, "/.env");
        lureReq.Headers.Add("X-Forwarded-For", "203.0.113.40");
        var lureResp = await _client.SendAsync(lureReq);
        lureResp.StatusCode.Should().Be(HttpStatusCode.OK);

        var envContent = await lureResp.Content.ReadAsStringAsync();
        envContent.Should().Contain("INTERNAL_API_TOKEN=kw_canary_");

        var tokenLine = envContent.Split('\n').First(l => l.StartsWith("INTERNAL_API_TOKEN=", StringComparison.Ordinal));
        var canaryToken = tokenLine["INTERNAL_API_TOKEN=".Length..].Trim();

        // Tenta reutilizar em query string a partir de outro IP
        var queryReuseReq = new HttpRequestMessage(HttpMethod.Get, $"/api/v1/orders?api_key={canaryToken}");
        queryReuseReq.Headers.Add("X-Forwarded-For", "203.0.113.41");
        var queryResp = await _client.SendAsync(queryReuseReq);

        queryResp.StatusCode.Should().Be(HttpStatusCode.Forbidden);
        _downstreamHits.Should().Be(0);
    }

    [Fact]
    public async Task TrafegoLegitimoComBearerReal_DevePassarAoBackendESanitizarTokenNoLogOcsfLgpd()
    {
        const string realJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEyMyJ9.signature_real_secreta"; // gitleaks:allow
        var legitReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/orders?cpf=123.456.789-00&senha=MinhaSenhaReal123!");
        legitReq.Headers.Add("X-Forwarded-For", "192.0.2.10");
        legitReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", realJwt);

        var resp = await _client.SendAsync(legitReq);
        resp.StatusCode.Should().Be(HttpStatusCode.OK);
        _downstreamHits.Should().Be(1);

        var ocsfLogger = _host.Services.GetRequiredService<IOcsfSecurityLogger>();
        await ocsfLogger.FlushAsync();

        var rawLog = await File.ReadAllTextAsync(_logFilePath);
        rawLog.Should().NotContain(realJwt, "tokens reais de clientes jamais podem aparecer em logs OCSF (LGPD)");
        rawLog.Should().NotContain("MinhaSenhaReal123!", "senhas reais jamais podem aparecer em logs OCSF (LGPD)");
        rawLog.Should().NotContain("123.456.789-00", "CPFs jamais podem aparecer em logs OCSF (LGPD)");
        rawLog.Should().Contain(PiiSanitizer.RedactedPlaceholder);
    }

    [Fact]
    public async Task ModoAuditOnly_DevePermitirRequisicaoParaBaselineERegistrarWouldBlockCriticoNoOcsf()
    {
        var auditDir = Path.Combine(Path.GetTempPath(), "kestrelward_audit_test_" + Guid.NewGuid().ToString("N"));
        var auditLog = Path.Combine(auditDir, "ocsf-audit.jsonl");
        var auditHits = 0;

        using var auditHost = await new HostBuilder()
            .ConfigureWebHost(webBuilder =>
            {
                webBuilder.UseTestServer();
                webBuilder.ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddKestrelWard(opts =>
                    {
                        opts.EnvironmentName = "SEC";
                        opts.DetectionMode = KestrelWard.Core.Configuration.KestrelWardDetectionMode.AuditOnly;
                        opts.RulesFilePath = LocateRulesYaml();
                        opts.OcsfLogFilePath = auditLog;
                    });
                });
                webBuilder.Configure(app =>
                {
                    app.UseKestrelWard();
                    app.UseRouting();
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints.MapGet("/api/v1/orders", async ctx =>
                        {
                            Interlocked.Increment(ref auditHits);
                            await ctx.Response.WriteAsync("{\"ok\":true}");
                        });
                    });
                });
            })
            .StartAsync();

        try
        {
            using var auditClient = auditHost.GetTestClient();

            var lureResp = await auditClient.GetAsync("/api/v1/admin/debug-tokens");
            using var lureDoc = JsonDocument.Parse(await lureResp.Content.ReadAsStringAsync());
            var token = lureDoc.RootElement.GetProperty("access_token").GetString()!;

            var reuseReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/orders");
            reuseReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            var reuseResp = await auditClient.SendAsync(reuseReq);

            reuseResp.StatusCode.Should().Be(HttpStatusCode.OK, "em modo AuditOnly o sistema observa sem interromper o tráfego");
            reuseResp.Headers.GetValues("X-KestrelWard-Action").Should().Contain("WouldBlock");
            auditHits.Should().Be(1);

            await auditHost.Services.GetRequiredService<IOcsfSecurityLogger>().FlushAsync();
            var raw = await File.ReadAllTextAsync(auditLog);
            raw.Should().Contain("\"action\":\"WouldBlock\"");
            raw.Should().Contain("\"severity_id\":5");
        }
        finally
        {
            await auditHost.StopAsync();
            if (Directory.Exists(auditDir))
            {
                Directory.Delete(auditDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task PorPadrao_SpoofDeXForwardedForNaoEscapaContencaoNemIncriminaVitima()
    {
        // Host com configuração Secure-by-Default (TrustForwardedForHeader = false).
        // Um middleware anterior ao KestrelWard define o RemoteIpAddress a partir de "X-Test-RealIp",
        // simulando o papel do UseForwardedHeaders em produção (Cloud Run / Load Balancer).
        var dir = Path.Combine(Path.GetTempPath(), "kestrelward_spoof_test_" + Guid.NewGuid().ToString("N"));
        var log = Path.Combine(dir, "ocsf-spoof.jsonl");
        var backendHits = 0;

        using var host = await new HostBuilder()
            .ConfigureWebHost(webBuilder =>
            {
                webBuilder.UseTestServer();
                webBuilder.ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddKestrelWard(opts =>
                    {
                        opts.EnvironmentName = "SEC";
                        opts.RulesFilePath = LocateRulesYaml();
                        opts.OcsfLogFilePath = log;
                        opts.BlockIpOnCanaryReuse = true;
                        // TrustForwardedForHeader permanece false (padrão seguro).
                    });
                });
                webBuilder.Configure(app =>
                {
                    app.Use(async (ctx, next) =>
                    {
                        var realIp = ctx.Request.Headers["X-Test-RealIp"].FirstOrDefault();
                        if (!string.IsNullOrWhiteSpace(realIp))
                        {
                            ctx.Connection.RemoteIpAddress = IPAddress.Parse(realIp);
                        }
                        await next();
                    });
                    app.UseKestrelWard();
                    app.UseRouting();
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints.MapGet("/api/v1/orders", async ctx =>
                        {
                            Interlocked.Increment(ref backendHits);
                            await ctx.Response.WriteAsync("{\"ok\":true}");
                        });
                    });
                });
            })
            .StartAsync();

        try
        {
            using var client = host.GetTestClient();

            // 1. Atacante (conexão real 5.5.5.5) captura a credencial isca e a reutiliza -> bloqueado com 403.
            var lureReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/admin/debug-tokens");
            lureReq.Headers.Add("X-Test-RealIp", "5.5.5.5");
            using var lureDoc = JsonDocument.Parse(await (await client.SendAsync(lureReq)).Content.ReadAsStringAsync());
            var token = lureDoc.RootElement.GetProperty("access_token").GetString()!;

            var reuseReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/orders");
            reuseReq.Headers.Add("X-Test-RealIp", "5.5.5.5");
            reuseReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            (await client.SendAsync(reuseReq)).StatusCode.Should().Be(HttpStatusCode.Forbidden);

            // 2. VÍTIMA (conexão real 6.6.6.6) envia X-Forwarded-For forjado com o IP do atacante, sem token.
            //    Como o cabeçalho não é confiável por padrão, a vítima NÃO pode ser incriminada/bloqueada.
            var victimReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/orders");
            victimReq.Headers.Add("X-Test-RealIp", "6.6.6.6");
            victimReq.Headers.Add("X-Forwarded-For", "5.5.5.5");
            var victimResp = await client.SendAsync(victimReq);
            victimResp.StatusCode.Should().Be(HttpStatusCode.OK, "o spoof de X-Forwarded-For não pode fazer o KestrelWard bloquear um usuário legítimo");

            // 3. Atacante tenta escapar da contenção trocando o X-Forwarded-For, mas a conexão real continua 5.5.5.5 -> ainda bloqueado.
            var evadeReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/orders");
            evadeReq.Headers.Add("X-Test-RealIp", "5.5.5.5");
            evadeReq.Headers.Add("X-Forwarded-For", "9.9.9.9");
            (await client.SendAsync(evadeReq)).StatusCode.Should().Be(HttpStatusCode.Forbidden, "trocar o X-Forwarded-For não escapa da contenção baseada no IP real da conexão");

            backendHits.Should().Be(1, "apenas a requisição legítima da vítima pode alcançar o backend");
        }
        finally
        {
            await host.StopAsync();
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task Etapa8_EventosOcsf_CarregamRegrasECwe_InclusiveNaIsca()
    {
        // Sonda com assinatura numa rota comum (detecção-only: segue para o backend).
        var sqli = new HttpRequestMessage(HttpMethod.Get, "/api/v1/orders?id=1%20UNION%20SELECT%20password%20FROM%20users");
        sqli.Headers.Add("X-Forwarded-For", "198.51.100.80");
        (await _client.SendAsync(sqli)).StatusCode.Should().Be(HttpStatusCode.OK, "assinatura não bloqueia por si só");

        // Sonda que cai numa ROTA ISCA (/.env) com User-Agent de scanner: o evento de deception também deve
        // carregar o bloco de detecção (regressão encontrada na prova ponta-a-ponta da Etapa 8).
        var lure = new HttpRequestMessage(HttpMethod.Get, "/.env");
        lure.Headers.Add("X-Forwarded-For", "198.51.100.81");
        lure.Headers.UserAgent.ParseAdd("sqlmap/1.8");
        (await _client.SendAsync(lure)).StatusCode.Should().Be(HttpStatusCode.OK);

        await _host.Services.GetRequiredService<IOcsfSecurityLogger>().FlushAsync();
        var events = (await File.ReadAllLinesAsync(_logFilePath)).Select(l => JsonDocument.Parse(l).RootElement).ToList();

        // Etapa 9: o motor de resposta (padrão Monitor) também emite um alerta de alta fidelidade (class_uid 2004)
        // separado do evento de tráfego (class_uid 4002). O evento de tráfego registra "WouldBlock", sem bloquear.
        var sqliEvents = events.Where(e => e.GetProperty("src_endpoint").GetProperty("ip").GetString() == "198.51.100.80").ToList();
        var sqliEvent = sqliEvents.Single(e => e.GetProperty("class_uid").GetInt32() == 4002);
        sqliEvent.GetProperty("action").GetString().Should().Be("WouldBlock");
        sqliEvent.GetProperty("response").GetProperty("mode").GetString().Should().Be("monitor");
        sqliEvents.Should().ContainSingle(e => e.GetProperty("class_uid").GetInt32() == 2004);
        var det = sqliEvent.GetProperty("detection");
        det.GetProperty("signatures").EnumerateArray().Select(x => x.GetString()).Should().Contain("KW-SIG-SQLI");
        det.GetProperty("rules").EnumerateArray().Select(x => x.GetString()).Should().Contain(r => r!.StartsWith("KW-SIG-SQLI-"));
        det.GetProperty("cwes").EnumerateArray().Select(x => x.GetString()).Should().Contain("CWE-89");

        var lureEvent = events.Single(e => e.GetProperty("action").GetString() == "Deceived"
            && e.GetProperty("class_uid").GetInt32() == 4002
            && e.GetProperty("src_endpoint").GetProperty("ip").GetString() == "198.51.100.81");
        lureEvent.GetProperty("finding_info").GetProperty("rule_id").GetString().Should().Be("KW-CANARY-002");
        var lureDet = lureEvent.GetProperty("detection");
        lureDet.GetProperty("signatures").EnumerateArray().Select(x => x.GetString())
            .Should().Contain(new[] { "KW-SIG-FILE", "KW-SIG-SCANNER" });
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

        throw new FileNotFoundException("Arquivo rules/attack-patterns/default-canary-rules.yaml não encontrado na árvore do repositório.");
    }
}
