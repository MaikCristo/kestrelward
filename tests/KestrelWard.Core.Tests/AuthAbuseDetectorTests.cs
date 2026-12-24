namespace KestrelWard.Core.Tests;

using System.Text;
using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Abuse;
using KestrelWard.Core.Configuration;
using Xunit;

/// <summary>
/// Etapa 10: detector de abuso de autenticação/API. Contas e tokens são sintéticos (<c>*.example.test</c>, CPFs de teste).
/// </summary>
public sealed class AuthAbuseDetectorTests
{
    private const string Attacker = "198.51.100.40";
    private static readonly DateTimeOffset Start = new(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);

    private readonly ManualTimeProvider _time = new(Start);
    private readonly KestrelWardOptions _options = new();
    private readonly AuthAbuseDetector _detector;

    public AuthAbuseDetectorTests() => _detector = new AuthAbuseDetector(Options.Create(_options), _time);

    [Fact]
    public async Task BruteForce_FlagsAtThreshold_ThenMarksNextAttemptBeforeBackend()
    {
        for (var i = 1; i < 10; i++)
        {
            var obs = await LoginAsync(Attacker, "victim@example.test");
            obs.PreSignals.Should().BeEmpty();
            _detector.ObserveResponse(obs, Attacker, 401).Signals.Should().BeEmpty($"falha {i} ainda abaixo do limiar");
        }

        var tenth = await LoginAsync(Attacker, "victim@example.test");
        var result = _detector.ObserveResponse(tenth, Attacker, 401);
        result.LoginOutcome.Should().Be("failure");
        result.Signals.Should().ContainSingle(s => s.Id == "KW-AUTH-BRUTEFORCE");

        var eleventh = await LoginAsync(Attacker, "victim@example.test");
        eleventh.PreSignals.Should().ContainSingle(s => s.Id == "KW-AUTH-BRUTEFORCE" && s.MayBlock,
            "o ator já está em força bruta: a próxima tentativa é marcada antes de chegar ao backend");
        _detector.ObserveResponse(eleventh, Attacker, 401).Signals.Should().BeEmpty("a mesma tentativa não é contada duas vezes");
    }

    [Fact]
    public async Task BruteForce_ExpiresWithTheWindow()
    {
        for (var i = 0; i < 10; i++)
        {
            _detector.ObserveResponse(await LoginAsync(Attacker, "victim@example.test"), Attacker, 401);
        }

        _time.Advance(TimeSpan.FromSeconds(_options.AuthAbuse.WindowSeconds + 1));
        (await LoginAsync(Attacker, "victim@example.test")).PreSignals.Should().BeEmpty();
    }

    [Fact]
    public async Task CredentialStuffing_ManyAccountsFromOneActor()
    {
        AuthResponseObservation last = AuthResponseObservation.None;
        for (var i = 0; i < 5; i++)
        {
            last = _detector.ObserveResponse(await LoginAsync(Attacker, $"user{i:00}@example.test"), Attacker, 401);
        }

        last.Signals.Should().ContainSingle(s => s.Id == "KW-AUTH-STUFFING");
        (await LoginAsync(Attacker, "user99@example.test")).PreSignals.Should().ContainSingle(s => s.Id == "KW-AUTH-STUFFING");
    }

    [Fact]
    public async Task FormBody_IsSupported_AndMaskedCpfIsTheSameAccount()
    {
        var a = await LoginAsync(Attacker, form: "cpf=111.444.777-35&senha=synthetic");
        var b = await LoginAsync(Attacker, json: "{\"cpf\":\"11144477735\",\"senha\":\"synthetic\"}");

        a.AccountKey.Should().NotBeNull().And.Be(b.AccountKey, "CPF com e sem máscara é a mesma conta");
        _detector.AccountReference(a).Should().HaveLength(12);
    }

    [Fact]
    public async Task AccountIdentifier_IsNeverKeptInClear()
    {
        var obs = await LoginAsync(Attacker, "someone@example.test");
        obs.AccountKey.Should().NotContain("someone").And.NotContain("example");
        var other = await new AuthAbuseDetector(Options.Create(_options), _time)
            .ObserveRequestAsync(LoginContext(Attacker, "{\"email\":\"someone@example.test\"}", "application/json"), Attacker, default);
        other.AccountKey.Should().NotBe(obs.AccountKey, "a chave HMAC é aleatória por processo");
    }

    [Fact]
    public async Task LoginBody_RemainsReadableByTheBackend()
    {
        const string body = "{\"username\":\"reader@example.test\",\"password\":\"synthetic\"}";
        var context = LoginContext(Attacker, body, "application/json");

        await _detector.ObserveRequestAsync(context, Attacker, default);

        using var reader = new StreamReader(context.Request.Body, Encoding.UTF8);
        (await reader.ReadToEndAsync()).Should().Be(body);
    }

    [Fact]
    public async Task OversizedOrUnknownBodies_AreIgnored()
    {
        var big = "{\"username\":\"x@example.test\",\"pad\":\"" + new string('a', 10_000) + "\"}";
        (await _detector.ObserveRequestAsync(LoginContext(Attacker, big, "application/json"), Attacker, default)).AccountKey.Should().BeNull();
        (await _detector.ObserveRequestAsync(LoginContext(Attacker, "username=x", "text/plain"), Attacker, default)).AccountKey.Should().BeNull();
        (await _detector.ObserveRequestAsync(LoginContext(Attacker, "{broken", "application/json"), Attacker, default))
            .IsLoginAttempt.Should().BeTrue();
    }

    [Fact]
    public async Task TruncatedBody_IsTolerated()
    {
        var context = Context("POST", "/api/auth/login", Attacker);
        context.Request.Body = new ThrowingStream();
        context.Request.ContentLength = 64;
        context.Request.ContentType = "application/json";

        var obs = await _detector.ObserveRequestAsync(context, Attacker, default);
        obs.IsLoginAttempt.Should().BeTrue();
        obs.AccountKey.Should().BeNull();
    }

    [Fact]
    public async Task EmptyCanaryPrefix_DoesNotDisableJwtInspection()
    {
        _options.CanaryTokenPrefix = string.Empty;
        var context = Context("GET", "/api/me", Attacker);
        context.Request.Headers.Authorization = "Bearer " + JwtEdgeInspectorTests.Jwt("{\"alg\":\"none\"}", "{\"sub\":\"x\"}", "");
        (await _detector.ObserveRequestAsync(context, Attacker, default)).PreSignals.Should().Contain(s => s.Id == "KW-AUTH-JWT-NONE");
    }

    [Fact]
    public async Task TargetedAccount_FromManyActors_IsAlertOnly()
    {
        AuthResponseObservation last = AuthResponseObservation.None;
        for (var i = 0; i < 5; i++)
        {
            var ip = $"203.0.113.{10 + i}";
            last = _detector.ObserveResponse(await LoginAsync(ip, "ceo@example.test"), ip, 401);
        }

        last.Signals.Should().BeEmpty("nenhum ator isolado passou do limiar");
        last.AlertSignals.Should().ContainSingle(s => s.Id == "KW-AUTH-ACCOUNT-TARGETED" && s.AlertOnly);
    }

    [Fact]
    public async Task GlobalWave_IsAlertOnce()
    {
        _options.AuthAbuse.GlobalLoginFailuresPerMinute = 20;
        var waves = 0;
        for (var i = 0; i < 40; i++)
        {
            var ip = $"203.0.113.{i + 1}";
            waves += _detector.ObserveResponse(await LoginAsync(ip, $"u{i}@example.test"), ip, 401)
                .AlertSignals.Count(s => s.Id == "KW-AUTH-STUFFING-WAVE");
        }

        waves.Should().Be(1, "um alerta por onda, não um por falha");
    }

    [Theory]
    [InlineData(429)]
    [InlineData(500)]
    [InlineData(503)]
    public async Task ThrottledOrServerErrors_AreNotCredentialFailures(int status)
    {
        for (var i = 0; i < 20; i++)
        {
            _detector.ObserveResponse(await LoginAsync(Attacker, "victim@example.test"), Attacker, status).LoginOutcome.Should().BeNull();
        }

        (await LoginAsync(Attacker, "victim@example.test")).PreSignals.Should().BeEmpty();
    }

    [Fact]
    public async Task SuccessStatusList_SupportsLoginsThatReturn200OnFailure()
    {
        _options.AuthAbuse.LoginSuccessStatusCodes = new List<int> { 302 };
        _detector.ObserveResponse(await LoginAsync(Attacker, "a@example.test"), Attacker, 200).LoginOutcome.Should().Be("failure");
        _detector.ObserveResponse(await LoginAsync(Attacker, "a@example.test"), Attacker, 302).LoginOutcome.Should().Be("success");
    }

    [Fact]
    public async Task SuccessAfterBurstOfFailures_IsFlagged()
    {
        for (var i = 0; i < 10; i++)
        {
            _detector.ObserveResponse(await LoginAsync(Attacker, "victim@example.test"), Attacker, 401);
        }

        _detector.ObserveResponse(await LoginAsync(Attacker, "victim@example.test"), Attacker, 200)
            .Signals.Should().ContainSingle(s => s.Id == "KW-AUTH-BRUTEFORCE-SUCCESS");
    }

    [Fact]
    public async Task NonLoginPathsAndGetRequests_AreNotLogins()
    {
        (await _detector.ObserveRequestAsync(Context("GET", "/api/auth/login", Attacker), Attacker, default)).IsLoginAttempt.Should().BeFalse();
        (await _detector.ObserveRequestAsync(Context("POST", "/api/orders", Attacker), Attacker, default)).Should().BeSameAs(AuthRequestObservation.None);
        (await _detector.ObserveRequestAsync(Context("POST", "/API/Auth/Login/", Attacker), Attacker, default)).IsLoginAttempt.Should().BeTrue();
    }

    [Fact]
    public async Task ForgedTokens_ManyDistinctRejected_AreFlagged_ThenMarkedBeforeBackend()
    {
        AuthResponseObservation last = AuthResponseObservation.None;
        for (var i = 0; i < 5; i++)
        {
            var obs = await BearerAsync(Attacker, ValidToken($"forged-{i}"));
            last = _detector.ObserveResponse(obs, Attacker, 401);
        }

        last.Signals.Should().ContainSingle(s => s.Id == "KW-AUTH-TOKEN-FORGERY");
        (await BearerAsync(Attacker, ValidToken("forged-next"))).PreSignals.Should().ContainSingle(s => s.Id == "KW-AUTH-TOKEN-FORGERY");
    }

    [Fact]
    public async Task ExpiredTokensRejected_AreRoutine_NotForgery()
    {
        for (var i = 0; i < 30; i++)
        {
            var expired = JwtEdgeInspectorTests.Jwt("{\"alg\":\"RS256\"}",
                $"{{\"sub\":\"s{i}\",\"exp\":{Start.AddMinutes(-2).ToUnixTimeSeconds()}}}");
            _detector.ObserveResponse(await BearerAsync(Attacker, expired), Attacker, 401).Signals.Should().BeEmpty();
        }
    }

    [Fact]
    public async Task RejectedTokenReplay_IsFlaggedEveryNReplays()
    {
        var token = ValidToken("revoked");
        var replays = 0;
        for (var i = 0; i < 21; i++)
        {
            replays += _detector.ObserveResponse(await BearerAsync(Attacker, token), Attacker, 401)
                .Signals.Count(s => s.Id == "KW-AUTH-TOKEN-REPLAY");
        }

        replays.Should().Be(2);
    }

    [Fact]
    public async Task TokenAcceptedFromManyOrigins_IsAlertOnly()
    {
        var token = ValidToken("shared");
        var alerts = new List<AbuseSignal>();
        for (var i = 0; i < 6; i++)
        {
            var ip = $"203.0.113.{50 + i}";
            alerts.AddRange(_detector.ObserveResponse(await BearerAsync(ip, token), ip, 200).AlertSignals);
        }

        alerts.Should().ContainSingle(s => s.Id == "KW-AUTH-TOKEN-MULTI-ORIGIN");
    }

    [Fact]
    public async Task MobileUserSwitchingNetworks_IsNotMultiOrigin()
    {
        var token = ValidToken("mobile");
        foreach (var ip in new[] { "203.0.113.70", "203.0.113.71", "203.0.113.70", "203.0.113.72" })
        {
            _detector.ObserveResponse(await BearerAsync(ip, token), ip, 200).AlertSignals.Should().BeEmpty();
        }
    }

    [Fact]
    public async Task Enumeration_MostlyDenied_IsFlagged_ThenMarksSameRouteBeforeBackend()
    {
        var signals = new List<AbuseSignal>();
        for (var id = 1000; id < 1025; id++)
        {
            var obs = await _detector.ObserveRequestAsync(Context("GET", $"/api/orders/{id}", Attacker), Attacker, default);
            obs.RouteShape.Should().Be("/api/orders/{n}");
            signals.AddRange(_detector.ObserveResponse(obs, Attacker, id % 5 == 0 ? 200 : 403).Signals);
        }

        signals.Should().ContainSingle(s => s.Id == "KW-API-ENUM");
        (await _detector.ObserveRequestAsync(Context("GET", "/api/orders/2000", Attacker), Attacker, default))
            .PreSignals.Should().ContainSingle(s => s.Id == "KW-API-ENUM");
        (await _detector.ObserveRequestAsync(Context("GET", "/api/customers/7", Attacker), Attacker, default))
            .PreSignals.Should().BeEmpty("a marca vale para a rota enumerada, não para a aplicação inteira");
    }

    [Fact]
    public async Task UserOpeningOwnRecords_IsNotEnumeration()
    {
        for (var id = 1; id <= 60; id++)
        {
            var obs = await _detector.ObserveRequestAsync(Context("GET", $"/api/orders/{id}", Attacker), Attacker, default);
            _detector.ObserveResponse(obs, Attacker, 200).Signals.Should().BeEmpty();
        }
    }

    [Fact]
    public async Task MassScrape_EvenWithSuccess_IsFlaggedLowWithoutBlocking()
    {
        var scrapes = new List<AbuseSignal>();
        for (var id = 1; id <= 200; id++)
        {
            var obs = await _detector.ObserveRequestAsync(Context("GET", $"/api/users/{id}/profile", Attacker), Attacker, default);
            scrapes.AddRange(_detector.ObserveResponse(obs, Attacker, 200).Signals);
        }

        scrapes.Should().HaveCount(2).And.OnlyContain(s => s.Id == "KW-API-SCRAPE" && !s.MayBlock);
    }

    [Fact]
    public async Task Bola_SequentialDeniedIds_AreFlaggedOnceWithoutBlocking()
    {
        var signals = new List<AbuseSignal>();
        for (var id = 1000; id <= 1010; id++)
        {
            var obs = await _detector.ObserveRequestAsync(Context("GET", $"/api/orders/{id}", Attacker), Attacker, default);
            signals.AddRange(_detector.ObserveResponse(obs, Attacker, 403).Signals);
        }

        // 11 IDs consecutivos negados estão muito abaixo do limiar de enumeração (25), mas são corrida sequencial.
        signals.Where(s => s.Id == "KW-API-BOLA").Should().ContainSingle("emite uma vez por janela")
            .Which.MayBlock.Should().BeFalse("o BOLA pontua o ator, mas não bloqueia a requisição sozinho");
        signals.Should().NotContain(s => s.Id == "KW-API-ENUM", "poucos IDs distintos para enumeração por volume");
    }

    [Fact]
    public async Task Bola_ScatteredDeniedIds_AreNotASequentialRun()
    {
        var signals = new List<AbuseSignal>();
        for (var id = 1000; id <= 1100; id += 20) // 1000,1020,...,1100: negados, mas nunca consecutivos
        {
            var obs = await _detector.ObserveRequestAsync(Context("GET", $"/api/orders/{id}", Attacker), Attacker, default);
            signals.AddRange(_detector.ObserveResponse(obs, Attacker, 403).Signals);
        }

        signals.Should().NotContain(s => s.Id == "KW-API-BOLA", "IDs espaçados não formam corrida sequencial");
    }

    [Fact]
    public async Task Bola_SequentialButAllowed_IsNotProbing()
    {
        var signals = new List<AbuseSignal>();
        for (var id = 1; id <= 10; id++) // consecutivos, mas 200: paginar os próprios recursos não é BOLA
        {
            var obs = await _detector.ObserveRequestAsync(Context("GET", $"/api/orders/{id}", Attacker), Attacker, default);
            signals.AddRange(_detector.ObserveResponse(obs, Attacker, 200).Signals);
        }

        signals.Should().NotContain(s => s.Id == "KW-API-BOLA");
    }

    [Fact]
    public async Task Csrf_CrossOriginMutationWithCookie_IsAnAlertOnlyPreSignal()
    {
        var context = Context("POST", "/api/transfer", Attacker);
        context.Request.Host = new HostString("app.example.test");
        context.Request.Headers.Cookie = "session=synthetic";
        context.Request.Headers["Origin"] = "https://evil.example.test";

        var obs = await _detector.ObserveRequestAsync(context, Attacker, default);

        obs.PreAlertSignals.Should().ContainSingle(s => s.Id == "KW-AUTH-CSRF");
        obs.PreSignals.Should().BeEmpty("CSRF nunca entra na pontuação: a vítima não pode ser penalizada");
        obs.NeedsResponse.Should().BeFalse("CSRF é só da requisição; não precisa correlacionar com a resposta");
    }

    [Fact]
    public void RouteShape_ReplacesOnlyNumericSegments()
    {
        AuthAbuseDetector.ShapeOf("/api/Orders/42/items/7").Should().Be(("/api/orders/{n}/items/{n}", 7L));
        AuthAbuseDetector.ShapeOf("/api/orders/2f1e9c4a-7b7d").Should().Be((null, null));
        AuthAbuseDetector.ShapeOf("/").Should().Be((null, null));
    }

    [Fact]
    public async Task Disabled_ObservesNothing()
    {
        _options.AuthAbuse.Enabled = false;
        (await LoginAsync(Attacker, "a@example.test")).Should().BeSameAs(AuthRequestObservation.None);
    }

    [Fact]
    public async Task MemoryCap_StopsTrackingNewKeys_InsteadOfGrowing()
    {
        _options.AuthAbuse.MaxTrackedKeys = 1_000;
        for (var i = 0; i < 1_500; i++)
        {
            var ip = $"10.{i / 250}.{i % 250}.1";
            _detector.ObserveResponse(await LoginAsync(ip, "a@example.test"), ip, 401);
        }

        // Sem exceção e sem crescer além do teto: o detector falha aberto (deixa de rastrear) sob inundação.
        (await LoginAsync("10.200.0.1", "a@example.test")).IsLoginAttempt.Should().BeTrue();
    }

    internal static string ValidToken(string sub) => JwtEdgeInspectorTests.Jwt(
        "{\"alg\":\"RS256\"}",
        $"{{\"sub\":\"{sub}\",\"exp\":{Start.AddHours(1).ToUnixTimeSeconds()},\"iat\":{Start.AddMinutes(-1).ToUnixTimeSeconds()}}}");

    private Task<AuthRequestObservation> LoginAsync(string ip, string? account = null, string? json = null, string? form = null)
    {
        var context = form is not null
            ? LoginContext(ip, form, "application/x-www-form-urlencoded")
            : LoginContext(ip, json ?? $"{{\"email\":\"{account}\",\"password\":\"synthetic\"}}", "application/json");
        return _detector.ObserveRequestAsync(context, ip, default).AsTask();
    }

    private Task<AuthRequestObservation> BearerAsync(string ip, string token)
    {
        var context = Context("GET", "/api/me", ip);
        context.Request.Headers.Authorization = "Bearer " + token;
        return _detector.ObserveRequestAsync(context, ip, default).AsTask();
    }

    private static DefaultHttpContext LoginContext(string ip, string body, string contentType)
    {
        var context = Context("POST", "/api/auth/login", ip);
        var bytes = Encoding.UTF8.GetBytes(body);
        context.Request.Body = new MemoryStream(bytes);
        context.Request.ContentLength = bytes.Length;
        context.Request.ContentType = contentType;
        return context;
    }

    private static DefaultHttpContext Context(string method, string path, string ip)
    {
        var context = new DefaultHttpContext();
        context.Request.Method = method;
        context.Request.Path = path;
        context.Connection.RemoteIpAddress = System.Net.IPAddress.Parse(ip);
        return context;
    }
}

/// <summary>Stream que falha na leitura, simulando conexão encerrada no meio do corpo.</summary>
internal sealed class ThrowingStream : MemoryStream
{
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        throw new IOException("conexão encerrada (simulada)");
}
