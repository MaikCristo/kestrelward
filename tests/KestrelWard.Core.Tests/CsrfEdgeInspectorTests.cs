namespace KestrelWard.Core.Tests;

using FluentAssertions;
using Microsoft.AspNetCore.Http;
using KestrelWard.Core.Abuse;
using KestrelWard.Core.Configuration;
using Xunit;

/// <summary>
/// Etapa 17: heurística de CSRF na borda. Hosts sintéticos (<c>*.example.test</c>). O sinal é só de alerta e nunca
/// bloqueia; aqui provamos quando ele dispara e, principalmente, quando <b>não</b> dispara (falso positivo).
/// </summary>
public sealed class CsrfEdgeInspectorTests
{
    private readonly AuthAbuseOptions _cfg = new();

    [Fact]
    public void CrossOriginMutation_WithSessionCookie_IsFlagged()
    {
        var signal = CsrfEdgeInspector.Inspect(
            Mutation("POST", cookie: "session=abc", origin: "https://evil.example.test"), _cfg);

        signal.Should().NotBeNull();
        signal!.Id.Should().Be("KW-AUTH-CSRF");
        signal.AlertOnly.Should().BeTrue("a requisição parte do navegador da vítima: nunca pontua nem bloqueia");
        signal.MayBlock.Should().BeFalse();
    }

    [Fact]
    public void SameOriginMutation_IsNotFlagged()
    {
        CsrfEdgeInspector.Inspect(
            Mutation("POST", cookie: "session=abc", origin: "https://app.example.test"), _cfg)
            .Should().BeNull();
    }

    [Fact]
    public void CrossOrigin_DifferingOnlyInSchemeOrPort_IsNotFlagged()
    {
        // Atrás de um proxy que termina TLS, o Origin diz https e a borda vê http: mesmo host, não é CSRF.
        CsrfEdgeInspector.Inspect(
            Mutation("POST", cookie: "session=abc", origin: "https://app.example.test:8443"), _cfg)
            .Should().BeNull();
    }

    [Fact]
    public void MutationWithoutCookie_IsNotFlagged()
    {
        // API que só aceita Bearer não é alvo de CSRF: o site do atacante não forja esse cabeçalho.
        CsrfEdgeInspector.Inspect(
            Mutation("POST", cookie: null, origin: "https://evil.example.test"), _cfg)
            .Should().BeNull();
    }

    [Fact]
    public void SafeMethod_IsNotFlagged()
    {
        CsrfEdgeInspector.Inspect(
            Mutation("GET", cookie: "session=abc", origin: "https://evil.example.test"), _cfg)
            .Should().BeNull();
    }

    [Fact]
    public void TrustedCrossOrigin_IsNotFlagged()
    {
        _cfg.CsrfTrustedOrigins.Add("https://spa.partner.test");
        CsrfEdgeInspector.Inspect(
            Mutation("POST", cookie: "session=abc", origin: "https://spa.partner.test"), _cfg)
            .Should().BeNull();
    }

    [Fact]
    public void RefererIsUsed_WhenOriginAbsent()
    {
        CsrfEdgeInspector.Inspect(
            Mutation("POST", cookie: "session=abc", origin: null, referer: "https://evil.example.test/attack.html"), _cfg)
            .Should().NotBeNull();
    }

    [Fact]
    public void MissingOriginAndReferer_IsNotFlaggedByDefault_ButCanBe()
    {
        var request = Mutation("POST", cookie: "session=abc", origin: null);
        CsrfEdgeInspector.Inspect(request, _cfg).Should().BeNull("por padrão não marca: muitos clientes legítimos omitem os dois");

        _cfg.CsrfFlagMissingOriginReferer = true;
        CsrfEdgeInspector.Inspect(Mutation("POST", cookie: "session=abc", origin: null), _cfg).Should().NotBeNull();
    }

    [Fact]
    public void OpaqueNullOrigin_IsTreatedAsSuspicious()
    {
        CsrfEdgeInspector.Inspect(
            Mutation("POST", cookie: "session=abc", origin: "null"), _cfg)
            .Should().NotBeNull();
    }

    [Fact]
    public void Disabled_FlagsNothing()
    {
        _cfg.CsrfDetectionEnabled = false;
        CsrfEdgeInspector.Inspect(
            Mutation("POST", cookie: "session=abc", origin: "https://evil.example.test"), _cfg)
            .Should().BeNull();
    }

    private static HttpRequest Mutation(string method, string? cookie, string? origin, string? referer = null)
    {
        var context = new DefaultHttpContext();
        var request = context.Request;
        request.Method = method;
        request.Host = new HostString("app.example.test");
        request.Path = "/api/transfer";
        if (cookie is not null)
        {
            request.Headers.Cookie = cookie;
        }

        if (origin is not null)
        {
            request.Headers["Origin"] = origin;
        }

        if (referer is not null)
        {
            request.Headers["Referer"] = referer;
        }

        return request;
    }
}
