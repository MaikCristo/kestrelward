namespace KestrelWard.Core.Tests;

using System.Text;
using FluentAssertions;
using KestrelWard.Core.Abuse;
using KestrelWard.Core.Configuration;
using Xunit;

/// <summary>
/// Etapa 10: inspeção estrutural de JWT na borda. Todos os tokens são sintéticos, montados no próprio teste.
/// </summary>
public sealed class JwtEdgeInspectorTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);
    private static readonly AuthAbuseOptions Defaults = new();

    internal static string Jwt(string headerJson, string payloadJson, string signature = "c2lnbmF0dXJl") =>
        $"{B64(headerJson)}.{B64(payloadJson)}.{signature}";

    internal static string B64(string json) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(json)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string ValidPayload(long? exp = null) =>
        $"{{\"sub\":\"synthetic-user\",\"exp\":{exp ?? Now.AddMinutes(30).ToUnixTimeSeconds()},\"iat\":{Now.AddMinutes(-5).ToUnixTimeSeconds()}}}";

    private static IEnumerable<string> Ids(JwtInspection i) => i.Signals.Select(s => s.Id);

    [Fact]
    public void WellFormedToken_HasNoSignals()
    {
        var result = JwtEdgeInspector.Inspect(Jwt("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}", ValidPayload()), Defaults, Now);

        result.IsJwt.Should().BeTrue();
        result.Algorithm.Should().Be("RS256");
        result.Signals.Should().BeEmpty();
        result.TokenKey.Should().HaveLength(32);
    }

    [Theory]
    [InlineData("{\"alg\":\"none\"}")]
    [InlineData("{\"alg\":\"NoNe\"}")]
    [InlineData("{\"typ\":\"JWT\"}")]
    public void UnsignedAlgorithms_AreFlagged(string header)
    {
        Ids(JwtEdgeInspector.Inspect(Jwt(header, ValidPayload(), signature: ""), Defaults, Now))
            .Should().Contain("KW-AUTH-JWT-NONE");
    }

    [Fact]
    public void StrippedSignature_WithRealAlgorithm_IsFlaggedAsNone()
    {
        Ids(JwtEdgeInspector.Inspect(Jwt("{\"alg\":\"HS256\"}", ValidPayload(), signature: ""), Defaults, Now))
            .Should().Contain("KW-AUTH-JWT-NONE");
    }

    [Fact]
    public void AlgorithmConfusion_OnlyWhenExpectedAlgorithmsAreConfigured()
    {
        var token = Jwt("{\"alg\":\"HS256\"}", ValidPayload());
        Ids(JwtEdgeInspector.Inspect(token, Defaults, Now)).Should().BeEmpty("sem lista esperada, HS256 é legítimo");

        var strict = new AuthAbuseOptions { ExpectedJwtAlgorithms = { "RS256" } };
        Ids(JwtEdgeInspector.Inspect(token, strict, Now)).Should().Contain("KW-AUTH-JWT-ALG-CONFUSION");
        Ids(JwtEdgeInspector.Inspect(Jwt("{\"alg\":\"RS256\"}", ValidPayload()), strict, Now)).Should().BeEmpty();
    }

    [Theory]
    [InlineData("../../../../dev/null")]
    [InlineData("key1' UNION SELECT 'secret")]
    [InlineData("k1|whoami")]
    [InlineData("/proc/self/environ")]
    public void KidInjection_IsFlagged(string kid)
    {
        var header = $"{{\"alg\":\"HS256\",\"kid\":{System.Text.Json.JsonSerializer.Serialize(kid)}}}";
        Ids(JwtEdgeInspector.Inspect(Jwt(header, ValidPayload()), Defaults, Now)).Should().Contain("KW-AUTH-JWT-KID-INJECTION");
    }

    [Theory]
    [InlineData("abcdEFGH1234/5678+ijklMNOP=")] // formato base64 usado por alguns IdPs (ex.: Cognito)
    [InlineData("2f1e9c4a-7b7d-4c7e-9d2b-0a1b2c3d4e5f")]
    [InlineData("rsa-2026-12")]
    public void LegitimateKidFormats_AreNotFlagged(string kid)
    {
        var header = $"{{\"alg\":\"RS256\",\"kid\":\"{kid}\"}}";
        Ids(JwtEdgeInspector.Inspect(Jwt(header, ValidPayload()), Defaults, Now)).Should().BeEmpty();
    }

    [Fact]
    public void EmbeddedOrRemoteKeys_AreFlagged_UnlessHostIsTrusted()
    {
        Ids(JwtEdgeInspector.Inspect(Jwt("{\"alg\":\"RS256\",\"jwk\":{\"kty\":\"RSA\",\"n\":\"x\",\"e\":\"AQAB\"}}", ValidPayload()), Defaults, Now))
            .Should().Contain("KW-AUTH-JWT-KEY-INJECTION");

        var jku = Jwt("{\"alg\":\"RS256\",\"jku\":\"https://idp.example.test/.well-known/jwks.json\"}", ValidPayload());
        Ids(JwtEdgeInspector.Inspect(jku, Defaults, Now)).Should().Contain("KW-AUTH-JWT-KEY-INJECTION");

        var trusted = new AuthAbuseOptions { TrustedJwksHosts = { "idp.example.test" } };
        Ids(JwtEdgeInspector.Inspect(jku, trusted, Now)).Should().BeEmpty();

        var http = Jwt("{\"alg\":\"RS256\",\"x5u\":\"http://idp.example.test/cert.pem\"}", ValidPayload());
        Ids(JwtEdgeInspector.Inspect(http, trusted, Now)).Should().Contain("KW-AUTH-JWT-KEY-INJECTION", "só https conta como confiável");
    }

    [Fact]
    public void RecentlyExpiredToken_IsNormal_ButStaleTokenIsFlagged()
    {
        var recent = JwtEdgeInspector.Inspect(Jwt("{\"alg\":\"RS256\"}", ValidPayload(Now.AddMinutes(-10).ToUnixTimeSeconds())), Defaults, Now);
        recent.Expired.Should().BeTrue();
        recent.Signals.Should().BeEmpty("token vencido há pouco é rotina de renovação do cliente");

        Ids(JwtEdgeInspector.Inspect(Jwt("{\"alg\":\"RS256\"}", ValidPayload(Now.AddDays(-30).ToUnixTimeSeconds())), Defaults, Now))
            .Should().Contain("KW-AUTH-JWT-STALE");
    }

    [Fact]
    public void TokenIssuedInTheFuture_IsForged()
    {
        var payload = $"{{\"sub\":\"s\",\"iat\":{Now.AddDays(10).ToUnixTimeSeconds()},\"exp\":{Now.AddDays(11).ToUnixTimeSeconds()}}}";
        Ids(JwtEdgeInspector.Inspect(Jwt("{\"alg\":\"RS256\"}", payload), Defaults, Now)).Should().Contain("KW-AUTH-JWT-TIME-FORGED");
    }

    [Theory]
    [InlineData("eyJhbGciOiJIUzI1NiJ9.only-two")]
    [InlineData("eyJub3QganNvbg.eyJzdWIiOiJ4In0.c2ln")]
    [InlineData("eyJhbGciOiJIUzI1NiJ9.!!!.c2ln")]
    public void MalformedJwt_IsFlaggedLow(string token)
    {
        Ids(JwtEdgeInspector.Inspect(token, Defaults, Now)).Should().Equal("KW-AUTH-JWT-MALFORMED");
        AuthAbuseSignals.JwtMalformed.MayBlock.Should().BeFalse("bug de cliente não pode bloquear ninguém sozinho");
    }

    [Fact]
    public void JweAndOpaqueTokens_AreNotInspected()
    {
        JwtEdgeInspector.Inspect("eyJhbGciOiJSU0EtT0FFUCJ9.a.b.c.d", Defaults, Now).Signals.Should().BeEmpty();
        JwtEdgeInspector.InspectAuthorizationHeader("Bearer 8f14e45fceea167a5a36dedd4bea2543", Defaults, Now).IsJwt.Should().BeFalse();
        JwtEdgeInspector.InspectAuthorizationHeader("Basic dXNlcjpwYXNz", Defaults, Now).IsJwt.Should().BeFalse();
        JwtEdgeInspector.InspectAuthorizationHeader(null, Defaults, Now).Should().BeSameAs(JwtInspection.None);
    }

    [Fact]
    public void OversizedToken_IsMalformed_WithoutParsing()
    {
        var huge = "eyJ" + new string('A', 20_000) + ".x.y";
        Ids(JwtEdgeInspector.Inspect(huge, Defaults, Now)).Should().Equal("KW-AUTH-JWT-MALFORMED");
    }

    [Fact]
    public void TokenKey_IsAHash_NeverTheToken()
    {
        var token = Jwt("{\"alg\":\"RS256\"}", ValidPayload());
        var result = JwtEdgeInspector.Inspect(token, Defaults, Now);
        token.Should().NotContain(result.TokenKey!);
        JwtEdgeInspector.Inspect(token, Defaults, Now).TokenKey.Should().Be(result.TokenKey, "a mesma chave correlaciona o mesmo token");
    }
}
