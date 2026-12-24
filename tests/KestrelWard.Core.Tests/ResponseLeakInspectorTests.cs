namespace KestrelWard.Core.Tests;

using FluentAssertions;
using KestrelWard.Core.Detection;
using Microsoft.AspNetCore.Http;
using Xunit;

/// <summary>
/// Etapa 17: inspetor de vazamentos na resposta. Alerta-apenas; carrega só o código do achado, nunca o valor.
/// Placeholders de segredo são construídos no teste (nada de literal com cara de segredo).
/// </summary>
public sealed class ResponseLeakInspectorTests
{
    private static IHeaderDictionary Headers(params (string Key, string Value)[] pairs)
    {
        var h = new HeaderDictionary();
        foreach (var (k, v) in pairs)
        {
            h[k] = v;
        }

        return h;
    }

    [Fact]
    public void DetectsDotNetStackTrace()
    {
        var body = "System.NullReferenceException: Object reference not set\n   at MyApp.Service.Run() in C:\\app\\Service.cs:line 42";
        ResponseLeakInspector.Inspect(Headers(), body).Should().Contain(ResponseLeakInspector.StackTrace);
    }

    [Fact]
    public void DetectsSqlErrorLeak()
    {
        var body = "{\"error\":\"You have an error in your SQL syntax near 'FROM'\"}";
        ResponseLeakInspector.Inspect(Headers(), body).Should().Contain(ResponseLeakInspector.StackTrace);
    }

    [Fact]
    public void DetectsSecretShapes_WithoutLeakingValue()
    {
        var awsKey = "AKIA" + new string('A', 16);
        var privateKeyHeader = "-----BEGIN PRIVATE KEY-----"; // gitleaks:allow — marcador sintético, não é chave real
        var jwt = "eyJ" + new string('a', 14) + ".eyJ" + new string('b', 14) + "." + new string('c', 14);

        foreach (var body in new[] { $"{{\"k\":\"{awsKey}\"}}", privateKeyHeader, jwt })
        {
            var findings = ResponseLeakInspector.Inspect(Headers(), body);
            findings.Should().Contain(ResponseLeakInspector.SecretLeak);
            // O valor nunca aparece no achado — só o código.
            findings.Should().OnlyContain(f => f.StartsWith("KW-RESP-", StringComparison.Ordinal));
        }
    }

    [Fact]
    public void DetectsDangerousCors()
    {
        var findings = ResponseLeakInspector.Inspect(
            Headers(("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")),
            null);
        findings.Should().Contain(ResponseLeakInspector.CorsWildcardWithCredentials);
    }

    [Fact]
    public void WildcardCorsWithoutCredentials_IsNotFlagged()
    {
        ResponseLeakInspector.Inspect(Headers(("Access-Control-Allow-Origin", "*")), null)
            .Should().NotContain(ResponseLeakInspector.CorsWildcardWithCredentials);
    }

    [Fact]
    public void DetectsVersionDisclosureHeaders()
    {
        ResponseLeakInspector.Inspect(Headers(("Server", "Apache/2.4.41")), null)
            .Should().Contain(ResponseLeakInspector.InfoDisclosureHeader);
        ResponseLeakInspector.Inspect(Headers(("X-Powered-By", "ASP.NET")), null)
            .Should().Contain(ResponseLeakInspector.InfoDisclosureHeader);
    }

    [Fact]
    public void ServerWithoutVersion_IsNotFlagged()
    {
        ResponseLeakInspector.Inspect(Headers(("Server", "Kestrel")), null)
            .Should().NotContain(ResponseLeakInspector.InfoDisclosureHeader);
    }

    [Fact]
    public void BenignResponse_HasNoFindings()
    {
        var body = "{\"name\":\"Ada\",\"status\":\"ok\",\"items\":[1,2,3]}";
        ResponseLeakInspector.Inspect(Headers(("Content-Type", "application/json")), body).Should().BeEmpty();
    }
}
