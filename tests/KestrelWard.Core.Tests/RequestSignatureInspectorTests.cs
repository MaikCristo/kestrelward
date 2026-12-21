namespace KestrelWard.Core.Tests;

using FluentAssertions;
using KestrelWard.Core.Detection;
using Xunit;

/// <summary>
/// Testes da camada de assinaturas de ataque (Etapa 5): detecções nomeadas e ausência de falso-positivo
/// em tráfego benigno, incluindo ofuscação por URL-encoding.
/// </summary>
public sealed class RequestSignatureInspectorTests
{
    private static readonly RegexRequestSignatureInspector Inspector = new();

    private static bool Has(string input, string signatureId) =>
        Inspector.Inspect(input).Any(m => m.SignatureId == signatureId);

    [Fact]
    public void BenignRequest_HasNoSignatures()
    {
        Inspector.Inspect("/api/v1/orders?page=2&sort=date").Should().BeEmpty();
        Inspector.Inspect("/health").Should().BeEmpty();
    }

    [Fact]
    public void SqlInjection_IsDetected()
    {
        Has("/products?id=1 UNION SELECT password FROM users", "KW-SIG-SQLI").Should().BeTrue();
        Has("/login?u=admin'--", "KW-SIG-SQLI").Should().BeTrue();
        Has("/x?q=1 OR 1=1", "KW-SIG-SQLI").Should().BeTrue();
    }

    [Fact]
    public void Xss_IsDetected()
    {
        Has("/search?q=<script>alert(1)</script>", "KW-SIG-XSS").Should().BeTrue();
        Has("/p?x=<img src=x onerror=alert(1)>", "KW-SIG-XSS").Should().BeTrue();
    }

    [Fact]
    public void PathTraversal_IsDetected_RawAndEncoded()
    {
        Has("/files?f=../../etc/passwd", "KW-SIG-TRAVERSAL").Should().BeTrue();
        // Ofuscado por URL-encoding (%2e%2e%2f == ../)
        Has("/files?f=%2e%2e%2f%2e%2e%2fetc%2fpasswd", "KW-SIG-TRAVERSAL").Should().BeTrue();
    }

    [Fact]
    public void CommandInjection_IsDetected()
    {
        Has("/ping?host=127.0.0.1;cat /etc/passwd", "KW-SIG-CMDI").Should().BeTrue();
        Has("/x?c=$(whoami)", "KW-SIG-CMDI").Should().BeTrue();
    }

    [Fact]
    public void FileInclusion_IsDetected()
    {
        Has("/load?p=php://filter/convert.base64-encode/resource=index", "KW-SIG-LFI").Should().BeTrue();
    }

    [Fact]
    public void Match_CarriesMitreAndSeverity()
    {
        var cmdi = Inspector.Inspect("/x?c=$(whoami)").Single(m => m.SignatureId == "KW-SIG-CMDI");
        cmdi.MitreAttackId.Should().Be("T1059");
        cmdi.SeverityId.Should().Be(5);
    }

    [Fact]
    public void EmptyInput_IsSafe()
    {
        Inspector.Inspect(string.Empty).Should().BeEmpty();
    }
}
