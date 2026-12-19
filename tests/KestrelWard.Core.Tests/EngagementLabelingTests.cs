namespace KestrelWard.Core.Tests;

using System.Security.Cryptography;
using System.Text;
using FluentAssertions;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Engagement;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>
/// Testes do rótulo de engajamento (Etapa 2): validação HMAC-SHA256, expiração, fail-safe e a invariante
/// de segurança de que o rótulo é apenas telemetria (um claim forjado é registrado como NÃO verificado).
/// </summary>
public sealed class EngagementLabelingTests
{
    private const string HeaderName = "X-KestrelWard-Engagement";
    private const string Key = "chave-de-engajamento-secreta-para-testes";

    private static IOptions<KestrelWardOptions> Opts(Action<EngagementLabelingOptions>? cfg = null)
    {
        var o = new KestrelWardOptions();
        cfg?.Invoke(o.Engagement);
        return Options.Create(o);
    }

    private static HttpContext ContextWith(string? headerValue)
    {
        var ctx = new DefaultHttpContext();
        if (headerValue is not null)
        {
            ctx.Request.Headers[HeaderName] = headerValue;
        }

        return ctx;
    }

    /// <summary>Gera um token no mesmo formato que o <see cref="KestrelWard.Adversary"/> produz.</summary>
    private static string BuildToken(string id, string key, long expiryUnix)
    {
        var message = $"v1.{id}.{expiryUnix}";
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(key));
        var sig = hmac.ComputeHash(Encoding.UTF8.GetBytes(message));
        var sigB64 = Convert.ToBase64String(sig).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return $"{message}.{sigB64}";
    }

    private static long FutureExpiry() => DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds();

    [Fact]
    public void TokenAssinadoValido_EhVerificadoERotuladoComoTesteAutorizado()
    {
        var labeler = new HmacEngagementLabeler(Opts(e => e.SigningKey = Key));
        var token = BuildToken("eng-2026-001", Key, FutureExpiry());

        var label = labeler.Resolve(ContextWith(token));

        label.Present.Should().BeTrue();
        label.Verified.Should().BeTrue();
        label.EngagementId.Should().Be("eng-2026-001");
        label.IsAuthorizedTest.Should().BeTrue();

        var ocsf = label.ToOcsf();
        ocsf.Should().NotBeNull();
        ocsf!.IsAuthorizedTest.Should().BeTrue();
        ocsf.EngagementId.Should().Be("eng-2026-001");
    }

    [Fact]
    public void AssinaturaAdulterada_ClaimPresentePoremNaoVerificado()
    {
        var labeler = new HmacEngagementLabeler(Opts(e => e.SigningKey = Key));
        var token = BuildToken("eng-x", Key, FutureExpiry()) + "tamper";

        var label = labeler.Resolve(ContextWith(token));

        label.Present.Should().BeTrue();
        label.Verified.Should().BeFalse("um header forjado nunca pode ser verificado — garante que não vira bypass");
        label.IsAuthorizedTest.Should().BeFalse();
    }

    [Fact]
    public void AssinaturaComChaveErrada_NaoVerificada()
    {
        var labeler = new HmacEngagementLabeler(Opts(e => e.SigningKey = Key));
        var token = BuildToken("eng-x", "chave-errada-do-atacante", FutureExpiry());

        var label = labeler.Resolve(ContextWith(token));

        label.Present.Should().BeTrue();
        label.Verified.Should().BeFalse();
    }

    [Fact]
    public void SemHeader_RetornaNoneESemBlocoOcsf()
    {
        var labeler = new HmacEngagementLabeler(Opts(e => e.SigningKey = Key));

        var label = labeler.Resolve(ContextWith(null));

        label.Present.Should().BeFalse();
        label.Verified.Should().BeFalse();
        label.ToOcsf().Should().BeNull("tráfego não rotulado não emite bloco de engajamento");
    }

    [Fact]
    public void TokenExpirado_NaoVerificado()
    {
        var labeler = new HmacEngagementLabeler(Opts(e =>
        {
            e.SigningKey = Key;
            e.ClockSkewSeconds = 0;
        }));
        var expired = DateTimeOffset.UtcNow.AddHours(-2).ToUnixTimeSeconds();
        var token = BuildToken("eng-antigo", Key, expired);

        var label = labeler.Resolve(ContextWith(token));

        label.Present.Should().BeTrue();
        label.Verified.Should().BeFalse("token expirado não deve rotular tráfego não relacionado");
    }

    [Fact]
    public void SemChaveConfigurada_ClaimPresentePoremNuncaVerificado()
    {
        var labeler = new HmacEngagementLabeler(Opts(e => e.SigningKey = string.Empty));
        var token = BuildToken("eng-x", "qualquer", FutureExpiry());

        var label = labeler.Resolve(ContextWith(token));

        label.Present.Should().BeTrue();
        label.Verified.Should().BeFalse();
    }

    [Fact]
    public void FormatoInvalido_ClaimPresenteSemIdentificador()
    {
        var labeler = new HmacEngagementLabeler(Opts(e => e.SigningKey = Key));

        var label = labeler.Resolve(ContextWith("isto-nao-e-um-token"));

        label.Present.Should().BeTrue();
        label.Verified.Should().BeFalse();
        label.EngagementId.Should().BeNull();
    }

    [Fact]
    public void Desabilitado_IgnoraOHeaderCompletamente()
    {
        var labeler = new HmacEngagementLabeler(Opts(e =>
        {
            e.Enabled = false;
            e.SigningKey = Key;
        }));
        var token = BuildToken("eng-x", Key, FutureExpiry());

        var label = labeler.Resolve(ContextWith(token));

        label.Present.Should().BeFalse();
    }

    [Fact]
    public void FromContext_RecuperaRotuloPropagadoViaItems()
    {
        var ctx = new DefaultHttpContext();
        var original = new EngagementLabel(Present: true, Verified: true, EngagementId: "eng-xyz");
        ctx.Items[EngagementLabel.HttpContextItemKey] = original;

        EngagementLabel.FromContext(ctx).Should().BeSameAs(original);
        EngagementLabel.FromContext(new DefaultHttpContext()).Should().Be(EngagementLabel.None);
    }
}
