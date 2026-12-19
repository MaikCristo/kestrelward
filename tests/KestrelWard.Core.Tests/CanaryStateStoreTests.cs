namespace KestrelWard.Core.Tests;

using FluentAssertions;
using KestrelWard.Core.Deception;
using KestrelWard.Deception.Sql;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Configuration;
using Xunit;

/// <summary>
/// Testes do estado de Cyber Deception: o <see cref="CanaryCredentialStore"/> delegando persistência a um
/// <see cref="ICanaryStateStore"/>, e o caminho de cache (hot-path) do backend Postgres compartilhado.
/// A integração real com Postgres é validada em ambiente SEC (requer instância Cloud SQL).
/// </summary>
public sealed class CanaryStateStoreTests
{
    private static IOptions<KestrelWardOptions> Opts(Action<KestrelWardOptions>? cfg = null)
    {
        var o = new KestrelWardOptions();
        cfg?.Invoke(o);
        return Microsoft.Extensions.Options.Options.Create(o);
    }

    [Fact]
    public void CredentialStore_DelegaPersistenciaAoStateStore_EmiteEDetectaReuso()
    {
        var state = new InMemoryCanaryStateStore();
        var store = new CanaryCredentialStore(state, Opts());

        var issued = store.IssueToken("KW-CANARY-001", "/.env", "5.5.5.5");

        // O token emitido fica disponível no estado compartilhado...
        state.TryGetToken(issued.Token, out var fromState).Should().BeTrue();
        fromState!.KeyId.Should().Be(issued.KeyId);

        // ...e o cofre reconhece o reuso com o registro completo.
        store.TryMatchToken(issued.Token, out var matched).Should().BeTrue();
        matched!.RuleId.Should().Be("KW-CANARY-001");
    }

    [Fact]
    public void CredentialStore_SemRegistroLocal_AindaBloqueiaPeloPrefixoIsca()
    {
        // Simula outra réplica / pós-restart: estado vazio, mas o token carrega o prefixo criptográfico isca.
        var store = new CanaryCredentialStore(new InMemoryCanaryStateStore(), Opts());
        var foreignCanary = "kw_canary_" + new string('a', 32);

        store.TryMatchToken(foreignCanary, out var record).Should().BeTrue("o prefixo isca é intrinsecamente malicioso entre réplicas");
        record.Should().BeNull("sem registro local, o bloqueio ocorre por heurística de prefixo, com atribuição degradada");
    }

    [Fact]
    public void CredentialStore_ContencaoDeIp_UsaOStateStoreCompartilhado()
    {
        var state = new InMemoryCanaryStateStore();
        var store = new CanaryCredentialStore(state, Opts(o => o.IpBlockMinutes = 30));

        store.IsIpBlocked("6.6.6.6").Should().BeFalse();
        store.BlockIp("6.6.6.6");

        store.IsIpBlocked("6.6.6.6").Should().BeTrue();
        state.IsIpBlocked("6.6.6.6").Should().BeTrue("o bloqueio precisa viver no estado compartilhado, não no cofre");
    }

    [Fact]
    public void PostgresStateStore_HotPath_LeApenasDoCacheLocal()
    {
        // Sem ConnectionString/serviço de sync: o store opera apenas com o cache (comportamento de fallback seguro).
        var cache = new InMemoryCanaryStateStore();
        var pg = new PostgresCanaryStateStore(cache);

        var now = DateTimeOffset.UtcNow;
        var record = new CanaryTokenRecord
        {
            Token = "kw_canary_deadbeefdeadbeefdeadbeefdeadbeef",
            KeyId = "KW-KEY-DEADBEEF",
            RuleId = "KW-CANARY-003",
            TriggerPath = "/backup/db-credentials.json",
            IssuedToIp = "7.7.7.7",
            IssuedAtUtc = now,
            ExpiresAtUtc = now.AddHours(1)
        };

        pg.SaveToken(record);
        pg.TryGetToken(record.Token, out var got).Should().BeTrue();
        got!.KeyId.Should().Be("KW-KEY-DEADBEEF");

        pg.BlockIp("8.8.8.8", now.AddMinutes(10));
        pg.IsIpBlocked("8.8.8.8").Should().BeTrue();
        pg.IsIpBlocked("9.9.9.9").Should().BeFalse();
    }

    [Fact]
    public void PostgresStateStore_SimulaPropagacaoEntreReplicas_ViaRefreshDoCache()
    {
        // O serviço de sync recarrega a blocklist do Postgres chamando Cache.BlockIp. Simulamos isso:
        // um IP bloqueado "em outra réplica" chega ao cache e passa a bloquear localmente.
        var cache = new InMemoryCanaryStateStore();
        var pg = new PostgresCanaryStateStore(cache);

        pg.IsIpBlocked("10.0.0.9").Should().BeFalse();

        // Equivalente ao que PostgresCanaryStateSyncService.RefreshBlocklistAsync faz após ler do banco.
        cache.BlockIp("10.0.0.9", DateTimeOffset.UtcNow.AddMinutes(60));

        pg.IsIpBlocked("10.0.0.9").Should().BeTrue("a contenção propagada pelo banco deve valer para esta réplica");
    }
}
