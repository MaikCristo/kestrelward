namespace KestrelWard.Core.Tests;

using FluentAssertions;
using KestrelWard.Core.Abuse;
using KestrelWard.Core.Configuration;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>Testes do detector de flood/abuso na camada 7 (Etapa 12).</summary>
public sealed class L7FloodDetectorTests
{
    private static readonly DateTimeOffset Start = new(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);

    private static (L7FloodDetector Detector, ManualTimeProvider Time) Build(Action<L7FloodOptions>? configure = null)
    {
        var opts = new KestrelWardOptions();
        opts.Flood.WindowSeconds = 10;
        opts.Flood.BurstRequestsPerWindow = 20;
        opts.Flood.SustainedWindowSeconds = 60;
        opts.Flood.SustainedRequestsPerWindow = 60;
        opts.Flood.RouteHammerRequestsPerWindow = 8;
        opts.Flood.DistinctActorsPerExpensiveRoute = 5;
        opts.Flood.SignalCooldownSeconds = 30;
        opts.Flood.GlobalWarmupWindows = 3;
        opts.Flood.GlobalSurgeMultiplier = 4.0;
        configure?.Invoke(opts.Flood);
        var time = new ManualTimeProvider(Start);
        return (new L7FloodDetector(Options.Create(opts), time), time);
    }

    [Fact]
    public void Normal_traffic_raises_no_signal()
    {
        var (detector, time) = Build();
        for (var i = 0; i < 15; i++)
        {
            detector.Observe("10.0.0.1", "/").HasSignals.Should().BeFalse();
            time.Advance(TimeSpan.FromSeconds(1));
        }
    }

    [Fact]
    public void Burst_from_one_actor_raises_burst_signal_as_attributable()
    {
        var (detector, _) = Build();
        L7FloodObservation last = L7FloodObservation.None;
        for (var i = 0; i < 20; i++)
        {
            last = detector.Observe("10.0.0.2", "/produtos");
        }

        last.Signals.Should().ContainSingle().Which.Id.Should().Be(L7FloodSignals.Burst.Id);
        last.AlertSignals.Should().BeEmpty();
        L7FloodSignals.Burst.MayBlock.Should().BeFalse("rajada sozinha nunca bloqueia uma requisição isolada");
    }

    [Fact]
    public void Disabled_detector_is_inert()
    {
        var (detector, _) = Build(f => f.Enabled = false);
        for (var i = 0; i < 50; i++)
        {
            detector.Observe("10.0.0.3", "/").Should().BeSameAs(L7FloodObservation.None);
        }
    }

    [Fact]
    public void Sustained_flood_escalates_above_burst()
    {
        var (detector, time) = Build();
        L7FloodObservation last = L7FloodObservation.None;
        // 60 requisições espalhadas em 50 s: passa do sustentado sem estourar a janela curta o tempo todo.
        for (var i = 0; i < 60; i++)
        {
            last = detector.Observe("10.0.0.4", "/");
            time.Advance(TimeSpan.FromMilliseconds(800));
        }

        last.Signals.Select(s => s.Id).Should().Contain(L7FloodSignals.Sustained.Id);
    }

    [Fact]
    public void Hammering_expensive_route_raises_route_hammer()
    {
        var (detector, _) = Build();
        L7FloodObservation last = L7FloodObservation.None;
        for (var i = 0; i < 8; i++)
        {
            last = detector.Observe("10.0.0.5", "/api/reports/vendas?x=1");
        }

        last.Signals.Select(s => s.Id).Should().Contain(L7FloodSignals.RouteHammer.Id);
        last.RouteKey.Should().Be("/api/reports");
    }

    [Fact]
    public void Many_actors_on_expensive_route_raise_distributed_alert_only()
    {
        var (detector, _) = Build();
        var sawDistributed = false;
        var attributedDistributed = false;
        for (var i = 0; i < 6; i++)
        {
            var obs = detector.Observe($"10.1.0.{i}", "/search?q=a");
            sawDistributed |= obs.AlertSignals.Any(s => s.Id == L7FloodSignals.Distributed.Id);
            attributedDistributed |= obs.Signals.Any(s => s.Id == L7FloodSignals.Distributed.Id);
        }

        sawDistributed.Should().BeTrue();
        attributedDistributed.Should().BeFalse("um sinal distribuído nunca é atribuído a um ator");
        L7FloodSignals.Distributed.AlertOnly.Should().BeTrue();
    }

    [Fact]
    public void Cooldown_prevents_repeated_identical_signals()
    {
        var (detector, time) = Build();
        L7FloodObservation firstBurst = L7FloodObservation.None;
        for (var i = 0; i < 20; i++)
        {
            firstBurst = detector.Observe("10.0.0.6", "/");
        }

        firstBurst.Signals.Select(s => s.Id).Should().Contain(L7FloodSignals.Burst.Id);

        // Logo em seguida, outra rajada: o mesmo sinal fica em silêncio pela janela de cooldown.
        detector.Observe("10.0.0.6", "/").Signals.Should().BeEmpty();

        // Passado o cooldown, uma nova rajada volta a disparar.
        time.Advance(TimeSpan.FromSeconds(31));
        L7FloodObservation secondBurst = L7FloodObservation.None;
        for (var i = 0; i < 20; i++)
        {
            secondBurst = detector.Observe("10.0.0.6", "/");
        }

        secondBurst.Signals.Select(s => s.Id).Should().Contain(L7FloodSignals.Burst.Id);
    }

    [Fact]
    public void Global_surge_alerts_only_after_warmup()
    {
        var (detector, time) = Build(f =>
        {
            f.BurstRequestsPerWindow = 100_000; // isola o sinal global dos de ator
            f.RouteHammerRequestsPerWindow = 100_000;
            f.DistinctActorsPerExpensiveRoute = 100_000;
        });

        // Aquecimento: 3 janelas calmas (~2 req por janela de 10 s).
        for (var w = 0; w < 3; w++)
        {
            detector.Observe($"10.2.{w}.1", "/");
            time.Advance(TimeSpan.FromSeconds(5));
            detector.Observe($"10.2.{w}.2", "/");
            time.Advance(TimeSpan.FromSeconds(5));
        }

        // Surto: muitas requisições na mesma janela, bem acima da base aprendida.
        var sawSurge = false;
        for (var i = 0; i < 60; i++)
        {
            var obs = detector.Observe($"10.3.0.{i}", "/");
            sawSurge |= obs.AlertSignals.Any(s => s.Id == L7FloodSignals.GlobalSurge.Id);
        }

        sawSurge.Should().BeTrue();
    }

    [Fact]
    public void Infra_paths_are_not_counted_by_caller_but_detector_counts_what_it_is_given()
    {
        // O detector conta tudo o que recebe; é o middleware que não lhe entrega /health e /_framework.
        var (detector, _) = Build();
        L7FloodObservation last = L7FloodObservation.None;
        for (var i = 0; i < 20; i++)
        {
            last = detector.Observe("10.0.0.7", "/qualquer");
        }

        last.Signals.Should().NotBeEmpty();
    }
}
