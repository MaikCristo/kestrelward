namespace KestrelWard.Core.Abuse;

using System.Collections.Concurrent;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Configuration;

/// <summary>Resultado da observação de uma requisição pelo <see cref="L7FloodDetector"/>.</summary>
/// <param name="Signals">Sinais atribuíveis ao ator (viram pontuação no motor de resposta da Etapa 9).</param>
/// <param name="AlertSignals">Sinais sem ator atribuível (surto global, rota distribuída): só alerta.</param>
/// <param name="ActorRequestsInWindow">Requisições do ator na janela longa (para telemetria).</param>
/// <param name="RouteKey">Rota cara observada, quando aplicável (prefixo normalizado).</param>
public sealed record L7FloodObservation(
    IReadOnlyList<AbuseSignal> Signals,
    IReadOnlyList<AbuseSignal> AlertSignals,
    int ActorRequestsInWindow,
    string? RouteKey)
{
    /// <summary>Observação neutra (detector desligado ou nada a relatar).</summary>
    public static readonly L7FloodObservation None =
        new(Array.Empty<AbuseSignal>(), Array.Empty<AbuseSignal>(), 0, null);

    /// <summary>Há algo a registrar/pontuar.</summary>
    public bool HasSignals => Signals.Count > 0 || AlertSignals.Count > 0;
}

/// <summary>Contrato do detector de flood/abuso na camada 7 (Etapa 12).</summary>
public interface IL7FloodDetector
{
    /// <summary>Observa uma requisição e devolve os sinais de flood. Só memória, sem I/O.</summary>
    L7FloodObservation Observe(string actor, string path);
}

/// <summary>
/// Detector em memória de flood na camada 7, com janelas deslizantes por ator, por rota cara e uma linha de base global
/// aprendida por EWMA. Não é mitigação de DDoS (ver <see cref="L7FloodOptions"/>): produz sinais para o motor de
/// resposta e para a recomendação de regras na borda de rede.
/// </summary>
public sealed class L7FloodDetector : IL7FloodDetector
{
    private readonly IOptions<KestrelWardOptions> _options;
    private readonly TimeProvider _time;

    private readonly ConcurrentDictionary<string, ActorRate> _actors = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, RouteRate> _routes = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, long> _cooldowns = new(StringComparer.Ordinal);

    private readonly object _globalLock = new();
    private long _globalWindowStartTicks;
    private int _globalWindowCount;
    private double _globalBaseline;
    private int _globalWindowsSeen;

    private long _lastPruneTicks;

    /// <summary>Cria o detector.</summary>
    public L7FloodDetector(IOptions<KestrelWardOptions> options, TimeProvider? timeProvider = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public L7FloodObservation Observe(string actor, string path)
    {
        var cfg = _options.Value.Flood;
        if (!cfg.Enabled || string.IsNullOrEmpty(actor))
        {
            return L7FloodObservation.None;
        }

        var now = _time.GetUtcNow();
        var shortWindow = TimeSpan.FromSeconds(Math.Max(1, cfg.WindowSeconds));
        var longWindow = TimeSpan.FromSeconds(Math.Max(cfg.WindowSeconds, cfg.SustainedWindowSeconds));

        MaybePrune(now, longWindow, cfg);

        var signals = new List<AbuseSignal>(2);
        var alerts = new List<AbuseSignal>(2);

        // ---- Por ator: rajada e flood sustentado ----
        var state = GetOrAdd(_actors, actor, cfg);
        int burstCount = 0, sustainedCount = 0;
        if (state is not null)
        {
            (burstCount, sustainedCount) = state.Record(now, shortWindow, longWindow, cfg.SustainedRequestsPerWindow);

            if (sustainedCount >= cfg.SustainedRequestsPerWindow && PassCooldown($"sus|{actor}", now, cfg))
            {
                signals.Add(L7FloodSignals.Sustained);
            }
            else if (burstCount >= cfg.BurstRequestsPerWindow && PassCooldown($"burst|{actor}", now, cfg))
            {
                signals.Add(L7FloodSignals.Burst);
            }
        }

        // ---- Rota cara: martelo por um ator e flood distribuído por muitos ----
        var routeKey = MatchExpensiveRoute(path, cfg);
        if (routeKey is not null)
        {
            var route = GetOrAdd(_routes, routeKey, cfg);
            if (route is not null)
            {
                var (actorHits, distinctActors) = route.Record(actor, now, shortWindow, cfg.MaxTrackedKeys);

                if (actorHits >= cfg.RouteHammerRequestsPerWindow && PassCooldown($"ham|{actor}|{routeKey}", now, cfg))
                {
                    signals.Add(L7FloodSignals.RouteHammer);
                }

                if (cfg.GlobalSurgeDetection && distinctActors >= cfg.DistinctActorsPerExpensiveRoute
                    && PassCooldown($"dist|{routeKey}", now, cfg))
                {
                    alerts.Add(L7FloodSignals.Distributed);
                }
            }
        }

        // ---- Global: surto acima da linha de base ----
        if (cfg.GlobalSurgeDetection && ObserveGlobal(now, shortWindow, cfg) && PassCooldown("global", now, cfg))
        {
            alerts.Add(L7FloodSignals.GlobalSurge);
        }

        if (signals.Count == 0 && alerts.Count == 0)
        {
            return new L7FloodObservation(Array.Empty<AbuseSignal>(), Array.Empty<AbuseSignal>(), sustainedCount, routeKey);
        }

        return new L7FloodObservation(signals, alerts, sustainedCount, routeKey);
    }

    private bool ObserveGlobal(DateTimeOffset now, TimeSpan window, L7FloodOptions cfg)
    {
        lock (_globalLock)
        {
            var windowTicks = window.Ticks;
            if (_globalWindowStartTicks == 0)
            {
                _globalWindowStartTicks = now.UtcTicks;
            }

            // Fecha janelas vencidas e atualiza a linha de base (EWMA). Janelas vazias contam como 0.
            while (now.UtcTicks - _globalWindowStartTicks >= windowTicks)
            {
                _globalBaseline = _globalWindowsSeen == 0
                    ? _globalWindowCount
                    : (0.3 * _globalWindowCount) + (0.7 * _globalBaseline);
                _globalWindowsSeen++;
                _globalWindowCount = 0;
                _globalWindowStartTicks += windowTicks;
            }

            _globalWindowCount++;

            var warmed = _globalWindowsSeen >= Math.Max(1, cfg.GlobalWarmupWindows) && _globalBaseline >= 1.0;
            return warmed && _globalWindowCount > _globalBaseline * Math.Max(2.0, cfg.GlobalSurgeMultiplier);
        }
    }

    private static string? MatchExpensiveRoute(string path, L7FloodOptions cfg)
    {
        foreach (var prefix in cfg.ExpensiveRoutePrefixes)
        {
            if (!string.IsNullOrEmpty(prefix) && path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return prefix.ToLowerInvariant();
            }
        }

        return null;
    }

    private bool PassCooldown(string key, DateTimeOffset now, L7FloodOptions cfg)
    {
        var cooldownTicks = TimeSpan.FromSeconds(Math.Max(0, cfg.SignalCooldownSeconds)).Ticks;
        var last = _cooldowns.GetOrAdd(key, 0);
        if (now.UtcTicks - last < cooldownTicks)
        {
            return false;
        }

        _cooldowns[key] = now.UtcTicks;
        return true;
    }

    private static T? GetOrAdd<T>(ConcurrentDictionary<string, T> table, string key, L7FloodOptions cfg)
        where T : class, new()
    {
        if (table.TryGetValue(key, out var existing))
        {
            return existing;
        }

        // Fail-open sob pressão de memória: para de rastrear novas chaves em vez de crescer sem limite.
        return table.Count >= Math.Max(1_000, cfg.MaxTrackedKeys) ? null : table.GetOrAdd(key, static _ => new T());
    }

    private void MaybePrune(DateTimeOffset now, TimeSpan longWindow, L7FloodOptions cfg)
    {
        var limit = Math.Max(1_000, cfg.MaxTrackedKeys) * 9 / 10;
        if (_actors.Count < limit && _routes.Count < limit && _cooldowns.Count < limit)
        {
            return;
        }

        var intervalTicks = longWindow.Ticks;
        if (now.UtcTicks - _lastPruneTicks < intervalTicks)
        {
            return;
        }

        _lastPruneTicks = now.UtcTicks;
        var cutoff = now - longWindow;

        foreach (var (key, state) in _actors)
        {
            if (state.LastSeen < cutoff)
            {
                _actors.TryRemove(key, out _);
            }
        }

        foreach (var (key, state) in _routes)
        {
            if (state.LastSeen < cutoff)
            {
                _routes.TryRemove(key, out _);
            }
        }

        foreach (var (key, ticks) in _cooldowns)
        {
            if (now.UtcTicks - ticks >= intervalTicks * 4)
            {
                _cooldowns.TryRemove(key, out _);
            }
        }
    }

    /// <summary>Taxa por ator: fila de timestamps limitada à janela longa e ao teto de armazenamento.</summary>
    private sealed class ActorRate
    {
        private readonly Queue<DateTimeOffset> _hits = new();
        private readonly object _lock = new();

        public DateTimeOffset LastSeen { get; private set; }

        public (int BurstCount, int SustainedCount) Record(
            DateTimeOffset now, TimeSpan shortWindow, TimeSpan longWindow, int cap)
        {
            lock (_lock)
            {
                LastSeen = now;
                _hits.Enqueue(now);

                var longCutoff = now - longWindow;
                while (_hits.Count > 0 && _hits.Peek() < longCutoff)
                {
                    _hits.Dequeue();
                }

                // Teto de memória: além do limiar de sustentado, descarta o mais antigo (já é "sustentado" de qualquer forma).
                var hardCap = Math.Max(16, cap) + 16;
                while (_hits.Count > hardCap)
                {
                    _hits.Dequeue();
                }

                var shortCutoff = now - shortWindow;
                var burst = 0;
                foreach (var t in _hits)
                {
                    if (t >= shortCutoff)
                    {
                        burst++;
                    }
                }

                return (burst, _hits.Count);
            }
        }
    }

    /// <summary>Taxa por rota cara: atores distintos vistos na janela curta.</summary>
    private sealed class RouteRate
    {
        private readonly Dictionary<string, (DateTimeOffset At, int Count)> _actors = new(StringComparer.Ordinal);
        private readonly object _lock = new();

        public DateTimeOffset LastSeen { get; private set; }

        public (int ActorHits, int DistinctActors) Record(string actor, DateTimeOffset now, TimeSpan window, int cap)
        {
            lock (_lock)
            {
                LastSeen = now;
                var cutoff = now - window;

                if (_actors.Count > Math.Max(1_000, cap))
                {
                    foreach (var key in _actors.Where(kv => kv.Value.At < cutoff).Select(kv => kv.Key).ToList())
                    {
                        _actors.Remove(key);
                    }
                }

                _actors.TryGetValue(actor, out var cur);
                var hits = cur.At < cutoff ? 1 : cur.Count + 1;
                _actors[actor] = (now, hits);

                var distinct = 0;
                foreach (var v in _actors.Values)
                {
                    if (v.At >= cutoff)
                    {
                        distinct++;
                    }
                }

                return (hits, distinct);
            }
        }
    }
}
