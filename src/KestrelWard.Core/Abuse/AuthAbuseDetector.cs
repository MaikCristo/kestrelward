namespace KestrelWard.Core.Abuse;

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Configuration;

/// <summary>O que o detector viu na requisição, antes de ela chegar ao backend.</summary>
public sealed record AuthRequestObservation
{
    /// <summary>Observação neutra (detector desligado ou nada relevante na requisição).</summary>
    public static readonly AuthRequestObservation None = new();

    /// <summary>É um <c>POST</c> a um caminho de login configurado.</summary>
    public bool IsLoginAttempt { get; init; }

    /// <summary>Chave da conta (HMAC com chave aleatória do processo). Nunca o identificador em claro.</summary>
    public string? AccountKey { get; init; }

    /// <summary>Inspeção do JWT apresentado (ou <see cref="JwtInspection.None"/>).</summary>
    public JwtInspection Jwt { get; init; } = JwtInspection.None;

    /// <summary>Forma da rota com IDs numéricos substituídos (ex.: <c>/api/orders/{n}</c>), quando houver ID.</summary>
    public string? RouteShape { get; init; }

    /// <summary>Último ID numérico da rota, quando houver.</summary>
    public long? ResourceId { get; init; }

    /// <summary>Sinais conhecidos antes do backend (JWT estrutural, ator já marcado por força bruta/stuffing/enumeração).</summary>
    public IReadOnlyList<AbuseSignal> PreSignals { get; init; } = Array.Empty<AbuseSignal>();

    /// <summary>
    /// Sinais de alerta conhecidos antes do backend, <b>sem ator atribuível</b> (ex.: CSRF, cuja requisição parte do
    /// navegador da vítima). Nunca entram na pontuação nem no bloqueio: só viram alerta e telemetria.
    /// </summary>
    public IReadOnlyList<AbuseSignal> PreAlertSignals { get; init; } = Array.Empty<AbuseSignal>();

    /// <summary>A requisição tem algo que o detector precisa acompanhar na resposta.</summary>
    public bool NeedsResponse => IsLoginAttempt || Jwt.IsJwt || RouteShape is not null;
}

/// <summary>O que o detector concluiu depois de ver o status devolvido pelo backend.</summary>
/// <param name="Signals">Sinais atribuídos ao ator (somam à pontuação dele).</param>
/// <param name="AlertSignals">Sinais só de alerta, sem ator atribuível.</param>
/// <param name="LoginOutcome"><c>failure</c>, <c>success</c> ou <c>null</c> quando não era login.</param>
public sealed record AuthResponseObservation(
    IReadOnlyList<AbuseSignal> Signals,
    IReadOnlyList<AbuseSignal> AlertSignals,
    string? LoginOutcome)
{
    /// <summary>Nada a reportar.</summary>
    public static readonly AuthResponseObservation None = new(Array.Empty<AbuseSignal>(), Array.Empty<AbuseSignal>(), null);
}

/// <summary>
/// Contrato do detector de abuso de autenticação e de API na borda (Etapa 10).
/// </summary>
public interface IAuthAbuseDetector
{
    /// <summary>
    /// Observa a requisição antes do backend: inspeciona o JWT, identifica tentativa de login (lendo a conta do corpo,
    /// de forma assíncrona e com teto) e informa se o ator já está marcado por força bruta, stuffing ou enumeração.
    /// </summary>
    ValueTask<AuthRequestObservation> ObserveRequestAsync(HttpContext context, string actor, CancellationToken cancellationToken);

    /// <summary>Registra o resultado (status do backend) e devolve os sinais que cruzaram limiares. Só memória.</summary>
    AuthResponseObservation ObserveResponse(AuthRequestObservation request, string actor, int statusCode);

    /// <summary>
    /// Referência curta e pseudônima da conta para telemetria (prefixo do HMAC). Não é reversível e muda a cada reinício.
    /// </summary>
    string? AccountReference(AuthRequestObservation request);
}

/// <summary>
/// Implementação em memória do detector de abuso de autenticação/API: força bruta e credential stuffing por ator,
/// ataque distribuído a uma conta, onda global de falhas, forja e replay de JWT, sessão usada de várias origens e
/// enumeração de objetos (IDOR/BOLA).
/// </summary>
/// <remarks>
/// <para>
/// <b>Privacidade:</b> o identificador da conta (e-mail, CPF, usuário) vira HMAC-SHA256 com chave aleatória gerada no
/// startup e mantida só em memória; o token vira SHA-256 truncado. Nenhum dos dois é registrado em claro, e a senha
/// nunca é lida.
/// </para>
/// <para>
/// <b>Escopo do estado:</b> por processo, como o motor de resposta. Com várias réplicas, cada uma conta sozinha: um
/// atacante que se espalhe entre réplicas precisa de mais tentativas para cruzar os limiares.
/// </para>
/// <para><b>Padrão de projeto:</b> Observer (requisição/resposta) + janelas deslizantes com teto de memória.</para>
/// </remarks>
public sealed class AuthAbuseDetector : IAuthAbuseDetector
{
    private static readonly string[] JsonContentTypes = { "application/json", "+json" };

    private readonly IOptions<KestrelWardOptions> _options;
    private readonly TimeProvider _time;
    private readonly byte[] _accountKey = RandomNumberGenerator.GetBytes(32);
    private readonly ConcurrentDictionary<string, ActorAuthState> _actors = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, AccountState> _accounts = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, TokenState> _tokens = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, EnumerationState> _enumeration = new(StringComparer.Ordinal);
    private readonly Queue<DateTimeOffset> _globalFailures = new();
    private readonly object _globalGate = new();
    private DateTimeOffset _globalAlertedUntil;
    private int _pruning;

    /// <summary>Inicializa o detector com as opções da seção <c>KestrelWard:AuthAbuse</c>.</summary>
    public AuthAbuseDetector(IOptions<KestrelWardOptions> options, TimeProvider? timeProvider = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public async ValueTask<AuthRequestObservation> ObserveRequestAsync(HttpContext context, string actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var cfg = _options.Value.AuthAbuse;
        if (!cfg.Enabled || string.IsNullOrWhiteSpace(actor))
        {
            return AuthRequestObservation.None;
        }

        var request = context.Request;
        var path = request.Path.Value ?? "/";
        var now = _time.GetUtcNow();

        var isLogin = HttpMethods.IsPost(request.Method) && IsLoginPath(path, cfg);
        var authorization = request.Headers.Authorization.ToString();
        var canaryPrefix = _options.Value.CanaryTokenPrefix;
        var jwt = !string.IsNullOrEmpty(canaryPrefix) && authorization.Contains(canaryPrefix, StringComparison.Ordinal)
            ? JwtInspection.None
            : JwtEdgeInspector.InspectAuthorizationHeader(authorization, cfg, now);

        string? shape = null;
        long? resourceId = null;
        if (!isLogin)
        {
            (shape, resourceId) = ShapeOf(path);
        }

        // CSRF é independente de login/JWT/rota: basta uma mutação cross-origin com cookie. Avaliado aqui para que uma
        // requisição que só tenha esse sinal ainda gere observação (e não seja descartada pelo retorno antecipado).
        var csrf = CsrfEdgeInspector.Inspect(request, cfg);

        if (!isLogin && !jwt.IsJwt && shape is null && csrf is null)
        {
            return AuthRequestObservation.None;
        }

        string? accountKey = null;
        if (isLogin && cfg.AccountFields.Count > 0)
        {
            var account = await TryReadAccountAsync(request, cfg, cancellationToken).ConfigureAwait(false);
            accountKey = account is null ? null : HashAccount(account);
        }

        var pre = new List<AbuseSignal>(jwt.Signals);
        var window = Window(cfg);

        if ((isLogin || jwt.IsJwt) && _actors.TryGetValue(actor, out var actorState))
        {
            lock (actorState)
            {
                actorState.Trim(now, window);
                if (isLogin)
                {
                    if (actorState.DistinctFailedAccounts() >= cfg.StuffingDistinctAccountsPerActor)
                    {
                        pre.Add(AuthAbuseSignals.CredentialStuffing);
                    }
                    else if (actorState.Failures.Count >= cfg.BruteForceFailuresPerActor)
                    {
                        pre.Add(AuthAbuseSignals.BruteForce);
                    }
                }

                if (jwt.IsJwt && !jwt.Expired && actorState.RejectedTokens.Count >= cfg.ForgedTokenRejectionsPerActor &&
                    jwt.TokenKey is not null && !actorState.RejectedTokens.ContainsKey(jwt.TokenKey))
                {
                    pre.Add(AuthAbuseSignals.TokenForgery);
                }
            }
        }

        if (shape is not null && _enumeration.TryGetValue(EnumerationKey(actor, shape), out var enumState))
        {
            lock (enumState)
            {
                if (enumState.Flagged && now - enumState.LastSeen <= window)
                {
                    pre.Add(AuthAbuseSignals.ApiEnumeration);
                }
            }
        }

        return new AuthRequestObservation
        {
            IsLoginAttempt = isLogin,
            AccountKey = accountKey,
            Jwt = jwt,
            RouteShape = shape,
            ResourceId = resourceId,
            PreSignals = pre,
            PreAlertSignals = csrf is null ? Array.Empty<AbuseSignal>() : new[] { csrf },
        };
    }

    /// <inheritdoc />
    public AuthResponseObservation ObserveResponse(AuthRequestObservation request, string actor, int statusCode)
    {
        ArgumentNullException.ThrowIfNull(request);
        var cfg = _options.Value.AuthAbuse;
        if (!cfg.Enabled || !request.NeedsResponse || string.IsNullOrWhiteSpace(actor))
        {
            return AuthResponseObservation.None;
        }

        var now = _time.GetUtcNow();
        var window = Window(cfg);
        var signals = new List<AbuseSignal>(2);
        var alerts = new List<AbuseSignal>(1);
        string? outcome = null;

        MaybePrune(now, window, cfg);

        if (request.IsLoginAttempt)
        {
            outcome = ClassifyLogin(statusCode, cfg);
            if (outcome is not null)
            {
                ObserveLogin(request, actor, outcome == "failure", now, window, cfg, signals, alerts);
            }
        }

        if (request.Jwt.IsJwt && request.Jwt.TokenKey is { } tokenKey)
        {
            ObserveToken(request, tokenKey, actor, statusCode, now, window, cfg, signals, alerts);
        }

        if (request.RouteShape is { } shape && request.ResourceId is { } id)
        {
            ObserveResource(request, actor, shape, id, statusCode, now, window, cfg, signals);
        }

        return signals.Count == 0 && alerts.Count == 0 && outcome is null
            ? AuthResponseObservation.None
            : new AuthResponseObservation(signals, alerts, outcome);
    }

    /// <inheritdoc />
    public string? AccountReference(AuthRequestObservation request) =>
        request?.AccountKey is { Length: >= 12 } key ? key[..12].ToLowerInvariant() : null;

    private void ObserveLogin(
        AuthRequestObservation request, string actor, bool failed, DateTimeOffset now, TimeSpan window,
        AuthAbuseOptions cfg, List<AbuseSignal> signals, List<AbuseSignal> alerts)
    {
        var state = GetOrAdd(_actors, actor, cfg);
        if (state is null)
        {
            return;
        }

        var preFlagged = request.PreSignals.Contains(AuthAbuseSignals.BruteForce) ||
                         request.PreSignals.Contains(AuthAbuseSignals.CredentialStuffing);

        lock (state)
        {
            state.LastSeen = now;
            state.Trim(now, window);

            if (!failed)
            {
                // Sucesso logo depois de uma rajada de falhas: a força bruta pode ter funcionado.
                if (state.Failures.Count >= cfg.BruteForceFailuresPerActor)
                {
                    signals.Add(AuthAbuseSignals.BruteForceSuccess);
                }

                return;
            }

            state.AddFailure(now, request.AccountKey);

            // O sinal só é emitido aqui se não saiu antes do backend, para não contar a mesma tentativa duas vezes.
            if (!preFlagged)
            {
                if (state.DistinctFailedAccounts() >= cfg.StuffingDistinctAccountsPerActor)
                {
                    signals.Add(AuthAbuseSignals.CredentialStuffing);
                }
                else if (state.Failures.Count >= cfg.BruteForceFailuresPerActor)
                {
                    signals.Add(AuthAbuseSignals.BruteForce);
                }
            }
        }

        if (request.AccountKey is { } accountKey && GetOrAdd(_accounts, accountKey, cfg) is { } account)
        {
            lock (account)
            {
                account.LastSeen = now;
                if (account.AddFailure(now, actor, window) >= cfg.TargetedAccountDistinctActors && account.AlertedUntil <= now)
                {
                    account.AlertedUntil = now + window;
                    alerts.Add(AuthAbuseSignals.TargetedAccount);
                }
            }
        }

        lock (_globalGate)
        {
            _globalFailures.Enqueue(now);
            while (_globalFailures.Count > 0 && now - _globalFailures.Peek() > TimeSpan.FromMinutes(1))
            {
                _globalFailures.Dequeue();
            }

            while (_globalFailures.Count > 100_000)
            {
                _globalFailures.Dequeue();
            }

            if (_globalFailures.Count >= Math.Max(1, cfg.GlobalLoginFailuresPerMinute) && _globalAlertedUntil <= now)
            {
                _globalAlertedUntil = now + TimeSpan.FromMinutes(10);
                alerts.Add(AuthAbuseSignals.StuffingWave);
            }
        }
    }

    private void ObserveToken(
        AuthRequestObservation request, string tokenKey, string actor, int statusCode, DateTimeOffset now, TimeSpan window,
        AuthAbuseOptions cfg, List<AbuseSignal> signals, List<AbuseSignal> alerts)
    {
        if (statusCode == StatusCodes.Status401Unauthorized)
        {
            // Token vencido rejeitado é rotina de cliente (renovação); só tokens "válidos" rejeitados interessam.
            if (request.Jwt.Expired)
            {
                return;
            }

            var state = GetOrAdd(_actors, actor, cfg);
            if (state is null)
            {
                return;
            }

            lock (state)
            {
                state.LastSeen = now;
                state.Trim(now, window);
                var isNew = !state.RejectedTokens.ContainsKey(tokenKey);
                var count = state.RejectToken(now, tokenKey);
                if (isNew && state.RejectedTokens.Count >= cfg.ForgedTokenRejectionsPerActor &&
                    !request.PreSignals.Contains(AuthAbuseSignals.TokenForgery))
                {
                    signals.Add(AuthAbuseSignals.TokenForgery);
                }

                var replays = Math.Max(1, cfg.RejectedTokenReplaysPerActor);
                if (!isNew && count % replays == 0)
                {
                    signals.Add(AuthAbuseSignals.TokenReplay);
                }
            }

            return;
        }

        if (statusCode is >= 200 and < 400 && GetOrAdd(_tokens, tokenKey, cfg) is { } token)
        {
            lock (token)
            {
                token.LastSeen = now;
                if (token.AddOrigin(now, actor, window) >= Math.Max(2, cfg.MaxOriginsPerToken) && token.AlertedUntil <= now)
                {
                    token.AlertedUntil = now + window;
                    alerts.Add(AuthAbuseSignals.TokenMultiOrigin);
                }
            }
        }
    }

    private void ObserveResource(
        AuthRequestObservation request, string actor, string shape, long id, int statusCode, DateTimeOffset now,
        TimeSpan window, AuthAbuseOptions cfg, List<AbuseSignal> signals)
    {
        if (statusCode is 429 or >= 500)
        {
            return;
        }

        var state = GetOrAdd(_enumeration, EnumerationKey(actor, shape), cfg);
        if (state is null)
        {
            return;
        }

        var denied = statusCode is 401 or 403 or 404;
        lock (state)
        {
            state.LastSeen = now;
            var isNew = state.Add(now, id, denied, window);
            var distinct = state.Ids.Count;
            state.Flagged = distinct >= Math.Max(2, cfg.EnumerationDistinctIds) &&
                            (double)state.DeniedCount() / distinct >= cfg.EnumerationDeniedRatio;
            if (!isNew)
            {
                return;
            }

            if (state.Flagged && denied && !request.PreSignals.Contains(AuthAbuseSignals.ApiEnumeration))
            {
                signals.Add(AuthAbuseSignals.ApiEnumeration);
            }

            // BOLA dedicado: uma corrida de IDs consecutivos com resposta negada é sondagem deliberada, mais específica
            // que a enumeração por volume. Emite uma vez por janela, enquanto a corrida se mantém.
            if (denied && !state.BolaFlagged &&
                state.DeniedRunAround(id, now, window) >= Math.Max(3, cfg.BolaSequentialRun))
            {
                state.BolaFlagged = true;
                signals.Add(AuthAbuseSignals.ApiBola);
            }

            var scrape = Math.Max(2, cfg.EnumerationScrapeIds);
            if (distinct >= scrape && distinct >= state.NextScrapeAlert)
            {
                state.NextScrapeAlert = distinct + scrape;
                signals.Add(AuthAbuseSignals.ApiScrape);
            }
        }
    }

    private static string? ClassifyLogin(int statusCode, AuthAbuseOptions cfg)
    {
        if (statusCode is 429 or >= 500)
        {
            return null;
        }

        if (cfg.LoginSuccessStatusCodes.Count > 0)
        {
            return cfg.LoginSuccessStatusCodes.Contains(statusCode) ? "success" : "failure";
        }

        if (cfg.LoginFailureStatusCodes.Contains(statusCode))
        {
            return "failure";
        }

        return statusCode is >= 200 and < 400 ? "success" : null;
    }

    private static bool IsLoginPath(string path, AuthAbuseOptions cfg)
    {
        var trimmed = path.Length > 1 ? path.TrimEnd('/') : path;
        foreach (var candidate in cfg.LoginPaths)
        {
            if (string.Equals(trimmed, candidate, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Troca segmentos numéricos por <c>{n}</c> e devolve o último ID numérico (ou nada, se não houver). É a chave da
    /// detecção de enumeração: <c>/api/orders/42</c> e <c>/api/orders/43</c> são a mesma rota.
    /// </summary>
    /// <param name="path">Caminho da requisição.</param>
    public static (string? Shape, long? Id) ShapeOf(string path)
    {
        if (path.Length > 512)
        {
            return (null, null);
        }

        var segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        long? id = null;
        var builder = new StringBuilder(path.Length);
        foreach (var segment in segments)
        {
            builder.Append('/');
            if (segment.Length is >= 1 and <= 18 && IsDigits(segment) && long.TryParse(segment, out var value))
            {
                builder.Append("{n}");
                id = value;
            }
            else
            {
                builder.Append(segment.ToLowerInvariant());
            }
        }

        return id is null ? (null, null) : (builder.ToString(), id);
    }

    private static bool IsDigits(string s)
    {
        foreach (var c in s)
        {
            if (c is < '0' or > '9')
            {
                return false;
            }
        }

        return true;
    }

    private static async ValueTask<string?> TryReadAccountAsync(HttpRequest request, AuthAbuseOptions cfg, CancellationToken ct)
    {
        var length = request.ContentLength;
        var max = Math.Clamp(cfg.MaxLoginBodyBytes, 256, 64 * 1024);
        if (length is null or <= 0 || length > max)
        {
            return null;
        }

        var contentType = request.ContentType ?? string.Empty;
        var isJson = JsonContentTypes.Any(t => contentType.Contains(t, StringComparison.OrdinalIgnoreCase));
        var isForm = contentType.StartsWith("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase);
        if (!isJson && !isForm)
        {
            return null;
        }

        request.EnableBuffering();
        var buffer = new byte[(int)length.Value];
        var read = 0;
        try
        {
            while (read < buffer.Length)
            {
                var n = await request.Body.ReadAsync(buffer.AsMemory(read), ct).ConfigureAwait(false);
                if (n == 0)
                {
                    break;
                }

                read += n;
            }
        }
        catch (Exception ex) when (ex is IOException or BadHttpRequestException)
        {
            // Corpo truncado ou conexão encerrada: sem conta, mas a tentativa de login continua sendo contada.
            return null;
        }
        finally
        {
            request.Body.Position = 0;
        }

        return isJson
            ? ReadJsonAccount(buffer.AsSpan(0, read), cfg.AccountFields)
            : ReadFormAccount(Encoding.UTF8.GetString(buffer, 0, read), cfg.AccountFields);
    }

    private static string? ReadJsonAccount(ReadOnlySpan<byte> json, List<string> fields)
    {
        try
        {
            var reader = new Utf8JsonReader(json, new JsonReaderOptions { MaxDepth = 8 });
            while (reader.Read())
            {
                if (reader.TokenType != JsonTokenType.PropertyName || reader.CurrentDepth != 1)
                {
                    continue;
                }

                var name = reader.GetString();
                if (!reader.Read())
                {
                    return null;
                }

                if (name is null || !fields.Contains(name, StringComparer.OrdinalIgnoreCase))
                {
                    if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                    {
                        reader.Skip();
                    }

                    continue;
                }

                var value = reader.TokenType switch
                {
                    JsonTokenType.String => reader.GetString(),
                    JsonTokenType.Number => Encoding.UTF8.GetString(reader.ValueSpan),
                    _ => null,
                };

                if (!string.IsNullOrWhiteSpace(value))
                {
                    return value;
                }
            }
        }
        catch (JsonException)
        {
            return null;
        }

        return null;
    }

    private static string? ReadFormAccount(string body, List<string> fields)
    {
        var form = QueryHelpers.ParseQuery(body);
        foreach (var field in fields)
        {
            foreach (var (key, value) in form)
            {
                if (string.Equals(key, field, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(value.ToString()))
                {
                    return value.ToString();
                }
            }
        }

        return null;
    }

    private string HashAccount(string raw)
    {
        var normalized = raw.Trim().ToLowerInvariant();
        // CPF/telefone com ou sem máscara viram a mesma conta.
        var digits = new string(normalized.Where(char.IsAsciiDigit).ToArray());
        if (digits.Length > 0 && normalized.All(c => char.IsAsciiDigit(c) || c is '.' or '-' or '/' or ' ' or '(' or ')' or '+'))
        {
            normalized = digits;
        }

        var hash = HMACSHA256.HashData(_accountKey, Encoding.UTF8.GetBytes(normalized));
        return Convert.ToHexString(hash, 0, 16);
    }

    private static string EnumerationKey(string actor, string shape) => string.Concat(actor, "|", shape);

    private static TimeSpan Window(AuthAbuseOptions cfg) => TimeSpan.FromSeconds(Math.Max(30, cfg.WindowSeconds));

    private static T? GetOrAdd<T>(ConcurrentDictionary<string, T> table, string key, AuthAbuseOptions cfg)
        where T : class, new()
    {
        if (table.TryGetValue(key, out var existing))
        {
            return existing;
        }

        // Teto de memória: sob uma inundação de chaves novas, para de rastrear em vez de crescer sem limite.
        return table.Count >= Math.Max(1_000, cfg.MaxTrackedKeys) ? null : table.GetOrAdd(key, static _ => new T());
    }

    private void MaybePrune(DateTimeOffset now, TimeSpan window, AuthAbuseOptions cfg)
    {
        var limit = Math.Max(1_000, cfg.MaxTrackedKeys) * 9 / 10;
        if ((_actors.Count < limit && _accounts.Count < limit && _tokens.Count < limit && _enumeration.Count < limit) ||
            Interlocked.Exchange(ref _pruning, 1) == 1)
        {
            return;
        }

        try
        {
            Prune(_actors, now, window, s => s.LastSeen);
            Prune(_accounts, now, window, s => s.LastSeen);
            Prune(_tokens, now, window, s => s.LastSeen);
            Prune(_enumeration, now, window, s => s.LastSeen);
        }
        finally
        {
            Volatile.Write(ref _pruning, 0);
        }
    }

    private static void Prune<T>(ConcurrentDictionary<string, T> table, DateTimeOffset now, TimeSpan window, Func<T, DateTimeOffset> lastSeen)
        where T : class
    {
        foreach (var (key, value) in table)
        {
            if (now - lastSeen(value) > window)
            {
                table.TryRemove(key, out _);
            }
        }
    }

    private sealed class ActorAuthState
    {
        public DateTimeOffset LastSeen { get; set; }

        public Queue<(DateTimeOffset At, string? Account)> Failures { get; } = new();

        public Dictionary<string, (DateTimeOffset LastAt, int Count)> RejectedTokens { get; } = new(StringComparer.Ordinal);

        public void Trim(DateTimeOffset now, TimeSpan window)
        {
            while (Failures.Count > 0 && now - Failures.Peek().At > window)
            {
                Failures.Dequeue();
            }

            if (RejectedTokens.Count > 0)
            {
                foreach (var (key, value) in RejectedTokens)
                {
                    if (now - value.LastAt > window)
                    {
                        RejectedTokens.Remove(key);
                    }
                }
            }
        }

        public void AddFailure(DateTimeOffset now, string? account)
        {
            if (Failures.Count >= 1024)
            {
                Failures.Dequeue();
            }

            Failures.Enqueue((now, account));
        }

        public int DistinctFailedAccounts()
        {
            if (Failures.Count == 0)
            {
                return 0;
            }

            var set = new HashSet<string>(StringComparer.Ordinal);
            foreach (var (_, account) in Failures)
            {
                if (account is not null)
                {
                    set.Add(account);
                }
            }

            return set.Count;
        }

        public int RejectToken(DateTimeOffset now, string tokenKey)
        {
            var count = RejectedTokens.TryGetValue(tokenKey, out var existing) ? existing.Count + 1 : 1;
            if (count == 1 && RejectedTokens.Count >= 256)
            {
                return count;
            }

            RejectedTokens[tokenKey] = (now, count);
            return count;
        }
    }

    private sealed class AccountState
    {
        private readonly Queue<(DateTimeOffset At, string Actor)> _failures = new();

        public DateTimeOffset LastSeen { get; set; }

        public DateTimeOffset AlertedUntil { get; set; }

        public int AddFailure(DateTimeOffset now, string actor, TimeSpan window)
        {
            while (_failures.Count > 0 && (now - _failures.Peek().At > window || _failures.Count >= 512))
            {
                _failures.Dequeue();
            }

            _failures.Enqueue((now, actor));
            var set = new HashSet<string>(StringComparer.Ordinal);
            foreach (var (_, a) in _failures)
            {
                set.Add(a);
            }

            return set.Count;
        }
    }

    private sealed class TokenState
    {
        private readonly Dictionary<string, DateTimeOffset> _origins = new(StringComparer.Ordinal);

        public DateTimeOffset LastSeen { get; set; }

        public DateTimeOffset AlertedUntil { get; set; }

        public int AddOrigin(DateTimeOffset now, string actor, TimeSpan window)
        {
            foreach (var (origin, at) in _origins)
            {
                if (now - at > window)
                {
                    _origins.Remove(origin);
                }
            }

            if (_origins.Count < 64 || _origins.ContainsKey(actor))
            {
                _origins[actor] = now;
            }

            return _origins.Count;
        }
    }

    private sealed class EnumerationState
    {
        public DateTimeOffset LastSeen { get; set; }

        public Dictionary<long, (DateTimeOffset At, bool Denied)> Ids { get; } = new();

        public bool Flagged { get; set; }

        public int NextScrapeAlert { get; set; }

        public bool BolaFlagged { get; set; }

        private DateTimeOffset _lastPruned;

        public bool Add(DateTimeOffset now, long id, bool denied, TimeSpan window)
        {
            // Poda periódica (no máximo a cada 1/10 da janela): IDs fora da janela não contam mais.
            if (now - _lastPruned >= window / 10)
            {
                _lastPruned = now;
                foreach (var (key, value) in Ids)
                {
                    if (now - value.At > window)
                    {
                        Ids.Remove(key);
                    }
                }

                if (Ids.Count < NextScrapeAlert - 1)
                {
                    NextScrapeAlert = 0;
                }

                // Sem nenhum ID negado restante na janela, rearma o alerta de BOLA para uma corrida futura.
                if (BolaFlagged && DeniedCount() == 0)
                {
                    BolaFlagged = false;
                }
            }

            var isNew = !Ids.ContainsKey(id);
            if (isNew && Ids.Count >= 2048)
            {
                return false;
            }

            Ids[id] = (now, denied);
            return isNew;
        }

        public int DeniedCount()
        {
            var denied = 0;
            foreach (var (_, value) in Ids)
            {
                if (value.Denied)
                {
                    denied++;
                }
            }

            return denied;
        }

        /// <summary>
        /// Comprimento da corrida de IDs consecutivos <b>negados</b> e dentro da janela que passa por <paramref name="id"/>
        /// (ex.: 1001,1002,1003 → 3). Zero se o próprio ID não estiver negado ou fora da janela. Limitado pela contagem de
        /// IDs distintos (com teto rígido), então o custo é proporcional ao tamanho da corrida.
        /// </summary>
        public int DeniedRunAround(long id, DateTimeOffset now, TimeSpan window)
        {
            if (!Ids.TryGetValue(id, out var self) || !self.Denied || now - self.At > window)
            {
                return 0;
            }

            var run = 1;
            for (var v = id - 1; Ids.TryGetValue(v, out var e) && e.Denied && now - e.At <= window; v--)
            {
                if (++run >= 100_000)
                {
                    break;
                }
            }

            for (var v = id + 1; Ids.TryGetValue(v, out var e) && e.Denied && now - e.At <= window; v++)
            {
                if (++run >= 100_000)
                {
                    break;
                }
            }

            return run;
        }
    }
}
