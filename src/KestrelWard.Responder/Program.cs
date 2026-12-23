namespace KestrelWard.Responder;

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using KestrelWard.Core.Workload;
using KestrelWard.Responder.Adapters;

/// <summary>
/// Ponto de entrada do <c>KestrelWard.Responder</c>: API de pedidos e aprovação, mais comandos de apoio
/// (<c>keygen</c>, <c>approver-token</c>, <c>verify-audit</c>).
/// </summary>
public static class ResponderApp
{
    /// <summary>Executa um comando de apoio ou sobe o serviço.</summary>
    public static async Task<int> Main(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        if (args.Length > 0)
        {
            switch (args[0])
            {
                case "keygen":
                    return KeyGen(args.Skip(1).ToArray());
                case "approver-token":
                    return ApproverToken(args.Skip(1).ToArray());
                case "verify-audit":
                    return VerifyAudit(args.Skip(1).ToArray());
            }
        }

        var app = Create(args);
        await app.RunAsync();
        return 0;
    }

    /// <summary>Monta o serviço. <paramref name="configure"/> permite trocar serviços (testes).</summary>
    public static WebApplication Create(string[] args, Action<WebApplicationBuilder>? configure = null)
    {
        var builder = WebApplication.CreateBuilder(args);
        builder.Services.AddOptions<ResponderOptions>().Bind(builder.Configuration.GetSection(ResponderOptions.SectionName));
        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddSingleton<AuditLog>();
        builder.Services.AddSingleton<ResponderNotifier>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<ResponderNotifier>());
        builder.Services.AddSingleton<IWorkloadAdapter, CloudRunAdapter>();
        builder.Services.AddSingleton<IWorkloadAdapter, KubernetesAdapter>();
        builder.Services.AddSingleton<IWorkloadAdapter>(sp => new LazyDockerAdapter(sp));
        builder.Services.AddSingleton<ContainmentService>();
        builder.Services.AddHostedService<ResponderMaintenance>();
        configure?.Invoke(builder);

        var app = builder.Build();
        MapEndpoints(app);

        var service = app.Services.GetRequiredService<ContainmentService>();
        var opts = app.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<ResponderOptions>>().Value;
        app.Logger.LogWarning(
            "[Responder] Modo {Mode}, aprovação {Approval}, {Emitters} emissor(es) confiável(is), teto {Max}/h, TTL {Ttl} min, freio {Kill}.",
            opts.ExecutionMode, opts.Approval, service.TrustedEmitters, opts.MaxContainmentsPerHour, opts.ContainmentTtlMinutes,
            service.KillSwitchEngaged ? "LIGADO" : "desligado");
        return app;
    }

    /// <summary>Registra os endpoints.</summary>
    public static void MapEndpoints(WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);

        // Saúde mínima: não revela modo nem política (o emissor pode estar comprometido).
        app.MapGet("/healthz", () => Json(new { status = "ok" }, 200));

        app.MapPost("/" + WorkloadContainmentEmitter.RequestsPath, async (HttpContext ctx, ContainmentService service) =>
        {
            var opts = ctx.RequestServices.GetRequiredService<Microsoft.Extensions.Options.IOptions<ResponderOptions>>().Value;
            var body = await ReadBodyAsync(ctx.Request, opts.MaxRequestBytes, ctx.RequestAborted);
            var result = await service.SubmitAsync(
                body ?? new byte[opts.MaxRequestBytes + 1],
                ctx.Request.Headers[ContainmentSigning.HeaderName].ToString(),
                RemoteIp(ctx),
                ctx.RequestAborted);

            // Ao emissor só volta o essencial: nada de plano, alvo resolvido ou política.
            return Json(new { code = result.Code, case_id = result.Case?.Id }, result.StatusCode);
        });

        var cases = app.MapGroup("/v1").AddEndpointFilter(async (context, next) =>
        {
            var http = context.HttpContext;
            var service = http.RequestServices.GetRequiredService<ContainmentService>();
            var ip = RemoteIp(http);
            var (approver, limited) = service.AuthenticateApprover(http.Request.Headers.Authorization.ToString(), ip);
            if (approver is null)
            {
                await service.AuditApproverDeniedAsync(ip, http.Request.Path.Value ?? string.Empty, limited, http.RequestAborted);
                return Json(new { code = limited ? "rate_limited" : "unauthorized" }, limited ? 429 : 401);
            }

            http.Items["kw.approver"] = approver;
            return await next(context);
        });

        cases.MapGet("/status", (ContainmentService service, Microsoft.Extensions.Options.IOptions<ResponderOptions> options) =>
            Json(new
            {
                mode = options.Value.ExecutionMode.ToString(),
                approval = options.Value.Approval.ToString(),
                trusted_emitters = service.TrustedEmitters,
                kill_switch = service.KillSwitchEngaged,
                max_containments_per_hour = options.Value.MaxContainmentsPerHour,
                ttl_minutes = options.Value.ContainmentTtlMinutes,
            }, 200));

        cases.MapGet("/cases", (string? status, ContainmentService service) =>
            Enum.TryParse<CaseStatus>(status, ignoreCase: true, out var parsed)
                ? Json(service.List(parsed), 200)
                : Json(service.List(), 200));

        cases.MapGet("/cases/{id}", (string id, ContainmentService service) =>
            service.Get(id) is { } c ? Json(c, 200) : Json(new { code = "case_not_found" }, 404));

        cases.MapPost("/cases/{id}/approve", async (string id, HttpContext ctx, ContainmentService service) =>
            ToHttp(await service.ApproveAsync(id, (string)ctx.Items["kw.approver"]!, ctx.RequestAborted)));

        cases.MapPost("/cases/{id}/reject", async (string id, HttpContext ctx, ContainmentService service) =>
            ToHttp(await service.RejectCaseAsync(id, (string)ctx.Items["kw.approver"]!, ctx.RequestAborted)));

        cases.MapPost("/cases/{id}/release", async (string id, HttpContext ctx, ContainmentService service) =>
            ToHttp(await service.ReleaseAsync(id, (string)ctx.Items["kw.approver"]!, ctx.RequestAborted)));
    }

    private static IResult ToHttp(ResponderResult result) =>
        Json(new { code = result.Code, @case = result.Case }, result.StatusCode);

    private static readonly JsonSerializerOptions ApiJson = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    /// <summary>
    /// Serializa para texto e escreve: evita a serialização direta no PipeWriter da resposta, que muda de requisito entre
    /// versões do runtime (e quebra no TestServer do .NET 8 rodando sobre o runtime 10).
    /// </summary>
    private static IResult Json(object payload, int status) =>
        Results.Text(JsonSerializer.Serialize(payload, ApiJson), "application/json", System.Text.Encoding.UTF8, status);

    private static string RemoteIp(HttpContext ctx) => ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";

    /// <summary>Lê o corpo até o teto; <c>null</c> se passar do teto.</summary>
    private static async Task<byte[]?> ReadBodyAsync(HttpRequest request, int max, CancellationToken ct)
    {
        if (request.ContentLength > max)
        {
            return null;
        }

        using var buffer = new MemoryStream();
        var chunk = new byte[4096];
        int read;
        while ((read = await request.Body.ReadAsync(chunk, ct)) > 0)
        {
            if (buffer.Length + read > max)
            {
                return null;
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    private static int KeyGen(string[] args)
    {
        var emitter = Arg(args, "--emitter-id") ?? "my-app";
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var privatePem = key.ExportPkcs8PrivateKeyPem();
        var publicPem = key.ExportSubjectPublicKeyInfoPem();
        Console.WriteLine($"# Par ECDSA P-256 do emissor '{emitter}'.");
        Console.WriteLine("# PRIVADA: só no app emissor, por variável de ambiente/Secret Manager. Nunca no repositório.");
        Console.WriteLine(privatePem);
        Console.WriteLine("# PÚBLICA: na política do Responder (Responder:Emitters:N:PublicKeyPem).");
        Console.WriteLine(publicPem);
        return 0;
    }

    private static int ApproverToken(string[] args)
    {
        var name = Arg(args, "--name") ?? "soc-oncall";
        var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token))).ToLowerInvariant();
        Console.WriteLine($"# Aprovador '{name}'. Entregue o TOKEN só a essa pessoa (cofre de senhas); ele não é guardado em lugar nenhum.");
        Console.WriteLine($"TOKEN={token}");
        Console.WriteLine("# Na configuração do Responder vai só o hash:");
        Console.WriteLine($"Responder__Approvers__0__Name={name}");
        Console.WriteLine($"Responder__Approvers__0__TokenSha256={hash}");
        return 0;
    }

    private static int VerifyAudit(string[] args)
    {
        if (args.Length == 0 || !File.Exists(args[0]))
        {
            Console.Error.WriteLine("uso: KestrelWard.Responder verify-audit <arquivo.jsonl>");
            return 2;
        }

        var result = AuditLog.Verify(args[0]);
        Console.WriteLine(result.Valid
            ? $"OK: {result.Lines} linha(s), cabeça {result.HeadHash}"
            : $"QUEBRADA na linha {result.FirstBrokenLine} de {result.Lines}");
        return result.Valid ? 0 : 1;
    }

    private static string? Arg(string[] args, string name)
    {
        var i = Array.IndexOf(args, name);
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }

    /// <summary>Cria o adaptador Docker só no primeiro uso (o endpoint pode não existir no host).</summary>
    private sealed class LazyDockerAdapter : IWorkloadAdapter
    {
        private readonly Lazy<DockerAdapter> _inner;

        public LazyDockerAdapter(IServiceProvider sp) =>
            _inner = new Lazy<DockerAdapter>(() => ActivatorUtilities.CreateInstance<DockerAdapter>(sp));

        public string Platform => Platforms.Docker;

        public Task<IsolationPlan> PlanAsync(IsolationTarget target, CancellationToken ct) => _inner.Value.PlanAsync(target, ct);

        public Task<AdapterResult> IsolateAsync(IsolationPlan plan, CancellationToken ct) => _inner.Value.IsolateAsync(plan, ct);

        public Task<AdapterResult> ReleaseAsync(IReadOnlyDictionary<string, string> state, CancellationToken ct) => _inner.Value.ReleaseAsync(state, ct);
    }
}
