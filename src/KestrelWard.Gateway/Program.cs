using KestrelWard.Core.Extensions;

var builder = WebApplication.CreateBuilder(args);

// Hardening básico de borda: suprime o cabeçalho "Server: Kestrel" (OWASP Information Disclosure)
builder.WebHost.ConfigureKestrel(options =>
{
    options.AddServerHeader = false;
});

// 1. Motor de Cyber Deception, Canary Credentials, ML Feature Extractor e Telemetria OCSF
builder.Services.AddKestrelWard(builder.Configuration);

// 2. Proxy Reverso Agnóstico (YARP) capaz de proteger qualquer backend (Java, Node, Python, Go, .NET)
builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"));

var app = builder.Build();

// Health probe leve do próprio Gateway (não encaminhado ao upstream)
app.MapGet("/healthz", () => Results.Ok(new
{
    service = "KestrelWard.Gateway",
    status = "healthy",
    timestamp = DateTimeOffset.UtcNow
}));

// Aplica o pipeline de defesa ativa e deception ANTES de encaminhar qualquer requisição ao backend
app.UseKestrelWard();

// Encaminha tráfego legítimo restante para o backend configurado no appsettings.json
app.MapReverseProxy();

app.Run();

/// <summary>
/// Ponto de entrada parcial exposto para testes de integração com <c>WebApplicationFactory</c>.
/// </summary>
public partial class Program;
