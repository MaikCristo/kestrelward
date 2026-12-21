namespace KestrelWard.Core.Rules;

using KestrelWard.Core.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Executa a validação do catálogo de Canary Traps no startup da aplicação, registrando os achados no log e,
/// opcionalmente, abortando a inicialização (fail-fast) quando há erros que quebram a deception.
/// </summary>
/// <remarks>
/// <para><b>Papel na Arquitetura:</b> fecha o ciclo de validação no momento do deploy — uma regra malformada deixa
/// de ser um problema silencioso e passa a ser visível (ou bloqueante) no boot. Executa apenas uma vez, no startup;
/// não há I/O no hot-path HTTP.</para>
/// </remarks>
public sealed class RuleValidationStartupService : IHostedService
{
    private readonly ICanaryRuleProvider _ruleProvider;
    private readonly ICanaryRuleValidator _validator;
    private readonly IOptions<KestrelWardOptions> _options;
    private readonly ILogger<RuleValidationStartupService> _logger;

    /// <summary>Inicializa o serviço de validação de regras no startup.</summary>
    public RuleValidationStartupService(
        ICanaryRuleProvider ruleProvider,
        ICanaryRuleValidator validator,
        IOptions<KestrelWardOptions> options,
        ILogger<RuleValidationStartupService> logger)
    {
        _ruleProvider = ruleProvider ?? throw new ArgumentNullException(nameof(ruleProvider));
        _validator = validator ?? throw new ArgumentNullException(nameof(validator));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <inheritdoc />
    public Task StartAsync(CancellationToken cancellationToken)
    {
        var opts = _options.Value;
        if (!opts.ValidateRulesOnStartup)
        {
            return Task.CompletedTask;
        }

        var rules = _ruleProvider.GetRules();
        var report = _validator.Validate(rules);

        foreach (var finding in report.Findings)
        {
            if (finding.Severity == RuleFindingSeverity.Error)
            {
                _logger.LogError(
                    "[KestrelWard][RuleVal] {Code} regra '{RuleId}': {Message}",
                    finding.Code, finding.RuleId, finding.Message);
            }
            else
            {
                _logger.LogWarning(
                    "[KestrelWard][RuleVal] {Code} regra '{RuleId}': {Message}",
                    finding.Code, finding.RuleId, finding.Message);
            }
        }

        if (report.IsValid)
        {
            _logger.LogInformation(
                "[KestrelWard][RuleVal] {Count} regra(s) Canary Trap validadas sem problemas.", rules.Count);
        }
        else
        {
            _logger.LogWarning(
                "[KestrelWard][RuleVal] Validação concluída: {Errors} erro(s), {Warnings} aviso(s) em {Count} regra(s).",
                report.ErrorCount, report.WarningCount, rules.Count);
        }

        if (opts.ThrowOnInvalidRulesAtStartup && report.HasErrors)
        {
            throw new InvalidOperationException(
                $"KestrelWard: validação de regras de deception falhou com {report.ErrorCount} erro(s). " +
                "Corrija as Canary Traps ou desative KestrelWard:ThrowOnInvalidRulesAtStartup.");
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
