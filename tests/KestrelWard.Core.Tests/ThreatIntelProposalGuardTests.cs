namespace KestrelWard.Core.Tests;

using System;
using System.Linq;
using FluentAssertions;
using KestrelWard.Core.Detection;
using Xunit;

/// <summary>
/// Etapa 13 — portão de aprovação humana no próprio motor: uma família de assinatura com <c>status: proposed</c>
/// (vinda de threat-intel) NÃO pode ser carregada no catálogo vivo. Só a promoção humana (status 'approved' ou
/// ausência do campo) a libera. Isto é a garantia de que nada vindo da web se aplica sozinho.
/// </summary>
public sealed class ThreatIntelProposalGuardTests
{
    private const string ProposedYaml = """
catalog_version: 1
status: proposed
family: KW-SIG-INTEL
category: 'Threat Intel (proposta)'
cwe: CWE-506
mitre: T1505.003
severity: 4
target: url
rules:
  - { id: KW-SIG-INTEL-0001, phrase: '/panel/gate.php', pl: 1 }
""";

    private const string ApprovedYaml = """
catalog_version: 1
status: approved
family: KW-SIG-INTEL
category: 'Threat Intel'
cwe: CWE-506
mitre: T1505.003
severity: 4
target: url
rules:
  - { id: KW-SIG-INTEL-0001, phrase: '/panel/gate.php', pl: 1 }
""";

    private const string NoStatusYaml = """
catalog_version: 1
family: KW-SIG-INTEL
category: 'Threat Intel'
cwe: CWE-506
mitre: T1505.003
severity: 4
target: url
rules:
  - { id: KW-SIG-INTEL-0001, phrase: '/panel/gate.php', pl: 1 }
""";

    [Fact]
    public void Proposed_family_is_refused_by_the_engine()
    {
        var act = () => SignatureCatalog.FromYaml(ProposedYaml);

        act.Should().Throw<SignatureCatalogException>()
            .Which.Message.Should().Contain("aprovação humana");
    }

    [Theory]
    [InlineData("status: draft")]
    [InlineData("status: review")]
    [InlineData("status: anything-but-approved")]
    public void Any_non_approved_status_is_refused(string statusLine)
    {
        var yaml = ProposedYaml.Replace("status: proposed", statusLine, StringComparison.Ordinal);

        var act = () => SignatureCatalog.FromYaml(yaml);

        act.Should().Throw<SignatureCatalogException>();
    }

    [Fact]
    public void Promoted_family_with_status_approved_loads()
    {
        var catalog = SignatureCatalog.FromYaml(ApprovedYaml);

        catalog.Families.Should().Contain("KW-SIG-INTEL");
        catalog.Rules.Should().ContainSingle(r => r.Id == "KW-SIG-INTEL-0001");
    }

    [Fact]
    public void Family_without_status_field_loads_as_before()
    {
        var catalog = SignatureCatalog.FromYaml(NoStatusYaml);

        catalog.Rules.Should().ContainSingle(r => r.Id == "KW-SIG-INTEL-0001");
    }

    [Fact]
    public void Built_in_catalog_still_loads_and_has_no_proposed_families()
    {
        // Garante que o guardião não quebrou o catálogo embutido (nenhuma família embutida é 'proposed').
        var builtIn = SignatureCatalog.BuiltIn;

        builtIn.Rules.Should().NotBeEmpty();
        builtIn.Families.Should().NotBeEmpty();
    }
}
