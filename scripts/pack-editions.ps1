<#
.SYNOPSIS
    Empacota o KestrelWard.Core como pacote NuGet (.nupkg) pronto para consumo em qualquer aplicacao .NET 8/9/10.
.EXAMPLE
    .\scripts\pack-editions.ps1
#>
[CmdletBinding()]
param(
    [string]$OutputDir = (Join-Path (Split-Path -Parent $PSScriptRoot) "artifacts\nuget")
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$coreProj = Join-Path $repoRoot "src\KestrelWard.Core\KestrelWard.Core.csproj"

if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
}

Write-Host "=== Empacotando KestrelWard.Core (Edicao Defense / NuGet) ===" -ForegroundColor Cyan
dotnet pack $coreProj -c Release -o $OutputDir --no-restore
if ($LASTEXITCODE -ne 0) {
    throw "Falha ao empacotar KestrelWard.Core (ExitCode=$LASTEXITCODE)."
}

Get-ChildItem $OutputDir -Filter "*.nupkg" | ForEach-Object {
    Write-Host "  [OK] Pacote gerado: $($_.FullName)" -ForegroundColor Green
}
