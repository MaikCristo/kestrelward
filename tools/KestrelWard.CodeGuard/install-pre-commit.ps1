<#
.SYNOPSIS
    Instala o hook Git pre-commit do KestrelWard.CodeGuard em qualquer repositorio local.
.EXAMPLE
    .\tools\KestrelWard.CodeGuard\install-pre-commit.ps1 -TargetRepo "C:\verb"
#>
[CmdletBinding()]
param(
    [string]$TargetRepo = (Get-Location).Path
)

$ErrorActionPreference = "Stop"
$scanner = Join-Path $PSScriptRoot "scanner.py"
python $scanner --path $TargetRepo --install-hook
exit $LASTEXITCODE
