#!/usr/bin/env python3
"""
KestrelWard.CodeGuard — Pacote Avulso Shift-Left SAST (Pré-Commit & Pull Request).

Analisa código-fonte antes do `git commit` ou merge contra regras declarativas OWASP Top 10 / ASVS / CWE,
bloqueando regressões críticas com diagnóstico claro (arquivo, linha, CWE, severidade e correção) e suporte
a saída em texto, JSON e SARIF 2.1.0 (integração nativa com GitHub Code Scanning).
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import stat
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
IGNORE_MARKERS = ("kestrelward:ignore", "gitleaks:allow")
EXCLUDED_DIRS = {
    ".git",
    ".vs",
    ".venv",
    "venv",
    "node_modules",
    "bin",
    "obj",
    "__pycache__",
    "TestResults",
    "dist",
    "build",
}


@dataclass(frozen=True)
class SastRule:
    id: str
    title: str
    severity: str
    cwe: str
    owasp: str
    extensions: tuple[str, ...]
    pattern: str
    remediation: str


@dataclass(frozen=True)
class SastFinding:
    rule_id: str
    title: str
    severity: str
    cwe: str
    owasp: str
    file: str
    line: int
    snippet: str
    remediation: str


BUILTIN_RULES: tuple[SastRule, ...] = (
    SastRule(
        id="KW-SAST-001",
        title="Credencial ou senha hardcoded em código-fonte",
        severity="Critical",
        cwe="CWE-798",
        owasp="A07:2021-Identification and Authentication Failures",
        extensions=(".cs", ".py", ".js", ".ts", ".java", ".json", ".yaml", ".yml"),
        pattern=r"""(?i)(password|passwd|senha|api_?secret|jwt_?secret|client_?secret)\s*[:=]\s*["'][^"'{}\$]{8,}["']""",
        remediation="Remova o segredo do código e injete via Secret Manager, user-secrets ou variáveis de ambiente.",
    ),
    SastRule(
        id="KW-SAST-002",
        title="Validação de certificado TLS/SSL desabilitada",
        severity="Critical",
        cwe="CWE-295",
        owasp="A02:2021-Cryptographic Failures",
        extensions=(".cs", ".py", ".js", ".ts", ".java", ".json", ".yaml", ".yml"),
        pattern=r"(?i)(Trust\s*Server\s*Certificate\s*=\s*true|SslMode\s*=\s*Disable|verify\s*=\s*False|rejectUnauthorized\s*:\s*false|DangerousAcceptAnyServerCertificateValidator)",
        remediation="Exija TLS estrito (`SslMode=Require/VerifyFull`, `verify=True`, `rejectUnauthorized: true`).",
    ),
    SastRule(
        id="KW-SAST-003",
        title="Possível SQL Injection por interpolação/concatenação direta",
        severity="Critical",
        cwe="CWE-89",
        owasp="A03:2021-Injection",
        extensions=(".cs", ".py", ".js", ".ts", ".java"),
        pattern=r"""(?i)(FromSqlRaw\s*\(\s*\$|ExecuteSqlRaw\s*\(\s*\$|execute\s*\(\s*f["']\s*(SELECT|INSERT|UPDATE|DELETE))""",
        remediation="Use consultas parametrizadas (`FromSqlInterpolated` ou parâmetros nomeados).",
    ),
    SastRule(
        id="KW-SAST-004",
        title="CORS excessivamente permissivo com credenciais ou curinga",
        severity="High",
        cwe="CWE-942",
        owasp="A05:2021-Security Misconfiguration",
        extensions=(".cs", ".py", ".js", ".ts", ".java"),
        pattern=r"""(?i)(AllowAnyOrigin\s*\(\s*\)\s*\.\s*AllowCredentials|Access-Control-Allow-Origin["']?\s*[:=,]\s*["']\*["'])""",
        remediation="Restrinja explicitamente origens permitidas (`WithOrigins(...)`) sem wildcard com credenciais.",
    ),
    SastRule(
        id="KW-SAST-005",
        title="Desserialização insegura detectada",
        severity="High",
        cwe="CWE-502",
        owasp="A08:2021-Software and Data Integrity Failures",
        extensions=(".cs", ".py", ".java"),
        pattern=r"(?i)(BinaryFormatter|pickle\.loads\s*\(|yaml\.load\s*\([^\)]*\)(?!.*SafeLoader))",
        remediation="Use `System.Text.Json`, `json.loads` ou `yaml.safe_load`.",
    ),
    SastRule(
        id="KW-SAST-006",
        title="Algoritmo criptográfico fraco (MD5 ou SHA-1)",
        severity="Medium",
        cwe="CWE-327",
        owasp="A02:2021-Cryptographic Failures",
        extensions=(".cs", ".py", ".js", ".ts", ".java"),
        pattern=r"(?i)(MD5\.Create\s*\(|SHA1\.Create\s*\(|hashlib\.(md5|sha1)\s*\()",
        remediation="Use Argon2id/PBKDF2-SHA256 para senhas e SHA-256/512 para hashes criptográficos.",
    ),
    SastRule(
        id="KW-SAST-007",
        title="Container Docker configurado para rodar como usuário root",
        severity="High",
        cwe="CWE-250",
        owasp="A05:2021-Security Misconfiguration",
        extensions=("Dockerfile",),
        pattern=r"^\s*USER\s+root\s*$",
        remediation="Execute o container com usuário não-privilegiado (`USER $APP_UID` ou `USER nonroot`).",
    ),
    SastRule(
        id="KW-SAST-008",
        title="Fallback de TenantId padrão hardcoded detectado em camada Web",
        severity="Critical",
        cwe="CWE-862",
        owasp="A01:2021-Broken Access Control",
        extensions=(".razor", ".cs"),
        pattern=r"11111111-1111-1111-1111-111111111111",
        remediation="Resolva TenantId exclusivamente das claims assinadas do JWT do usuário autenticado.",
    ),
)


def load_rules(rules_path: Path | None) -> list[SastRule]:
    if rules_path and rules_path.is_file():
        try:
            import yaml  # type: ignore[import-untyped]

            raw = yaml.safe_load(rules_path.read_text(encoding="utf-8")) or {}
            loaded = [
                SastRule(
                    id=str(r["id"]),
                    title=str(r["title"]),
                    severity=str(r.get("severity", "Medium")),
                    cwe=str(r.get("cwe", "CWE-000")),
                    owasp=str(r.get("owasp", "OWASP")),
                    extensions=tuple(r.get("extensions", [])),
                    pattern=str(r["pattern"]),
                    remediation=str(r.get("remediation", "")),
                )
                for r in raw.get("rules", [])
            ]
            if loaded:
                return loaded
        except ImportError:
            pass
    return list(BUILTIN_RULES)


def _file_matches_extensions(path: Path, extensions: tuple[str, ...]) -> bool:
    if not extensions:
        return True
    name = path.name
    suffix = path.suffix.lower()
    return any(
        (ext.startswith(".") and suffix == ext.lower()) or (not ext.startswith(".") and name.startswith(ext))
        for ext in extensions
    )


def _collect_staged_files(repo_dir: Path) -> list[Path]:
    proc = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return []
    files: list[Path] = []
    for rel in proc.stdout.splitlines():
        candidate = (repo_dir / rel.strip()).resolve()
        if candidate.is_file():
            files.append(candidate)
    return files


def _collect_all_files(root: Path, exclude_tests: bool) -> list[Path]:
    collected: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d
            for d in dirnames
            if d not in EXCLUDED_DIRS and (not exclude_tests or d.lower() not in ("tests", "test", "rules"))
        ]
        for fname in filenames:
            p = Path(dirpath) / fname
            if p.name == "scanner.py" and p.parent.name == "KestrelWard.CodeGuard":
                continue
            collected.append(p)
    return collected


def scan_files(
    files: list[Path],
    rules: list[SastRule],
    base_dir: Path,
) -> tuple[list[SastFinding], int]:
    compiled = [(rule, re.compile(rule.pattern)) for rule in rules]
    findings: list[SastFinding] = []
    scanned = 0

    for file_path in files:
        applicable = [(r, rx) for r, rx in compiled if _file_matches_extensions(file_path, r.extensions)]
        if not applicable:
            continue

        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        scanned += 1
        try:
            rel_path = str(file_path.resolve().relative_to(base_dir.resolve())).replace("\\", "/")
        except ValueError:
            rel_path = str(file_path)

        for lineno, line in enumerate(text.splitlines(), start=1):
            if any(marker in line for marker in IGNORE_MARKERS):
                continue
            for rule, regex in applicable:
                if regex.search(line):
                    findings.append(
                        SastFinding(
                            rule_id=rule.id,
                            title=rule.title,
                            severity=rule.severity,
                            cwe=rule.cwe,
                            owasp=rule.owasp,
                            file=rel_path,
                            line=lineno,
                            snippet=line.strip()[:140],
                            remediation=rule.remediation,
                        )
                    )

    return findings, scanned


def to_sarif(findings: list[SastFinding]) -> dict[str, Any]:
    level_map = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "KestrelWard.CodeGuard",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/MaikCristo/kestrelward",
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": level_map.get(f.severity, "warning"),
                        "message": {"text": f"{f.title} ({f.cwe}). Correção: {f.remediation}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file},
                                    "region": {"startLine": f.line},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }


def install_git_pre_commit_hook(target_repo: Path) -> int:
    git_hooks_dir = target_repo / ".git" / "hooks"
    if not git_hooks_dir.is_dir():
        print(f"[ERRO] Diretório .git/hooks não encontrado em '{target_repo}'.", file=sys.stderr)
        return 1

    hook_path = git_hooks_dir / "pre-commit"
    scanner_abs = Path(__file__).resolve()
    hook_script = (
        "#!/bin/sh\n"
        "# KestrelWard.CodeGuard — Pre-Commit Security Gate\n"
        f"python \"{scanner_abs}\" --path \"{target_repo.resolve()}\" --staged --fail-on High\n"
        "exit $?\n"
    )
    hook_path.write_text(hook_script, encoding="utf-8", newline="\n")
    try:
        current_mode = hook_path.stat().st_mode
        hook_path.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass
    print(f"[OK] Git pre-commit hook KestrelWard.CodeGuard instalado em: {hook_path}")
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="kestrelward-codeguard",
        description="KestrelWard.CodeGuard — Analisador Estático SAST Pré-Commit / PR (OWASP & CWE).",
    )
    parser.add_argument("--path", type=Path, default=Path.cwd(), help="Diretório raiz do projeto a auditar.")
    parser.add_argument("--staged", action="store_true", help="Escaneia apenas arquivos em staging (`git diff --cached`).")
    parser.add_argument("--include-tests", action="store_true", help="Inclui diretórios tests/ na varredura.")
    parser.add_argument(
        "--rules",
        type=Path,
        default=REPO_ROOT / "rules" / "codeguard" / "owasp-default-rules.yaml",
        help="Caminho opcional para arquivo YAML de regras SAST.",
    )
    parser.add_argument("--fail-on", choices=["Low", "Medium", "High", "Critical"], default="High")
    parser.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--install-hook", action="store_true", help="Instala o hook `.git/hooks/pre-commit` em `--path`.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    target_path = args.path.resolve()

    if args.install_hook:
        return install_git_pre_commit_hook(target_path)

    rules = load_rules(args.rules)
    files = _collect_staged_files(target_path) if args.staged else _collect_all_files(target_path, exclude_tests=not args.include_tests)
    findings, scanned = scan_files(files, rules, target_path)

    threshold = SEVERITY_ORDER[args.fail_on]
    blocking = [f for f in findings if SEVERITY_ORDER.get(f.severity, 0) >= threshold]

    if args.format == "sarif":
        rendered = json.dumps(to_sarif(findings), indent=2, ensure_ascii=False)
    elif args.format == "json":
        payload = {
            "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "target": str(target_path),
            "mode": "staged" if args.staged else "full",
            "summary": {
                "files_scanned": scanned,
                "total_findings": len(findings),
                "blocking_findings": len(blocking),
                "fail_on": args.fail_on,
            },
            "findings": [asdict(f) for f in findings],
        }
        rendered = json.dumps(payload, indent=2, ensure_ascii=False)
    else:
        lines = [
            f"=== KestrelWard.CodeGuard SAST ({'PRE-COMMIT STAGED' if args.staged else 'FULL SCAN'}) ===",
            f"Alvo: {target_path} | Arquivos analisados: {scanned} | Achados: {len(findings)} | Bloqueantes (>={args.fail_on}): {len(blocking)}",
        ]
        for f in findings:
            lines.append(f"  [{f.severity.upper()}] {f.rule_id} ({f.cwe}) -> {f.file}:{f.line}")
            lines.append(f"      Problema : {f.title}")
            lines.append(f"      Correção : {f.remediation}")
        if not findings:
            lines.append("  [PASS] Nenhuma vulnerabilidade estática detectada pelas regras ativas.")
        rendered = "\n".join(lines) + "\n"

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)

    return 1 if blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())
