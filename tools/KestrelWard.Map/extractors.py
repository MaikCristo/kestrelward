"""
KestrelWard.Map — extratores do mapa do sistema (a partir do CÓDIGO-FONTE).

Cada função lê os arquivos-fonte do repositório e devolve estruturas de dados determinísticas (ordenadas). A fonte da
verdade é SEMPRE o código: este módulo apenas o lê como texto; não compila nada e não mantém estado. O `mapgen.py`
renderiza o mapa e um gate de CI garante que o mapa versionado não divirja do código (anti-drift).

Honestidade: é um extrator por texto (regex), não um compilador. Cobre bem os fatos transversais estruturados (sinais,
opções, campos OCSF, famílias do catálogo, grafo de projetos); a superfície pública completa do Core continua sendo
responsabilidade do compilador/testes.
"""

from __future__ import annotations

import re
from pathlib import Path


def repo_root() -> Path:
    """Raiz do repositório (dois níveis acima de tools/KestrelWard.Map/)."""
    return Path(__file__).resolve().parents[2]


def _cs_files(root: Path, subdir: str) -> list[Path]:
    base = root / subdir
    if not base.exists():
        return []
    return sorted(p for p in base.rglob("*.cs") if "/obj/" not in p.as_posix() and "/bin/" not in p.as_posix())


# --------------------------------------------------------------------------- #
# Sinais de abuso (record AbuseSignal) — auth/api/l7/workload usam o mesmo construtor
# --------------------------------------------------------------------------- #

_ABUSE_SIGNAL_RE = re.compile(
    r'AbuseSignal\s+\w+\s*=\s*new\(\s*'
    r'"(?P<id>KW-[^"]+)"\s*,\s*'
    r'(?P<sev>\d+)\s*,\s*'
    r'MayBlock:\s*(?P<mb>true|false)\s*,\s*'
    r'AlertOnly:\s*(?P<ao>true|false)\s*,\s*'
    r'"(?P<cwe>[^"]*)"\s*,\s*'
    r'"(?P<mitre>[^"]*)"\s*,\s*'
    r'"(?P<title>(?:[^"\\]|\\.)*)"',
    re.DOTALL,
)


def abuse_signals(root: Path) -> list[dict]:
    out: list[dict] = []
    for path in _cs_files(root, "src/KestrelWard.Core"):
        text = path.read_text(encoding="utf-8")
        for m in _ABUSE_SIGNAL_RE.finditer(text):
            out.append({
                "id": m.group("id"),
                "severity": int(m.group("sev")),
                "may_block": m.group("mb") == "true",
                "alert_only": m.group("ao") == "true",
                "cwe": m.group("cwe"),
                "mitre": m.group("mitre"),
                "title": m.group("title"),
                "source": path.relative_to(root).as_posix(),
            })
    out.sort(key=lambda s: s["id"])
    return out


# --------------------------------------------------------------------------- #
# Índice de TODOS os códigos KW-* (literais), por família de prefixo
# --------------------------------------------------------------------------- #

_KW_CODE_RE = re.compile(r'"(KW-[A-Z0-9][A-Z0-9-]*)"')


def signal_code_index(root: Path) -> dict[str, dict]:
    """Mapa família-de-prefixo -> {codes: [...], sources: [...]}. Varre .cs do Core + YAML do catálogo."""
    fam: dict[str, dict] = {}
    files = _cs_files(root, "src/KestrelWard.Core")
    files += sorted((root / "src/KestrelWard.Core/Detection/Catalog").glob("*.yaml"))
    for path in files:
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(root).as_posix()
        codes = set(_KW_CODE_RE.findall(text))
        # Catálogo YAML usa `id: KW-SIG-...` sem aspas:
        if path.suffix == ".yaml":
            codes |= set(re.findall(r'\bid:\s*(KW-[A-Z0-9][A-Z0-9-]*)', text))
            codes |= set(re.findall(r'\bfamily:\s*(KW-[A-Z0-9][A-Z0-9-]*)', text))
        for code in codes:
            prefix = "-".join(code.split("-")[:2])  # ex.: KW-AUTH, KW-SIG, KW-L7
            entry = fam.setdefault(prefix, {"codes": set(), "sources": set()})
            entry["codes"].add(code)
            entry["sources"].add(rel)
    # Congela em listas ordenadas.
    return {
        p: {"codes": sorted(v["codes"]), "sources": sorted(v["sources"]), "count": len(v["codes"])}
        for p, v in sorted(fam.items())
    }


# --------------------------------------------------------------------------- #
# Opções de configuração
# --------------------------------------------------------------------------- #

_PROP_RE = re.compile(
    r'public\s+(?P<type>[\w<>?\[\].,\s]+?)\s+(?P<name>\w+)\s*\{\s*get;\s*(?:set|init);\s*\}'
    r'(?:\s*=\s*(?P<default>[^;]+);)?'
)
_SECTION_RE = re.compile(r'const\s+string\s+SectionName\s*=\s*"(?P<section>[^"]+)"')


def options(root: Path) -> list[dict]:
    """Uma entrada por classe de opções, com seção de binding e propriedades (nome/tipo/default)."""
    out: list[dict] = []
    for path in _cs_files(root, "src/KestrelWard.Core/Configuration"):
        text = path.read_text(encoding="utf-8")
        cls_m = re.search(r'public\s+(?:sealed\s+)?class\s+(\w+)', text)
        class_name = cls_m.group(1) if cls_m else path.stem
        sect_m = _SECTION_RE.search(text)
        props = []
        for m in _PROP_RE.finditer(text):
            default = (m.group("default") or "").strip()
            props.append({
                "name": m.group("name"),
                "type": re.sub(r"\s+", " ", m.group("type").strip()),
                "default": default,
            })
        props.sort(key=lambda p: p["name"])
        out.append({
            "class": class_name,
            "section": sect_m.group("section") if sect_m else "",
            "source": path.relative_to(root).as_posix(),
            "properties": props,
        })
    out.sort(key=lambda c: c["class"])
    return out


# --------------------------------------------------------------------------- #
# Campos OCSF (telemetria)
# --------------------------------------------------------------------------- #

_OCSF_RE = re.compile(
    r'JsonPropertyName\("(?P<json>[^"]+)"\)\]\s*public\s+(?P<type>[\w<>?\[\].,\s]+?)\s+(?P<prop>\w+)\s*\{'
)


def ocsf_fields(root: Path) -> list[dict]:
    out: list[dict] = []
    for path in _cs_files(root, "src/KestrelWard.Core/Telemetry"):
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(root).as_posix()
        for m in _OCSF_RE.finditer(text):
            out.append({
                "json": m.group("json"),
                "type": re.sub(r"\s+", " ", m.group("type").strip()),
                "property": m.group("prop"),
                "source": rel,
            })
    # Determinístico e sem duplicatas (mesmo json pode aparecer em modelos diferentes).
    seen = set()
    uniq = []
    for f in sorted(out, key=lambda x: (x["json"], x["source"])):
        key = (f["json"], f["property"], f["source"])
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    return uniq


# --------------------------------------------------------------------------- #
# Famílias do catálogo de assinaturas (YAML)
# --------------------------------------------------------------------------- #

def catalog_families(root: Path) -> list[dict]:
    out: list[dict] = []
    base = root / "src/KestrelWard.Core/Detection/Catalog"
    if not base.exists():
        return out

    def scalar(text: str, key: str) -> str:
        m = re.search(rf'^{key}:\s*(.+?)\s*$', text, re.MULTILINE)
        if not m:
            return ""
        return m.group(1).strip().strip("'\"")

    for path in sorted(base.glob("*.yaml")):
        text = path.read_text(encoding="utf-8")
        rule_count = len(re.findall(r'^\s*-\s*\{\s*id:', text, re.MULTILINE))
        out.append({
            "family": scalar(text, "family"),
            "category": scalar(text, "category"),
            "owasp": scalar(text, "owasp"),
            "cwe": scalar(text, "cwe"),
            "mitre": scalar(text, "mitre"),
            "severity": scalar(text, "severity"),
            "target": scalar(text, "target"),
            "status": scalar(text, "status") or "approved (implícito)",
            "rules": rule_count,
            "source": path.relative_to(root).as_posix(),
        })
    out.sort(key=lambda f: f["family"])
    return out


# --------------------------------------------------------------------------- #
# Grafo de componentes (.csproj)
# --------------------------------------------------------------------------- #

def components(root: Path) -> list[dict]:
    out: list[dict] = []
    for path in sorted(root.rglob("*.csproj")):
        rel = path.relative_to(root).as_posix()
        if "/bin/" in rel or "/obj/" in rel:
            continue
        text = path.read_text(encoding="utf-8")
        tfm = re.search(r'<TargetFrameworks?>([^<]+)</TargetFrameworks?>', text)
        version = re.search(r'<Version>([^<]+)</Version>', text)
        proj_refs = sorted(Path(p.replace("\\", "/")).stem for p in
                           re.findall(r'<ProjectReference\s+Include="([^"]+)"', text))
        pkg_refs = sorted(
            f"{n} {v}" for n, v in re.findall(r'<PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)"', text))
        out.append({
            "project": path.stem,
            "path": rel,
            "target_framework": tfm.group(1) if tfm else "",
            "version": version.group(1) if version else "",
            "project_references": proj_refs,
            "package_references": pkg_refs,
        })
    out.sort(key=lambda c: c["project"])
    return out
