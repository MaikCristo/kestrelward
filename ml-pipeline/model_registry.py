"""Registro de modelos (model registry) do KestrelWard — MLOps (Etapa 14).

Um JSON (`models/registry.json`) com a linhagem de todos os modelos treinados. Cada versão guarda:
- `version` (inteiro crescente), `status` ('candidate' | 'production' | 'archived'),
- `trained_at`, janela de dados (`window`), contagens de amostra, `data_fingerprint` (hash da matriz de treino),
- `metrics` (ex.: separation_gap), `drift` vs. a produção vigente no momento do treino,
- `model_path` (onde o .onnx versionado está) e `baselines` (referência por feature, para medir deriva futura).

Regra de ouro da etapa: **o retreino nunca promove**. Ele só acrescenta um candidato. Promover (apontar a produção
para outro .onnx) é um ato humano aprovado (ver `promote_model.py`). A produção vigente é a única que o .NET carrega.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path

STATUS_CANDIDATE = "candidate"
STATUS_PRODUCTION = "production"
STATUS_ARCHIVED = "archived"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def matrix_fingerprint(matrix: list[list[float]]) -> str:
    """Hash estável da matriz de treino (prova de QUAIS dados geraram o modelo)."""
    h = hashlib.sha256()
    for row in matrix:
        h.update(",".join(f"{v:.6g}" for v in row).encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()


@dataclass
class ModelVersion:
    version: int
    status: str
    trained_at: str
    model_path: str
    window: dict
    sample_counts: dict
    data_fingerprint: str
    metrics: dict
    drift: dict = field(default_factory=dict)
    baselines: list = field(default_factory=list)   # list[FeatureBaseline.to_json()]
    feature_columns: list = field(default_factory=list)
    promoted_at: str | None = None
    approval: dict | None = None

    def to_json(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_json(d: dict) -> "ModelVersion":
        return ModelVersion(**d)


class ModelRegistry:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._versions: list[ModelVersion] = []
        self._load()

    def _load(self) -> None:
        if self.path.exists():
            doc = json.loads(self.path.read_text(encoding="utf-8"))
            self._versions = [ModelVersion.from_json(v) for v in doc.get("versions", [])]

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        doc = {"updated_at": _now(), "versions": [v.to_json() for v in self._versions]}
        self.path.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")

    @property
    def versions(self) -> list[ModelVersion]:
        return list(self._versions)

    def next_version(self) -> int:
        return (max((v.version for v in self._versions), default=0)) + 1

    def production(self) -> ModelVersion | None:
        return next((v for v in self._versions if v.status == STATUS_PRODUCTION), None)

    def get(self, version: int) -> ModelVersion | None:
        return next((v for v in self._versions if v.version == version), None)

    def add_candidate(self, mv: ModelVersion) -> None:
        mv.status = STATUS_CANDIDATE
        self._versions.append(mv)
        self._save()

    def promote(self, version: int, approval: dict | None) -> ModelVersion:
        """Promove um candidato a produção. Arquiva a produção anterior. NÃO verifica assinatura — isso é papel de
        `promote_model.py`, que só chama aqui depois de validar a aprovação humana."""
        target = self.get(version)
        if target is None:
            raise ValueError(f"versão {version} não existe no registro")
        if target.status == STATUS_PRODUCTION:
            return target
        for v in self._versions:
            if v.status == STATUS_PRODUCTION:
                v.status = STATUS_ARCHIVED
        target.status = STATUS_PRODUCTION
        target.promoted_at = _now()
        target.approval = approval
        self._save()
        return target
