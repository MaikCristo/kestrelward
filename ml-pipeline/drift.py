"""Medição de deriva (drift) para o loop de MLOps do KestrelWard (Etapa 14).

O detector é **não-supervisionado** (IsolationForest): não há rótulo "certo/errado" para medir acurácia. O que medimos,
então, é **deriva distribucional** — o tráfego de hoje se parece com o que o modelo em produção aprendeu?

Métrica: **PSI (Population Stability Index)**, padrão de mercado em MLOps. Para cada feature, comparamos a distribuição
do novo período (candidato) com a de referência (o que a produção aprendeu), usando as faixas (bins) da referência:

    PSI = Σ (p_atual - p_ref) * ln(p_atual / p_ref)

Interpretação usual:
- PSI < 0.10  → estável (sem deriva relevante)
- 0.10–0.25   → deriva moderada (observar)
- > 0.25      → deriva significativa (investigar/retreinar)

Honestidade: PSI diz que a *distribuição mudou*, não que o modelo ficou *pior* — sem rótulos, "pior" não é observável
diretamente. Por isso a deriva é um **sinal para revisão humana**, nunca um gatilho de deploy automático.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict

PSI_STABLE = 0.10
PSI_MODERATE = 0.25
_EPS = 1e-6


@dataclass(frozen=True)
class FeatureBaseline:
    """Referência de uma feature: bordas das faixas e proporção de referência em cada faixa."""
    feature: str
    bin_edges: list[float]
    ref_proportions: list[float]

    def to_json(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_json(d: dict) -> "FeatureBaseline":
        return FeatureBaseline(d["feature"], list(d["bin_edges"]), list(d["ref_proportions"]))


def build_baseline(feature_values: list[float], feature: str, bins: int = 10) -> FeatureBaseline:
    """Constrói a referência de uma feature a partir dos valores de treino da produção (faixas por quantil)."""
    import numpy as np

    arr = np.asarray(feature_values, dtype=float)
    if arr.size == 0:
        return FeatureBaseline(feature, [0.0, 1.0], [1.0])
    # Bordas por quantil; quantis repetidos (feature quase constante) são colapsados.
    qs = np.linspace(0.0, 1.0, bins + 1)
    edges = np.unique(np.quantile(arr, qs))
    if edges.size < 2:
        edges = np.array([edges[0] - 0.5, edges[0] + 0.5])
    edges[0], edges[-1] = -np.inf, np.inf
    counts, _ = np.histogram(arr, bins=edges)
    props = counts / max(counts.sum(), 1)
    return FeatureBaseline(feature, [float(e) for e in edges], [float(p) for p in props])


def psi_for_feature(baseline: FeatureBaseline, candidate_values: list[float]) -> float:
    """PSI do período candidato contra a referência da produção, usando as faixas da referência."""
    import numpy as np

    arr = np.asarray(candidate_values, dtype=float)
    edges = np.asarray(baseline.bin_edges, dtype=float)
    if arr.size == 0 or edges.size < 2:
        return 0.0
    counts, _ = np.histogram(arr, bins=edges)
    cand = counts / max(counts.sum(), 1)
    ref = np.asarray(baseline.ref_proportions, dtype=float)
    # Alinha tamanhos (caso de bordas colapsadas) e evita log(0).
    n = min(len(cand), len(ref))
    cand, ref = cand[:n] + _EPS, ref[:n] + _EPS
    return float(np.sum((cand - ref) * np.log(cand / ref)))


def classify(psi: float) -> str:
    if psi < PSI_STABLE:
        return "stable"
    if psi < PSI_MODERATE:
        return "moderate"
    return "significant"


@dataclass
class DriftReport:
    per_feature: dict            # feature -> {"psi": float, "level": str}
    max_psi: float
    overall_level: str
    note: str

    def to_json(self) -> dict:
        return {"per_feature": self.per_feature, "max_psi": round(self.max_psi, 4),
                "overall_level": self.overall_level, "note": self.note}


def compute_drift(baselines: list[FeatureBaseline], candidate_matrix: list[list[float]],
                  feature_columns: list[str]) -> DriftReport:
    """Calcula o PSI por feature entre a referência da produção e a matriz do candidato."""
    import numpy as np

    mat = np.asarray(candidate_matrix, dtype=float)
    by_feature = {b.feature: b for b in baselines}
    per_feature: dict = {}
    max_psi = 0.0
    for i, col in enumerate(feature_columns):
        base = by_feature.get(col)
        if base is None or mat.size == 0:
            per_feature[col] = {"psi": 0.0, "level": "unknown"}
            continue
        psi = psi_for_feature(base, [float(v) for v in mat[:, i]])
        per_feature[col] = {"psi": round(psi, 4), "level": classify(psi)}
        max_psi = max(max_psi, psi)
    overall = classify(max_psi)
    note = {
        "stable": "Distribuição estável vs. produção; sem sinal de deriva.",
        "moderate": "Deriva moderada em pelo menos uma feature; observar.",
        "significant": "Deriva significativa; recomenda revisão humana e possível promoção do candidato.",
    }[overall]
    return DriftReport(per_feature, max_psi, overall, note)
