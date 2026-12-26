"""
Priorización top-down de hallazgos de vulnerabilidad.

Módulo puro (sin Batfish ni Gemini ni lógica de planes A/B/C): ordena los hallazgos por
severidad descendente y, a igual severidad, priorizando el menor riesgo operativo (Quick Wins).
"""
from typing import Dict, List, Tuple

from src.models import HallazgoFirewall, NivelImpactoEnum, ReporteAuditoriaFirewall, SeveridadEnum

SEVERITY_RANK: Dict[SeveridadEnum, int] = {
    SeveridadEnum.CRITICA: 4,
    SeveridadEnum.ALTA: 3,
    SeveridadEnum.MEDIA: 2,
    SeveridadEnum.BAJA: 1,
}
SEVERITY_WEIGHT: Dict[SeveridadEnum, int] = {
    SeveridadEnum.CRITICA: 10,
    SeveridadEnum.ALTA: 6,
    SeveridadEnum.MEDIA: 3,
    SeveridadEnum.BAJA: 1,
}
IMPACT_RANK: Dict[NivelImpactoEnum, int] = {
    NivelImpactoEnum.NULO: 0,
    NivelImpactoEnum.BAJO: 1,
    NivelImpactoEnum.MEDIO: 2,
    NivelImpactoEnum.ALTO: 3,
}
IMPACT_LABEL: Dict[NivelImpactoEnum, str] = {
    NivelImpactoEnum.NULO: "NULO",
    NivelImpactoEnum.BAJO: "BAJO",
    NivelImpactoEnum.MEDIO: "MEDIO",
    NivelImpactoEnum.ALTO: "ALTO",
}
QUICK_WIN_MAX_IMPACT = 1  # NULO o BAJO


def _sort_key(h: HallazgoFirewall, ai_order: Dict[str, int]) -> Tuple:
    return (
        -SEVERITY_RANK[h.severidad],
        IMPACT_RANK[h.nivel_impacto_operativo],
        0 if h.confirmado_por_batfish else 1,
        ai_order.get(h.id_hallazgo, 10_000),
        h.id_hallazgo,
    )


def ordered_findings(report: ReporteAuditoriaFirewall) -> List[HallazgoFirewall]:
    """Hallazgos en orden de prioridad top-down (severidad ↓, riesgo operativo ↑)."""
    ai_order = {fid: i for i, fid in enumerate(report.resumen.orden_prioridad_implementacion)}
    return sorted(report.hallazgos, key=lambda h: _sort_key(h, ai_order))


def _gains(report: ReporteAuditoriaFirewall) -> Dict[str, float]:
    total_w = sum(SEVERITY_WEIGHT[h.severidad] for h in report.hallazgos) or 1
    pool = max(report.resumen.score_seguridad_proyectado - report.resumen.score_seguridad_actual, 0)
    return {h.id_hallazgo: pool * SEVERITY_WEIGHT[h.severidad] / total_w for h in report.hallazgos}


def rank_findings(report: ReporteAuditoriaFirewall) -> List[Dict]:
    """Tabla de priorización: posición, motivo, marca 'quick win' y aporte estimado de postura."""
    gains = _gains(report)
    ranked: List[Dict] = []
    for pos, h in enumerate(ordered_findings(report), start=1):
        impact = IMPACT_RANK[h.nivel_impacto_operativo]
        quick = impact <= QUICK_WIN_MAX_IMPACT
        ranked.append({
            "id": h.id_hallazgo,
            "posicion": pos,
            "severidad": h.severidad.value,
            "dominio": h.dominio,
            "impacto": IMPACT_LABEL[h.nivel_impacto_operativo],
            "quick_win": quick,
            "confirmado_por_batfish": h.confirmado_por_batfish,
            "acl": h.acl_o_componente,
            "categoria": h.categoria_problema,
            "ganancia_estimada": round(gains[h.id_hallazgo], 2),
            "motivo": (
                f"Severidad {h.severidad.value}; riesgo operativo {IMPACT_LABEL[h.nivel_impacto_operativo]}"
                + ("; Quick Win (bajo riesgo de cambio)" if quick else "; validar tráfico y dependencias antes de ajustar")
                + ("; confirmado formalmente por Batfish" if h.confirmado_por_batfish else "")
            ),
        })
    return ranked
