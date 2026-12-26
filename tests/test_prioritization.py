from src.models import (
    HallazgoFirewall, NivelImpactoEnum, ReporteAuditoriaFirewall, ResumenEjecutivo, SeveridadEnum,
)
from src.prioritization import ordered_findings, rank_findings


def _h(fid: str, sev: SeveridadEnum, imp: NivelImpactoEnum, bf: bool = False) -> HallazgoFirewall:
    return HallazgoFirewall(
        id_hallazgo=fid,
        acl_o_componente="ACL_WAN",
        linea_o_regla_afectada=fid,
        severidad=sev,
        dominio="DATA_PLANE",
        categoria_problema="Cat",
        confirmado_por_batfish=bf,
        punto_critico_error="Err",
        controles_normativos=["CIS-1 - Demo: explicacion."],
        diagnostico_tecnico="Diag",
        como_mejora_la_red="Mejora",
        nivel_impacto_operativo=imp,
        analisis_blast_radius="Blast",
        accion_recomendada_consola="Ajustar en consola",
    )


def test_ranking_orders_severity_desc_then_lowest_risk_first():
    hallazgos = [
        _h("H-LOW", SeveridadEnum.BAJA, NivelImpactoEnum.NULO),
        _h("H-CRIT-HI", SeveridadEnum.CRITICA, NivelImpactoEnum.ALTO),
        _h("H-CRIT-QW", SeveridadEnum.CRITICA, NivelImpactoEnum.BAJO, bf=True),
        _h("H-HIGH-MED", SeveridadEnum.ALTA, NivelImpactoEnum.MEDIO),
    ]
    rep = ReporteAuditoriaFirewall(
        resumen=ResumenEjecutivo(
            hostname_detectado="FW",
            dialecto_cisco="Cisco IOS / IOS-XE",
            score_seguridad_actual=30,
            score_seguridad_proyectado=90,
            total_hallazgos=len(hallazgos),
            resumen_gerencial="Resumen",
            orden_prioridad_implementacion=[],
        ),
        hallazgos=hallazgos,
    )
    ordered = ordered_findings(rep)
    assert [h.id_hallazgo for h in ordered] == ["H-CRIT-QW", "H-CRIT-HI", "H-HIGH-MED", "H-LOW"]

    ranked = rank_findings(rep)
    assert ranked[0]["quick_win"] is True
    assert ranked[1]["quick_win"] is False
    assert ranked[0]["posicion"] == 1
    assert ranked[3]["posicion"] == 4
