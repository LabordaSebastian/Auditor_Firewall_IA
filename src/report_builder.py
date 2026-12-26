from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

from src.models import ContextoTopologia, ReporteAuditoriaFirewall
from src.pdf_generator import build_pdf
from src.prioritization import ordered_findings, rank_findings
from src.sanitizer import ConfigSanitizer

MAX_DETAILED_FINDINGS_MD = 60


class ReportBuilder:
    """
    Generador de informes ejecutivos y técnicos (Markdown, JSON y PDF).
    Sin scripts CLI ni comandos de rollback (firewalls gestionados en consola/nube).
    Aplica desanitización local O(N) para restaurar IPs y secretos reales en los entregables.
    """

    def __init__(self, output_dir: Path):
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def desanitize_report(self, report: ReporteAuditoriaFirewall, lookup_map: Dict[str, Any]) -> ReporteAuditoriaFirewall:
        """Aplica la tabla de mapeo local a todo el reporte estructurado."""
        report_json = report.model_dump_json()
        desanitized_json = ConfigSanitizer.desanitize(report_json, lookup_map)
        return ReporteAuditoriaFirewall.model_validate_json(desanitized_json)

    def generate_all(
        self,
        report: ReporteAuditoriaFirewall,
        topology: ContextoTopologia,
        lookup_map: Dict[str, Any],
        base_name: str,
    ) -> Dict[str, Path]:
        """Genera el informe Markdown, el PDF corporativo y el JSON completo."""
        desanitized_report = self.desanitize_report(report, lookup_map)
        topo_display = ContextoTopologia.model_validate_json(
            ConfigSanitizer.desanitize(topology.model_dump_json(), lookup_map)
        )

        md_path = self.output_dir / f"auditoria_{base_name}.md"
        json_path = self.output_dir / f"auditoria_{base_name}.json"
        pdf_path = self.output_dir / f"auditoria_{base_name}.pdf"

        json_path.write_text(desanitized_report.model_dump_json(indent=2), encoding="utf-8")

        md_content = self._render_markdown(desanitized_report, topo_display)
        md_content = ConfigSanitizer.desanitize(md_content, lookup_map)
        md_path.write_text(md_content, encoding="utf-8")

        pdf_bytes = build_pdf(desanitized_report, topo_display)
        pdf_path.write_bytes(pdf_bytes)

        return {
            "markdown": md_path,
            "json": json_path,
            "pdf": pdf_path,
        }

    def _render_markdown(self, r: ReporteAuditoriaFirewall, topo: ContextoTopologia) -> str:
        res = r.resumen
        ranked = rank_findings(r)
        ordered = ordered_findings(r)
        sev_counts = Counter(h.severidad.value for h in r.hallazgos)
        dom_counts = Counter(h.dominio for h in r.hallazgos)
        shadow_count = sum(1 for h in r.hallazgos if "shadow" in h.categoria_problema.lower())
        port_count = sum(
            1 for h in r.hallazgos
            if "puertos críticos abiertos" in h.categoria_problema.lower()
            or "exposición perimetral" in h.categoria_problema.lower()
        )
        total_h = len(r.hallazgos) or 1
        gain_total = res.score_seguridad_proyectado - res.score_seguridad_actual

        lines: List[str] = [
            "# Informe de Auditoría de Seguridad de Firewall",
            "> **Clasificación:** `TLP:AMBER · CONFIDENCIAL` | **Verificación Formal:** `Batfish` | **Marcos:** `NIST SP 800-41 · CIS · DISA STIG · SSVC`",
            "",
            f"**Dispositivo:** `{res.hostname_detectado}` | **Dialecto:** `{res.dialecto_cisco}` | **Alcance:** `{'Configuración completa (4 dominios)' if topo.es_config_completa else 'Fragmento parcial de ACLs'}`  ",
            f"**Postura de Seguridad Actual:** `{res.score_seguridad_actual}/100` ➔ **Proyectada tras Mitigación:** `{res.score_seguridad_proyectado}/100` (`+{gain_total} pts`)  ",
            f"**Total de Hallazgos:** `{res.total_hallazgos}` (Shadowing/Redundantes: `{shadow_count}` · Reglas Zombi: `{len(topo.reglas_zombi)}` · Puertos Críticos WAN: `{port_count}`)",
        ]
        if res.advertencias_cobertura:
            lines.append("")
            lines.append(
                "> ⚠️ **Advertencias de Cobertura / Sintaxis Batfish:** "
                + " | ".join(res.advertencias_cobertura)
            )
        lines.extend([
            "",
            "---",
            "",
            "## 1. Resumen Ejecutivo y Dictamen de Postura",
            res.resumen_gerencial,
            "",
            "### 1.1 Resumen de Hallazgos por Nivel de Severidad",
            "| Severidad | Cantidad | % del Total | SLA Sugerido |",
            "| :--- | :---: | :---: | :--- |",
            f"| **CRITICA** | {sev_counts.get('CRITICA', 0)} | {(sev_counts.get('CRITICA', 0) * 100 / total_h) if r.hallazgos else 0:.1f}% | P1 · 24 - 48 h |",
            f"| **ALTA** | {sev_counts.get('ALTA', 0)} | {(sev_counts.get('ALTA', 0) * 100 / total_h) if r.hallazgos else 0:.1f}% | P2 · 7 - 14 días |",
            f"| **MEDIA** | {sev_counts.get('MEDIA', 0)} | {(sev_counts.get('MEDIA', 0) * 100 / total_h) if r.hallazgos else 0:.1f}% | P3 · 30 días |",
            f"| **BAJA** | {sev_counts.get('BAJA', 0)} | {(sev_counts.get('BAJA', 0) * 100 / total_h) if r.hallazgos else 0:.1f}% | P4 · 60 días |",
            "",
            "### 1.2 Distribución por Dominio",
            "| Dominio | Hallazgos |",
            "| :--- | :---: |",
            f"| **DATA_PLANE** | {dom_counts.get('DATA_PLANE', 0)} |",
            f"| **HIGIENE** | {dom_counts.get('HIGIENE', 0)} |",
            f"| **MANAGEMENT_PLANE** | {dom_counts.get('MANAGEMENT_PLANE', 0)} |",
            f"| **HARDENING_GLOBAL** | {dom_counts.get('HARDENING_GLOBAL', 0)} |",
            "",
        ])

        # Bloque aditivo de IA si fue generado
        if r.analisis_ia:
            ai = r.analisis_ia
            lines.extend([
                "---",
                "",
                "## 2. Conclusión Ejecutiva y Plan de Remediación Profesional (IA)",
                f"> **Marcos Aplicados:** `{' · '.join(ai.marcos_aplicados)}`",
                "",
                "### 2.1 Conclusión Ejecutiva de Riesgo Real",
                ai.conclusion_ejecutiva,
                "",
            ])
            if ai.vectores_ataque_principales:
                lines.append("### 2.2 Vectores de Compromiso Principales")
                for v in ai.vectores_ataque_principales:
                    lines.append(f"* {v}")
                lines.append("")

            if ai.que_atacar_primero:
                lines.extend([
                    "### 2.3 Qué Vulnerabilidades Atacar Primero",
                    "| Orden | ID | Prioridad / SLA | Quick Win | Vulnerabilidad | Justificación de Riesgo | Acción en Consola |",
                    "| :---: | :--- | :--- | :---: | :--- | :--- | :--- |",
                ])
                for p in ai.que_atacar_primero:
                    qw = "⚡ Sí" if p.es_quick_win else "No"
                    lines.append(
                        f"| **{p.orden}** | `{p.id_hallazgo}` | **{p.prioridad_sla}** | {qw} | {p.titulo} | "
                        f"{p.justificacion_riesgo} | {p.accion_consola} |"
                    )
                lines.append("")

            if ai.plan_remediacion_fases:
                lines.append("### 2.4 Plan de Remediación en 4 Fases (SLAs)")
                for fase in ai.plan_remediacion_fases:
                    ids_str = ", ".join(f"`{fid}`" for fid in fase.hallazgos_ids) if fase.hallazgos_ids else "Según inventario"
                    lines.extend([
                        f"#### {fase.fase} (`{fase.sla}`)",
                        f"* **Objetivo:** {fase.objetivo}",
                        f"* **Hallazgos:** {ids_str}",
                    ])
                    if fase.acciones_clave:
                        lines.append("* **Acciones clave en consola:**")
                        for act in fase.acciones_clave:
                            lines.append(f"  * {act}")
                    if fase.controles_compensatorios:
                        lines.append("* **Controles compensatorios temporales:**")
                        for cc in fase.controles_compensatorios:
                            lines.append(f"  * {cc}")
                    if fase.verificacion_post_cambio:
                        lines.append("* **Verificación post-cambio:**")
                        for ver in fase.verificacion_post_cambio:
                            lines.append(f"  * [ ] {ver}")
                    lines.append("")

            if ai.recomendaciones_gobernanza:
                lines.append("### 2.5 Recomendaciones de Gobernanza Continua")
                for rec in ai.recomendaciones_gobernanza:
                    lines.append(f"* {rec}")
                lines.append("")

        sec_offset = 3 if r.analisis_ia else 2
        lines.extend([
            "---",
            "",
            f"## {sec_offset}. Alcance Técnico y Topología Auditada",
            f"* **Total de Líneas de Configuración:** {topo.total_lineas_config}",
            f"* **ACLs Activas:** {', '.join(f'`{a}`' for a in topo.acls_activas) if topo.acls_activas else 'Ninguna'}",
            f"* **ACLs Huérfanas:** {', '.join(f'`{a}`' for a in topo.acls_huerfanas) if topo.acls_huerfanas else 'Ninguna'}",
            f"* **Reglas Zombi Inactivas (`hitcnt=0` / `0 matches`):** {len(topo.reglas_zombi)} detectada(s)",
            f"* **Protección VTY:** Transport: `{topo.vty_transport_input or 'Inseguro/No configurado'}` | Access-Class: `{topo.vty_access_class or 'Ninguna'}`",
            "",
        ])

        if topo.interfaces:
            lines.extend([
                "### Interfaces Auditadas",
                "| Interfaz | Descripción / Nameif | IP Asignada | Máscara | Security Level | ACL Entrada | ACL Salida |",
                "| :--- | :--- | :--- | :--- | :---: | :--- | :--- |",
            ])
            for iface_name, iface in topo.interfaces.items():
                lines.append(
                    f"| `{iface_name}` | {iface.descripcion or 'N/D'} | `{iface.ip_address or 'N/D'}` | "
                    f"`{iface.mascara or 'N/D'}` | "
                    f"{iface.security_level if iface.security_level is not None else 'N/D'} | "
                    f"`{iface.acl_in or '-'}` | `{iface.acl_out or '-'}` |"
                )
            lines.append("")

        lines.extend([
            "---",
            "",
            f"## {sec_offset + 1}. Matriz de Priorización Top-Down",
            "| # | ID | Dominio | Componente / ACL | Severidad | Categoría | Validado Batfish | Impacto Operativo |",
            "| :---: | :--- | :--- | :--- | :--- | :--- | :---: | :--- |",
        ])
        for item in ranked:
            batfish_icon = "✅" if item["confirmado_por_batfish"] else "⚠️ Determinístico"
            qw = " · Quick Win" if item["quick_win"] else ""
            lines.append(
                f"| **{item['posicion']}** | `{item['id']}` | `{item['dominio']}` | `{item['acl']}` | "
                f"**{item['severidad']}** | {item['categoria']} | {batfish_icon} | {item['impacto']}{qw} |"
            )

        lines.extend([
            "",
            "---",
            "",
            f"## {sec_offset + 2}. Fichas Técnicas Detalladas de Hallazgos",
        ])

        shown = ordered[:MAX_DETAILED_FINDINGS_MD]
        for pos, h in enumerate(shown, 1):
            lines.extend([
                f"### {sec_offset + 2}.{pos} [Prioridad #{pos}] `{h.id_hallazgo}`: {h.categoria_problema} en `{h.acl_o_componente}`",
                f"* **Dominio:** `{h.dominio}` | **Severidad:** `{h.severidad.value}` | **Verificación:** `{'Batfish Formal' if h.confirmado_por_batfish else 'Determinístico'}` | **Impacto Operativo:** `{h.nivel_impacto_operativo.value}`",
                f"* **Regla / Directiva Afectada:** `{h.linea_o_regla_afectada}`",
                "",
            ])
            if h.desglose_visual:
                titulo_tabla = "Comparativa y Colisión de Reglas" if len(h.desglose_visual) > 1 else "Desglose de la Regla"
                lines.extend([
                    f"#### {titulo_tabla}",
                    "| Rol | Línea | Acción | Protocolo | Origen | Destino | Puerto | Estado del Flujo |",
                    "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |",
                ])
                for r_vis in h.desglose_visual:
                    lines.append(
                        f"| **{r_vis.rol}** | `{r_vis.secuencia}` | `{r_vis.accion.upper()}` | `{r_vis.protocolo}` | "
                        f"`{r_vis.origen}` | `{r_vis.destino}` | `{r_vis.puerto}` | {r_vis.estado_flujo} |"
                    )
                lines.append("")

            if h.punto_critico_error:
                lines.extend([f"> ⚠️ **Punto Crítico:** {h.punto_critico_error}", ""])

            lines.append("**Controles Normativos Incumplidos:**")
            for c in (h.controles_normativos or ["Sin controles específicos asignados."]):
                lines.append(f"* {c}")

            lines.extend([
                "",
                f"**Sentido de Zonas:** `{h.sentido_flujo_zonas}`  ",
                f"**Criterio Arquitectónico:** {h.criterio_arquitectonico_ia}",
                "",
                f"**Diagnóstico Técnico:** {h.diagnostico_tecnico}",
                "",
                f"**Beneficio de Mitigación:** {h.como_mejora_la_red}",
                "",
                f"**Análisis de Blast Radius:** {h.analisis_blast_radius}",
                "",
                f"**Acción Recomendada en Consola (sin CLI):** {h.accion_recomendada_consola}",
                "",
                "---",
            ])

        if len(ordered) > MAX_DETAILED_FINDINGS_MD:
            rest = ordered[MAX_DETAILED_FINDINGS_MD:]
            grouped = Counter((h.categoria_problema, h.acl_o_componente) for h in rest)
            lines.extend([
                f"### Hallazgos adicionales agrupados ({len(rest)} restantes)",
                "| Categoría | Componente / ACL | Cantidad |",
                "| :--- | :--- | :---: |",
            ])
            for (cat, comp), cnt in grouped.most_common():
                lines.append(f"| {cat} | `{comp}` | {cnt} |")

        return "\n".join(lines)
