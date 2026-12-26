"""
Generador de reportes PDF corporativos de ciberseguridad (fpdf2).

100 % libre de comandos CLI, rollback y estrategias Plan A/B/C.
Cuando el informe incluye `analisis_ia` (modo híbrido aditivo), renderiza una sección
ejecutiva completa con Conclusión de IA, "Qué Vulnerabilidades Atacar Primero" y Plan de
Remediación Profesional en 4 Fases con SLAs.
"""
import datetime
from collections import Counter
from typing import Dict, List, Tuple

from fpdf import FPDF
from fpdf.enums import Align, XPos, YPos
from fpdf.fonts import FontFace

from src.deterministic_advisor import classify_vector
from src.models import ContextoTopologia, HallazgoFirewall, ReporteAuditoriaFirewall
from src.prioritization import IMPACT_LABEL, ordered_findings, rank_findings

MAX_DETAILED_FINDINGS_PDF = 60

SEV_COLORS: Dict[str, Tuple[int, int, int]] = {
    "CRITICA": (190, 38, 51),
    "ALTA": (217, 95, 14),
    "MEDIA": (180, 118, 9),
    "BAJA": (15, 118, 110),
}
SEV_SOFT: Dict[str, Tuple[int, int, int]] = {
    "CRITICA": (254, 242, 242),
    "ALTA": (255, 247, 237),
    "MEDIA": (254, 249, 195),
    "BAJA": (240, 253, 250),
}
SEV_META: Dict[str, Tuple[str, str]] = {
    "CRITICA": ("P1 (24 - 48 h)", "Exposicion directa o bypass de controles con riesgo inminente de compromiso."),
    "ALTA": ("P2 (7 - 14 dias)", "Debilidad severa en perimetro o gestion explotable sin autenticacion fuerte."),
    "MEDIA": ("P3 (30 dias)", "Brecha de defensa en profundidad, trazabilidad o reglas enmascaradas."),
    "BAJA": ("P4 (60 dias)", "Higiene de configuracion, reglas obsoletas o endurecimiento preventivo."),
}
PALETTE: List[Tuple[int, int, int]] = [
    (190, 38, 51), (217, 95, 14), (180, 118, 9), (15, 118, 110), (37, 99, 235), (109, 40, 217), (14, 116, 144),
]

INK = (15, 23, 42)
BODY = (51, 65, 85)
MUTED = (100, 116, 139)
BORDER = (226, 232, 240)
SURFACE = (248, 250, 252)
HEADER_BG = (241, 245, 249)
WHITE = (255, 255, 255)
ACCENT = (2, 132, 199)
ACCENT_SOFT = (240, 249, 255)
EMERALD = (5, 150, 105)
EMERALD_SOFT = (236, 253, 245)


def _s(text: object) -> str:
    replacements = {
        "➔": "->", "→": "->", "←": "<-", "↔": "<->", "—": "-", "–": "-", "…": "...",
        "“": '"', "”": '"', "‘": "'", "’": "'", "•": "-", "·": "|", "∀": "Para todo ",
        "✔": "[OK]", "✅": "[OK]", "⚠️": "[!]", "⚡": "", "🛡": "", "🔒": "", "🟢": "", "🔴": "", "🟡": "",
        "×": "x",
    }
    out = str(text if text is not None else "")
    for k, v in replacements.items():
        out = out.replace(k, v)
    return out.encode("latin-1", "replace").decode("latin-1")


def _maturity_label(score: int) -> str:
    if score < 40:
        return "CRITICA / VULNERABLE"
    if score < 70:
        return "MODERADA / CON BRECHAS"
    if score < 90:
        return "ROBUSTA / CONTROLADA"
    return "OPTIMA / HARDENED"


class ExecutivePDFReport(FPDF):
    def __init__(self, hostname: str, dialect: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.hostname = _s(hostname)
        self.dialect = _s(dialect)
        self.set_auto_page_break(auto=True, margin=18)
        self.set_margins(15, 18, 15)

    def _reset_colors(self) -> None:
        self.set_fill_color(*WHITE)
        self.set_text_color(*BODY)
        self.set_draw_color(*BORDER)

    def header(self) -> None:
        if self.page_no() == 1:
            return
        self.set_font("Helvetica", "B", 7.5)
        self.set_text_color(*MUTED)
        self.cell(125, 5, _s(f"INFORME DE AUDITORIA DE FIREWALL  |  {self.hostname} ({self.dialect})"), align="L")
        self.set_text_color(*ACCENT)
        self.cell(0, 5, "CONFIDENCIAL", align="R", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_draw_color(*BORDER)
        self.set_line_width(0.25)
        self.line(15, 14.5, 195, 14.5)
        self.ln(3.5)
        self._reset_colors()

    def footer(self) -> None:
        self.set_y(-13)
        self.set_draw_color(*BORDER)
        self.set_line_width(0.2)
        self.line(15, self.get_y(), 195, self.get_y())
        self.ln(1.5)
        self.set_font("Helvetica", "", 7.2)
        self.set_text_color(*MUTED)
        self.cell(145, 5, "Batfish Formal Verification  |  Zero-Leak RFC 5737/2544 + RFC 6598  |  NIST SP 800-41 / CIS / SSVC", align="L")
        self.set_font("Helvetica", "B", 7.5)
        self.cell(0, 5, f"Pagina {self.page_no()}", align="R")
        self._reset_colors()

    def ensure_space(self, min_height: float) -> None:
        if self.get_y() + min_height > (297 - 18):
            self.add_page()

    def h1(self, text: str) -> None:
        self.ensure_space(40)
        self.ln(2)
        self.set_font("Helvetica", "B", 13)
        self.set_text_color(*INK)
        self.cell(0, 8, _s(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_draw_color(*ACCENT)
        self.set_line_width(0.7)
        self.line(15, self.get_y(), 58, self.get_y())
        self.set_draw_color(*BORDER)
        self.set_line_width(0.2)
        self.line(58, self.get_y(), 195, self.get_y())
        self.ln(4)
        self._reset_colors()

    def h2(self, text: str) -> None:
        self.ensure_space(13)
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(*ACCENT)
        self.cell(0, 6, _s(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(1)
        self._reset_colors()

    def para(self, text: str, size: float = 9.0, bold: bool = False, color: Tuple[int, int, int] = BODY) -> None:
        self.set_font("Helvetica", "B" if bold else "", size)
        self.set_text_color(*color)
        self.multi_cell(0, 4.7, _s(text), align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(1.2)
        self._reset_colors()

    def info_box(
        self,
        title: str,
        body: str,
        bg: Tuple[int, int, int] = SURFACE,
        border_col: Tuple[int, int, int] = BORDER,
        title_col: Tuple[int, int, int] = MUTED,
    ) -> None:
        self.ensure_space(16)
        self.set_font("Helvetica", "B", 7.6)
        self.set_text_color(*title_col)
        self.cell(0, 4.4, _s(title.upper()), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_fill_color(*bg)
        self.set_draw_color(*border_col)
        self.set_text_color(*BODY)
        self.set_font("Helvetica", "", 8.6)
        self.multi_cell(0, 4.5, _s(body), border=1, fill=True, align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(2)
        self._reset_colors()

    def evidence_line(self, rule_text: str) -> None:
        self.ensure_space(14)
        self.set_font("Helvetica", "B", 7.4)
        self.set_text_color(*MUTED)
        self.cell(0, 4.4, "REGLA O DIRECTIVA AUDITADA (EVIDENCIA)", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_fill_color(*HEADER_BG)
        self.set_draw_color(*BORDER)
        self.set_text_color(*INK)
        self.set_font("Courier", "B", 8)
        self.multi_cell(0, 4.7, _s(rule_text or "-"), border=1, fill=True, align="L",
                        new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(2)
        self._reset_colors()

    def donut(self, cx: float, cy: float, radius: float, data: List[Tuple[str, int, Tuple[int, int, int]]]) -> None:
        total = sum(v for _, v, _ in data) or 1
        angle = 0.0
        for _, value, color in data:
            sweep = 360.0 * value / total
            if sweep <= 0:
                continue
            self.set_fill_color(*color)
            if sweep >= 359.9:
                self.ellipse(cx - radius, cy - radius, radius * 2, radius * 2, style="F")
            else:
                self.solid_arc(
                    x=cx - radius,
                    y=cy - radius,
                    a=radius * 2,
                    start_angle=angle,
                    end_angle=angle + sweep,
                    b=None,
                    style="F",
                )
            angle += sweep
        inner = radius * 0.62
        self.set_fill_color(*WHITE)
        self.ellipse(cx - inner, cy - inner, inner * 2, inner * 2, style="F")
        total_txt = str(sum(v for _, v, _ in data))
        self.set_font("Helvetica", "B", 12)
        self.set_text_color(*INK)
        w = self.get_string_width(total_txt)
        self.text(cx - w / 2, cy + 1.0, total_txt)
        self.set_font("Helvetica", "", 5.5)
        self.set_text_color(*MUTED)
        sub = "HALLAZGOS"
        self.text(cx - self.get_string_width(sub) / 2, cy + 4.4, sub)
        self._reset_colors()

    def legend(self, x: float, y: float, data: List[Tuple[str, int, Tuple[int, int, int]]]) -> None:
        total = sum(v for _, v, _ in data) or 1
        self.set_font("Helvetica", "", 7.9)
        for i, (label, value, color) in enumerate(data[:8]):
            yy = y + i * 5.2
            self.set_fill_color(*color)
            self.rect(x, yy, 3.0, 3.0, style="F")
            self.set_text_color(*BODY)
            clean_lbl = _s(label)
            if len(clean_lbl) > 40:
                clean_lbl = clean_lbl[:37] + "..."
            self.text(x + 5, yy + 2.6, f"{clean_lbl}  ({value} | {value * 100 / total:.1f}%)")
        self._reset_colors()


def _draw_cover(pdf: ExecutivePDFReport, report: ReporteAuditoriaFirewall, topology: ContextoTopologia) -> None:
    res = report.resumen
    today = datetime.date.today().isoformat()
    pdf.add_page()

    pdf.set_fill_color(*INK)
    pdf.rect(0, 0, 210, 74, style="F")
    pdf.set_fill_color(*ACCENT)
    pdf.rect(0, 74, 210, 1.8, style="F")

    pdf.set_xy(15, 13)
    pdf.set_fill_color(30, 58, 138)
    pdf.set_text_color(*WHITE)
    pdf.set_font("Helvetica", "B", 7.5)
    pdf.cell(72, 5.5, "  CONFIDENCIAL  |  INFORME DE SEGURIDAD", fill=True, align="L")
    pdf.set_text_color(148, 163, 184)
    pdf.set_font("Helvetica", "", 8)
    pdf.cell(0, 5.5, _s(f"REF: AUDIT-{today.replace('-', '')}-{res.hostname_detectado}"), align="R",
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_xy(15, 24)
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(56, 189, 248)
    pdf.cell(0, 5.5, "AUDITORIA INTEGRAL DE FIREWALLS CISCO  |  VERIFICACION FORMAL BATFISH",
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font("Helvetica", "B", 20)
    pdf.set_text_color(*WHITE)
    pdf.multi_cell(0, 8.8, "Informe Ejecutivo de Vulnerabilidades\ny Plan de Remediacion Priorizado",
                   align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(1.5)
    pdf.set_font("Helvetica", "", 9.2)
    pdf.set_text_color(203, 213, 225)
    pdf.multi_cell(
        0, 4.6,
        "Analisis formal con Batfish y motor deterministico de 4 dominios (Data Plane, Higiene, "
        "Management Plane y Hardening Global)"
        + (", complementado con Plan de Remediacion IA (NIST SP 800-41 / CIS / SSVC)." if report.analisis_ia else "."),
        align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT,
    )
    pdf._reset_colors()

    pdf.set_y(83)
    pdf.h2("Ficha Tecnica del Compromiso")
    shadow_cnt = sum(1 for h in report.hallazgos if "shadow" in h.categoria_problema.lower())
    port_cnt = sum(1 for h in report.hallazgos if "exposición perimetral" in h.categoria_problema.lower())
    scope_lbl = "Configuracion completa (4 dominios)" if topology.es_config_completa else "Fragmento parcial de ACLs"
    meta_rows = [
        ("Activo Auditado", res.hostname_detectado, "Plataforma / Dialecto", res.dialecto_cisco),
        ("Fecha de Emision", today, "Alcance Evaluado", scope_lbl),
        ("Total Hallazgos", f"{res.total_hallazgos} hallazgos", "Shadowing / Zombis / Puertos", f"{shadow_cnt} / {len(topology.reglas_zombi)} / {port_cnt}"),
        ("Interfaces / ACLs", f"{len(topology.interfaces)} ifaces | {len(topology.acls_activas)} activas",
         "Analisis IA Aditivo", "Incluido (4 Fases)" if report.analisis_ia else "No incluido (solo tecnico)"),
    ]
    key_style = FontFace(emphasis="BOLD", color=INK, fill_color=HEADER_BG)
    val_style = FontFace(color=BODY, fill_color=WHITE)
    pdf.set_font("Helvetica", "", 8.2)
    with pdf.table(
        col_widths=(36, 54, 42, 48),
        line_height=5.4,
        padding=2.0,
        text_align=Align.L,
        first_row_as_headings=False,
    ) as tbl:
        for k1, v1, k2, v2 in meta_rows:
            row = tbl.row()
            row.cell(_s(k1), style=key_style)
            row.cell(_s(v1), style=val_style)
            row.cell(_s(k2), style=key_style)
            row.cell(_s(v2), style=val_style)
    pdf._reset_colors()

    pdf.ln(5)
    pdf.h2("Postura de Seguridad Estimada (Escala 0 - 100)")
    gain = res.score_seguridad_proyectado - res.score_seguridad_actual
    bars = [
        ("Postura Actual", res.score_seguridad_actual, _maturity_label(res.score_seguridad_actual), SEV_COLORS["CRITICA"]),
        ("Postura Proyectada", res.score_seguridad_proyectado, f"{_maturity_label(res.score_seguridad_proyectado)} (+{gain} pts)", EMERALD),
    ]
    for label, score, badge, color in bars:
        y = pdf.get_y() + 1.5
        pdf.set_fill_color(*SURFACE)
        pdf.set_draw_color(*BORDER)
        pdf.rect(15, y, 180, 12, style="DF")
        pdf.set_font("Helvetica", "B", 8.8)
        pdf.set_text_color(*INK)
        pdf.text(18, y + 5.0, _s(f"{label}: {score}/100"))
        pdf.set_font("Helvetica", "B", 7.4)
        pdf.set_text_color(*color)
        pdf.text(18, y + 9.6, _s(badge))
        pdf.set_fill_color(226, 232, 240)
        pdf.rect(86, y + 3.2, 104, 5.5, style="F")
        pdf.set_fill_color(*color)
        pdf.rect(86, y + 3.2, max(2.0, 104 * max(0, min(100, score)) / 100.0), 5.5, style="F")
        pdf.set_y(y + 14)
    pdf._reset_colors()

    pdf.ln(3)
    pdf.set_fill_color(*SURFACE)
    pdf.set_draw_color(*BORDER)
    pdf.set_font("Helvetica", "B", 8.2)
    pdf.set_text_color(*INK)
    pdf.cell(0, 6, "  GARANTIAS METODOLOGICAS Y PRIVACIDAD", border="LTR", fill=True,
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 8)
    pdf.set_text_color(*BODY)
    pdf.multi_cell(
        0, 4.5,
        "1. Gestion en Consola / Nube: Este reporte no incluye comandos CLI ni rollback; cada hallazgo indica la accion "
        "operativa recomendada para aplicar desde la consola de administracion.\n"
        "2. Privacidad Zero-Leak Total: Antes de cualquier consulta a Gemini se enmascaran IPs publicas (RFC 5737 / RFC 2544), "
        "IPs privadas RFC 1918 (RFC 6598 100.64.0.0/10) y secretos. Todos los valores reales se restauran localmente.\n"
        "3. Verificacion Formal Batfish: Shadowing, redundancias y exposicion de puertos criticos en WAN se validan "
        "matematicamente en contenedor local Docker.",
        border="LBR", fill=True, align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT,
    )
    pdf._reset_colors()


def _draw_ai_section(pdf: ExecutivePDFReport, report: ReporteAuditoriaFirewall) -> None:
    ai = report.analisis_ia
    if not ai:
        return
    head_style = FontFace(emphasis="BOLD", color=INK, fill_color=HEADER_BG)
    pdf.add_page()
    pdf.h1("2. Conclusion Ejecutiva y Plan de Remediacion IA")
    pdf.para(f"Marcos aplicados: {' | '.join(ai.marcos_aplicados)}", size=8.0, bold=True, color=ACCENT)
    pdf.info_box("Conclusion Ejecutiva de Riesgo Real", ai.conclusion_ejecutiva, bg=ACCENT_SOFT, border_col=ACCENT, title_col=ACCENT)

    if ai.vectores_ataque_principales:
        pdf.h2("2.1 Vectores de Compromiso Principales")
        for v in ai.vectores_ataque_principales:
            pdf.para(f"- {v}", size=8.5)

    if ai.que_atacar_primero:
        pdf.h2("2.2 Que Vulnerabilidades Atacar Primero (SSVC / NIST / CIS)")
        pdf._reset_colors()
        pdf.set_font("Helvetica", "", 7.4)
        with pdf.table(
            col_widths=(9, 21, 21, 32, 50, 47),
            line_height=4.4,
            padding=1.5,
            text_align=Align.L,
            headings_style=head_style,
        ) as tbl:
            hdr = tbl.row()
            for col in ("#", "ID", "SLA", "Vulnerabilidad", "Justificacion de Riesgo", "Accion en Consola"):
                hdr.cell(col)
            for idx_p, p in enumerate(ai.que_atacar_primero):
                bg = WHITE if idx_p % 2 == 0 else SURFACE
                qw = " [Quick Win]" if p.es_quick_win else ""
                row = tbl.row()
                row.cell(str(p.orden), style=FontFace(emphasis="BOLD", color=INK, fill_color=bg))
                row.cell(_s(p.id_hallazgo), style=FontFace(emphasis="BOLD", color=ACCENT, fill_color=bg))
                row.cell(_s(f"{p.prioridad_sla}{qw}"), style=FontFace(emphasis="BOLD", color=INK, fill_color=bg))
                row.cell(_s(p.titulo), style=FontFace(color=BODY, fill_color=bg))
                row.cell(_s(p.justificacion_riesgo), style=FontFace(color=BODY, fill_color=bg))
                row.cell(_s(p.accion_consola), style=FontFace(color=BODY, fill_color=bg))
        pdf._reset_colors()
        pdf.ln(3)

    if ai.plan_remediacion_fases:
        pdf.h2("2.3 Plan de Remediacion Profesional en 4 Fases")
        for fase in ai.plan_remediacion_fases:
            pdf.ensure_space(34)
            pdf.set_fill_color(*HEADER_BG)
            pdf.set_draw_color(*BORDER)
            pdf.set_font("Helvetica", "B", 8.8)
            pdf.set_text_color(*INK)
            pdf.cell(0, 6.2, _s(f"  {fase.fase}  |  SLA: {fase.sla}"), border=1, fill=True,
                     new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            ids_str = ", ".join(fase.hallazgos_ids) if fase.hallazgos_ids else "Segun inventario"
            lines = [f"Objetivo: {fase.objetivo}", f"Hallazgos: {ids_str}"]
            if fase.acciones_clave:
                lines.append("Acciones clave: " + " ; ".join(fase.acciones_clave))
            if fase.controles_compensatorios:
                lines.append("Controles compensatorios: " + " ; ".join(fase.controles_compensatorios))
            if fase.verificacion_post_cambio:
                lines.append("Verificacion post-cambio: " + " ; ".join(fase.verificacion_post_cambio))
            pdf.set_fill_color(*WHITE)
            pdf.set_text_color(*BODY)
            pdf.set_font("Helvetica", "", 8.0)
            pdf.multi_cell(0, 4.4, _s("\n".join(lines)), border="LBR", fill=True, align="L",
                           new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ln(2.2)
            pdf._reset_colors()

    if ai.recomendaciones_gobernanza:
        pdf.h2("2.4 Gobernanza Continua")
        for rec in ai.recomendaciones_gobernanza:
            pdf.para(f"- {rec}", size=8.3)


def _draw_finding(pdf: ExecutivePDFReport, h: HallazgoFirewall, pos: int, sec_num: int) -> None:
    pdf.ensure_space(95)
    pdf._reset_colors()
    sev = h.severidad.value
    r, g, b = SEV_COLORS.get(sev, MUTED)
    soft_bg = SEV_SOFT.get(sev, SURFACE)

    y_top = pdf.get_y()
    title_txt = _s(f"{sec_num}.{pos} [#{pos}]  {h.id_hallazgo}  -  {h.categoria_problema}  ({sev})")
    pdf.set_fill_color(*soft_bg)
    pdf.set_draw_color(*BORDER)
    pdf.set_text_color(*INK)
    pdf.set_font("Helvetica", "B", 9.2)
    pdf.multi_cell(0, 6.8, f"   {title_txt}", border=1, fill=True, align="L",
                   new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    y_bot = pdf.get_y()
    pdf.set_fill_color(r, g, b)
    pdf.rect(15, y_top, 3.2, y_bot - y_top, style="F")
    pdf._reset_colors()

    head_style = FontFace(emphasis="BOLD", color=INK, fill_color=HEADER_BG)
    cell_style = FontFace(color=BODY, fill_color=WHITE)
    pdf.set_font("Helvetica", "", 7.8)
    verif = "Batfish Formal" if h.confirmado_por_batfish else "Deterministico"
    impact_short = IMPACT_LABEL.get(h.nivel_impacto_operativo, h.nivel_impacto_operativo.value)
    with pdf.table(
        col_widths=(48, 38, 38, 56),
        line_height=4.8,
        padding=1.5,
        text_align=Align.L,
        headings_style=head_style,
    ) as tbl:
        hdr = tbl.row()
        for col in ("Componente / ACL", "Dominio", "Verificacion", "Riesgo Operativo"):
            hdr.cell(col)
        row = tbl.row()
        row.cell(_s(h.acl_o_componente), style=cell_style)
        row.cell(_s(h.dominio), style=cell_style)
        row.cell(_s(verif), style=cell_style)
        row.cell(_s(impact_short), style=cell_style)
    pdf._reset_colors()
    pdf.ln(1.8)

    pdf.evidence_line(h.linea_o_regla_afectada)

    if h.desglose_visual:
        pdf.ensure_space(20)
        pdf.set_font("Helvetica", "", 7.2)
        with pdf.table(
            col_widths=(31, 13, 16, 14, 27, 27, 20, 32),
            line_height=4.2,
            padding=1.3,
            text_align=Align.L,
            headings_style=head_style,
        ) as tbl:
            hdr = tbl.row()
            for col in ("Rol", "Linea", "Accion", "Proto", "Origen", "Destino", "Puerto", "Estado"):
                hdr.cell(col)
            for idx_r, rv in enumerate(h.desglose_visual):
                bg = WHITE if idx_r % 2 == 0 else SURFACE
                act = rv.accion.upper()
                act_color = EMERALD if "PERMIT" in act else SEV_COLORS["CRITICA"]
                row = tbl.row()
                row.cell(_s(rv.rol), style=FontFace(emphasis="BOLD", color=INK, fill_color=bg))
                row.cell(_s(rv.secuencia), style=FontFace(color=BODY, fill_color=bg))
                row.cell(_s(act), style=FontFace(emphasis="BOLD", color=act_color, fill_color=bg))
                row.cell(_s(rv.protocolo), style=FontFace(color=BODY, fill_color=bg))
                row.cell(_s(rv.origen), style=FontFace(color=BODY, fill_color=bg))
                row.cell(_s(rv.destino), style=FontFace(color=BODY, fill_color=bg))
                row.cell(_s(rv.puerto), style=FontFace(color=BODY, fill_color=bg))
                row.cell(_s(rv.estado_flujo), style=FontFace(color=BODY, fill_color=bg))
        pdf._reset_colors()
        pdf.ln(1.8)

    if h.punto_critico_error:
        pdf.info_box("Punto Critico del Error", h.punto_critico_error, bg=SEV_SOFT["CRITICA"], border_col=(248, 180, 180), title_col=(153, 27, 27))

    pdf.set_font("Helvetica", "B", 7.5)
    pdf.set_text_color(*MUTED)
    pdf.cell(0, 4.2, "CONTROLES NORMATIVOS INCUMPLIDOS", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    for ctrl in (h.controles_normativos or ["Sin controles especificos asignados."]):
        pdf.para(f"- {ctrl}", size=8.0, color=BODY)

    pdf.info_box("Diagnostico Tecnico", h.diagnostico_tecnico)
    pdf.info_box("Blast Radius / Efectos Colaterales", h.analisis_blast_radius)
    if h.accion_recomendada_consola:
        pdf.info_box("Accion Recomendada en Consola (Sin CLI)", h.accion_recomendada_consola,
                     bg=EMERALD_SOFT, border_col=EMERALD, title_col=EMERALD)
    pdf.ln(2.5)


def build_pdf(report: ReporteAuditoriaFirewall, topology: ContextoTopologia) -> bytes:
    res = report.resumen
    pdf = ExecutivePDFReport(res.hostname_detectado, res.dialecto_cisco)
    head_style = FontFace(emphasis="BOLD", color=INK, fill_color=HEADER_BG)

    _draw_cover(pdf, report, topology)

    # 1. Resumen Ejecutivo + Gráficos
    pdf.add_page()
    pdf.h1("1. Resumen Ejecutivo y Distribucion de Riesgo")
    pdf.para(res.resumen_gerencial)

    sev_counts = Counter(h.severidad.value for h in report.hallazgos)
    total_h = len(report.hallazgos) or 1
    pdf.set_font("Helvetica", "", 8.1)
    with pdf.table(
        col_widths=(26, 16, 18, 32, 88),
        line_height=5.0,
        padding=1.7,
        text_align=Align.L,
        headings_style=head_style,
    ) as tbl:
        hdr = tbl.row()
        for col in ("Severidad", "Cant.", "% Total", "SLA Sugerido", "Impacto"):
            hdr.cell(col)
        for idx_s, sev in enumerate(("CRITICA", "ALTA", "MEDIA", "BAJA")):
            bg = WHITE if idx_s % 2 == 0 else SURFACE
            cnt = sev_counts.get(sev, 0)
            sla, desc = SEV_META[sev]
            row = tbl.row()
            row.cell(sev, style=FontFace(emphasis="BOLD", color=SEV_COLORS[sev], fill_color=SEV_SOFT[sev]))
            row.cell(str(cnt), style=FontFace(emphasis="BOLD", color=INK, fill_color=bg))
            row.cell(f"{(cnt * 100.0 / total_h) if report.hallazgos else 0:.1f}%", style=FontFace(color=BODY, fill_color=bg))
            row.cell(sla, style=FontFace(color=BODY, fill_color=bg))
            row.cell(desc, style=FontFace(color=BODY, fill_color=bg))
    pdf._reset_colors()
    pdf.ln(4)

    sev_data = [(k, sev_counts[k], SEV_COLORS[k]) for k in ("CRITICA", "ALTA", "MEDIA", "BAJA") if sev_counts[k]]
    cat_counts = Counter(classify_vector(h) for h in report.hallazgos)
    cat_data = [(k, v, PALETTE[i % len(PALETTE)]) for i, (k, v) in enumerate(cat_counts.most_common())]
    if sev_data:
        pdf.ensure_space(86)
        y_box = pdf.get_y()
        pdf.set_fill_color(*SURFACE)
        pdf.set_draw_color(*BORDER)
        pdf.rect(15, y_box, 180, 38, style="DF")
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(*INK)
        pdf.text(20, y_box + 6.5, "Hallazgos por Severidad")
        pdf.donut(38, y_box + 22, 12.0, sev_data)
        pdf.legend(60, y_box + 11, sev_data)

        y_box2 = y_box + 42
        box2_h = max(42.0, 14.0 + 5.2 * min(8, len(cat_data)))
        pdf.set_fill_color(*SURFACE)
        pdf.set_draw_color(*BORDER)
        pdf.rect(15, y_box2, 180, box2_h, style="DF")
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(*INK)
        pdf.text(20, y_box2 + 6.5, "Taxonomia por Vector de Vulnerabilidad")
        pdf.donut(38, y_box2 + 6 + (box2_h - 6) / 2, 12.0, cat_data)
        pdf.legend(60, y_box2 + 11, cat_data)
        pdf.set_y(y_box2 + box2_h + 5)
        pdf._reset_colors()

    # 2. Sección IA aditiva (si existe)
    _draw_ai_section(pdf, report)
    sec_off = 3 if report.analisis_ia else 2

    # Alcance y Topología
    pdf.h1(f"{sec_off}. Alcance Tecnico y Topologia Auditada")
    pdf.para(f"ACLs activas: {', '.join(topology.acls_activas) or 'Ninguna'}", size=8.6)
    pdf.para(f"ACLs huerfanas: {', '.join(topology.acls_huerfanas) or 'Ninguna'}", size=8.6)
    pdf.para(f"Reglas zombi (hitcnt=0 / 0 matches): {len(topology.reglas_zombi)}", size=8.6)
    pdf.para(
        f"Seguridad VTY: Transport = {topology.vty_transport_input or 'No restringido'} | "
        f"Access-class = {topology.vty_access_class or 'Sin filtro ACL'}",
        size=8.6,
    )

    if topology.interfaces:
        pdf.set_font("Helvetica", "", 7.9)
        with pdf.table(
            col_widths=(33, 41, 28, 26, 27, 25),
            line_height=4.8,
            padding=1.5,
            text_align=Align.L,
            headings_style=head_style,
        ) as tbl:
            hdr = tbl.row()
            for col in ("Interfaz", "Descripcion / Nameif", "IP", "Mascara", "ACL In", "ACL Out"):
                hdr.cell(col)
            for idx_i, (name, iface) in enumerate(topology.interfaces.items()):
                bg = WHITE if idx_i % 2 == 0 else SURFACE
                row = tbl.row()
                row.cell(_s(name), style=FontFace(emphasis="BOLD", color=INK, fill_color=bg))
                row.cell(_s(iface.descripcion or "N/D"), style=FontFace(color=BODY, fill_color=bg))
                row.cell(_s(iface.ip_address or "N/D"), style=FontFace(color=BODY, fill_color=bg))
                row.cell(_s(iface.mascara or "N/D"), style=FontFace(color=BODY, fill_color=bg))
                row.cell(_s(iface.acl_in or "-"), style=FontFace(color=BODY, fill_color=bg))
                row.cell(_s(iface.acl_out or "-"), style=FontFace(color=BODY, fill_color=bg))
        pdf._reset_colors()
        pdf.ln(3)

    # Matriz de Priorización
    pdf.h1(f"{sec_off + 1}. Matriz de Priorizacion Top-Down")
    ranked = rank_findings(report)
    if ranked:
        pdf.set_font("Helvetica", "", 7.6)
        with pdf.table(
            col_widths=(9, 23, 25, 19, 34, 46, 24),
            line_height=4.6,
            padding=1.4,
            text_align=Align.L,
            headings_style=head_style,
        ) as tbl:
            hdr = tbl.row()
            for col in ("#", "ID", "Dominio", "Sev.", "Componente", "Categoria", "Impacto"):
                hdr.cell(col)
            for idx_p, r_item in enumerate(ranked):
                bg = WHITE if idx_p % 2 == 0 else SURFACE
                sv = r_item["severidad"]
                qw = " | QW" if r_item["quick_win"] else ""
                row = tbl.row()
                row.cell(str(r_item["posicion"]), style=FontFace(emphasis="BOLD", color=INK, fill_color=bg))
                row.cell(_s(r_item["id"]), style=FontFace(emphasis="BOLD", color=ACCENT, fill_color=bg))
                row.cell(_s(r_item["dominio"]), style=FontFace(color=BODY, fill_color=bg))
                row.cell(_s(sv), style=FontFace(emphasis="BOLD", color=SEV_COLORS.get(sv, MUTED), fill_color=SEV_SOFT.get(sv, SURFACE)))
                row.cell(_s(r_item["acl"]), style=FontFace(color=BODY, fill_color=bg))
                row.cell(_s(r_item["categoria"]), style=FontFace(color=BODY, fill_color=bg))
                row.cell(_s(f"{r_item['impacto']}{qw}"), style=FontFace(color=BODY, fill_color=bg))
        pdf._reset_colors()
        pdf.ln(3)

    # Fichas Técnicas
    pdf.add_page()
    pdf.h1(f"{sec_off + 2}. Fichas Tecnicas Detalladas")
    ordered = ordered_findings(report)
    for pos, h in enumerate(ordered[:MAX_DETAILED_FINDINGS_PDF], start=1):
        _draw_finding(pdf, h, pos, sec_off + 2)

    if len(ordered) > MAX_DETAILED_FINDINGS_PDF:
        rest = ordered[MAX_DETAILED_FINDINGS_PDF:]
        pdf.h2(f"Hallazgos adicionales agrupados ({len(rest)} restantes)")
        grouped = Counter((h.categoria_problema, h.acl_o_componente) for h in rest)
        pdf.set_font("Helvetica", "", 8)
        with pdf.table(col_widths=(95, 65, 20), line_height=4.8, padding=1.5, text_align=Align.L, headings_style=head_style) as tbl:
            hdr = tbl.row()
            for col in ("Categoria", "Componente", "Cant."):
                hdr.cell(col)
            for (cat, comp), cnt in grouped.most_common():
                row = tbl.row()
                row.cell(_s(cat))
                row.cell(_s(comp))
                row.cell(str(cnt))

    return bytes(pdf.output())
