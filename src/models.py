from enum import Enum
from typing import List, Optional, Dict
from pydantic import BaseModel, Field


class SeveridadEnum(str, Enum):
    CRITICA = "CRITICA"
    ALTA = "ALTA"
    MEDIA = "MEDIA"
    BAJA = "BAJA"


class NivelImpactoEnum(str, Enum):
    NULO = "NULO (Cambio Seguro / Regla Inalcanzable)"
    BAJO = "BAJO (Solo agrega trazabilidad o limpia objetos huérfanos)"
    MEDIO = "MEDIO (Restringe puertos/subredes; requiere verificar contadores)"
    ALTO = "ALTO (Bloquea flujos permisivos activos; riesgo de corte si no se audita antes)"


class DesgloseReglaVisual(BaseModel):
    rol: str = Field(
        description="Rol de la regla, ej: 'Regla Superior (Bloqueadora)', 'Regla Inferior (Oculta/Tapada)' o 'Regla Única'"
    )
    secuencia: str = Field(description="Número de línea o secuencia de la regla, ej: '10' o '-'")
    accion: str = Field(description="PERMIT o DENY")
    protocolo: str = Field(description="tcp, udp, ip, icmp, etc.")
    origen: str = Field(description="any, subred, host X.X.X.X")
    destino: str = Field(description="any, subred, host X.X.X.X")
    puerto: str = Field(description="eq 443, range 1024-65535, cualquiera o '-'")
    estado_flujo: str = Field(
        description="Breve diagnóstico del flujo, ej: 'Captura todo el tráfico', 'Inalcanzable (Anulada)', 'Expuesto a WAN'"
    )


class HallazgoFirewall(BaseModel):
    id_hallazgo: str = Field(description="Identificador único, ej: FW-DET-001")
    acl_o_componente: str = Field(description="Nombre de la ACL, interfaz, línea VTY o directiva global afectada")
    linea_o_regla_afectada: str = Field(description="Directiva o ACE exacta donde reside el problema")
    severidad: SeveridadEnum
    dominio: str = Field(
        default="DATA_PLANE",
        description="DATA_PLANE | HIGIENE | MANAGEMENT_PLANE | HARDENING_GLOBAL",
    )
    categoria_problema: str = Field(
        description="Ej: Critical Shadowing (Permit sobre Deny), Shadowed Rule, Exposición WAN, Regla Zombi, Management Plane, Hardening Global"
    )
    confirmado_por_batfish: bool = Field(description="True si fue validado matemáticamente por Batfish")
    desglose_visual: List[DesgloseReglaVisual] = Field(
        default_factory=list,
        description="Desglose tabular de la regla o reglas en conflicto",
    )
    punto_critico_error: str = Field(
        description="Explicación en 1 frase concisa remarcando dónde está exactamente el choque de reglas o vector de error",
    )
    controles_normativos: List[str] = Field(
        description=(
            "Lista de controles normativos en formato claro para todo público (APB): "
            "'CODIGO - Nombre Corto: Explicación sencilla de qué exige la norma'."
        )
    )
    diagnostico_tecnico: str = Field(description="Explicación detallada de por qué la regla es vulnerable o ineficiente")
    como_mejora_la_red: str = Field(description="Beneficio directo de seguridad o rendimiento al corregir este hallazgo")
    nivel_impacto_operativo: NivelImpactoEnum
    analisis_blast_radius: str = Field(
        description="Qué flujos, usuarios o servicios podrían verse afectados al aplicar el cambio en consola"
    )
    accion_recomendada_consola: str = Field(
        default="",
        description="Acción clara y conceptual para aplicar desde la consola web/nube (sin comandos CLI ni rollback).",
    )
    sentido_flujo_zonas: str = Field(
        default="N/D",
        description="Dirección y relación de confianza entre zonas",
    )
    veredicto_flexibilidad_any: str = Field(
        default="NO_APLICA",
        description="'FLEXIBILIDAD_JUSTIFICADA' | 'EQUILIBRIO_PRAGMATICO' | 'RIESGO_INJUSTIFICADO' | 'HIGIENE_Y_CONTROL'",
    )
    criterio_arquitectonico_ia: str = Field(
        default="",
        description="Criterio contextual sobre el uso de 'any' o amplitud según el sentido entre zonas.",
    )


class PrioridadAtaqueIA(BaseModel):
    """Prioridad individual dentro del ranking ejecutivo 'Qué atacar primero' generado por IA."""
    orden: int = Field(ge=1, description="Posición de prioridad (1 = atacar primero)")
    id_hallazgo: str = Field(description="ID del hallazgo principal asociado")
    titulo: str = Field(description="Título claro y ejecutivo de la vulnerabilidad a mitigar")
    prioridad_sla: str = Field(description="Ej: P1 (24-48h), P2 (7-14d), P3 (30d), P4 (60d)")
    justificacion_riesgo: str = Field(
        description="Justificación según exposición WAN, explotabilidad, blast radius y esfuerzo (SSVC / NIST / CIS)"
    )
    es_quick_win: bool = Field(default=False, description="True si el riesgo operativo de aplicar el cambio es NULO o BAJO")
    accion_consola: str = Field(description="Acción operativa recomendada en la consola web/nube (sin CLI)")


class FaseRemediacionIA(BaseModel):
    """Fase del plan de remediación profesional en 4 fases (SLAs corporativos)."""
    fase: str = Field(description="Ej: Fase 1 - P1 Emergencia / Contención Inmediata")
    sla: str = Field(description="Ej: 24 - 48 horas")
    objetivo: str = Field(description="Objetivo de reducción de riesgo de la fase")
    hallazgos_ids: List[str] = Field(default_factory=list, description="IDs de hallazgos incluidos en esta fase")
    acciones_clave: List[str] = Field(default_factory=list, description="Acciones concretas en consola/plataforma (sin CLI)")
    controles_compensatorios: List[str] = Field(
        default_factory=list, description="Controles temporales mientras se aplica la remediación definitiva"
    )
    verificacion_post_cambio: List[str] = Field(
        default_factory=list, description="Checklist de validación post-cambio en consola y monitoreo"
    )


class AnalisisRemediacionIA(BaseModel):
    """Bloque aditivo generado por Gemini a partir del inventario completo y sanitizado."""
    conclusion_ejecutiva: str = Field(
        description="Conclusión ejecutiva sobre el riesgo real del firewall, postura y principales brechas"
    )
    vectores_ataque_principales: List[str] = Field(
        default_factory=list, description="Vectores de compromiso más probables detectados"
    )
    que_atacar_primero: List[PrioridadAtaqueIA] = Field(
        default_factory=list, description="Lista priorizada de vulnerabilidades a atacar primero (SSVC / CIS / NIST)"
    )
    plan_remediacion_fases: List[FaseRemediacionIA] = Field(
        default_factory=list, description="Plan de remediación profesional en 4 fases con SLAs"
    )
    recomendaciones_gobernanza: List[str] = Field(
        default_factory=list, description="Recomendaciones de gobernanza continua, excepciones y auditoría periódica"
    )
    marcos_aplicados: List[str] = Field(
        default_factory=lambda: ["NIST SP 800-41", "CIS Benchmarks", "DISA STIG", "SSVC"],
        description="Marcos de seguridad y priorización aplicados",
    )


class ResumenEjecutivo(BaseModel):
    hostname_detectado: str
    dialecto_cisco: str = Field(description="Cisco IOS / IOS-XE / Cisco ASA")
    score_seguridad_actual: int = Field(ge=0, le=100)
    score_seguridad_proyectado: int = Field(ge=0, le=100)
    total_hallazgos: int
    resumen_gerencial: str
    orden_prioridad_implementacion: List[str] = Field(
        description="Lista ordenada de IDs de hallazgos sugiriendo qué atacar primero"
    )
    advertencias_cobertura: List[str] = Field(
        default_factory=list,
        description="Advertencias de parseo/sintaxis Batfish o cobertura parcial del análisis.",
    )


class ReporteAuditoriaFirewall(BaseModel):
    resumen: ResumenEjecutivo
    hallazgos: List[HallazgoFirewall]
    analisis_ia: Optional[AnalisisRemediacionIA] = None


# Modelos internos de topología y análisis matemático
class ReglaACL(BaseModel):
    acl_nombre: str = ""
    secuencia: Optional[str] = None
    numero_linea: int
    texto_crudo: str
    accion: str  # permit / deny / remark
    protocolo: Optional[str] = None
    origen: Optional[str] = None
    destino: Optional[str] = None
    puertos: Optional[str] = None
    comentario: Optional[str] = None
    hit_count: Optional[int] = None
    riesgo_depuracion: str = "NULO / BAJO"


class ContextoInterfaz(BaseModel):
    nombre: str
    descripcion: Optional[str] = None
    ip_address: Optional[str] = None
    mascara: Optional[str] = None
    security_level: Optional[int] = None  # Para Cisco ASA
    acl_in: Optional[str] = None
    acl_out: Optional[str] = None


class BloqueVTY(BaseModel):
    linea: str
    access_class_in: Optional[str] = None
    access_class_out: Optional[str] = None
    transport_input: Optional[str] = None
    exec_timeout_segundos: Optional[int] = None


class ContextoTopologia(BaseModel):
    hostname: str
    dialecto: str
    es_config_completa: bool = True
    interfaces: Dict[str, ContextoInterfaz] = Field(default_factory=dict)
    acls_activas: List[str] = Field(default_factory=list)
    acls_huerfanas: List[str] = Field(default_factory=list)
    reglas_zombi: List[ReglaACL] = Field(default_factory=list)
    total_reglas_con_hitcnt: int = 0
    vty_access_class: Optional[str] = None
    vty_transport_input: Optional[str] = None
    vty_bloques: List[BloqueVTY] = Field(default_factory=list)
    interfaces_ruta_default: List[str] = Field(default_factory=list)
    total_lineas_config: int = 0


class HallazgoMatematico(BaseModel):
    tipo: str  # SHADOWED, REDUNDANT, CRITICAL_SHADOWING, UNREACHABLE
    filtro_nombre: str
    linea_afectada: str
    indice_linea: int
    linea_bloqueadora: Optional[str] = None
    indice_bloqueadora: Optional[int] = None
    descripcion: str


class ExposicionPuertoFormal(BaseModel):
    """Puerto crítico expuesto en ACL perimetral confirmado formalmente por Batfish searchFilters."""
    acl: str
    servicio: str
    protocolo: str
    puerto: int
    regla: str
    flujo_ejemplo: str = ""
