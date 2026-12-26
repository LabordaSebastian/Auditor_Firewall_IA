"""
Motor cognitivo aditivo impulsado por Google Gemini (`google-genai`).

Cuando el botón de IA está activado, Gemini NO recibe el archivo `.cfg` crudo de miles de líneas,
sino el inventario completo, compacto y 100 % sanitizado (IPs públicas RFC 5737/2544 + privadas
RFC 6598 + secretos redaccionados) de los hallazgos detectados por Batfish + motor determinístico.
Retorna `AnalisisRemediacionIA`: Conclusión Ejecutiva, Qué Vulnerabilidades Atacar Primero y un
Plan de Remediación Profesional en 4 Fases con SLAs (sin comandos CLI ni rollback).
"""
import json
import time
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple, Type, TypeVar

from google import genai
from google.genai import types
from pydantic import BaseModel

from src.config import GEMINI_API_KEY, GEMINI_MODEL, SKILLS_DIR
from src.models import (
    AnalisisRemediacionIA,
    ContextoTopologia,
    ExposicionPuertoFormal,
    ReporteAuditoriaFirewall,
)
from src.prioritization import ordered_findings

TModel = TypeVar("TModel", bound=BaseModel)

_FALLBACK_MODELS = (
    "gemini-2.5-flash",
    "gemini-2.5-pro",
    "gemini-2.0-flash",
    "gemini-flash-latest",
)
_REQUEST_TIMEOUT_MS = 35_000
MAX_DETAILED_FINDINGS_FOR_AI = 60


class GeminiFirewallAdvisor:
    """Generador de Conclusión Ejecutiva y Plan de Remediación Profesional (modo híbrido aditivo)."""

    def __init__(self, api_key: str = GEMINI_API_KEY, model_name: str = GEMINI_MODEL):
        self.api_key = api_key
        self.model_name = model_name
        self.client = genai.Client(api_key=self.api_key) if self.api_key else None

    def _load_skill_knowledge(self) -> str:
        """Carga y consolida SKILL.md y las referencias normativas actualizadas."""
        knowledge_parts: List[str] = []

        skill_md = SKILLS_DIR / "SKILL.md"
        if skill_md.exists():
            knowledge_parts.append(f"=== METODOLOGÍA GENERAL DE AUDITORÍA ===\n{skill_md.read_text(encoding='utf-8')}")

        refs_dir = SKILLS_DIR / "references"
        if refs_dir.exists():
            for ref_file in sorted(refs_dir.glob("*.md")):
                title = ref_file.stem.replace("-", " ").upper()
                knowledge_parts.append(f"=== REFERENCIA: {title} ===\n{ref_file.read_text(encoding='utf-8')}")

        return "\n\n".join(knowledge_parts)

    @staticmethod
    def build_compact_inventory(
        sanitized_report: ReporteAuditoriaFirewall,
        sanitized_topology: ContextoTopologia,
        sanitized_exposures: Optional[List[ExposicionPuertoFormal]] = None,
    ) -> Dict[str, Any]:
        """
        Construye un inventario completo pero compacto y apto para firewalls con ACLs masivas.
        - Incluye siempre métricas globales exactas por severidad y dominio.
        - Envía el detalle completo de los top `MAX_DETAILED_FINDINGS_FOR_AI` hallazgos priorizados.
        - Agrupa el resto por `(categoria_problema, acl_o_componente)` con conteo y muestra.
        """
        ordered = ordered_findings(sanitized_report)
        sev_counts = Counter(h.severidad.value for h in ordered)
        dom_counts = Counter(h.dominio for h in ordered)

        detailed: List[Dict[str, Any]] = []
        for h in ordered[:MAX_DETAILED_FINDINGS_FOR_AI]:
            detailed.append({
                "id": h.id_hallazgo,
                "severidad": h.severidad.value,
                "dominio": h.dominio,
                "componente": h.acl_o_componente,
                "categoria": h.categoria_problema,
                "regla": h.linea_o_regla_afectada,
                "confirmado_batfish": h.confirmado_por_batfish,
                "impacto_operativo": h.nivel_impacto_operativo.value,
                "sentido_zonas": h.sentido_flujo_zonas,
                "punto_critico": h.punto_critico_error,
                "accion_consola_base": h.accion_recomendada_consola,
            })

        grouped_rest: List[Dict[str, Any]] = []
        if len(ordered) > MAX_DETAILED_FINDINGS_FOR_AI:
            buckets: Dict[Tuple[str, str], List[Any]] = {}
            for h in ordered[MAX_DETAILED_FINDINGS_FOR_AI:]:
                key = (h.categoria_problema, h.acl_o_componente)
                buckets.setdefault(key, []).append(h)
            for (cat, comp), items in sorted(buckets.items(), key=lambda kv: -len(kv[1])):
                grouped_rest.append({
                    "categoria": cat,
                    "componente": comp,
                    "severidad": items[0].severidad.value,
                    "dominio": items[0].dominio,
                    "cantidad": len(items),
                    "ids_ejemplo": [i.id_hallazgo for i in items[:5]],
                    "reglas_ejemplo": [i.linea_o_regla_afectada for i in items[:3]],
                })

        return {
            "equipo": {
                "hostname": sanitized_topology.hostname,
                "dialecto": sanitized_topology.dialecto,
                "config_completa": sanitized_topology.es_config_completa,
                "total_lineas_config": sanitized_topology.total_lineas_config,
                "interfaces": [
                    {
                        "nombre": n,
                        "descripcion": i.descripcion,
                        "ip": i.ip_address,
                        "mascara": i.mascara,
                        "acl_in": i.acl_in,
                        "acl_out": i.acl_out,
                        "security_level": i.security_level,
                    }
                    for n, i in sanitized_topology.interfaces.items()
                ],
                "acls_activas": sanitized_topology.acls_activas,
                "acls_huerfanas": sanitized_topology.acls_huerfanas,
                "total_reglas_zombi": len(sanitized_topology.reglas_zombi),
                "vty_access_class": sanitized_topology.vty_access_class,
                "vty_transport_input": sanitized_topology.vty_transport_input,
            },
            "resumen_numerico": {
                "score_actual": sanitized_report.resumen.score_seguridad_actual,
                "score_proyectado": sanitized_report.resumen.score_seguridad_proyectado,
                "total_hallazgos": len(ordered),
                "por_severidad": dict(sev_counts),
                "por_dominio": dict(dom_counts),
                "puertos_criticos_batfish": [
                    {"acl": e.acl, "servicio": e.servicio, "protocolo": e.protocolo, "puerto": e.puerto}
                    for e in (sanitized_exposures or [])
                ],
            },
            "hallazgos_detallados": detailed,
            "hallazgos_adicionales_agrupados": grouped_rest,
        }

    def generate_remediation_plan(
        self,
        sanitized_report: ReporteAuditoriaFirewall,
        sanitized_topology: ContextoTopologia,
        sanitized_exposures: Optional[List[ExposicionPuertoFormal]] = None,
    ) -> AnalisisRemediacionIA:
        """
        Genera el bloque aditivo `AnalisisRemediacionIA` a partir del inventario ya sanitizado.
        Jamás envía el `.cfg` completo ni solicita comandos CLI / rollback.
        """
        if not self.client:
            raise ValueError("GEMINI_API_KEY no configurada. Revisa tu archivo .env.")

        inventory = self.build_compact_inventory(sanitized_report, sanitized_topology, sanitized_exposures)

        system_instruction = (
            "Eres un Arquitecto Principal de Seguridad de Redes y Gestión de Riesgos de Firewalls Cisco "
            "gestionados en la nube/consola web (no por CLI). Tu tarea es elaborar una Conclusión Ejecutiva, "
            "definir exactamente QUÉ VULNERABILIDADES ATACAR PRIMERO y estructurar un Plan de Remediación "
            "Profesional en 4 Fases con SLAs corporativos reales (SSVC + NIST SP 800-41 + CIS Benchmarks + DISA STIG).\n\n"
            f"{self._load_skill_knowledge()}"
        )

        user_prompt = (
            "Analiza el siguiente inventario completo y sanitizado de vulnerabilidades confirmadas "
            "(Batfish formal + motor determinístico de 4 dominios):\n\n"
            f"{json.dumps(inventory, ensure_ascii=False, indent=2)}\n\n"
            "INSTRUCCIONES OBLIGATORIAS:\n"
            "1. CONSERVACIÓN EXACTA DE IPs Y SUBREDES: Toda dirección IP, subred, token <REDACTED_*> y nombre de ACL "
            "que cites DEBE mantenerse EXACTAMENTE literal tal como aparece en el JSON de entrada (no abrevies, no "
            "redondees ni inventes direcciones nuevas). Esto es crítico para la restauración local automática.\n"
            "2. PROHIBIDO COMANDOS CLI O ROLLBACK: Este firewall se administra por consola web/nube. Describe acciones "
            "operativas claras de consola (qué política/regla/parámetro ajustar), nunca bloques `configure terminal`, "
            "`no access-list` ni scripts de rollback.\n"
            "3. 'conclusion_ejecutiva': Dictamen claro del riesgo real, impacto al negocio y coherencia de la postura actual.\n"
            "4. 'vectores_ataque_principales': Lista concreta de los vectores de compromiso más probables.\n"
            "5. 'que_atacar_primero': Prioriza las vulnerabilidades más críticas (máx. 8–10 ítems) cruzando exposición WAN × "
            "explotabilidad × blast radius × esfuerzo operativo, marcando 'es_quick_win=true' cuando el riesgo de cambio es NULO o BAJO.\n"
            "6. 'plan_remediacion_fases': Estructura EXACTAMENTE 4 fases profesionales:\n"
            "   - Fase 1 — P1 Emergencia / Contención Inmediata (SLA: 24–48 horas)\n"
            "   - Fase 2 — P2 Corto Plazo / Cierre de Exposición Alta (SLA: 7–14 días)\n"
            "   - Fase 3 — P3 Hardening Estructural y Segmentación (SLA: 30 días)\n"
            "   - Fase 4 — P4 Higiene, Limpieza TCAM y Gobernanza (SLA: 60 días)\n"
            "   Incluye en cada fase: objetivo, hallazgos_ids, acciones_clave, controles_compensatorios y verificacion_post_cambio.\n"
            "7. Devuelve ÚNICAMENTE el JSON que valida exactamente contra `AnalisisRemediacionIA`."
        )

        return self._generate_structured(
            prompt=user_prompt,
            schema=AnalisisRemediacionIA,
            system_instruction=system_instruction,
        )

    def _models_sequence(self) -> List[str]:
        models_to_try = [self.model_name]
        for fallback_m in _FALLBACK_MODELS:
            if fallback_m not in models_to_try:
                models_to_try.append(fallback_m)
        return models_to_try

    def _generate_structured(
        self,
        prompt: str,
        schema: Type[TModel],
        system_instruction: Optional[str] = None,
    ) -> TModel:
        models_to_try = self._models_sequence()
        last_error: Optional[Exception] = None
        cfg_kwargs: Dict[str, Any] = {
            "temperature": 0.1,
            "response_mime_type": "application/json",
            "response_schema": schema,
            "http_options": types.HttpOptions(timeout=_REQUEST_TIMEOUT_MS),
        }
        if system_instruction is not None:
            cfg_kwargs["system_instruction"] = system_instruction
        gen_config = types.GenerateContentConfig(**cfg_kwargs)

        for candidate_model in models_to_try:
            try:
                response = self.client.models.generate_content(
                    model=candidate_model,
                    contents=prompt,
                    config=gen_config,
                )
                if response and response.text:
                    raw_text = (
                        response.text.strip()
                        .removeprefix("```json")
                        .removeprefix("```")
                        .removesuffix("```")
                        .strip()
                    )
                    return schema.model_validate_json(raw_text)
            except Exception as e:
                last_error = e
                msg = str(e)
                if "503" in msg or "429" in msg or "UNAVAILABLE" in msg:
                    time.sleep(1)
                continue

        raise RuntimeError(f"Error consultando Gemini tras probar {models_to_try}: {last_error}")
