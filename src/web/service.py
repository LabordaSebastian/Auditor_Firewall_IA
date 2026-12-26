"""Servicio de orquestación del dashboard web simplificado (2 pestañas + Pre-Flight)."""
import ipaddress
import re
import threading
import uuid
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.batfish_analyzer import BatfishAnalyzer, BatfishUnavailableError
from src.config import BATFISH_HOST, BATFISH_PORT, GEMINI_API_KEY, GEMINI_MODEL, REPORTS_DIR, SNAPSHOTS_DIR
from src.deterministic_advisor import DeterministicFirewallAdvisor, classify_vector
from src.gemini_advisor import GeminiFirewallAdvisor
from src.models import (
    AnalisisRemediacionIA,
    ContextoTopologia,
    ExposicionPuertoFormal,
    HallazgoMatematico,
    ReporteAuditoriaFirewall,
)
from src.prioritization import rank_findings
from src.report_builder import ReportBuilder
from src.sanitizer import ConfigSanitizer
from src.topology_extractor import CiscoTopologyExtractor, build_zones
from src.web.demo_guides import get_demo_guide, guide_lines

DEMO_DIR = SNAPSHOTS_DIR / "lab_cisco_vuln" / "configs"
MAX_SESSIONS = 20


class SessionNotFound(KeyError):
    """La sesión de auditoría solicitada no existe (o fue desalojada de memoria)."""


@dataclass
class AuditSession:
    id: str
    filename: str
    base_name: str
    sanitize: bool
    use_ai: bool
    raw_config: str
    sanitized_config: str
    lookup_map: Dict[str, Any]
    topology: ContextoTopologia
    math_findings: List[HallazgoMatematico]
    exposed_ports: List[ExposicionPuertoFormal]
    report: ReporteAuditoriaFirewall
    ai_error: Optional[str]


def _empty_lookup() -> Dict[str, Any]:
    return {
        "metadata": {
            "total_public_ips_masked": 0,
            "total_private_ips_masked": 0,
            "total_secrets_masked": 0,
        },
        "ip_mappings": {},
        "private_ip_mappings": {},
        "private_prefix_mappings": {},
        "private_prefix16_mappings": {},
        "net_mappings": {},
        "secret_mappings": {},
    }


def _select_wan_acls(topology: ContextoTopologia) -> List[str]:
    zones = build_zones(topology)
    wan_acls: List[str] = []
    for z in zones:
        if z["zona"] == "WAN" and z["interfaz"] in topology.interfaces:
            acl = topology.interfaces[z["interfaz"]].acl_in
            if acl and acl not in wan_acls:
                wan_acls.append(acl)
    if not wan_acls:
        wan_acls = [a for a in topology.acls_activas if "WAN" in a.upper() or "OUTSIDE" in a.upper()]
    if not wan_acls and not topology.es_config_completa and topology.acls_activas:
        wan_acls = [topology.acls_activas[0]]
    return wan_acls


def _add_network_mappings(topology: ContextoTopologia, lookup_map: Dict[str, Any]) -> None:
    """
    Deriva mapeos de direcciones de red públicas (p. ej. 192.0.2.8 -> 200.45.112.16)
    a partir de las IPs de interfaz enmascaradas.
    """
    rev_pub = {real: synth for synth, real in lookup_map.get("ip_mappings", {}).items()}
    nets: Dict[str, str] = {}
    for iface in topology.interfaces.values():
        real = iface.ip_address or ""
        synth = rev_pub.get(real)
        if not synth or not iface.mascara:
            continue
        try:
            s_net = ipaddress.ip_network(f"{synth}/{iface.mascara}", strict=False).network_address
            r_net = ipaddress.ip_network(f"{real}/{iface.mascara}", strict=False).network_address
        except ValueError:
            continue
        if str(s_net) not in lookup_map.get("ip_mappings", {}):
            nets[str(s_net)] = str(r_net)
    lookup_map["net_mappings"] = nets


class AuditService:
    def __init__(self) -> None:
        self.sessions: Dict[str, AuditSession] = {}
        self._bf_lock = threading.Lock()

    def _analyzer(self) -> BatfishAnalyzer:
        analyzer = BatfishAnalyzer(host=BATFISH_HOST, port=BATFISH_PORT)
        analyzer.connect()
        return analyzer

    def get(self, session_id: str) -> AuditSession:
        if session_id not in self.sessions:
            raise SessionNotFound(session_id)
        return self.sessions[session_id]

    # ------------------------------------------------------------------ estado / demos
    def status(self) -> Dict[str, Any]:
        batfish_ok, batfish_detail = True, f"Conectado en {BATFISH_HOST}:{BATFISH_PORT}"
        try:
            self._analyzer()
        except BatfishUnavailableError as exc:
            batfish_ok, batfish_detail = False, str(exc)
        return {
            "batfish": {"ok": batfish_ok, "detalle": batfish_detail},
            "gemini": {"ok": bool(GEMINI_API_KEY), "modelo": GEMINI_MODEL},
        }

    def list_demos(self) -> List[Dict[str, str]]:
        demos = []
        for cfg in sorted(DEMO_DIR.glob("fw-borde-*.cfg")):
            sample_id = cfg.stem.replace("fw-borde-", "")
            demos.append({
                "id": sample_id,
                "archivo": cfg.name,
                "etiqueta": "Cisco ASA (object-groups)" if sample_id == "asa" else "Cisco IOS / IOS-XE",
            })
        return demos

    def demo_path(self, sample_id: str) -> Path:
        path = DEMO_DIR / f"fw-borde-{re.sub(r'[^a-z0-9]', '', sample_id.lower())}.cfg"
        if not path.exists():
            raise FileNotFoundError(sample_id)
        return path

    # ------------------------------------------------------------------ pre-flight
    def preview_config(
        self,
        raw_config: str,
        filename: str,
        sanitize: bool = True,
        demo_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Inspección previa (sin Gemini): radiografía, vista original vs. sanitizada y sintaxis Batfish."""
        normalized = CiscoTopologyExtractor.normalize_cli_paste(raw_config)
        sanitized, lookup_map = ConfigSanitizer().sanitize(
            normalized, source_filename=filename, sanitize_private=True
        )
        extractor = CiscoTopologyExtractor(normalized)
        dialect = extractor.detect_dialect()
        is_full = extractor.detect_is_full_config()
        interfaces = extractor.extract_interfaces(dialect)
        active, orphan = extractor.extract_acls_and_orphans(interfaces, dialect)
        zombies, total_hits = extractor.extract_zombie_rules(dialect)
        vty_ac, vty_ti = extractor.extract_vty_security()

        syntax: Dict[str, Any] = {"disponible": True, "problemas": [], "error": None}
        try:
            with self._bf_lock:
                syntax["problemas"] = self._analyzer().check_syntax(normalized, filename)
        except BatfishUnavailableError as exc:
            syntax.update(disponible=False, error=str(exc))
        except Exception as exc:
            syntax.update(disponible=False, error=f"{type(exc).__name__}: {str(exc).splitlines()[0][:160]}")

        guide = get_demo_guide(demo_id) if demo_id else None
        size = len(raw_config.encode("utf-8"))
        n_pub = len(lookup_map.get("ip_mappings", {}))
        n_priv = len(lookup_map.get("private_ip_mappings", {}))
        n_sec = len(lookup_map.get("secret_mappings", {}))
        return {
            "archivo": filename,
            "demo_id": demo_id,
            "tamano_bytes": size,
            "tamano_humano": (
                f"{size / (1024 * 1024):.1f} MB" if size >= 1024 * 1024
                else (f"{size / 1024:.1f} KB" if size >= 1024 else f"{size} B")
            ),
            "total_lineas": len(raw_config.splitlines()),
            "dialecto": dialect,
            "es_config_completa": is_full,
            "hostname": extractor.extract_hostname(),
            "interfaces": [
                {
                    "nombre": n,
                    "ip": i.ip_address,
                    "mascara": i.mascara,
                    "descripcion": i.descripcion,
                    "acl_in": i.acl_in,
                    "acl_out": i.acl_out,
                    "security_level": i.security_level,
                }
                for n, i in interfaces.items()
            ],
            "acls_activas": active,
            "acls_huerfanas": orphan,
            "reglas_zombi": [z.model_dump() for z in zombies],
            "total_reglas_con_hitcnt": total_hits,
            "vty": {"access_class": vty_ac, "transport_input": vty_ti},
            "sanitizacion": {
                "activa": sanitize,
                "ips_publicas": n_pub,
                "ips_privadas": n_priv,
                "ips": n_pub + n_priv,
                "secretos": n_sec,
            },
            "sintaxis": syntax,
            "guia": guide,
            "lineas_resaltadas": {str(k): v for k, v in guide_lines(guide).items()},
            "config_original": raw_config,
            "config_sanitizada": sanitized,
        }

    # ------------------------------------------------------------------ auditoría
    def run_audit(
        self,
        raw_config: str,
        filename: str,
        sanitize: bool = True,
        use_ai: bool = True,
    ) -> AuditSession:
        base_name = Path(filename).stem
        normalized = CiscoTopologyExtractor.normalize_cli_paste(raw_config)

        if sanitize:
            sanitized, lookup_map = ConfigSanitizer().sanitize(
                normalized, source_filename=filename, sanitize_private=True
            )
        else:
            sanitized, lookup_map = normalized, _empty_lookup()

        # Batfish y el motor determinístico se ejecutan 100 % en local para precisión exacta de máscaras
        topology = CiscoTopologyExtractor(normalized).extract_topology()
        _add_network_mappings(topology, lookup_map)
        wan_acls = _select_wan_acls(topology)

        with self._bf_lock:
            math_findings, exposed_ports = self._analyzer().analyze_snapshot_full(
                normalized, config_filename=filename, wan_acls=wan_acls
            )

        report = DeterministicFirewallAdvisor().analyze(normalized, topology, math_findings, exposed_ports)

        ai_error: Optional[str] = None
        if use_ai:
            if not GEMINI_API_KEY:
                ai_error = (
                    "GEMINI_API_KEY no configurada en .env. Se muestra el 100 % del análisis técnico "
                    "determinístico; la Conclusión y Plan de Remediación de IA no pudieron generarse."
                )
            else:
                try:
                    san_report = ReporteAuditoriaFirewall.model_validate_json(
                        ConfigSanitizer.apply_lookup(report.model_dump_json(), lookup_map)
                    ) if sanitize else report
                    san_topo = ContextoTopologia.model_validate_json(
                        ConfigSanitizer.apply_lookup(topology.model_dump_json(), lookup_map)
                    ) if sanitize else topology
                    san_exp = [
                        ExposicionPuertoFormal.model_validate_json(
                            ConfigSanitizer.apply_lookup(e.model_dump_json(), lookup_map)
                        )
                        for e in exposed_ports
                    ] if sanitize else exposed_ports

                    ai_plan = GeminiFirewallAdvisor().generate_remediation_plan(san_report, san_topo, san_exp)
                    if sanitize:
                        ai_plan = AnalisisRemediacionIA.model_validate_json(
                            ConfigSanitizer.desanitize(ai_plan.model_dump_json(), lookup_map)
                        )
                    report.analisis_ia = ai_plan
                except Exception as exc:
                    raw_err = str(exc)
                    if "503" in raw_err or "UNAVAILABLE" in raw_err:
                        ai_error = (
                            "Gemini está con alta demanda temporal (HTTP 503). Se muestra el análisis técnico "
                            "completo; vuelve a intentarlo más tarde para generar el Plan de Remediación IA."
                        )
                    elif "429" in raw_err or "RESOURCE_EXHAUSTED" in raw_err:
                        ai_error = (
                            "Cuota temporal de Gemini alcanzada (HTTP 429). Se muestra el análisis técnico "
                            "completo; la Conclusión y Plan de IA no pudieron generarse."
                        )
                    else:
                        ai_error = (
                            f"No se pudo generar la Conclusión y Plan de IA ({type(exc).__name__}: {raw_err[:160]}). "
                            "Se muestra el 100 % del análisis técnico determinístico."
                        )

        session = AuditSession(
            id=uuid.uuid4().hex[:12],
            filename=filename,
            base_name=base_name,
            sanitize=sanitize,
            use_ai=use_ai,
            raw_config=raw_config,
            sanitized_config=sanitized,
            lookup_map=lookup_map,
            topology=topology,
            math_findings=math_findings,
            exposed_ports=exposed_ports,
            report=report,
            ai_error=ai_error,
        )
        if len(self.sessions) >= MAX_SESSIONS:
            self.sessions.pop(next(iter(self.sessions)))
        self.sessions[session.id] = session
        return session

    # ------------------------------------------------------------------ payloads
    def summary(self, s: AuditSession) -> Dict[str, Any]:
        rep = s.report
        sev = Counter(h.severidad.value for h in rep.hallazgos)
        cat = Counter(h.categoria_problema for h in rep.hallazgos)
        dom = Counter(h.dominio for h in rep.hallazgos)
        vec = Counter(classify_vector(h) for h in rep.hallazgos)
        n_pub = len(s.lookup_map.get("ip_mappings", {}))
        n_priv = len(s.lookup_map.get("private_ip_mappings", {}))
        n_sec = len(s.lookup_map.get("secret_mappings", {}))

        hallazgos_payload = []
        for h in rep.hallazgos:
            item = h.model_dump(mode="json")
            item["vector"] = classify_vector(h)
            hallazgos_payload.append(item)

        return {
            "id": s.id,
            "archivo": s.filename,
            "hostname": s.topology.hostname,
            "dialecto": s.topology.dialecto,
            "es_config_completa": s.topology.es_config_completa,
            "sanitizar": s.sanitize,
            "sanitizacion": {
                "ips_publicas": n_pub,
                "ips_privadas": n_priv,
                "ips": n_pub + n_priv,
                "secretos": n_sec,
            },
            "uso_ia": s.use_ai,
            "ia_generada": rep.analisis_ia is not None,
            "error_ia": s.ai_error,
            "resumen": rep.resumen.model_dump(),
            "analisis_ia": rep.analisis_ia.model_dump(mode="json") if rep.analisis_ia else None,
            "hallazgos": hallazgos_payload,
            "distribucion": {
                "severidad": dict(sev),
                "categoria": dict(cat),
                "dominio": dict(dom),
                "vector": dict(vec),
            },
            "matematicos": [m.model_dump() for m in s.math_findings],
            "exposiciones_puertos": [e.model_dump() for e in s.exposed_ports],
            "zombis": [z.model_dump() for z in s.topology.reglas_zombi],
            "topologia": s.topology.model_dump(mode="json"),
            "acls": sorted(set(s.topology.acls_activas) | set(s.topology.acls_huerfanas)),
            "prioridades": rank_findings(rep),
        }

    def sanitization_view(self, s: AuditSession) -> Dict[str, Any]:
        view = ConfigSanitizer.build_sanitization_view(s.raw_config, s.sanitized_config, s.lookup_map)
        view["activa"] = s.sanitize
        return view

    def build_markdown(self, s: AuditSession) -> str:
        return ReportBuilder(REPORTS_DIR)._render_markdown(s.report, s.topology)


service = AuditService()
