import shutil
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pybatfish.client.session import Session
from pybatfish.exception import BatfishException

from src.config import BATFISH_HOST, BATFISH_PORT
from src.models import ExposicionPuertoFormal, HallazgoMatematico
from src.topology_extractor import CiscoTopologyExtractor


class BatfishUnavailableError(Exception):
    """Excepción lanzada cuando el servicio Batfish no está respondiendo en el puerto configurado."""


class BatfishAnalyzer:
    """
    Cliente para verificación formal matemática de ACLs Cisco mediante Batfish.
    Optimizado para cargar 1 único snapshot por auditoría y ejecutar consultas batch.
    """

    CRITICAL_SERVICES: List[Tuple[str, str, str]] = [
        # TCP críticos
        ("FTP", "TCP", "21"),
        ("SSH", "TCP", "22"),
        ("Telnet", "TCP", "23"),
        ("SMTP", "TCP", "25"),
        ("HTTP", "TCP", "80"),
        ("POP3", "TCP", "110"),
        ("RPCbind", "TCP", "111"),
        ("MSRPC", "TCP", "135"),
        ("NetBIOS-SSN", "TCP", "139"),
        ("IMAP", "TCP", "143"),
        ("LDAP", "TCP", "389"),
        ("SMB", "TCP", "445"),
        ("r-services/rsh", "TCP", "514"),
        ("MSSQL", "TCP", "1433"),
        ("Oracle", "TCP", "1521"),
        ("NFS", "TCP", "2049"),
        ("Docker API", "TCP", "2375"),
        ("MySQL", "TCP", "3306"),
        ("RDP", "TCP", "3389"),
        ("Cisco Smart Install", "TCP", "4786"),
        ("SIP", "TCP", "5060"),
        ("PostgreSQL", "TCP", "5432"),
        ("VNC", "TCP", "5900"),
        ("WinRM-HTTP", "TCP", "5985"),
        ("WinRM-HTTPS", "TCP", "5986"),
        ("Redis", "TCP", "6379"),
        ("Kubernetes API", "TCP", "6443"),
        ("HTTP-Alt", "TCP", "8080"),
        ("Elasticsearch", "TCP", "9200"),
        ("Memcached", "TCP", "11211"),
        ("MongoDB", "TCP", "27017"),
        # UDP críticos
        ("DNS", "UDP", "53"),
        ("TFTP", "UDP", "69"),
        ("NTP", "UDP", "123"),
        ("NetBIOS-NS", "UDP", "137"),
        ("NetBIOS-DGM", "UDP", "138"),
        ("SNMP", "UDP", "161"),
        ("SNMP-Trap", "UDP", "162"),
        ("SSDP", "UDP", "1900"),
        ("Memcached-UDP", "UDP", "11211"),
    ]

    def __init__(self, host: str = BATFISH_HOST, port: int = BATFISH_PORT):
        self.host = host
        self.port = port
        self.session: Optional[Session] = None
        self.last_syntax_issues: List[Dict[str, Any]] = []
        self.last_warnings: List[str] = []

    def connect(self) -> None:
        """Establece conexión con el coordinador de Batfish."""
        try:
            self.session = Session(host=self.host)
            self.session.list_networks()
        except Exception as e:
            raise BatfishUnavailableError(
                f"No se pudo conectar a Batfish en {self.host}:{self.port}. "
                f"Verifica que el contenedor Docker 'batfish/allinone' esté ejecutándose. Detalle: {e}"
            ) from e

    def _load_snapshot(self, config_text: str, filename: str, snap_name: str, network_name: str) -> None:
        """Carga un snapshot temporal en Batfish y limpia el directorio local inmediatamente."""
        if not self.session:
            self.connect()
        temp_dir = Path(tempfile.mkdtemp(prefix="batfish_snap_"))
        try:
            configs_dir = temp_dir / "configs"
            configs_dir.mkdir(parents=True, exist_ok=True)
            (configs_dir / filename).write_text(CiscoTopologyExtractor.strip_hitcnt(config_text), encoding="utf-8")
            self.session.set_network(network_name)
            self.session.init_snapshot(str(temp_dir), name=snap_name, overwrite=True)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def _extract_reachability_findings(self, snap_name: str) -> List[HallazgoMatematico]:
        """Ejecuta filterLineReachability sobre un snapshot ya cargado."""
        findings: List[HallazgoMatematico] = []
        reachability_df = self.session.q.filterLineReachability().answer(snapshot=snap_name).frame()

        for _, row in reachability_df.iterrows():
            sources = row.get("Sources")
            if sources and len(sources) > 0:
                src_str = str(sources[0])
                filter_name = src_str.split(":", 1)[1].strip() if ":" in src_str else src_str.strip()
            else:
                filter_name = str(row.get("Filter_Name", "ACL_DESCONOCIDA"))
            line_content = str(row.get("Unreachable_Line") or row.get("Line") or "")
            line_index = int(row.get("Line_Index", 0))
            action = str(row.get("Unreachable_Line_Action") or row.get("Action") or "")
            reasons = str(row.get("Reason") or row.get("Unreachable_Line_Action") or "UNREACHABLE")
            diff_action = row.get("Different_Action")
            blocking_lines = row.get("Blocking_Lines", [])

            tipo = "SHADOWED"
            blocking_desc = ""
            linea_bloqueadora = None
            if blocking_lines and len(blocking_lines) > 0:
                linea_bloqueadora = str(blocking_lines[0])
                blocking_desc = f" Bloqueada por regla superior: {linea_bloqueadora}."

            reason_upper = reasons.upper()
            if "INDEPENDENTLY_UNMATCHABLE" in reason_upper and not linea_bloqueadora:
                tipo = "UNREACHABLE"
                descripcion = (
                    f"Verificado por Batfish: Línea inalcanzable por condición imposible / objeto vacío en {filter_name}."
                )
            elif diff_action is False or "REDUNDANT" in reason_upper:
                tipo = "REDUNDANT"
                descripcion = f"Verificado por Batfish: Regla redundant en {filter_name}.{blocking_desc}"
            elif action.lower() == "deny" and (diff_action is True or (linea_bloqueadora and tipo == "SHADOWED")):
                tipo = "CRITICAL_SHADOWING"
                descripcion = f"Verificado por Batfish: Regla critical_shadowing en {filter_name}.{blocking_desc}"
            else:
                descripcion = f"Verificado por Batfish: Regla {tipo.lower()} en {filter_name}.{blocking_desc}"

            findings.append(
                HallazgoMatematico(
                    tipo=tipo,
                    filtro_nombre=filter_name,
                    linea_afectada=line_content,
                    indice_linea=line_index,
                    linea_bloqueadora=linea_bloqueadora,
                    indice_bloqueadora=None,
                    descripcion=descripcion,
                )
            )
        return findings

    def _extract_exposed_ports(self, snap_name: str, wan_acls: List[str]) -> List[ExposicionPuertoFormal]:
        """
        Escanea puertos críticos TCP/UDP en las ACLs perimetrales sobre un snapshot ya cargado.
        Optimización batch para ACLs grandes: ejecuta primero 1 consulta agrupada por protocolo;
        solo desglosa los puertos individuales si hay al menos una coincidencia.
        """
        from pybatfish.datamodel.flow import HeaderConstraints, MatchTcpFlags, TcpFlags

        if not wan_acls:
            return []

        results: List[ExposicionPuertoFormal] = []
        # Una exposición es poder INICIAR una conexión (SYN sin ACK); las reglas `established` no abren servicios.
        syn_only = MatchTcpFlags(TcpFlags(syn=True), useSyn=True, useAck=True)

        services_by_proto: Dict[str, List[Tuple[str, str]]] = {"TCP": [], "UDP": []}
        for svc, proto, port in self.CRITICAL_SERVICES:
            services_by_proto[proto].append((svc, port))

        for acl in wan_acls:
            for proto, items in services_by_proto.items():
                all_ports = ",".join(port for _, port in items)
                batch_kwargs: Dict[str, Any] = {"ipProtocols": [proto], "dstPorts": all_ports}
                if proto == "TCP":
                    batch_kwargs["tcpFlags"] = syn_only
                try:
                    batch_df = self.session.q.searchFilters(
                        filters=acl,
                        headers=HeaderConstraints(**batch_kwargs),
                        action="permit",
                    ).answer(snapshot=snap_name).frame()
                except Exception as exc:
                    batch_df = None
                    warn_msg = f"Batfish searchFilters falló en ACL '{acl}' ({proto}): {type(exc).__name__}"
                    if warn_msg not in self.last_warnings:
                        self.last_warnings.append(warn_msg)

                # Si la consulta agrupada confirmó ausencia total de coincidencias, saltamos todo el protocolo
                if batch_df is not None and batch_df.empty:
                    continue

                for service, port in items:
                    hdr_kwargs: Dict[str, Any] = {"ipProtocols": [proto], "dstPorts": port}
                    if proto == "TCP":
                        hdr_kwargs["tcpFlags"] = syn_only
                    try:
                        df = self.session.q.searchFilters(
                            filters=acl,
                            headers=HeaderConstraints(**hdr_kwargs),
                            action="permit",
                        ).answer(snapshot=snap_name).frame()
                    except Exception as exc:
                        warn_msg = f"Batfish searchFilters falló en ACL '{acl}' ({proto}/{port}): {type(exc).__name__}"
                        if warn_msg not in self.last_warnings:
                            self.last_warnings.append(warn_msg)
                        continue
                    for _, row in df.iterrows():
                        trace_txt = str(row.get("Trace", ""))
                        line = (
                            trace_txt.split("Matched line", 1)[-1].strip(" -\n")
                            if "Matched line" in trace_txt
                            else trace_txt
                        )
                        first_line = line.splitlines()[0] if line else ""
                        results.append(
                            ExposicionPuertoFormal(
                                acl=acl,
                                servicio=service,
                                protocolo=proto,
                                puerto=int(port),
                                regla=first_line,
                                flujo_ejemplo=str(row.get("Flow", "")),
                            )
                        )
        return results

    def analyze_snapshot_full(
        self,
        config_text: str,
        config_filename: str = "firewall.cfg",
        wan_acls: Optional[List[str]] = None,
        network_name: str = "cisco_auditor",
    ) -> Tuple[List[HallazgoMatematico], List[ExposicionPuertoFormal]]:
        """
        Carga 1 único snapshot en Batfish y ejecuta en una sola pasada:
        1. `filterLineReachability` (shadowing, critical shadowing, redundantes).
        2. `searchFilters` agrupado por protocolo sobre `wan_acls` (puertos críticos expuestos).
        """
        if not self.session:
            self.connect()

        self.last_syntax_issues = []
        self.last_warnings = []
        snap_name = f"snap_{Path(config_filename).stem}_{uuid.uuid4().hex[:8]}"
        try:
            self._load_snapshot(config_text, config_filename, snap_name, network_name)
            syntax_issues = self._extract_init_issues(snap_name)
            if syntax_issues:
                self.last_syntax_issues = syntax_issues
                lines_preview = sorted({ln for iss in syntax_issues for ln in iss.get("lineas", [])})
                lines_txt = (
                    f" (líneas {', '.join(str(n) for n in lines_preview[:8])}"
                    + ("..." if len(lines_preview) > 8 else "")
                    + ")"
                    if lines_preview
                    else ""
                )
                self.last_warnings.append(
                    f"Batfish reportó {len(syntax_issues)} problema(s) de sintaxis/parseo{lines_txt}: "
                    "la verificación formal podría tener cobertura parcial."
                )
            math_findings = self._extract_reachability_findings(snap_name)
            exposed_ports = self._extract_exposed_ports(snap_name, wan_acls or [])
            return math_findings, exposed_ports
        except Exception as e:
            if isinstance(e, BatfishUnavailableError):
                raise
            raise BatfishException(f"Error procesando snapshot en Batfish: {e}") from e

    def analyze_snapshot(
        self,
        sanitized_config_text: str,
        config_filename: str = "firewall.cfg",
        network_name: str = "cisco_auditor",
    ) -> List[HallazgoMatematico]:
        """Wrapper de compatibilidad que ejecuta solo `filterLineReachability` en 1 snapshot."""
        findings, _ = self.analyze_snapshot_full(
            sanitized_config_text,
            config_filename=config_filename,
            wan_acls=[],
            network_name=network_name,
        )
        return findings

    def _extract_init_issues(self, snap_name: str) -> List[Dict[str, Any]]:
        """Extrae problemas de sintaxis/parseo (initIssues) sobre un snapshot ya cargado."""
        df = self.session.q.initIssues().answer(snapshot=snap_name).frame()
        issues: List[Dict[str, Any]] = []
        for _, row in df.iterrows():
            lineas: List[int] = []
            for fl in row.get("Source_Lines") or []:
                raw = getattr(fl, "lines", None)
                if raw is None and isinstance(fl, dict):
                    raw = fl.get("lines")
                lineas.extend(int(n) for n in (raw or []) if str(n).isdigit())
            issues.append({
                "tipo": str(row.get("Type", "Desconocido")),
                "detalle": str(row.get("Details", ""))[:300],
                "linea_texto": str(row.get("Line_Text", "") or "")[:200],
                "lineas": sorted(set(lineas)),
            })
        return issues

    def check_syntax(
        self,
        config_text: str,
        filename: str,
        network_name: str = "cisco_auditor_web",
    ) -> List[Dict[str, Any]]:
        """
        Control de calidad de sintaxis: bf.q.initIssues() lista líneas no reconocidas, comandos
        no soportados y problemas de conversión que Batfish detectó al parsear la configuración.
        """
        snap = f"snap_syntax_{uuid.uuid4().hex[:8]}"
        self._load_snapshot(config_text, filename, snap, network_name)
        return self._extract_init_issues(snap)
