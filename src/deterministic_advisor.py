"""
Motor determinístico exhaustivo de 4 dominios (Data Plane, Higiene, Management Plane y Hardening Global).

Características:
- 100 % libre de comandos CLI y planes de rollback (orientado a firewalls gestionados en consola/nube).
- Detección inteligente de contexto: si `topology.es_config_completa` es False (pegado parcial de
  `show access-lists`), ejecuta únicamente los dominios de ACLs (Data Plane + Higiene) para evitar
  falsos positivos de configuración global faltante.
- Complejidad O(N) con regex precompiladas y zonas calculadas una sola vez.
"""
import datetime
import re
from typing import Dict, List, Optional, Set, Tuple

from src.models import (
    ContextoTopologia,
    DesgloseReglaVisual,
    ExposicionPuertoFormal,
    HallazgoFirewall,
    HallazgoMatematico,
    NivelImpactoEnum,
    ReporteAuditoriaFirewall,
    ResumenEjecutivo,
    SeveridadEnum,
)
from src.topology_extractor import CiscoTopologyExtractor, build_zones

# Catálogo de puertos críticos para detección estática complementaria y enriquecimiento de Batfish
# (port_num -> (servicio, protocolo_tipico, severidad, categoria_base, controles, impacto_default))
_PORT_CATALOG: Dict[int, Tuple[str, str, SeveridadEnum, str, List[str], NivelImpactoEnum]] = {
    21: ("FTP", "TCP", SeveridadEnum.ALTA, "Exposición Perimetral en Texto Plano (FTP TCP/21)", [
        "CIS-IOS-1.2.1 - Prohibición de Protocolos en Claro: Exige evitar FTP sin cifrado en el perímetro WAN.",
        "NIST CSF PR.DS-2 - Protección de Datos en Tránsito: Exige protocolos cifrados (SFTP/FTPS) para transferencia.",
    ], NivelImpactoEnum.BAJO),
    22: ("SSH", "TCP", SeveridadEnum.ALTA, "Exposición Perimetral de Gestión Remota (SSH TCP/22)", [
        "CIS-IOS-1.2.1 - Restricción de Administración en Perímetro: Exige limitar SSH a redes de gestión autorizadas.",
        "NIST CSF PR.AC-3 - Protección de Acceso Remoto: Exige control estricto de orígenes en puertos de administración.",
    ], NivelImpactoEnum.MEDIO),
    23: ("Telnet", "TCP", SeveridadEnum.CRITICA, "Exposición Perimetral de Gestión en Texto Plano (Telnet TCP/23)", [
        "CIS-IOS-1.2.1 - Prohibición de Telnet en Perímetro: Exige bloquear TCP/23 en interfaces WAN.",
        "NIST CSF PR.AC-3 - Protección de Acceso Remoto: Exige protocolos cifrados y origen restringido.",
    ], NivelImpactoEnum.BAJO),
    25: ("SMTP", "TCP", SeveridadEnum.MEDIA, "Exposición Perimetral de Correo (SMTP TCP/25)", [
        "NIST SP 800-41 - Exposición de Servicios: Exige restringir SMTP a pasarelas de correo dedicadas.",
    ], NivelImpactoEnum.MEDIO),
    53: ("DNS", "UDP", SeveridadEnum.MEDIA, "Exposición Perimetral de DNS (UDP/53)", [
        "NIST SP 800-41 - Prevención de Amplificación DDoS: Exige evitar resolvedores DNS abiertos en WAN.",
    ], NivelImpactoEnum.MEDIO),
    69: ("TFTP", "UDP", SeveridadEnum.ALTA, "Exposición Perimetral sin Autenticación (TFTP UDP/69)", [
        "CIS-IOS-2.1.1 - Bloqueo de TFTP en Borde: Exige impedir transferencias TFTP sin cifrado ni autenticación.",
    ], NivelImpactoEnum.BAJO),
    80: ("HTTP", "TCP", SeveridadEnum.MEDIA, "Exposición de Tráfico Web sin Cifrar (HTTP TCP/80)", [
        "NIST CSF PR.DS-2 - Protección en Tránsito: Recomienda redirigir y forzar HTTPS/TLS en servicios publicados.",
    ], NivelImpactoEnum.MEDIO),
    110: ("POP3", "TCP", SeveridadEnum.MEDIA, "Exposición en Texto Plano (POP3 TCP/110)", [
        "NIST CSF PR.DS-2 - Protección en Tránsito: Exige migrar POP3 a POP3S cifrado (TCP/995).",
    ], NivelImpactoEnum.BAJO),
    111: ("RPCbind", "TCP", SeveridadEnum.ALTA, "Exposición Perimetral de RPCbind (TCP/111)", [
        "NIST CSF PR.AC-5 - Segmentación Perimetral: Exige bloquear RPCbind/Portmapper en el borde WAN.",
    ], NivelImpactoEnum.BAJO),
    123: ("NTP", "UDP", SeveridadEnum.MEDIA, "Exposición de NTP (UDP/123)", [
        "NIST SP 800-41 - Amplificación DDoS: Exige restringir NTP a servidores de tiempo autorizados.",
    ], NivelImpactoEnum.BAJO),
    135: ("MSRPC", "TCP", SeveridadEnum.CRITICA, "Exposición Perimetral de MSRPC (TCP/135)", [
        "NIST CSF PR.AC-5 - Segmentación Perimetral: Exige bloquear RPC de Windows en interfaces externas.",
    ], NivelImpactoEnum.BAJO),
    137: ("NetBIOS-NS", "UDP", SeveridadEnum.ALTA, "Exposición Perimetral NetBIOS (UDP/137)", [
        "NIST CSF PR.AC-5 - Segmentación Perimetral: Exige bloquear NetBIOS en el borde WAN.",
    ], NivelImpactoEnum.BAJO),
    138: ("NetBIOS-DGM", "UDP", SeveridadEnum.ALTA, "Exposición Perimetral NetBIOS (UDP/138)", [
        "NIST CSF PR.AC-5 - Segmentación Perimetral: Exige bloquear NetBIOS en el borde WAN.",
    ], NivelImpactoEnum.BAJO),
    139: ("NetBIOS-SSN", "TCP", SeveridadEnum.CRITICA, "Exposición Perimetral NetBIOS (TCP/139)", [
        "NIST CSF PR.AC-5 - Segmentación Perimetral: Exige bloquear compartición de archivos heredada en WAN.",
    ], NivelImpactoEnum.BAJO),
    143: ("IMAP", "TCP", SeveridadEnum.MEDIA, "Exposición en Texto Plano (IMAP TCP/143)", [
        "NIST CSF PR.DS-2 - Protección en Tránsito: Exige migrar IMAP a IMAPS cifrado (TCP/993).",
    ], NivelImpactoEnum.BAJO),
    161: ("SNMP", "UDP", SeveridadEnum.ALTA, "Exposición Perimetral de Gestión SNMP (UDP/161)", [
        "CIS-IOS-1.5.1 - Hardening SNMP: Prohíbe exponer SNMP hacia redes externas no confiables.",
        "DISA STIG NET-0810 - Bloqueo de Gestión Entrante: Exige denegar SNMP en el perímetro WAN.",
    ], NivelImpactoEnum.BAJO),
    162: ("SNMP-Trap", "UDP", SeveridadEnum.MEDIA, "Exposición Perimetral de SNMP Trap (UDP/162)", [
        "DISA STIG NET-0810 - Bloqueo de Gestión Entrante: Exige aislar puertos SNMP en el borde.",
    ], NivelImpactoEnum.BAJO),
    389: ("LDAP", "TCP", SeveridadEnum.ALTA, "Exposición Perimetral de Directorio (LDAP TCP/389)", [
        "NIST CSF PR.DS-2 - Protección en Tránsito: Exige bloquear LDAP en texto plano y no exponer directorios a WAN.",
    ], NivelImpactoEnum.BAJO),
    445: ("SMB", "TCP", SeveridadEnum.CRITICA, "Exposición Perimetral de Protocolo SMB (TCP/445)", [
        "NIST CSF PR.AC-5 - Segmentación Perimetral: Exige bloquear SMB (vector de ransomware) en interfaces externas.",
        "DISA STIG NET-0405 - Filtrado de Puertos Críticos: Exige denegar servicios internos en el borde WAN.",
    ], NivelImpactoEnum.BAJO),
    514: ("r-services/rsh", "TCP", SeveridadEnum.CRITICA, "Exposición Perimetral de rsh/r-services (TCP/514)", [
        "CIS-IOS-2.1.1 - Bloqueo de Servicios Legados: Prohíbe exponer r-services inseguros en WAN.",
    ], NivelImpactoEnum.BAJO),
    1433: ("MSSQL", "TCP", SeveridadEnum.CRITICA, "Exposición Perimetral de Base de Datos (MSSQL TCP/1433)", [
        "NIST CSF PR.AC-5 - Aislamiento de Datos Críticos: Prohíbe exponer bases de datos hacia la WAN.",
    ], NivelImpactoEnum.BAJO),
    1521: ("Oracle", "TCP", SeveridadEnum.CRITICA, "Exposición Perimetral de Base de Datos (Oracle TCP/1521)", [
        "NIST CSF PR.AC-5 - Aislamiento de Datos Críticos: Prohíbe exponer bases de datos hacia la WAN.",
    ], NivelImpactoEnum.BAJO),
    1900: ("SSDP", "UDP", SeveridadEnum.MEDIA, "Exposición Perimetral de SSDP (UDP/1900)", [
        "NIST SP 800-41 - Amplificación DDoS: Exige bloquear SSDP/UPnP en interfaces externas.",
    ], NivelImpactoEnum.BAJO),
    2049: ("NFS", "TCP", SeveridadEnum.CRITICA, "Exposición Perimetral de NFS (TCP/2049)", [
        "NIST CSF PR.AC-5 - Aislamiento de Almacenamiento: Prohíbe exponer NFS hacia la WAN.",
    ], NivelImpactoEnum.BAJO),
    2375: ("Docker API", "TCP", SeveridadEnum.CRITICA, "Exposición Perimetral de Docker API sin TLS (TCP/2375)", [
        "NIST CSF PR.AC-3 - Protección de Gestión: Exponer la API de Docker permite ejecución remota total.",
    ], NivelImpactoEnum.BAJO),
    3306: ("MySQL", "TCP", SeveridadEnum.CRITICA, "Exposición Perimetral de Base de Datos (MySQL TCP/3306)", [
        "NIST CSF PR.AC-5 - Aislamiento de Datos Críticos: Prohíbe exponer motores de datos hacia la WAN.",
    ], NivelImpactoEnum.BAJO),
    3389: ("RDP", "TCP", SeveridadEnum.ALTA, "Exposición Perimetral de Escritorio Remoto (RDP TCP/3389)", [
        "CIS-IOS-3.1.2 - Restricción de Acceso Administrativo Externo: Exige no exponer RDP directamente a Internet.",
        "NIST CSF PR.AC-3 - Protección de Acceso Remoto: Exige acceso remoto mediante VPN y MFA.",
    ], NivelImpactoEnum.MEDIO),
    4786: ("Cisco Smart Install", "TCP", SeveridadEnum.CRITICA, "Exposición Perimetral de Cisco Smart Install (TCP/4786)", [
        "CIS-IOS-2.1.1 - Bloqueo de Smart Install: TCP/4786 permite ejecución remota y robo de configuraciones en Cisco IOS.",
    ], NivelImpactoEnum.BAJO),
    5060: ("SIP", "TCP", SeveridadEnum.MEDIA, "Exposición Perimetral de Telefonía SIP (TCP/5060)", [
        "NIST SP 800-41 - Exposición de Servicios: Exige restringir SIP a troncales autorizados.",
    ], NivelImpactoEnum.MEDIO),
    5432: ("PostgreSQL", "TCP", SeveridadEnum.CRITICA, "Exposición Perimetral de Base de Datos (PostgreSQL TCP/5432)", [
        "NIST CSF PR.AC-5 - Aislamiento de Datos Críticos: Prohíbe exponer bases de datos hacia la WAN.",
    ], NivelImpactoEnum.BAJO),
    5900: ("VNC", "TCP", SeveridadEnum.ALTA, "Exposición Perimetral de Control Remoto (VNC TCP/5900)", [
        "NIST CSF PR.AC-3 - Acceso Remoto Seguro: Prohíbe exponer VNC directamente a Internet.",
    ], NivelImpactoEnum.BAJO),
    5985: ("WinRM-HTTP", "TCP", SeveridadEnum.ALTA, "Exposición Perimetral de WinRM sin Cifrar (TCP/5985)", [
        "NIST CSF PR.AC-3 - Protección de Acceso Remoto: Prohíbe exponer gestión Windows WinRM a la WAN.",
    ], NivelImpactoEnum.BAJO),
    5986: ("WinRM-HTTPS", "TCP", SeveridadEnum.ALTA, "Exposición Perimetral de WinRM HTTPS (TCP/5986)", [
        "NIST CSF PR.AC-3 - Protección de Acceso Remoto: Exige restringir gestión Windows WinRM a VPN/gestión.",
    ], NivelImpactoEnum.BAJO),
    6379: ("Redis", "TCP", SeveridadEnum.CRITICA, "Exposición Perimetral de Caché/Datos (Redis TCP/6379)", [
        "NIST CSF PR.AC-5 - Aislamiento de Datos: Exige mantener Redis exclusivamente en redes internas privadas.",
    ], NivelImpactoEnum.BAJO),
    6443: ("Kubernetes API", "TCP", SeveridadEnum.CRITICA, "Exposición Perimetral de Kubernetes API (TCP/6443)", [
        "NIST CSF PR.AC-3 - Protección de Gestión: Exige no exponer el plano de control de Kubernetes a Internet.",
    ], NivelImpactoEnum.BAJO),
    8080: ("HTTP-Alt", "TCP", SeveridadEnum.MEDIA, "Exposición Perimetral de Puerto Web Alternativo (TCP/8080)", [
        "CIS-IOS-3.1.4 - Mínimo Privilegio: Exige justificar y restringir puertos de gestión o aplicaciones no estándar.",
    ], NivelImpactoEnum.MEDIO),
    9200: ("Elasticsearch", "TCP", SeveridadEnum.CRITICA, "Exposición Perimetral de Índices (Elasticsearch TCP/9200)", [
        "NIST CSF PR.AC-5 - Aislamiento de Datos: Prohíbe exponer Elasticsearch sin autenticación fuerte en WAN.",
    ], NivelImpactoEnum.BAJO),
    11211: ("Memcached", "TCP", SeveridadEnum.CRITICA, "Exposición Perimetral de Memcached (11211)", [
        "NIST CSF PR.AC-5 - Aislamiento de Datos y DDoS: Prohíbe exponer Memcached hacia la WAN.",
    ], NivelImpactoEnum.BAJO),
    27017: ("MongoDB", "TCP", SeveridadEnum.CRITICA, "Exposición Perimetral de Base de Datos (MongoDB TCP/27017)", [
        "NIST CSF PR.AC-5 - Aislamiento de Datos: Prohíbe exponer MongoDB hacia la WAN.",
    ], NivelImpactoEnum.BAJO),
}

_PORT_NAME_TO_NUM = {
    "ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "domain": 53, "dns": 53, "tftp": 69,
    "www": 80, "http": 80, "pop3": 110, "sunrpc": 111, "ntp": 123, "msrpc": 135,
    "netbios-ns": 137, "netbios-dgm": 138, "netbios-ss": 139, "imap4": 143, "imap": 143,
    "snmp": 161, "snmptrap": 162, "ldap": 389, "smb": 445, "microsoft-ds": 445, "cmd": 514,
    "mssql": 1433, "oracle": 1521, "nfs": 2049, "mysql": 3306, "rdp": 3389, "sip": 5060,
    "postgresql": 5432, "vnc": 5900,
}

# Regex precompiladas
_IOS_ACL_RE = re.compile(r"^ip\s+access-list\s+(extended|standard)\s+(\S+)", re.IGNORECASE)
_NUM_STD_ACL_RE = re.compile(r"^access-list\s+(\d+)\s+(permit|deny)\s+(.*)", re.IGNORECASE)
_BLOCK_EXIT_RE = re.compile(r"^(?:interface|line|router|snmp-server|end)\b", re.IGNORECASE)
_ASA_REM_RE = re.compile(r"^access-list\s+(\S+)\s+(?:line\s+\d+\s+)?remark\s+(.*)", re.IGNORECASE)
_IOS_REM_RE = re.compile(r"^(?:(\d+)\s+)?remark\s+(.*)", re.IGNORECASE)
_ASA_ACE_RE = re.compile(
    r"^access-list\s+(\S+)\s+(?:line\s+(\d+)\s+)?(?:extended\s+)?(permit|deny)\s+(.*)", re.IGNORECASE
)
_IOS_ACE_RE = re.compile(r"^(?:(\d+)\s+)?(permit|deny)\s+(.*)", re.IGNORECASE)
_SEQ_PREFIX_RE = re.compile(r"^\s*(\d+)\s+(.*)")
_EQ_PORT_RE = re.compile(r"\beq\s+(\S+)", re.IGNORECASE)
_WIDE_RANGE_RE = re.compile(r"\brange\s+(\d+)\s+(\d+)\b", re.IGNORECASE)
_GT_PORT_RE = re.compile(r"\bgt\s+(\d+)\b", re.IGNORECASE)
_ANY_TOK = r"(?:any[46]?|0\.0\.0\.0\s+0\.0\.0\.0)"
_ANY_ANY_RE = re.compile(rf"^(?:ip|tcp|udp)\s+{_ANY_TOK}\s+{_ANY_TOK}\b", re.IGNORECASE)
_IP_ANY_ANY_RE = re.compile(rf"^ip\s+{_ANY_TOK}\s+{_ANY_TOK}\s*(?:log(?:-input)?)?\s*$", re.IGNORECASE)
_STD_ANY_RE = re.compile(r"^(?:any[46]?|0\.0\.0\.0\s+255\.255\.255\.255)\b", re.IGNORECASE)
_IP_PAIR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\s+((?:\d{1,3}\.){3}\d{1,3})\b")
_DENY_ANY_LOG_RE = re.compile(rf"^deny\s+ip\s+{_ANY_TOK}\s+{_ANY_TOK}\b.*\blog(?:-input)?\b", re.IGNORECASE)
_CURRENT_YEAR = datetime.datetime.now().year
_PAST_YEARS_ALT = "|".join(str(y) for y in range(2018, max(2019, _CURRENT_YEAR)))
_TEMP_REMARK_RE = re.compile(
    rf"(?:temporal|\btemp\b|ticket|vencid|olvid|expir|prueba|inc-\d{{4}}|chg-\d{{4}}|\b(?:{_PAST_YEARS_ALT})\b)",
    re.IGNORECASE,
)
_DST_INDICATOR_RE = re.compile(r"^(?:any[46]?|host|object|object-group|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", re.IGNORECASE)
_ESTABLISHED_RE = re.compile(r"\bestablished\b", re.IGNORECASE)
_SNMP_RE = re.compile(
    r"^snmp-server\s+community\s+(\S+)(?:\s+view\s+\S+)?(?:\s+(RO|RW))?(?:\s+(\S+))?", re.IGNORECASE
)
_SNMP_HOST_OUTSIDE_RE = re.compile(r"^snmp-server\s+host\s+(\S+)\s+", re.IGNORECASE)
_USERNAME_WEAK_RE = re.compile(r"^username\s+\S+(?:\s+privilege\s+\d+)?\s+(?:password|secret)\s+(0|7)\s+\S+", re.IGNORECASE)
_ASA_MGMT_LINE_RE = re.compile(r"^(telnet|http|ssh)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)", re.IGNORECASE)
_EXEC_TIMEOUT_RE = re.compile(r"^exec-timeout\s+(\d+)(?:\s+(\d+))?", re.IGNORECASE)
_LOGGING_HOST_RE = re.compile(r"^logging\s+(?:host\s+)?(?:\d{1,3}\.){3}\d{1,3}\b|^logging\s+host\s+\S+", re.IGNORECASE)
_ENABLE_SECRET_5_RE = re.compile(r"^enable\s+secret\s+5\s+", re.IGNORECASE)

# Regex precompiladas de los dominios 3 y 4 (antes compiladas en línea dentro de bucles O(N)).
# Las variantes `_LC_*` se aplican sobre líneas ya normalizadas a minúsculas (sin IGNORECASE).
_SAME_SECURITY_RE = re.compile(r"^same-security-traffic\s+permit\s+inter-interface\b", re.IGNORECASE)
_LINE_CON_RE = re.compile(r"^line\s+con\b", re.IGNORECASE)
_LINE_VTY_RE = re.compile(r"^line\s+vty\b", re.IGNORECASE)
_ENABLE_PASSWORD_RE = re.compile(r"^\s*enable\s+password\b", re.IGNORECASE)
_NO_PW_ENCRYPTION_RE = re.compile(r"^\s*no\s+service\s+password-encryption\b", re.IGNORECASE)
_ASA_USERNAME_PW_RE = re.compile(r"^username\s+\S+\s+password\s+", re.IGNORECASE)
_INTERFACE_RE = re.compile(r"^interface\s+(\S+)", re.IGNORECASE)
_LC_IP_SSH_V1_RE = re.compile(r"^ip\s+ssh\s+version\s+1\b")
_LC_IP_SSH_V2_RE = re.compile(r"^ip\s+ssh\s+version\s+2\b")
_LC_HTTP_SERVER_RE = re.compile(r"^ip\s+http\s+server\b")
_LC_HTTPS_SERVER_RE = re.compile(r"^ip\s+http\s+secure-server\b")
_LC_HTTP_ACL_RE = re.compile(r"^ip\s+http\s+access-class\b")
_LC_NO_AAA_RE = re.compile(r"^no\s+aaa\s+new-model\b")
_LC_AAA_RE = re.compile(r"^aaa\s+new-model\b")
_LC_ASA_SSH_V1_RE = re.compile(r"^ssh\s+version\s+1\b")
_LC_ASA_SSH_V2_RE = re.compile(r"^ssh\s+version\s+2\b")
_LC_AAA_AUTH_RE = re.compile(r"^aaa\s+authentication\b")
_LC_CONSOLE_TIMEOUT_RE = re.compile(r"^console\s+timeout\s+(\d+)")
_LC_SSH_TIMEOUT_RE = re.compile(r"^ssh\s+timeout\s+(\d+)")
_LC_PW_ENCRYPTION_RE = re.compile(r"^service\s+password-encryption\b")
_LC_LOGGING_ENABLE_RE = re.compile(r"^logging\s+enable\b")
_LC_NTP_SERVER_RE = re.compile(r"^ntp\s+server\b")
_LC_BANNER_RE = re.compile(r"^banner\s+(?:login|motd)\b")
_LC_NO_SOURCE_ROUTE_RE = re.compile(r"^no\s+ip\s+source-route\b")
_LC_SOURCE_ROUTE_RE = re.compile(r"^ip\s+source-route\b")
_LC_NO_CDP_RUN_RE = re.compile(r"^no\s+cdp\s+run\b")
_LC_NO_CDP_ENABLE_RE = re.compile(r"^no\s+cdp\s+enable\b")
_LC_CDP_ENABLE_RE = re.compile(r"^cdp\s+enable\b")
_LC_NO_PROXY_ARP_RE = re.compile(r"^no\s+ip\s+proxy-arp\b")
_LC_PROXY_ARP_RE = re.compile(r"^ip\s+proxy-arp\b")
_LC_NO_REDIRECTS_RE = re.compile(r"^no\s+ip\s+redirects\b")
_LC_REDIRECTS_RE = re.compile(r"^ip\s+redirects\b")
_RISKY_SERVICES = (
    (re.compile(r"^service\s+finger\b", re.IGNORECASE), "Servicio Finger Habilitado", SeveridadEnum.MEDIA,
     "Expone información de sesiones y usuarios activos en el dispositivo."),
    (re.compile(r"^ip\s+bootp\s+server\b", re.IGNORECASE), "Servidor BOOTP Habilitado", SeveridadEnum.MEDIA,
     "Amplía la superficie de ataque con un servicio heredado innecesario en borde."),
    (re.compile(r"^service\s+pad\b", re.IGNORECASE), "Servicio PAD (X.25) Habilitado", SeveridadEnum.BAJA,
     "Servicio legado innecesario que consume recursos y superficie de exposición."),
)


def _lower_config_lines(raw_lines: List[str]) -> List[str]:
    """Líneas no vacías ni comentarios (`!`), sin espacios y en minúsculas (un único strip por línea)."""
    return [s.lower() for s in (l.strip() for l in raw_lines) if s and not s.startswith("!")]


def _ipv4_to_int(ip_str: str) -> Optional[int]:
    parts = ip_str.split(".")
    if len(parts) != 4:
        return None
    try:
        a, b, c, d = int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3])
    except ValueError:
        return None
    if not (0 <= a <= 255 and 0 <= b <= 255 and 0 <= c <= 255 and 0 <= d <= 255):
        return None
    return (a << 24) | (b << 16) | (c << 8) | d


def _detect_wide_mask_or_wildcard(ace_body: str, is_asa: bool) -> Optional[Tuple[str, str, SeveridadEnum]]:
    """Detecta máscaras/wildcards <= /16 (ej. /8, /12, /16) y wildcards no contiguas en IOS."""
    if "." not in ace_body:
        return None
    for m in _IP_PAIR_RE.finditer(ace_body):
        wc = m.group(1)
        if wc in {"0.0.0.0", "255.255.255.255"}:
            continue
        val = _ipv4_to_int(wc)
        if val is None:
            continue
        # Wildcard IOS (bit más alto en 0)
        if (val & 0x80000000) == 0:
            if (val & (val + 1)) == 0:
                prefix = 32 - val.bit_count()
                if 1 <= prefix <= 16:
                    sev = SeveridadEnum.ALTA if prefix <= 12 else SeveridadEnum.MEDIA
                    return wc, f"/{prefix}", sev
            elif not is_asa:
                inv = (~val) & 0xFFFFFFFF
                is_netmask = (inv & (inv + 1)) == 0
                if not is_netmask:
                    return wc, "wildcard no contigua", SeveridadEnum.MEDIA
        else:
            # Máscara de red contigua (ASA o estándar)
            inv = (~val) & 0xFFFFFFFF
            if (inv & (inv + 1)) == 0:
                prefix = val.bit_count()
                if 1 <= prefix <= 16:
                    sev = SeveridadEnum.ALTA if prefix <= 12 else SeveridadEnum.MEDIA
                    return wc, f"/{prefix}", sev
    return None


def _extract_dst_port_eq(ace_body: str) -> Optional[str]:
    """Devuelve el puerto `eq <p>` de destino, ignorando puertos `eq <p>` en posición de origen."""
    matches = list(_EQ_PORT_RE.finditer(ace_body))
    if not matches:
        return None
    for m in matches:
        tail = ace_body[m.end():].lstrip()
        # Si inmediatamente después de `eq <p>` aparece un destino (any, host, object, IP), es puerto de origen
        if tail and _DST_INDICATOR_RE.match(tail):
            continue
        return m.group(1)
    return None


def _zone_for_acl(zones_list: List[Dict], topology: ContextoTopologia, acl_name: str) -> Dict[str, str]:
    zones_by_if = {z["interfaz"]: z for z in zones_list}
    for if_name, iface in topology.interfaces.items():
        z = zones_by_if.get(if_name, {"zona": "LAN", "subred": "192.168.1.0/24", "confianza": 2})
        if iface.acl_in and iface.acl_in in acl_name:
            return {"zona": z["zona"], "interfaz": if_name, "direccion": "in", "subred": z.get("subred", "")}
        if iface.acl_out and iface.acl_out in acl_name:
            return {"zona": z["zona"], "interfaz": if_name, "direccion": "out", "subred": z.get("subred", "")}
    return {"zona": "GLOBAL", "interfaz": "-", "direccion": "-", "subred": ""}


def enrich_finding_zone_context(
    h: HallazgoFirewall, topology: ContextoTopologia, zones_list: Optional[List[Dict]] = None
) -> None:
    """Completa sentido entre zonas, veredicto sobre 'any' y criterio arquitectónico."""
    zlist = zones_list if zones_list is not None else build_zones(topology)
    comp = (h.acl_o_componente or "").lower()
    rule = (h.linea_o_regla_afectada or "").lower()
    cat = (h.categoria_problema or "").lower()
    zinfo = _zone_for_acl(zlist, topology, h.acl_o_componente)
    zona = zinfo["zona"]
    subred_lan = next((z["subred"] for z in zlist if z["zona"] == "LAN"), "192.168.1.0/24")

    if h.dominio == "MANAGEMENT_PLANE" or any(
        k in comp or k in cat or k in rule
        for k in ("vty", "management", "snmp", "http 0.0.0.0", "ssh 0.0.0.0", "telnet 0.0.0.0", "secret", "password", "aaa")
    ):
        h.sentido_flujo_zonas = "Plano de Gestión y Administración del Dispositivo (Confianza Crítica)"
        if not h.veredicto_flexibilidad_any or h.veredicto_flexibilidad_any == "NO_APLICA":
            h.veredicto_flexibilidad_any = "RIESGO_INJUSTIFICADO"
        if not h.criterio_arquitectonico_ia:
            h.criterio_arquitectonico_ia = (
                "En el plano de administración directa del firewall/router no existe justificación para orígenes 'any' "
                f"(0.0.0.0/0). Los administradores deben acceder desde redes de gestión dedicadas ({subred_lan}) o VPN "
                "usando protocolos cifrados (SSHv2 / HTTPS)."
            )
        return

    if h.dominio == "HARDENING_GLOBAL":
        h.sentido_flujo_zonas = "Hardening Global del Dispositivo (Defensa en Profundidad)"
        h.veredicto_flexibilidad_any = "HIGIENE_Y_CONTROL"
        if not h.criterio_arquitectonico_ia:
            h.criterio_arquitectonico_ia = (
                "Los controles globales de credenciales, cifrado, monitoreo centralizado (Syslog/NTP), banner legal y "
                "deshabilitación de servicios heredados protegen el equipo incluso si una regla perimetral falla."
            )
        return

    if zona == "LAN" or "lan" in comp or "inside" in comp:
        h.sentido_flujo_zonas = "Salida desde Zona Segura: LAN Interna (Confianza Alta) ➔ WAN / DMZ (Confianza Menor)"
        if not h.veredicto_flexibilidad_any or h.veredicto_flexibilidad_any == "NO_APLICA":
            h.veredicto_flexibilidad_any = "EQUILIBRIO_PRAGMATICO"
        if not h.criterio_arquitectonico_ia:
            h.criterio_arquitectonico_ia = (
                "En tráfico de salida (LAN ➔ WAN), mantener destino 'any' suele ser necesario para navegación web y cloud. "
                "Sin embargo, usar origen 'any' o protocolo 'ip' completo expone a spoofing y movimiento lateral hacia DMZ. "
                f"Se recomienda acotar el origen a {subred_lan} y bloquear puertos críticos de propagación lateral (SMB/445, Telnet/23)."
            )
        return

    if h.dominio == "HIGIENE" or any(
        k in cat for k in ("redundan", "higiene", "temporal", "zombi", "huérfan", "huerfan", "logging")
    ):
        h.sentido_flujo_zonas = (
            "Política Inactiva (ACL Huérfana / Regla Zombi sin tráfico)"
            if any(k in cat for k in ("huérfan", "huerfan", "temporal", "zombi"))
            else f"Control e Higiene en Perímetro ({zona})"
        )
        if not h.veredicto_flexibilidad_any or h.veredicto_flexibilidad_any == "NO_APLICA":
            h.veredicto_flexibilidad_any = "HIGIENE_Y_CONTROL"
        if not h.criterio_arquitectonico_ia:
            if "logging" in cat:
                h.criterio_arquitectonico_ia = (
                    "El cierre explícito de descarte con registro ('deny ip any any log') es el único escenario donde "
                    "'any any' es una buena práctica obligatoria: asegura trazabilidad en SIEM/Syslog de tráfico bloqueado."
                )
            else:
                h.criterio_arquitectonico_ia = (
                    "Las reglas con contador en cero (hitcnt=0 / 0 matches), duplicadas, temporales vencidas o huérfanas "
                    "no muestran tráfico legítimo activo; depurarlas reduce superficie de ataque y libera memoria TCAM."
                )
        return

    h.sentido_flujo_zonas = "Entrada Perimetral: WAN / Internet (Confianza 0) ➔ DMZ / Red Interna (Confianza Mayor)"
    is_web_shadow = ("shadow" in cat) and ("443" in rule or "80" in rule)
    if is_web_shadow:
        h.veredicto_flexibilidad_any = "FLEXIBILIDAD_JUSTIFICADA"
        if not h.criterio_arquitectonico_ia:
            h.criterio_arquitectonico_ia = (
                "Al publicar un servidor web en DMZ hacia Internet, el origen 'any' sí está justificado; el riesgo real es "
                "usar una subred entera como destino o ubicar el permiso por encima de una regla de bloqueo específica."
            )
    else:
        h.veredicto_flexibilidad_any = "RIESGO_INJUSTIFICADO"
        if not h.criterio_arquitectonico_ia:
            h.criterio_arquitectonico_ia = (
                "En sentido entrante desde Internet (WAN ➔ Interior), permitir comodines 'any' hacia puertos administrativos, "
                "bases de datos o servicios heredados expone la red a escaneos masivos y explotación automatizada. "
                "Debe bloquearse en WAN o restringirse a orígenes fijos / VPN."
            )


_SEV_ORDER: Dict[SeveridadEnum, int] = {
    SeveridadEnum.BAJA: 1,
    SeveridadEnum.MEDIA: 2,
    SeveridadEnum.ALTA: 3,
    SeveridadEnum.CRITICA: 4,
}


def classify_vector(h: HallazgoFirewall) -> str:
    """Agrupa cada hallazgo en un vector de taxonomía limpio (máx. 8 categorías) para gráficos y reportes."""
    cat = (h.categoria_problema or "").lower()
    if "puertos críticos abiertos" in cat or "exposición perimetral" in cat:
        return "Puertos Críticos Abiertos (WAN)"
    if "shadow" in cat or "redundan" in cat:
        return "Shadowing y Reglas Redundantes"
    if "sin acl inbound" in cat:
        return "Interfaces sin Filtrado"
    if any(k in cat for k in ("permisividad excesiva", "wildcard", "rango de puertos", "same-security")):
        return "Permisividad Excesiva y Wildcards"
    if h.dominio == "HIGIENE":
        return "Reglas Zombi e Higiene ACL"
    if h.dominio == "MANAGEMENT_PLANE":
        return "Plano de Gestión (VTY / SSH / Web / ASA)"
    if any(k in cat for k in ("snmp", "enable password", "password-encryption", "md5", "contraseña local", "hash")):
        return "Credenciales y SNMP"
    return "Monitoreo, Servicios y Hardening"


def enrich_report_zone_context(report: ReporteAuditoriaFirewall, topology: ContextoTopologia) -> ReporteAuditoriaFirewall:
    zones_list = build_zones(topology)
    for h in report.hallazgos:
        enrich_finding_zone_context(h, topology, zones_list)
    return report


class DeterministicFirewallAdvisor:
    """
    Detector determinístico de vulnerabilidades en 4 dominios (sin comandos CLI ni planes A/B/C).
    Alineado a CIS Benchmarks, DISA STIG y NIST SP 800-41 / CSF.
    """

    def analyze(
        self,
        config_text: str,
        topology: ContextoTopologia,
        math_findings: List[HallazgoMatematico],
        exposed_ports: Optional[List[ExposicionPuertoFormal]] = None,
        coverage_warnings: Optional[List[str]] = None,
    ) -> ReporteAuditoriaFirewall:
        findings: List[HallazgoFirewall] = []
        is_asa = topology.dialecto == "Cisco ASA"
        is_full = topology.es_config_completa
        zones = build_zones(topology)
        raw_lines = config_text.splitlines()
        lan_subnet = next((z["subred"] for z in zones if z["zona"] == "LAN"), "192.168.1.0/24")
        mgmt_subnet = next((z["subred"] for z in zones if z["zona"] == "GESTION"), lan_subnet)

        seq_counter = 1

        def next_id() -> str:
            nonlocal seq_counter
            fid = f"FW-DET-{seq_counter:03d}"
            seq_counter += 1
            return fid

        # Determinar ACLs perimetrales WAN
        wan_acls: Set[str] = {
            topology.interfaces[z["interfaz"]].acl_in
            for z in zones
            if z["zona"] == "WAN" and z["interfaz"] in topology.interfaces and topology.interfaces[z["interfaz"]].acl_in
        }
        if not wan_acls:
            wan_acls = {a for a in topology.acls_activas if "WAN" in a.upper() or "OUTSIDE" in a.upper()}
        if not wan_acls and not is_full and topology.acls_activas:
            wan_acls = {topology.acls_activas[0]}
        # Conjunto para pertenencia O(1) dentro de la pasada sobre ACEs (antes búsqueda lineal en lista)
        active_acls_set: Set[str] = set(topology.acls_activas)

        # Deduplicación de puertos y zombis
        seen_port_keys: Set[Tuple[str, int]] = set()
        zombie_lines: Set[str] = {z.texto_crudo.strip() for z in topology.reglas_zombi}
        reported_temp_lines: Set[str] = set()

        # ======================================================================
        # DOMINIO 1: DATA_PLANE — 1.1 Shadowing / Redundantes (Batfish formal)
        # ======================================================================
        for mf in math_findings:
            is_crit = mf.tipo == "CRITICAL_SHADOWING"
            sev = SeveridadEnum.CRITICA if is_crit else (
                SeveridadEnum.MEDIA if mf.tipo == "SHADOWED" else SeveridadEnum.BAJA
            )
            cat = (
                "Critical Shadowing (Permit sobre Deny)"
                if is_crit
                else ("Shadowed Rule (Regla Oculta)" if mf.tipo == "SHADOWED" else "Shadowed Rule (Redundancia Benigna)")
            )
            impact = NivelImpactoEnum.MEDIO if is_crit else NivelImpactoEnum.NULO
            seq_m = _SEQ_PREFIX_RE.match(mf.linea_afectada)
            b_seq_m = _SEQ_PREFIX_RE.match(mf.linea_bloqueadora or "")

            desglose = []
            if mf.linea_bloqueadora:
                desglose.append(DesgloseReglaVisual(
                    rol="Regla Superior (Bloqueadora)",
                    secuencia=b_seq_m.group(1) if b_seq_m else "sup",
                    accion="PERMIT",
                    protocolo="ip/tcp/udp",
                    origen="amplio",
                    destino="subred/any",
                    puerto="cualquiera",
                    estado_flujo="Captura el tráfico antes de evaluar la regla inferior",
                ))
            desglose.append(DesgloseReglaVisual(
                rol="Regla Inferior (Oculta/Tapada)",
                secuencia=seq_m.group(1) if seq_m else "inf",
                accion="DENY" if is_crit else "PERMIT",
                protocolo="ip/tcp/udp",
                origen="-",
                destino="-",
                puerto="-",
                estado_flujo="Inalcanzable (Anulada por regla superior)",
            ))

            action_msg = (
                f"En la consola de políticas de '{mf.filtro_nombre}', mover la regla de bloqueo específica por encima "
                "de la regla permisiva más amplia y restringir el destino del permiso al host o servicio exacto."
                if is_crit
                else f"En la consola de políticas de '{mf.filtro_nombre}', eliminar o archivar la regla redundante/oculta "
                "para reducir ruido y liberar memoria TCAM."
            )
            findings.append(HallazgoFirewall(
                id_hallazgo=next_id(),
                acl_o_componente=mf.filtro_nombre,
                linea_o_regla_afectada=f"{mf.linea_bloqueadora} / {mf.linea_afectada}" if mf.linea_bloqueadora else mf.linea_afectada,
                severidad=sev,
                dominio="DATA_PLANE",
                categoria_problema=cat,
                confirmado_por_batfish=True,
                desglose_visual=desglose,
                punto_critico_error=mf.descripcion,
                controles_normativos=[
                    "DISA STIG NET-0405 - Orden de Prioridad en ACL: Exige que las reglas específicas precedan a las generales para no anular bloqueos.",
                    "CIS-IOS-3.1.4 - Higiene de Listas de Acceso: Exige depurar o reordenar reglas inalcanzables (shadowed) o redundantes.",
                ],
                diagnostico_tecnico=mf.descripcion,
                como_mejora_la_red=(
                    "Restablece la efectividad del bloqueo específico anulado."
                    if is_crit
                    else "Simplifica la política de filtrado y optimiza la evaluación de paquetes."
                ),
                nivel_impacto_operativo=impact,
                analisis_blast_radius=(
                    "Reordenar hará efectivo un bloqueo que hoy estaba anulado; validar previamente que ningún servicio legítimo dependa de esa excepción."
                    if is_crit
                    else "Eliminar una regla matemáticamente inalcanzable tiene impacto operativo nulo."
                ),
                accion_recomendada_consola=action_msg,
            ))

        # ======================================================================
        # DOMINIO 1: DATA_PLANE — 1.2 Acumular puertos críticos expuestos (Batfish formal)
        # Se consolidan en UNA sola vulnerabilidad por ACL al finalizar la pasada sobre ACLs.
        # ======================================================================
        # acl -> [(port, svc_name, proto, sev, regla, confirmed_by_bf, flujo_ejemplo, controles, impacto)]
        open_ports_by_acl: Dict[str, List[Tuple[int, str, str, SeveridadEnum, str, bool, str, List[str], NivelImpactoEnum]]] = {}
        for exp in (exposed_ports or []):
            key_port = (exp.acl, exp.puerto)
            if key_port in seen_port_keys:
                continue
            seen_port_keys.add(key_port)
            meta = _PORT_CATALOG.get(exp.puerto)
            if meta:
                svc_name, _, sev_p, _, ctrls_p, imp_p = meta
            else:
                svc_name = exp.servicio
                sev_p = SeveridadEnum.ALTA
                ctrls_p = ["NIST SP 800-41 - Mínimo Privilegio Perimetral: Exige restringir puertos expuestos en WAN."]
                imp_p = NivelImpactoEnum.MEDIO
            open_ports_by_acl.setdefault(exp.acl, []).append((
                exp.puerto,
                svc_name,
                exp.protocolo.upper(),
                sev_p,
                (exp.regla or f"{exp.protocolo} eq {exp.puerto}").strip(),
                True,
                exp.flujo_ejemplo or "",
                ctrls_p,
                imp_p,
            ))

        # ======================================================================
        # DOMINIO 2: HIGIENE — 2.1 Reglas zombi (hitcnt=0 / 0 matches)
        # ======================================================================
        for z in topology.reglas_zombi:
            findings.append(HallazgoFirewall(
                id_hallazgo=next_id(),
                acl_o_componente=z.acl_nombre,
                linea_o_regla_afectada=z.texto_crudo,
                severidad=SeveridadEnum.MEDIA,
                dominio="HIGIENE",
                categoria_problema="Higiene / Regla Zombi Inactiva (hitcnt=0)",
                confirmado_por_batfish=False,
                desglose_visual=[DesgloseReglaVisual(
                    rol="Regla Zombi (0 hits)",
                    secuencia=z.secuencia or str(z.numero_linea),
                    accion=z.accion.upper(),
                    protocolo=z.protocolo or "tcp",
                    origen="-",
                    destino="-",
                    puerto="-",
                    estado_flujo=f"0 coincidencias ({z.comentario or 'sin tráfico registrado'})",
                )],
                punto_critico_error=(
                    f"La regla en línea {z.numero_linea} registra 0 coincidencias de tráfico (hitcnt=0)"
                    + (f": {z.comentario}." if z.comentario else ".")
                ),
                controles_normativos=[
                    "CIS-IOS-3.1.2 - Depuración de Reglas Inactivas: Exige revocar accesos temporales o sin uso.",
                    "NIST CSF PR.IP-1 - Optimización TCAM: Exige remover reglas obsoletas que amplían la superficie de ataque.",
                ],
                diagnostico_tecnico=f"Regla activa en '{z.acl_nombre}' sin coincidencias de tráfico ({z.riesgo_depuracion}).",
                como_mejora_la_red="Reduce deuda técnica, evita accesos olvidados y libera memoria TCAM del firewall.",
                nivel_impacto_operativo=NivelImpactoEnum.NULO,
                analisis_blast_radius="Impacto operativo mínimo o nulo: el contador registra 0 paquetes coincidentes.",
                accion_recomendada_consola=(
                    f"En la consola de políticas de '{z.acl_nombre}', confirmar si la regla corresponde a un cambio "
                    "cerrado o servicio retirado; deshabilitarla en cuarentena y luego eliminarla."
                ),
            ))

        # ======================================================================
        # PASADA ÚNICA O(N) SOBRE ACLs (Exposición estática fallback, permisos amplios,
        # wildcards, rangos de puertos, temporales y cierre deny ip any any log)
        # ======================================================================
        current_acl: Optional[str] = None
        current_acl_kind: Optional[str] = None
        pending_temp_remark: Optional[str] = None
        acl_has_deny_log: Dict[str, bool] = {}
        acl_permit_ip_any_any_seen: Set[str] = set()
        acl_allows_any: Set[str] = set()
        acl_has_rules: Set[str] = set()
        seen_any_any: Set[Tuple[str, str]] = set()
        seen_wildcard: Set[Tuple[str, str]] = set()
        seen_range: Set[Tuple[str, str]] = set()
        vty_acls_set: Set[str] = {
            b.access_class_in for b in topology.vty_bloques if b.access_class_in
        }
        if topology.vty_access_class:
            vty_acls_set.add(topology.vty_access_class)

        for raw_l in raw_lines:
            s_l = raw_l.strip()
            if not s_l or s_l.startswith("!"):
                continue

            m_ios_acl = _IOS_ACL_RE.match(s_l)
            if m_ios_acl:
                current_acl_kind = m_ios_acl.group(1).lower()
                current_acl = m_ios_acl.group(2)
                pending_temp_remark = None
                continue

            if not raw_l[0].isspace() and not s_l.lower().startswith("access-list"):
                if _BLOCK_EXIT_RE.match(s_l):
                    current_acl = None
                    current_acl_kind = None
                    pending_temp_remark = None
                    continue

            m_asa_rem = _ASA_REM_RE.match(s_l)
            if m_asa_rem:
                current_acl = m_asa_rem.group(1)
                current_acl_kind = "extended"
                if _TEMP_REMARK_RE.search(m_asa_rem.group(2)):
                    pending_temp_remark = m_asa_rem.group(2).strip()
                continue

            m_rem = _IOS_REM_RE.match(s_l)
            if m_rem and current_acl:
                if _TEMP_REMARK_RE.search(m_rem.group(2)):
                    pending_temp_remark = m_rem.group(2).strip()
                continue

            m_num_std = _NUM_STD_ACL_RE.match(s_l) if not is_asa else None
            if m_num_std and m_num_std.group(1).isdigit() and (
                1 <= int(m_num_std.group(1)) <= 99 or 1300 <= int(m_num_std.group(1)) <= 1999
            ):
                std_acl = m_num_std.group(1)
                std_act = m_num_std.group(2).lower()
                std_body = m_num_std.group(3)
                acl_has_rules.add(std_acl)
                if std_act == "permit" and _STD_ANY_RE.match(std_body):
                    acl_allows_any.add(std_acl)
                    if std_acl in active_acls_set and std_acl not in vty_acls_set:
                        key_std = (std_acl, s_l)
                        if key_std not in seen_any_any:
                            seen_any_any.add(key_std)
                            findings.append(HallazgoFirewall(
                                id_hallazgo=next_id(),
                                acl_o_componente=std_acl,
                                linea_o_regla_afectada=s_l,
                                severidad=SeveridadEnum.ALTA,
                                dominio="DATA_PLANE",
                                categoria_problema="Permisividad Excesiva (ACL estándar con permit any)",
                                confirmado_por_batfish=False,
                                desglose_visual=[DesgloseReglaVisual(
                                    rol="ACL Estándar Abierta",
                                    secuencia="-",
                                    accion="PERMIT",
                                    protocolo="ip",
                                    origen="any",
                                    destino="recurso protegido",
                                    puerto="todos",
                                    estado_flujo="Autoriza cualquier origen IPv4",
                                )],
                                punto_critico_error=f"La ACL estándar '{std_acl}' contiene '{s_l}', permitiendo cualquier origen.",
                                controles_normativos=[
                                    "CIS-IOS-2.2.3 - Prohibición de Any-Any: Exige restringir listas de acceso a orígenes autorizados.",
                                ],
                                diagnostico_tecnico="Una ACL estándar con 'permit any' anula el control de origen.",
                                como_mejora_la_red="Asegura principio de mínimo privilegio por IP de origen.",
                                nivel_impacto_operativo=NivelImpactoEnum.MEDIO,
                                analisis_blast_radius="Validar qué subredes legítimas utilizan el recurso antes de acotar la ACL.",
                                accion_recomendada_consola=f"En la consola de '{std_acl}', reemplazar 'permit any' por las subredes autorizadas.",
                            ))
                pending_temp_remark = None
                continue

            m_asa_ace = _ASA_ACE_RE.match(s_l)
            m_ios_ace = _IOS_ACE_RE.match(s_l) if not m_asa_ace else None
            if not m_asa_ace and not m_ios_ace:
                continue

            if m_asa_ace:
                line_acl, seq_num, ace_action, ace_body = (
                    m_asa_ace.group(1),
                    m_asa_ace.group(2),
                    m_asa_ace.group(3).lower(),
                    m_asa_ace.group(4),
                )
                is_std_acl = False
            else:
                line_acl = current_acl
                seq_num = m_ios_ace.group(1)
                ace_action = m_ios_ace.group(2).lower()
                ace_body = m_ios_ace.group(3)
                is_std_acl = (current_acl_kind == "standard")

            if not line_acl:
                pending_temp_remark = None
                continue

            acl_has_rules.add(line_acl)
            if is_std_acl:
                if ace_action == "permit" and _STD_ANY_RE.match(ace_body):
                    acl_allows_any.add(line_acl)
                    if line_acl in active_acls_set and line_acl not in vty_acls_set:
                        key_std = (line_acl, s_l)
                        if key_std not in seen_any_any:
                            seen_any_any.add(key_std)
                            findings.append(HallazgoFirewall(
                                id_hallazgo=next_id(),
                                acl_o_componente=line_acl,
                                linea_o_regla_afectada=s_l,
                                severidad=SeveridadEnum.ALTA,
                                dominio="DATA_PLANE",
                                categoria_problema="Permisividad Excesiva (ACL estándar con permit any)",
                                confirmado_por_batfish=False,
                                desglose_visual=[DesgloseReglaVisual(
                                    rol="ACL Estándar Abierta",
                                    secuencia=seq_num or "-",
                                    accion="PERMIT",
                                    protocolo="ip",
                                    origen="any",
                                    destino="recurso protegido",
                                    puerto="todos",
                                    estado_flujo="Autoriza cualquier origen IPv4",
                                )],
                                punto_critico_error=f"La ACL estándar '{line_acl}' contiene '{s_l}', permitiendo cualquier origen.",
                                controles_normativos=[
                                    "CIS-IOS-2.2.3 - Prohibición de Any-Any: Exige restringir listas de acceso a orígenes autorizados.",
                                ],
                                diagnostico_tecnico="Una ACL estándar con 'permit any' anula el control de origen.",
                                como_mejora_la_red="Asegura principio de mínimo privilegio por IP de origen.",
                                nivel_impacto_operativo=NivelImpactoEnum.MEDIO,
                                analisis_blast_radius="Validar qué subredes legítimas utilizan el recurso antes de acotar la ACL.",
                                accion_recomendada_consola=f"En la consola de '{line_acl}', reemplazar 'permit any' por las subredes autorizadas.",
                            ))
                pending_temp_remark = None
                continue

            if _DENY_ANY_LOG_RE.match(f"{ace_action} {ace_body}") and line_acl not in acl_permit_ip_any_any_seen:
                acl_has_deny_log[line_acl] = True

            if ace_action != "permit" or _ESTABLISHED_RE.search(ace_body):
                pending_temp_remark = None
                continue

            if _IP_ANY_ANY_RE.match(ace_body):
                acl_permit_ip_any_any_seen.add(line_acl)
                acl_allows_any.add(line_acl)

            # 1.3 Permisividad excesiva: permit ip/tcp/udp any any (en todas las ACLs activas)
            if _ANY_ANY_RE.match(ace_body) and line_acl in active_acls_set:
                key_aa = (line_acl, s_l)
                if key_aa not in seen_any_any:
                    seen_any_any.add(key_aa)
                    proto_aa = ace_body.split()[0].upper()
                    is_wan_aa = line_acl in wan_acls
                    sev_aa = SeveridadEnum.CRITICA if is_wan_aa else SeveridadEnum.ALTA
                    findings.append(HallazgoFirewall(
                        id_hallazgo=next_id(),
                        acl_o_componente=line_acl,
                        linea_o_regla_afectada=s_l,
                        severidad=sev_aa,
                        dominio="DATA_PLANE",
                        categoria_problema=f"Permisividad Excesiva (permit {proto_aa.lower()} any any)",
                        confirmado_por_batfish=False,
                        desglose_visual=[DesgloseReglaVisual(
                            rol="Regla Demasiado Amplia",
                            secuencia=seq_num or "-",
                            accion="PERMIT",
                            protocolo=proto_aa.lower(),
                            origen="any",
                            destino="any",
                            puerto="todos",
                            estado_flujo="Sin segmentación ni principio de mínimo privilegio",
                        )],
                        punto_critico_error=f"La regla '{s_l}' en '{line_acl}' permite {proto_aa} desde cualquier origen hacia cualquier destino.",
                        controles_normativos=[
                            "CIS-IOS-2.2.3 - Prohibición de Any-Any: Exige evitar reglas totalmente abiertas en interfaces productivas.",
                            "NIST CSF PR.AC-5 - Segmentación de Red: Exige limitar los flujos entre zonas de usuarios, DMZ e Internet.",
                        ],
                        diagnostico_tecnico=(
                            f"En '{line_acl}' existe un permiso sin acotar ({s_l}). "
                            + ("En entrada WAN equivale a desactivar el firewall." if is_wan_aa
                               else "Permite movimiento lateral y dificulta el cumplimiento de anti-spoofing BCP-38.")
                        ),
                        como_mejora_la_red="Establece segmentación real entre zonas y bloquea flujos no autorizados.",
                        nivel_impacto_operativo=NivelImpactoEnum.ALTO,
                        analisis_blast_radius=(
                            "Restringir sin inventariar flujos activos puede cortar navegación o aplicaciones; "
                            "auditar hits/logs antes de cerrar la regla en consola."
                        ),
                        accion_recomendada_consola=(
                            f"En la consola de '{line_acl}', revisar tráfico real registrado en logs/contadores y "
                            "reemplazar el permiso 'any any' por reglas acotadas al origen real (subred LAN si es salida) "
                            "y únicamente los puertos/servicios necesarios."
                        ),
                    ))

            # 1.4 Wildcards / máscaras excesivamente amplias (<= /16) o no contiguas
            wide_hit = _detect_wide_mask_or_wildcard(ace_body, is_asa)
            if wide_hit and line_acl in active_acls_set:
                wc, label_wc, sev_wc = wide_hit
                key_wc = (line_acl, s_l)
                if key_wc not in seen_wildcard:
                    seen_wildcard.add(key_wc)
                    is_noncontig = label_wc == "wildcard no contigua"
                    findings.append(HallazgoFirewall(
                        id_hallazgo=next_id(),
                        acl_o_componente=line_acl,
                        linea_o_regla_afectada=s_l,
                        severidad=sev_wc,
                        dominio="DATA_PLANE",
                        categoria_problema=(
                            "Wildcard No Contigua en ACL"
                            if is_noncontig
                            else f"Máscara / Wildcard Excesiva ({label_wc})"
                        ),
                        confirmado_por_batfish=False,
                        desglose_visual=[DesgloseReglaVisual(
                            rol="Wildcard Irregular" if is_noncontig else "Rango de Red Amplio",
                            secuencia=seq_num or "-",
                            accion="PERMIT",
                            protocolo=ace_body.split()[0].lower(),
                            origen="rango amplio",
                            destino="rango amplio",
                            puerto="-",
                            estado_flujo=f"Máscara/wildcard {wc} ({label_wc})",
                        )],
                        punto_critico_error=f"La regla '{s_l}' en '{line_acl}' utiliza una máscara/wildcard {label_wc} ({wc}).",
                        controles_normativos=[
                            "NIST CSF PR.AC-4 - Mínimo Privilegio: Exige acotar las reglas a las subredes o hosts específicos que lo requieren.",
                        ],
                        diagnostico_tecnico=(
                            "Una wildcard no contigua dificulta auditar qué hosts coinciden y suele deberse a un error de configuración."
                            if is_noncontig
                            else "Usar rangos iguales o mayores a /16 en ACLs autoriza accidentalmente segmentos no previstos."
                        ),
                        como_mejora_la_red="Reduce drásticamente la cantidad de hosts autorizados y evita errores de coincidencia.",
                        nivel_impacto_operativo=NivelImpactoEnum.MEDIO,
                        analisis_blast_radius="Validar en logs qué subredes /24 o hosts dentro del rango realmente generan tráfico.",
                        accion_recomendada_consola=(
                            f"En la consola de '{line_acl}', reemplazar '{wc}' por subredes o grupos de hosts exactos."
                        ),
                    ))

            # 1.5 Rangos de puertos excesivamente amplios en WAN
            if line_acl in wan_acls:
                wide_port_desc: Optional[str] = None
                m_rng = _WIDE_RANGE_RE.search(ace_body)
                if m_rng:
                    lo, hi = int(m_rng.group(1)), int(m_rng.group(2))
                    if hi - lo >= 1000:
                        wide_port_desc = f"range {lo}-{hi}"
                else:
                    m_gt = _GT_PORT_RE.search(ace_body)
                    if m_gt and int(m_gt.group(1)) <= 1024:
                        wide_port_desc = f"gt {m_gt.group(1)}"
                if wide_port_desc and (line_acl, s_l) not in seen_range:
                    seen_range.add((line_acl, s_l))
                    findings.append(HallazgoFirewall(
                        id_hallazgo=next_id(),
                        acl_o_componente=line_acl,
                        linea_o_regla_afectada=s_l,
                        severidad=SeveridadEnum.ALTA,
                        dominio="DATA_PLANE",
                        categoria_problema=f"Rango de Puertos Excesivamente Amplio en WAN ({wide_port_desc})",
                        confirmado_por_batfish=False,
                        desglose_visual=[DesgloseReglaVisual(
                            rol="Rango de Puertos Abierto",
                            secuencia=seq_num or "-",
                            accion="PERMIT",
                            protocolo=ace_body.split()[0].lower(),
                            origen="externo / WAN",
                            destino="interno",
                            puerto=wide_port_desc,
                            estado_flujo="Expone miles de puertos simultáneamente",
                        )],
                        punto_critico_error=f"La regla '{s_l}' expone un rango masivo de puertos ({wide_port_desc}) en '{line_acl}'.",
                        controles_normativos=[
                            "NIST SP 800-41 - Control Granular de Puertos: Prohíbe abrir rangos amplios de puertos entrantes desde Internet.",
                        ],
                        diagnostico_tecnico="Abrir miles de puertos en el perímetro expone servicios internos, bases de datos y apps no inventariadas.",
                        como_mejora_la_red="Asegura que únicamente los puertos publicados explícitamente reciban conexiones externas.",
                        nivel_impacto_operativo=NivelImpactoEnum.MEDIO,
                        analisis_blast_radius="Verificar si alguna aplicación usa puertos dinámicos antes de acotar el rango.",
                        accion_recomendada_consola=(
                            f"En la consola de '{line_acl}', sustituir el rango '{wide_port_desc}' por la lista exacta "
                            "de puertos requeridos por la aplicación publicada."
                        ),
                    ))

            # 1.6 Fallback estático de puertos críticos en WAN (si Batfish no lo reportó ya ni es zombi)
            # Se evalúa siempre el puerto destino (ignorando eq en origen) y NO suprime la regla temporal vencida.
            # strip_hitcnt (costoso) solo se evalúa para ACEs de ACLs WAN que no coinciden ya con un zombi
            if (
                line_acl in wan_acls
                and s_l not in zombie_lines
                and CiscoTopologyExtractor.strip_hitcnt(s_l).strip() not in zombie_lines
            ):
                dst_raw_p = _extract_dst_port_eq(ace_body)
                if dst_raw_p:
                    raw_p = dst_raw_p.lower()
                    port_num = int(raw_p) if raw_p.isdigit() else _PORT_NAME_TO_NUM.get(raw_p)
                    if port_num and port_num in _PORT_CATALOG and (line_acl, port_num) not in seen_port_keys:
                        seen_port_keys.add((line_acl, port_num))
                        svc_name, proto_def, sev_p, _cat_p, ctrls_p, imp_p = _PORT_CATALOG[port_num]
                        open_ports_by_acl.setdefault(line_acl, []).append((
                            port_num,
                            svc_name,
                            proto_def.upper(),
                            sev_p,
                            s_l,
                            False,
                            "",
                            ctrls_p,
                            imp_p,
                        ))

            # 2.3 Reglas temporales / tickets vencidos en CUALQUIER ACL (si no fue reportada arriba ni es zombi)
            if pending_temp_remark and s_l not in zombie_lines and s_l not in reported_temp_lines:
                reported_temp_lines.add(s_l)
                findings.append(HallazgoFirewall(
                    id_hallazgo=next_id(),
                    acl_o_componente=line_acl,
                    linea_o_regla_afectada=s_l,
                    severidad=SeveridadEnum.MEDIA,
                    dominio="HIGIENE",
                    categoria_problema="Higiene / Regla Temporal o Ticket Vencido",
                    confirmado_por_batfish=False,
                    desglose_visual=[DesgloseReglaVisual(
                        rol="Regla Temporal Vencida",
                        secuencia=seq_num or "-",
                        accion="PERMIT",
                        protocolo=ace_body.split()[0].lower(),
                        origen="-",
                        destino="-",
                        puerto="-",
                        estado_flujo=f"Comentario: {pending_temp_remark}",
                    )],
                    punto_critico_error=f"La regla '{s_l}' conserva un comentario temporal/antiguo: '{pending_temp_remark}'.",
                    controles_normativos=[
                        "CIS-IOS-3.1.2 - Revisión de Excepciones Temporales: Exige revocar accesos temporales al vencer el ticket o fecha.",
                    ],
                    diagnostico_tecnico="Las reglas temporales olvidadas acumulan permisos innecesarios y amplían el riesgo residual.",
                    como_mejora_la_red="Elimina accesos excepcionales expirados y mejora la trazabilidad de la política.",
                    nivel_impacto_operativo=NivelImpactoEnum.BAJO,
                    analisis_blast_radius="Verificar con el solicitante del ticket si la excepción ya finalizó antes de retirarla.",
                    accion_recomendada_consola=(
                        f"En la consola de '{line_acl}', confirmar cierre del ticket '{pending_temp_remark}' y deshabilitar/eliminar la regla."
                    ),
                ))

            pending_temp_remark = None

        # Emitir UNA vulnerabilidad consolidada "Puertos Críticos Abiertos en WAN" por ACL
        for acl_name, items in open_ports_by_acl.items():
            items_sorted = sorted(items, key=lambda x: (-_SEV_ORDER[x[3]], x[0]))
            max_sev = max((x[3] for x in items_sorted), key=lambda s: _SEV_ORDER[s])
            any_bf = any(x[5] for x in items_sorted)
            unique_rules = list(dict.fromkeys(x[4] for x in items_sorted))

            # Controles normativos únicos (orden preservado)
            merged_ctrls: List[str] = []
            seen_ctrl: Set[str] = set()
            for ctrl_base in (
                "NIST SP 800-41 - Mínimo Privilegio Perimetral: Prohíbe exponer puertos administrativos, archivos o bases de datos hacia Internet.",
                "DISA STIG NET-0810 - Bloqueo de Gestión Entrante: Exige restringir el acceso a puertos de administración desde WAN.",
            ):
                seen_ctrl.add(ctrl_base)
                merged_ctrls.append(ctrl_base)
            for item in items_sorted:
                for c in item[7]:
                    if c not in seen_ctrl:
                        seen_ctrl.add(c)
                        merged_ctrls.append(c)

            # Desglose visual: 1 fila por puerto si <= 12; sino 1 fila por regla específica + resumen de regla amplia
            desglose_ports: List[DesgloseReglaVisual] = []
            if len(items_sorted) <= 12:
                for port_n, svc_n, proto_n, sev_n, rule_n, bf_n, _, _, _ in items_sorted:
                    desglose_ports.append(DesgloseReglaVisual(
                        rol="Batfish Formal" if bf_n else "Regla WAN",
                        secuencia="-",
                        accion="PERMIT",
                        protocolo=proto_n.lower(),
                        origen="externo / WAN",
                        destino="perímetro / interno",
                        puerto=f"{proto_n}/{port_n} ({svc_n})",
                        estado_flujo=f"[{sev_n.value}] {rule_n}",
                    ))
            else:
                by_rule: Dict[str, List[Tuple]] = {}
                for item in items_sorted:
                    by_rule.setdefault(item[4], []).append(item)
                for rule_n, r_items in by_rule.items():
                    if len(r_items) == 1:
                        port_n, svc_n, proto_n, sev_n, _, bf_n, _, _, _ = r_items[0]
                        desglose_ports.append(DesgloseReglaVisual(
                            rol="Regla Específica (Batfish)" if bf_n else "Regla Específica",
                            secuencia="-",
                            accion="PERMIT",
                            protocolo=proto_n.lower(),
                            origen="externo / WAN",
                            destino="perímetro / interno",
                            puerto=f"{proto_n}/{port_n} ({svc_n})",
                            estado_flujo=f"[{sev_n.value}] {rule_n}",
                        ))
                    else:
                        protos_r = "/".join(sorted({x[2].lower() for x in r_items}))
                        top_lbl = ", ".join(f"{x[1]}/{x[0]}" for x in r_items[:8])
                        if len(r_items) > 8:
                            top_lbl += f" (+{len(r_items) - 8} más)"
                        desglose_ports.append(DesgloseReglaVisual(
                            rol="Regla Amplia (Batfish)",
                            secuencia="-",
                            accion="PERMIT",
                            protocolo=protos_r,
                            origen="externo / WAN",
                            destino="perímetro / interno",
                            puerto=f"{len(r_items)} puertos",
                            estado_flujo=f"{rule_n} → expone: {top_lbl}",
                        ))

            # Diagnóstico con la lista 100 % completa de puertos agrupada por regla
            by_rule_full: Dict[str, List[str]] = {}
            for port_n, svc_n, proto_n, sev_n, rule_n, _, _, _, _ in items_sorted:
                by_rule_full.setdefault(rule_n, []).append(f"{svc_n} ({proto_n}/{port_n})")
            rule_summary_parts = [f"• '{rn}': {', '.join(pl)}" for rn, pl in by_rule_full.items()]
            all_ports_short = ", ".join(f"{x[1]} ({x[2]}/{x[0]})" for x in items_sorted[:12])
            if len(items_sorted) > 12:
                all_ports_short += f" (+{len(items_sorted) - 12} más en el diagnóstico)"

            has_broad = any(sum(1 for x in items_sorted if x[4] == rn) >= 4 for rn in unique_rules)
            impact_ports = NivelImpactoEnum.ALTO if has_broad else max(
                (x[8] for x in items_sorted),
                key=lambda im: {NivelImpactoEnum.NULO: 0, NivelImpactoEnum.BAJO: 1, NivelImpactoEnum.MEDIO: 2, NivelImpactoEnum.ALTO: 3}[im],
            )

            findings.append(HallazgoFirewall(
                id_hallazgo=next_id(),
                acl_o_componente=acl_name,
                linea_o_regla_afectada=" | ".join(unique_rules),
                severidad=max_sev,
                dominio="DATA_PLANE",
                categoria_problema="Puertos Críticos Abiertos en WAN",
                confirmado_por_batfish=any_bf,
                desglose_visual=desglose_ports,
                punto_critico_error=(
                    f"Se detectaron {len(items_sorted)} puerto(s) crítico(s) abierto(s) en WAN en '{acl_name}': "
                    f"{all_ports_short}."
                ),
                controles_normativos=merged_ctrls[:6],
                diagnostico_tecnico=(
                    f"{'Batfish (`searchFilters`) confirmó' if any_bf else 'El análisis detectó'} la exposición "
                    f"de {len(items_sorted)} puerto(s) crítico(s) entrante(s) en '{acl_name}': "
                    + " ".join(rule_summary_parts)
                ),
                como_mejora_la_red=(
                    f"Cierra de forma centralizada la exposición perimetral de {len(items_sorted)} servicio(s) crítico(s) "
                    "frente a escaneos, fuerza bruta y explotación automatizada."
                ),
                nivel_impacto_operativo=impact_ports,
                analisis_blast_radius=(
                    "Revisar los logs/contadores de tráfico en consola antes de cerrar cada puerto para confirmar si "
                    "algún tercero legítimo depende de él y migrar accesos administrativos detrás de VPN."
                ),
                accion_recomendada_consola=(
                    f"En la consola de políticas de '{acl_name}', cerrar los puertos administrativos, de archivos y bases "
                    "de datos expuestos a Internet; si algún servicio debe ser público, restringir la regla únicamente al host "
                    "destino y puerto necesario (y exigir VPN/lista blanca para gestión)."
                ),
            ))

        # ======================================================================
        # DOMINIO 2: HIGIENE — 2.2 ACLs Huérfanas y 2.4 Ausencia de deny any log
        # ======================================================================
        for orphan in topology.acls_huerfanas:
            findings.append(HallazgoFirewall(
                id_hallazgo=next_id(),
                acl_o_componente=orphan,
                linea_o_regla_afectada=f"ACL {orphan} (sin interfaz ni VTY asociada)",
                severidad=SeveridadEnum.BAJA,
                dominio="HIGIENE",
                categoria_problema="Higiene / ACL Huérfana sin Interfaz Asignada",
                confirmado_por_batfish=False,
                desglose_visual=[DesgloseReglaVisual(
                    rol="ACL Huérfana",
                    secuencia="-",
                    accion="N/A",
                    protocolo="ip",
                    origen="-",
                    destino="-",
                    puerto="-",
                    estado_flujo="Declarada en configuración pero no aplicada",
                )],
                punto_critico_error=f"La lista de acceso '{orphan}' está definida en la configuración pero no está aplicada a ninguna interfaz.",
                controles_normativos=[
                    "CIS-IOS-3.1.4 - Higiene de Políticas: Exige eliminar listas de acceso obsoletas o no vinculadas.",
                ],
                diagnostico_tecnico=f"Deuda técnica: '{orphan}' genera confusión y riesgo de aplicarse por error en el futuro.",
                como_mejora_la_red="Simplifica la auditoría de políticas y previene errores humanos de asignación.",
                nivel_impacto_operativo=NivelImpactoEnum.NULO,
                analisis_blast_radius="Impacto operativo nulo: ninguna interfaz referencia esta ACL.",
                accion_recomendada_consola=(
                    f"En la consola de objetos/políticas, verificar que '{orphan}' no sea plantilla de reserva y eliminarla."
                ),
            ))

        for acl_act in topology.acls_activas:
            if acl_act == topology.vty_access_class:
                continue
            if acl_act in acl_has_rules and not acl_has_deny_log.get(acl_act, False):
                findings.append(HallazgoFirewall(
                    id_hallazgo=next_id(),
                    acl_o_componente=acl_act,
                    linea_o_regla_afectada=f"Fin de ACL {acl_act} (deny implícito silencioso)",
                    severidad=SeveridadEnum.MEDIA,
                    dominio="HIGIENE",
                    categoria_problema="Falta de Logging Forense (sin deny ip any any log)",
                    confirmado_por_batfish=False,
                    desglose_visual=[DesgloseReglaVisual(
                        rol="Cierre de ACL",
                        secuencia="final",
                        accion="DENY",
                        protocolo="ip",
                        origen="any",
                        destino="any",
                        puerto="todos",
                        estado_flujo="Descarte implícito sin registro en Syslog/SIEM",
                    )],
                    punto_critico_error=f"La ACL activa '{acl_act}' carece de una regla final explícita 'deny ip any any log'.",
                    controles_normativos=[
                        "CIS-IOS-2.1.1 - Registro Explícito de Descartes: Exige incluir un descarte final con logging al pie de toda ACL.",
                        "DISA STIG NET-1640 - Auditoría de Tráfico Denegado: Exige registrar los paquetes bloqueados para detección de intrusiones.",
                    ],
                    diagnostico_tecnico="Sin registro explícito de descartes, los escaneos, intentos de intrusión y fallas de aplicación pasan desapercibidos.",
                    como_mejora_la_red="Brinda visibilidad forense y alertas tempranas en SIEM/Syslog ante ataques.",
                    nivel_impacto_operativo=NivelImpactoEnum.BAJO,
                    analisis_blast_radius="No bloquea tráfico adicional; únicamente agrega telemetría (monitorear CPU/tasa de logs en ráfagas).",
                    accion_recomendada_consola=(
                        f"En la consola de '{acl_act}', habilitar la regla final explícita de bloqueo con registro (log) "
                        "enviando eventos hacia el Syslog/SIEM central."
                    ),
                ))

        # ======================================================================
        # DOMINIOS 3 Y 4: SOLO SI ES CONFIGURACIÓN COMPLETA (`running-config`)
        # ======================================================================
        if is_full:
            self._audit_data_plane_interfaces_and_asa(findings, next_id, raw_lines, topology, zones, is_asa)
            self._audit_management_plane(findings, next_id, raw_lines, topology, mgmt_subnet, is_asa, acl_allows_any)
            self._audit_hardening_global(findings, next_id, raw_lines, topology, zones, mgmt_subnet, is_asa)

        # Score escalable con rendimientos decrecientes por severidad
        sev_caps = {
            SeveridadEnum.CRITICA: (18, 45),
            SeveridadEnum.ALTA: (10, 30),
            SeveridadEnum.MEDIA: (5, 15),
            SeveridadEnum.BAJA: (2, 10),
        }
        counts_by_sev: Dict[SeveridadEnum, int] = {s: 0 for s in SeveridadEnum}
        for h in findings:
            counts_by_sev[h.severidad] += 1
        penalty = 0
        for sev_e, (unit, cap) in sev_caps.items():
            cnt = counts_by_sev[sev_e]
            if cnt == 0:
                continue
            raw_pen = unit + (cnt - 1) * max(1, unit // 3)
            penalty += min(cap, raw_pen)

        score_now = max(10, min(98, 100 - penalty))
        score_proj = max(score_now, min(98, score_now + min(penalty, 75)))

        alcance_txt = (
            "los 4 dominios (Data Plane formal, Higiene, Plano de Gestión y Hardening Global)"
            if is_full
            else "reglas ACL (Data Plane formal e Higiene; omitiendo controles globales por tratarse de un fragmento parcial)"
        )
        adv_list = list(coverage_warnings or [])
        cov_note = (
            f" Advertencias de cobertura/parseo: {len(adv_list)}."
            if adv_list
            else ""
        )
        resumen = ResumenEjecutivo(
            hostname_detectado=topology.hostname,
            dialecto_cisco=topology.dialecto,
            score_seguridad_actual=score_now,
            score_seguridad_proyectado=score_proj,
            total_hallazgos=len(findings),
            resumen_gerencial=(
                f"Evaluación determinística y formal sobre {topology.hostname} ({topology.dialecto}) cubriendo {alcance_txt}. "
                f"Batfish confirmó {len(math_findings)} anomalías matemáticas (shadowing/redundancia) y "
                f"{len(exposed_ports or [])} exposiciones de puertos críticos en WAN; el extractor identificó "
                f"{len(topology.reglas_zombi)} reglas zombi (hitcnt=0) y {len(topology.acls_huerfanas)} ACLs huérfanas.{cov_note}"
            ),
            orden_prioridad_implementacion=[h.id_hallazgo for h in findings],
            advertencias_cobertura=adv_list,
        )
        report = ReporteAuditoriaFirewall(resumen=resumen, hallazgos=findings)
        return enrich_report_zone_context(report, topology)

    def _audit_data_plane_interfaces_and_asa(
        self,
        findings: List[HallazgoFirewall],
        next_id,
        raw_lines: List[str],
        topology: ContextoTopologia,
        zones: List[Dict],
        is_asa: bool,
    ) -> None:
        # Interfaces activas WAN / DMZ sin ACL de entrada
        for z in zones:
            if z["zona"] not in {"WAN", "DMZ"}:
                continue
            iface = topology.interfaces.get(z["interfaz"])
            if not iface or iface.acl_in:
                continue
            sev_if = SeveridadEnum.CRITICA if z["zona"] == "WAN" else SeveridadEnum.ALTA
            findings.append(HallazgoFirewall(
                id_hallazgo=next_id(),
                acl_o_componente=f"interface {iface.nombre} ({z['zona']})",
                linea_o_regla_afectada=f"Interfaz {iface.nombre} ({iface.ip_address}) sin ACL de entrada",
                severidad=sev_if,
                dominio="DATA_PLANE",
                categoria_problema=f"Interfaz de Borde sin Filtrado ({z['zona']} sin ACL inbound)",
                confirmado_por_batfish=False,
                desglose_visual=[DesgloseReglaVisual(
                    rol="Interfaz sin Filtro",
                    secuencia="-",
                    accion="PERMIT",
                    protocolo="ip",
                    origen="any",
                    destino=z["subred"],
                    puerto="todos",
                    estado_flujo=f"Tráfico entrante en {z['zona']} sin política ACL",
                )],
                punto_critico_error=f"La interfaz '{iface.nombre}' ({z['zona']}) no tiene una ACL de entrada asociada.",
                controles_normativos=[
                    "NIST SP 800-41 - Filtrado de Perímetro: Exige aplicar políticas de filtrado entrante en toda interfaz de borde o DMZ.",
                    "CIS-ASA-2.1.4 - Política Inbound Obligatoria: Exige filtrar explícitamente tráfico desde interfaces menos confiables.",
                ],
                diagnostico_tecnico=f"Todo tráfico que ingresa por '{iface.nombre}' cruza sin lista de control de acceso explícita.",
                como_mejora_la_red="Establece una frontera de inspección explícita con política de denegación por defecto y logging.",
                nivel_impacto_operativo=NivelImpactoEnum.ALTO,
                analisis_blast_radius="Antes de vincular una ACL restrictiva, inventariar los flujos legítimos de la interfaz para evitar cortes.",
                accion_recomendada_consola=(
                    f"En la consola de interfaces/zonas, crear y asociar una política entrante explícita para '{iface.nombre}' "
                    "permitiendo solo los flujos requeridos y cerrando con descarte y registro."
                ),
            ))

        # ASA same-security-traffic permit inter-interface
        if is_asa:
            for raw_l in raw_lines:
                s_l = raw_l.strip()
                if _SAME_SECURITY_RE.match(s_l):
                    findings.append(HallazgoFirewall(
                        id_hallazgo=next_id(),
                        acl_o_componente="Configuración Global ASA",
                        linea_o_regla_afectada=s_l,
                        severidad=SeveridadEnum.MEDIA,
                        dominio="DATA_PLANE",
                        categoria_problema="ASA Same-Security Inter-Interface Habilitado",
                        confirmado_por_batfish=False,
                        desglose_visual=[DesgloseReglaVisual(
                            rol="Directiva Global ASA",
                            secuencia="-",
                            accion="PERMIT",
                            protocolo="ip",
                            origen="mismo nivel",
                            destino="mismo nivel",
                            puerto="todos",
                            estado_flujo="Permite tránsito entre interfaces con igual security-level",
                        )],
                        punto_critico_error="La directiva 'same-security-traffic permit inter-interface' relaja el aislamiento entre zonas de igual nivel.",
                        controles_normativos=[
                            "CIS-ASA-2.1.4 - Segmentación Estricta: Exige controlar explícitamente con ACL el tráfico entre interfaces de igual nivel.",
                        ],
                        diagnostico_tecnico="Facilita el movimiento lateral entre subredes que comparten nivel de seguridad (ej. múltiples DMZ o sucursales).",
                        como_mejora_la_red="Refuerza el aislamiento Zero Trust entre segmentos homólogos.",
                        nivel_impacto_operativo=NivelImpactoEnum.MEDIO,
                        analisis_blast_radius="Validar si dos interfaces del mismo security-level necesitan comunicarse directamente antes de desactivarlo.",
                        accion_recomendada_consola=(
                            "En la consola global del firewall ASA, revisar si el tráfico inter-interfaz de igual nivel es necesario; "
                            "de no serlo, deshabilitarlo o filtrarlo con ACLs explícitas."
                        ),
                    ))
                    break

    def _audit_management_plane(
        self,
        findings: List[HallazgoFirewall],
        next_id,
        raw_lines: List[str],
        topology: ContextoTopologia,
        mgmt_subnet: str,
        is_asa: bool,
        acl_allows_any: Optional[Set[str]] = None,
    ) -> None:
        lower_lines = _lower_config_lines(raw_lines)
        allow_any_set = acl_allows_any or set()

        # 3.1 IOS VTY (evaluación individual por cada bloque `line vty`)
        if not is_asa:
            vty_issues_desc: List[str] = []
            affected_vty_lines: List[str] = []
            has_any_origin = False

            if topology.vty_bloques:
                for blk in topology.vty_bloques:
                    ti_low = (blk.transport_input or "").strip().lower()
                    if ti_low == "none":
                        continue  # Bloque VTY deshabilitado: seguro
                    reasons: List[str] = []
                    if not ti_low or "telnet" in ti_low or "all" in ti_low:
                        reasons.append(f"transport input {blk.transport_input or 'no restringido'}")
                    if not blk.access_class_in:
                        has_any_origin = True
                        if blk.access_class_out:
                            reasons.append(f"access-class '{blk.access_class_out}' solo en 'out' (no protege 'in')")
                        else:
                            reasons.append("sin access-class in")
                    elif blk.access_class_in in allow_any_set:
                        has_any_origin = True
                        reasons.append(f"access-class '{blk.access_class_in}' contiene 'permit any'")
                    if reasons:
                        affected_vty_lines.append(blk.linea)
                        vty_issues_desc.append(f"{blk.linea}: {', '.join(reasons)}")
            else:
                vty_ti = (topology.vty_transport_input or "").strip().lower()
                if vty_ti != "none":
                    if (not topology.vty_access_class) or ("telnet" in vty_ti) or ("all" in vty_ti) or (not vty_ti):
                        affected_vty_lines.append("line vty 0 4")
                        vty_issues_desc.append(
                            f"transport input {topology.vty_transport_input or 'no restringido'} / "
                            f"access-class: {topology.vty_access_class or 'ninguna'}"
                        )
                        has_any_origin = not topology.vty_access_class

            if vty_issues_desc:
                findings.append(HallazgoFirewall(
                    id_hallazgo=next_id(),
                    acl_o_componente=", ".join(affected_vty_lines),
                    linea_o_regla_afectada=" | ".join(vty_issues_desc),
                    severidad=SeveridadEnum.CRITICA,
                    dominio="MANAGEMENT_PLANE",
                    categoria_problema="Management Plane (VTY con Telnet o sin ACL)",
                    confirmado_por_batfish=False,
                    desglose_visual=[DesgloseReglaVisual(
                        rol="Acceso Administrativo VTY",
                        secuencia="VTY",
                        accion="PERMIT",
                        protocolo="tcp",
                        origen="any" if has_any_origin else "restringido",
                        destino="equipo",
                        puerto="eq 22/23",
                        estado_flujo="Plano de gestión expuesto o en texto plano",
                    )],
                    punto_critico_error=(
                        f"Bloques VTY vulnerables ({'; '.join(vty_issues_desc)})."
                    ),
                    controles_normativos=[
                        "CIS-IOS-1.1.1 - Protocolo Seguro en VTY: Exige deshabilitar Telnet y permitir exclusivamente SSHv2.",
                        "CIS-IOS-1.1.2 - Restricción de Origen en Gestión: Exige aplicar una ACL de lista blanca en entrada en todas las líneas VTY.",
                    ],
                    diagnostico_tecnico="El plano de gestión remota es el objetivo prioritario para toma de control total del dispositivo.",
                    como_mejora_la_red="Impide interceptación de credenciales y ataques de fuerza bruta sobre la administración.",
                    nivel_impacto_operativo=NivelImpactoEnum.MEDIO,
                    analisis_blast_radius=f"Asegurar acceso SSH desde la red de administración ({mgmt_subnet}) o VPN antes de cerrar Telnet.",
                    accion_recomendada_consola=(
                        f"En la consola de administración del equipo, restringir el acceso en todas las líneas VTY exclusivamente a SSHv2 "
                        f"y habilitar lista blanca de IPs de gestión ({mgmt_subnet}) en sentido entrante."
                    ),
                ))

            # exec-timeout ausente o 0 0 en VTY activos / consola
            bad_lines: List[str] = []
            if topology.vty_bloques:
                for blk in topology.vty_bloques:
                    if (blk.transport_input or "").strip().lower() == "none":
                        continue
                    if blk.exec_timeout_segundos is None or blk.exec_timeout_segundos == 0:
                        bad_lines.append(blk.linea)

            in_con_line = None
            has_valid_con_timeout = False
            for raw_l in raw_lines:
                s_l = raw_l.strip()
                if not s_l or s_l.startswith("!"):
                    if s_l.startswith("!") and in_con_line:
                        if not has_valid_con_timeout:
                            bad_lines.append(in_con_line)
                        in_con_line = None
                    continue
                if not raw_l[0].isspace():
                    if in_con_line and not has_valid_con_timeout:
                        bad_lines.append(in_con_line)
                    if _LINE_CON_RE.match(s_l) or (
                        not topology.vty_bloques and _LINE_VTY_RE.match(s_l)
                    ):
                        in_con_line = s_l
                        has_valid_con_timeout = False
                    else:
                        in_con_line = None
                    continue
                if in_con_line:
                    m_to = _EXEC_TIMEOUT_RE.match(s_l)
                    if m_to:
                        mins = int(m_to.group(1))
                        secs = int(m_to.group(2) or 0)
                        if mins > 0 or secs > 0:
                            has_valid_con_timeout = True
            if in_con_line and not has_valid_con_timeout:
                bad_lines.append(in_con_line)

            if bad_lines:
                findings.append(HallazgoFirewall(
                    id_hallazgo=next_id(),
                    acl_o_componente=", ".join(bad_lines),
                    linea_o_regla_afectada="Ausencia de exec-timeout (o configurado en 0 0)",
                    severidad=SeveridadEnum.MEDIA,
                    dominio="MANAGEMENT_PLANE",
                    categoria_problema="Management Plane (Sin timeout de sesión administrativa)",
                    confirmado_por_batfish=False,
                    desglose_visual=[DesgloseReglaVisual(
                        rol="Timeout de Sesión",
                        secuencia="LINE",
                        accion="PERMIT",
                        protocolo="mgmt",
                        origen="admin",
                        destino="consola/VTY",
                        puerto="-",
                        estado_flujo="Sesiones abiertas indefinidamente",
                    )],
                    punto_critico_error=f"Las líneas {', '.join(bad_lines)} no tienen un timeout de inactividad configurado.",
                    controles_normativos=[
                        "CIS-IOS-1.2.6 - Timeout de Sesión Administrativa: Exige cerrar automáticamente sesiones inactivas (<= 10 minutos).",
                    ],
                    diagnostico_tecnico="Sesiones administrativas abandonadas quedan expuestas a secuestro y consumen terminales VTY.",
                    como_mejora_la_red="Cierra sesiones inactivas automáticamente reduciendo el riesgo de uso indebido.",
                    nivel_impacto_operativo=NivelImpactoEnum.BAJO,
                    analisis_blast_radius="Solo desconecta sesiones sin actividad tras el límite configurado (ej. 10 minutos).",
                    accion_recomendada_consola=(
                        "En la consola de configuración de sesiones/administración, establecer un timeout de inactividad de 10 minutos o menos."
                    ),
                ))

            # SSH version 1 o ausencia de SSHv2
            has_ssh_v1 = any(_LC_IP_SSH_V1_RE.match(l) for l in lower_lines)
            has_ssh_v2 = any(_LC_IP_SSH_V2_RE.match(l) for l in lower_lines)
            if has_ssh_v1 or not has_ssh_v2:
                findings.append(HallazgoFirewall(
                    id_hallazgo=next_id(),
                    acl_o_componente="Configuración Global (SSH)",
                    linea_o_regla_afectada="ip ssh version 1" if has_ssh_v1 else "Falta directiva 'ip ssh version 2'",
                    severidad=SeveridadEnum.ALTA if has_ssh_v1 else SeveridadEnum.MEDIA,
                    dominio="MANAGEMENT_PLANE",
                    categoria_problema="Management Plane (SSHv1 o SSHv2 no forzado)",
                    confirmado_por_batfish=False,
                    desglose_visual=[DesgloseReglaVisual(
                        rol="Protocolo SSH",
                        secuencia="GLOBAL",
                        accion="PERMIT",
                        protocolo="tcp",
                        origen="admin",
                        destino="equipo",
                        puerto="eq 22 (SSH)",
                        estado_flujo="SSHv1 vulnerable permitido" if has_ssh_v1 else "SSHv2 no explícitamente forzado",
                    )],
                    punto_critico_error=(
                        "Se detectó SSHv1 habilitado (criptografía vulnerable)."
                        if has_ssh_v1
                        else "No se fuerza explícitamente SSH versión 2 en el equipo."
                    ),
                    controles_normativos=[
                        "CIS-IOS-2.1.2 - Forzar SSHv2: Exige deshabilitar SSHv1 por vulnerabilidades criptográficas conocidas.",
                    ],
                    diagnostico_tecnico="SSHv1 sufre fallas de integridad y permite ataques de interceptación y degradación.",
                    como_mejora_la_red="Garantiza administración remota con algoritmos criptográficos modernos.",
                    nivel_impacto_operativo=NivelImpactoEnum.BAJO,
                    analisis_blast_radius="Todos los clientes SSH actuales soportan SSHv2; riesgo mínimo de incompatibilidad.",
                    accion_recomendada_consola="En la consola de seguridad SSH del equipo, forzar exclusivamente SSH versión 2 y deshabilitar v1.",
                ))

            # HTTP server sin cifrar / HTTPS sin ACL
            has_http = any(_LC_HTTP_SERVER_RE.match(l) for l in lower_lines)
            has_https = any(_LC_HTTPS_SERVER_RE.match(l) for l in lower_lines)
            has_http_acl = any(_LC_HTTP_ACL_RE.match(l) for l in lower_lines)
            if has_http:
                findings.append(HallazgoFirewall(
                    id_hallazgo=next_id(),
                    acl_o_componente="Servidor Web de Gestión (HTTP)",
                    linea_o_regla_afectada="ip http server",
                    severidad=SeveridadEnum.ALTA,
                    dominio="MANAGEMENT_PLANE",
                    categoria_problema="Management Plane (Interfaz Web HTTP sin Cifrar)",
                    confirmado_por_batfish=False,
                    desglose_visual=[DesgloseReglaVisual(
                        rol="Panel Web HTTP",
                        secuencia="GLOBAL",
                        accion="PERMIT",
                        protocolo="tcp",
                        origen="any" if not has_http_acl else "ACL",
                        destino="equipo",
                        puerto="eq 80 (HTTP)",
                        estado_flujo="Panel administrativo en texto plano",
                    )],
                    punto_critico_error="El servidor web de administración está habilitado por HTTP sin cifrado TLS.",
                    controles_normativos=[
                        "NIST CSF PR.PT-4 - Gestión Cifrada: Prohíbe paneles de administración web por HTTP sin cifrar.",
                    ],
                    diagnostico_tecnico="Las credenciales administrativas y sesiones web viajan sin cifrar.",
                    como_mejora_la_red="Elimina la exposición de credenciales web en tránsito.",
                    nivel_impacto_operativo=NivelImpactoEnum.BAJO,
                    analisis_blast_radius="Migrar el acceso web a HTTPS cifrado con ACL antes de desactivar HTTP.",
                    accion_recomendada_consola="En la consola de administración web, deshabilitar HTTP y exigir HTTPS restringido a IPs de gestión.",
                ))
            if has_https and not has_http_acl:
                findings.append(HallazgoFirewall(
                    id_hallazgo=next_id(),
                    acl_o_componente="Servidor Web de Gestión (HTTPS)",
                    linea_o_regla_afectada="ip http secure-server (sin ip http access-class)",
                    severidad=SeveridadEnum.MEDIA,
                    dominio="MANAGEMENT_PLANE",
                    categoria_problema="Management Plane (HTTPS Admin sin Lista Blanca ACL)",
                    confirmado_por_batfish=False,
                    desglose_visual=[DesgloseReglaVisual(
                        rol="Panel Web HTTPS",
                        secuencia="GLOBAL",
                        accion="PERMIT",
                        protocolo="tcp",
                        origen="any",
                        destino="equipo",
                        puerto="eq 443 (HTTPS)",
                        estado_flujo="Sin restricción de IP de origen",
                    )],
                    punto_critico_error="El servidor HTTPS de administración no tiene una ACL de origen asociada.",
                    controles_normativos=[
                        "DISA STIG NET-0810 - Restricción del Plano de Gestión: Exige limitar paneles HTTPS a redes de administración.",
                    ],
                    diagnostico_tecnico="Cualquier host con conectividad IP puede acceder al login web del dispositivo.",
                    como_mejora_la_red="Restringe la superficie de ataque sobre la interfaz web de administración.",
                    nivel_impacto_operativo=NivelImpactoEnum.BAJO,
                    analisis_blast_radius=f"Validar que las estaciones de administración pertenezcan a {mgmt_subnet}.",
                    accion_recomendada_consola=f"En la consola de gestión web, restringir el acceso HTTPS únicamente a la subred de administración ({mgmt_subnet}).",
                ))

            # AAA new-model
            has_no_aaa = any(_LC_NO_AAA_RE.match(l) for l in lower_lines)
            has_aaa = any(_LC_AAA_RE.match(l) for l in lower_lines)
            if has_no_aaa or not has_aaa:
                findings.append(HallazgoFirewall(
                    id_hallazgo=next_id(),
                    acl_o_componente="Configuración Global (AAA)",
                    linea_o_regla_afectada="no aaa new-model" if has_no_aaa else "Ausencia de 'aaa new-model'",
                    severidad=SeveridadEnum.MEDIA,
                    dominio="MANAGEMENT_PLANE",
                    categoria_problema="Management Plane (Sin Autenticación Centralizada AAA)",
                    confirmado_por_batfish=False,
                    desglose_visual=[DesgloseReglaVisual(
                        rol="Autenticación AAA",
                        secuencia="GLOBAL",
                        accion="DENY",
                        protocolo="mgmt",
                        origen="local",
                        destino="equipo",
                        puerto="-",
                        estado_flujo="Sin TACACS+/RADIUS ni accounting centralizado",
                    )],
                    punto_critico_error="El equipo no tiene habilitado AAA (autenticación, autorización y accounting centralizado).",
                    controles_normativos=[
                        "CIS-IOS-1.1.3 - Autenticación AAA: Exige habilitar AAA con TACACS+/RADIUS y fallback local seguro.",
                        "NIST CSF PR.AC-1 - Gestión de Identidades: Exige trazabilidad individual de accesos administrativos.",
                    ],
                    diagnostico_tecnico="Depender solo de cuentas locales dificulta revocar accesos y auditar quién ejecutó cada cambio.",
                    como_mejora_la_red="Centraliza credenciales, MFA, control de roles y auditoría de cambios.",
                    nivel_impacto_operativo=NivelImpactoEnum.MEDIO,
                    analisis_blast_radius="Configurar siempre un método local de respaldo antes de activar AAA en producción.",
                    accion_recomendada_consola=(
                        "En la consola de identidades/AAA, integrar el firewall con TACACS+/RADIUS/SSO corporativo "
                        "y mantener una cuenta local de emergencia."
                    ),
                ))
        else:
            # Cisco ASA: telnet / http / ssh con 0.0.0.0/0, telnet en cualquier red o subred amplia en outside
            has_asa_ssh_mgmt = False
            for raw_l in raw_lines:
                s_l = raw_l.strip()
                m_mgmt = _ASA_MGMT_LINE_RE.match(s_l)
                if not m_mgmt:
                    continue
                proto_m, src_ip, src_mask, iface_m = (
                    m_mgmt.group(1).upper(),
                    m_mgmt.group(2),
                    m_mgmt.group(3),
                    m_mgmt.group(4),
                )
                if proto_m == "SSH":
                    has_asa_ssh_mgmt = True
                is_open_all = (src_ip == "0.0.0.0" and src_mask == "0.0.0.0")
                is_outside = "outside" in iface_m.lower() or "wan" in iface_m.lower()
                mask_int = _ipv4_to_int(src_mask)
                is_wide_outside = is_outside and mask_int is not None and mask_int.bit_count() <= 16

                if not (is_open_all or proto_m == "TELNET" or is_wide_outside):
                    continue

                if is_open_all:
                    sev_m = SeveridadEnum.CRITICA if (proto_m == "TELNET" or is_outside) else SeveridadEnum.ALTA
                    cat_m = f"Management Plane ASA ({proto_m} abierto a 0.0.0.0/0)"
                    origen_m = "0.0.0.0/0 (any)"
                elif proto_m == "TELNET":
                    sev_m = SeveridadEnum.CRITICA
                    cat_m = f"Management Plane ASA (TELNET sin cifrar en {iface_m})"
                    origen_m = f"{src_ip}/{mask_int.bit_count() if mask_int is not None else '?'}"
                else:
                    sev_m = SeveridadEnum.ALTA
                    cat_m = f"Management Plane ASA ({proto_m} con subred amplia en {iface_m})"
                    origen_m = f"{src_ip}/{mask_int.bit_count() if mask_int is not None else '?'}"

                findings.append(HallazgoFirewall(
                    id_hallazgo=next_id(),
                    acl_o_componente=f"Gestión ASA ({proto_m} en {iface_m})",
                    linea_o_regla_afectada=s_l,
                    severidad=sev_m,
                    dominio="MANAGEMENT_PLANE",
                    categoria_problema=cat_m,
                    confirmado_por_batfish=False,
                    desglose_visual=[DesgloseReglaVisual(
                        rol="Gestión ASA Expuesta",
                        secuencia="MGMT",
                        accion="PERMIT",
                        protocolo="tcp",
                        origen=origen_m,
                        destino="firewall",
                        puerto=proto_m,
                        estado_flujo=f"Administración {proto_m} expuesta en {iface_m}",
                    )],
                    punto_critico_error=f"La directiva '{s_l}' habilita administración {proto_m} desde '{origen_m}' en '{iface_m}'.",
                    controles_normativos=[
                        "CIS-ASA-1.2.1 - Restricción de Gestión ASA: Exige limitar SSH/HTTPS/ASDM exclusivamente a subredes de gestión y prohibir Telnet.",
                    ],
                    diagnostico_tecnico=f"Permitir {proto_m} desde {origen_m} expone la consola administrativa del firewall.",
                    como_mejora_la_red="Aísla la administración del firewall exclusivamente a las estaciones autorizadas.",
                    nivel_impacto_operativo=NivelImpactoEnum.MEDIO,
                    analisis_blast_radius=f"Validar acceso administrativo desde la red de gestión ({mgmt_subnet}) antes de restringirlo.",
                    accion_recomendada_consola=(
                        f"En la consola de Device Management del ASA, restringir {proto_m} en '{iface_m}' "
                        f"exclusivamente a la subred de administración ({mgmt_subnet})."
                    ),
                ))

            has_asa_ssh_v1 = any(_LC_ASA_SSH_V1_RE.match(l) for l in lower_lines)
            has_asa_ssh_v2 = any(_LC_ASA_SSH_V2_RE.match(l) for l in lower_lines)
            if has_asa_ssh_v1:
                findings.append(HallazgoFirewall(
                    id_hallazgo=next_id(),
                    acl_o_componente="Configuración Global ASA (SSH)",
                    linea_o_regla_afectada="ssh version 1",
                    severidad=SeveridadEnum.ALTA,
                    dominio="MANAGEMENT_PLANE",
                    categoria_problema="Management Plane (SSHv1 habilitado en ASA)",
                    confirmado_por_batfish=False,
                    desglose_visual=[DesgloseReglaVisual(
                        rol="Protocolo SSH ASA",
                        secuencia="GLOBAL",
                        accion="PERMIT",
                        protocolo="tcp",
                        origen="admin",
                        destino="firewall",
                        puerto="eq 22",
                        estado_flujo="SSHv1 vulnerable permitido",
                    )],
                    punto_critico_error="El firewall ASA permite SSH versión 1.",
                    controles_normativos=["CIS-ASA-1.2.1 - SSHv2 Obligatorio: Exige deshabilitar SSHv1."],
                    diagnostico_tecnico="SSHv1 tiene fallas criptográficas conocidas.",
                    como_mejora_la_red="Fuerza administración remota segura con SSHv2.",
                    nivel_impacto_operativo=NivelImpactoEnum.BAJO,
                    analisis_blast_radius="Riesgo mínimo en clientes SSH modernos.",
                    accion_recomendada_consola="En la consola de administración SSH del ASA, deshabilitar SSHv1 y forzar SSHv2.",
                ))

            # Consolidar postura de administración ASA (AAA / timeouts / SSHv2) en hallazgo claro
            asa_mgmt_gaps: List[str] = []
            if not any(_LC_AAA_AUTH_RE.match(l) for l in lower_lines):
                asa_mgmt_gaps.append("sin AAA (aaa authentication)")
            if has_asa_ssh_mgmt and not has_asa_ssh_v1 and not has_asa_ssh_v2:
                asa_mgmt_gaps.append("SSHv2 no forzado (ssh version 2)")
            con_to_m = next((_LC_CONSOLE_TIMEOUT_RE.match(l) for l in lower_lines if l.startswith("console timeout")), None)
            ssh_to_m = next((_LC_SSH_TIMEOUT_RE.match(l) for l in lower_lines if l.startswith("ssh timeout")), None)
            if (not con_to_m or int(con_to_m.group(1)) == 0) or (has_asa_ssh_mgmt and (not ssh_to_m or int(ssh_to_m.group(1)) == 0)):
                asa_mgmt_gaps.append("timeouts de sesión ausentes o en 0 (console/ssh timeout)")
            if asa_mgmt_gaps:
                findings.append(HallazgoFirewall(
                    id_hallazgo=next_id(),
                    acl_o_componente="Configuración Global ASA (Gestión)",
                    linea_o_regla_afectada="; ".join(asa_mgmt_gaps),
                    severidad=SeveridadEnum.MEDIA,
                    dominio="MANAGEMENT_PLANE",
                    categoria_problema="Management Plane ASA (AAA / Timeouts / SSHv2 no endurecidos)",
                    confirmado_por_batfish=False,
                    desglose_visual=[DesgloseReglaVisual(
                        rol="Endurecimiento Gestión ASA",
                        secuencia="GLOBAL",
                        accion="DENY",
                        protocolo="mgmt",
                        origen="admin",
                        destino="firewall",
                        puerto="eq 22/consola",
                        estado_flujo="; ".join(asa_mgmt_gaps),
                    )],
                    punto_critico_error=f"Controles de gestión ASA pendientes: {'; '.join(asa_mgmt_gaps)}.",
                    controles_normativos=[
                        "CIS-ASA-1.1.3 - Autenticación AAA: Exige autenticación centralizada en el plano de gestión ASA.",
                        "CIS-ASA-1.2.6 - Timeout y SSHv2 en ASA: Exige cerrar sesiones inactivas y forzar SSH versión 2.",
                    ],
                    diagnostico_tecnico="Sin AAA, timeouts y SSHv2 forzado, el acceso administrativo carece de trazabilidad y cierre automático.",
                    como_mejora_la_red="Fortalece autenticación individual, criptografía SSH y cierre de sesiones abandonadas.",
                    nivel_impacto_operativo=NivelImpactoEnum.BAJO,
                    analisis_blast_radius="Validar método local de respaldo antes de activar AAA; timeouts solo cierran sesiones inactivas.",
                    accion_recomendada_consola=(
                        "En la consola de Device Management del ASA, configurar autenticación AAA (con respaldo local), "
                        "forzar SSHv2 y establecer timeouts de consola/SSH (<= 10 min)."
                    ),
                ))

    def _audit_hardening_global(
        self,
        findings: List[HallazgoFirewall],
        next_id,
        raw_lines: List[str],
        topology: ContextoTopologia,
        zones: List[Dict],
        mgmt_subnet: str,
        is_asa: bool,
    ) -> None:
        lower_lines = _lower_config_lines(raw_lines)

        # 4.1 Credenciales débiles (IOS + ASA)
        if not is_asa:
            enable_pw = next((l.strip() for l in raw_lines if _ENABLE_PASSWORD_RE.match(l)), None)
            no_pw_enc = next((l.strip() for l in raw_lines if _NO_PW_ENCRYPTION_RE.match(l)), None)
            has_pw_enc = any(_LC_PW_ENCRYPTION_RE.match(l) for l in lower_lines)
            missing_pw_enc = not has_pw_enc and not no_pw_enc
            if enable_pw or no_pw_enc or missing_pw_enc:
                cred_lines = [ln for ln in (enable_pw, no_pw_enc) if ln]
                if missing_pw_enc:
                    cred_lines.append("Falta directiva 'service password-encryption'")
                findings.append(HallazgoFirewall(
                    id_hallazgo=next_id(),
                    acl_o_componente="Configuración Global (Credenciales)",
                    linea_o_regla_afectada=" / ".join(cred_lines),
                    severidad=SeveridadEnum.ALTA if enable_pw else SeveridadEnum.MEDIA,
                    dominio="HARDENING_GLOBAL",
                    categoria_problema="Hardening Global (enable password débil / sin password-encryption)",
                    confirmado_por_batfish=False,
                    desglose_visual=[DesgloseReglaVisual(
                        rol="Directiva Global",
                        secuencia="GLOBAL",
                        accion="PERMIT",
                        protocolo="mgmt",
                        origen="local",
                        destino="config",
                        puerto="-",
                        estado_flujo="Credenciales privilegiadas en texto claro o cifrado débil",
                    )],
                    punto_critico_error="El equipo conserva 'enable password' y/o carece de 'service password-encryption'.",
                    controles_normativos=[
                        "CIS-IOS-1.3.2 - Contraseña Enable Segura: Exige usar 'enable secret' y eliminar 'enable password'.",
                        "CIS-IOS-1.3.1 - Cifrado de Contraseñas Locales: Exige habilitar 'service password-encryption'.",
                    ],
                    diagnostico_tecnico="Facilita la recuperación de credenciales si un backup o running-config es expuesto.",
                    como_mejora_la_red="Elimina contraseñas privilegiadas débiles y protege el resto en la configuración.",
                    nivel_impacto_operativo=NivelImpactoEnum.BAJO,
                    analisis_blast_radius="Verificar que exista una cuenta privilegiada con hash fuerte antes de retirar 'enable password'.",
                    accion_recomendada_consola=(
                        "En la consola de cuentas y credenciales, eliminar la contraseña 'enable password' heredada, "
                        "configurar 'enable secret' con hash fuerte y activar el cifrado global de contraseñas."
                    ),
                ))

            # enable secret 5 (MD5)
            if any(_ENABLE_SECRET_5_RE.match(l.strip()) for l in raw_lines):
                findings.append(HallazgoFirewall(
                    id_hallazgo=next_id(),
                    acl_o_componente="Configuración Global (Hash Enable)",
                    linea_o_regla_afectada="enable secret 5 <REDACTED>",
                    severidad=SeveridadEnum.MEDIA,
                    dominio="HARDENING_GLOBAL",
                    categoria_problema="Hardening Global (Hash MD5 Type 5 en enable secret)",
                    confirmado_por_batfish=False,
                    desglose_visual=[DesgloseReglaVisual(
                        rol="Algoritmo de Hash",
                        secuencia="GLOBAL",
                        accion="PERMIT",
                        protocolo="crypto",
                        origen="local",
                        destino="config",
                        puerto="-",
                        estado_flujo="Type 5 (MD5) vulnerable a fuerza bruta moderna",
                    )],
                    punto_critico_error="La credencial 'enable secret' usa algoritmo Type 5 (MD5) en lugar de Type 8 (PBKDF2) o Type 9 (scrypt).",
                    controles_normativos=[
                        "CIS-IOS-1.3.2 - Criptografía Moderna: Recomienda migrar contraseñas Type 5 (MD5) a Type 8/9 (scrypt).",
                    ],
                    diagnostico_tecnico="Los hashes MD5 Type 5 pueden romperse con GPUs modernas en caso de fuga de la configuración.",
                    como_mejora_la_red="Eleva drásticamente el costo computacional de ataques offline sobre contraseñas.",
                    nivel_impacto_operativo=NivelImpactoEnum.BAJO,
                    analisis_blast_radius="Solo requiere rotar la contraseña en la consola de credenciales.",
                    accion_recomendada_consola="En la consola de seguridad del equipo, actualizar la credencial enable a algoritmo Type 9 (scrypt) o Type 8 (PBKDF2).",
                ))

            # username password 0 / 7
            for raw_l in raw_lines:
                s_l = raw_l.strip()
                m_u = _USERNAME_WEAK_RE.match(s_l)
                if m_u:
                    t_num = m_u.group(1)
                    findings.append(HallazgoFirewall(
                        id_hallazgo=next_id(),
                        acl_o_componente="Cuentas Locales (Username)",
                        linea_o_regla_afectada=s_l,
                        severidad=SeveridadEnum.ALTA if t_num == "0" else SeveridadEnum.MEDIA,
                        dominio="HARDENING_GLOBAL",
                        categoria_problema=f"Hardening Global (Contraseña Local Tipo {t_num} Reversible/Claro)",
                        confirmado_por_batfish=False,
                        desglose_visual=[DesgloseReglaVisual(
                            rol="Cuenta Local Débil",
                            secuencia="GLOBAL",
                            accion="PERMIT",
                            protocolo="mgmt",
                            origen="local",
                            destino="config",
                            puerto="-",
                            estado_flujo="Texto claro (tipo 0)" if t_num == "0" else "Ofuscación reversible (tipo 7)",
                        )],
                        punto_critico_error=f"Una cuenta local utiliza password tipo {t_num}, fácilmente recuperable desde el backup.",
                        controles_normativos=[
                            "CIS-IOS-1.3.3 - Cuentas Locales con Secret: Exige utilizar 'secret' robusto en lugar de password tipo 0/7.",
                        ],
                        diagnostico_tecnico="Tipo 0 expone la clave en claro y Tipo 7 (Vigenère) es trivialmente reversible.",
                        como_mejora_la_red="Protege las credenciales locales frente a accesos no autorizados a backups.",
                        nivel_impacto_operativo=NivelImpactoEnum.BAJO,
                        analisis_blast_radius="Rotar la credencial de la cuenta local en ventana de bajo impacto.",
                        accion_recomendada_consola="En la consola de usuarios locales, recrear la contraseña usando hash irreversible (scrypt/PBKDF2) o migrar a AAA.",
                    ))

        else:
            # Cisco ASA: credenciales débiles sin pbkdf2
            asa_weak_creds: List[str] = []
            for raw_l in raw_lines:
                s_l = raw_l.strip()
                s_low = s_l.lower()
                if (s_low.startswith("enable password ") or s_low.startswith("passwd ")) and "pbkdf2" not in s_low:
                    asa_weak_creds.append(s_l)
                elif _ASA_USERNAME_PW_RE.match(s_l) and "pbkdf2" not in s_low:
                    asa_weak_creds.append(s_l)
            if asa_weak_creds:
                findings.append(HallazgoFirewall(
                    id_hallazgo=next_id(),
                    acl_o_componente="Configuración Global ASA (Credenciales)",
                    linea_o_regla_afectada=" / ".join(asa_weak_creds[:4]),
                    severidad=SeveridadEnum.ALTA,
                    dominio="HARDENING_GLOBAL",
                    categoria_problema="Hardening Global ASA (Credenciales sin PBKDF2)",
                    confirmado_por_batfish=False,
                    desglose_visual=[DesgloseReglaVisual(
                        rol="Credenciales ASA",
                        secuencia="GLOBAL",
                        accion="PERMIT",
                        protocolo="crypto",
                        origen="local",
                        destino="config",
                        puerto="-",
                        estado_flujo=f"{len(asa_weak_creds)} credencial(es) sin hash PBKDF2",
                    )],
                    punto_critico_error="Se detectaron credenciales ASA en claro o sin hash moderno PBKDF2.",
                    controles_normativos=[
                        "CIS-ASA-1.3.1 - Criptografía de Contraseñas ASA: Exige almacenar credenciales con hash PBKDF2.",
                    ],
                    diagnostico_tecnico="Hashes débiles (MD5 o texto claro) en ASA facilitan recuperación offline de contraseñas.",
                    como_mejora_la_red="Incrementa la resistencia frente a ataques de fuerza bruta sobre backups.",
                    nivel_impacto_operativo=NivelImpactoEnum.BAJO,
                    analisis_blast_radius="Solo requiere rotar la credencial con cifrado PBKDF2 en la consola ASA.",
                    accion_recomendada_consola="En la consola de usuarios/credenciales del ASA, reestablecer contraseñas usando algoritmo PBKDF2.",
                ))

        # 4.2 SNMP inseguro (default, RW, sin ACL en IOS, o SNMPv1/v2c y host outside en ASA)
        for raw_l in raw_lines:
            s_l = raw_l.strip()
            if is_asa:
                m_sh = _SNMP_HOST_OUTSIDE_RE.match(s_l)
                if m_sh and ("outside" in m_sh.group(1).lower() or "wan" in m_sh.group(1).lower()):
                    findings.append(HallazgoFirewall(
                        id_hallazgo=next_id(),
                        acl_o_componente=f"SNMP ASA ({m_sh.group(1)})",
                        linea_o_regla_afectada=s_l,
                        severidad=SeveridadEnum.ALTA,
                        dominio="HARDENING_GLOBAL",
                        categoria_problema="Hardening Global ASA (SNMP host en interfaz WAN/outside)",
                        confirmado_por_batfish=False,
                        desglose_visual=[DesgloseReglaVisual(
                            rol="SNMP Externo ASA",
                            secuencia="SNMP",
                            accion="PERMIT",
                            protocolo="udp",
                            origen=m_sh.group(1),
                            destino="firewall",
                            puerto="eq 161 (SNMP)",
                            estado_flujo="Monitoreo SNMP expuesto hacia interfaz externa",
                        )],
                        punto_critico_error=f"La directiva '{s_l}' habilita SNMP en la interfaz externa '{m_sh.group(1)}'.",
                        controles_normativos=[
                            "CIS-ASA-1.5.1 - Restricción SNMP ASA: Prohíbe habilitar SNMP en la interfaz outside/WAN.",
                        ],
                        diagnostico_tecnico="Exponer SNMP hacia Internet permite reconocimiento y posibles ataques de amplificación/autenticación.",
                        como_mejora_la_red="Aísla el monitoreo SNMP únicamente a interfaces internas de gestión.",
                        nivel_impacto_operativo=NivelImpactoEnum.BAJO,
                        analisis_blast_radius="Verificar si el servidor NMS consulta por VPN o interfaz interna antes de retirar la regla.",
                        accion_recomendada_consola=f"En la consola SNMP del ASA, mover el servidor NMS fuera de '{m_sh.group(1)}' y migrar a SNMPv3.",
                    ))
            m_snmp = _SNMP_RE.match(s_l)
            if not m_snmp:
                continue
            comm, perm, acl_ref = m_snmp.group(1), m_snmp.group(2), m_snmp.group(3)
            is_default = comm.lower() in {"public", "private"} or "SNMP_DEFAULT_COMMUNITY" in comm.upper()
            is_rw = (perm or "").upper() == "RW"
            missing_acl = not is_asa and acl_ref is None
            if not (is_default or is_rw or missing_acl):
                continue
            sev_snmp = SeveridadEnum.ALTA if (is_default or is_rw) else SeveridadEnum.MEDIA
            findings.append(HallazgoFirewall(
                id_hallazgo=next_id(),
                acl_o_componente="Configuración Global (SNMP)",
                linea_o_regla_afectada=s_l,
                severidad=sev_snmp,
                dominio="HARDENING_GLOBAL",
                categoria_problema=(
                    "Hardening Global (SNMP con comunidad por defecto)"
                    if is_default
                    else "Hardening Global (SNMP sin ACL o con permiso RW)"
                ),
                confirmado_por_batfish=False,
                desglose_visual=[DesgloseReglaVisual(
                    rol="Directiva SNMP",
                    secuencia="SNMP",
                    accion="PERMIT",
                    protocolo="udp",
                    origen="any" if missing_acl else "restringido",
                    destino="equipo",
                    puerto="eq 161 (SNMP)",
                    estado_flujo="Comunidad por defecto" if is_default else "Permiso RW o sin filtro ACL",
                )],
                punto_critico_error=(
                    f"La comunidad SNMP en '{s_l}' "
                    + ("utiliza un valor por defecto conocido" if is_default else "tiene privilegios RW o carece de ACL")
                    + "."
                ),
                controles_normativos=[
                    "CIS-IOS-1.5.1 - Hardening SNMP: Exige eliminar comunidades por defecto, evitar RW y restringir con ACL o migrar a SNMPv3.",
                    "DISA STIG NET-0810 - Protección SNMP: Exige limitar consultas SNMP exclusivamente a servidores NMS.",
                ],
                diagnostico_tecnico="SNMPv1/v2c transmite comunidades en texto claro y expone topología, inventario y rutas (o escritura con RW).",
                como_mejora_la_red="Evita divulgación de información y modificaciones no autorizadas vía SNMP.",
                nivel_impacto_operativo=NivelImpactoEnum.BAJO,
                analisis_blast_radius=f"Confirmar qué servidor NMS ({mgmt_subnet}) consulta el equipo antes de rotar o migrar a SNMPv3.",
                accion_recomendada_consola=(
                    "En la consola de monitoreo SNMP, deshabilitar SNMPv1/v2c inseguro, migrar a SNMPv3 con autenticación/cifrado "
                    f"y restringir acceso a la IP del servidor NMS ({mgmt_subnet})."
                ),
            ))

        # 4.3 Syslog remoto faltante / ASA logging host sin logging enable
        has_syslog = any(_LOGGING_HOST_RE.match(l) for l in lower_lines)
        if is_asa and has_syslog and not any(_LC_LOGGING_ENABLE_RE.match(l) for l in lower_lines):
            findings.append(HallazgoFirewall(
                id_hallazgo=next_id(),
                acl_o_componente="Monitoreo Global ASA (Syslog)",
                linea_o_regla_afectada="logging host configurado sin 'logging enable'",
                severidad=SeveridadEnum.MEDIA,
                dominio="HARDENING_GLOBAL",
                categoria_problema="Hardening Global ASA (logging host sin 'logging enable')",
                confirmado_por_batfish=False,
                desglose_visual=[DesgloseReglaVisual(
                    rol="Telemetría ASA",
                    secuencia="GLOBAL",
                    accion="DENY",
                    protocolo="udp/tcp",
                    origen="firewall",
                    destino="SIEM",
                    puerto="514/6514",
                    estado_flujo="Logging global deshabilitado",
                )],
                punto_critico_error="Existe un servidor Syslog configurado en ASA pero falta 'logging enable'.",
                controles_normativos=[
                    "CIS-ASA-2.2.1 - Habilitar Logging ASA: Exige activar 'logging enable' para emitir eventos hacia el SIEM.",
                ],
                diagnostico_tecnico="Sin 'logging enable', el firewall ASA no envía logs ni descartes al colector remoto.",
                como_mejora_la_red="Activa efectivamente la trazabilidad y alertas forenses ya configuradas.",
                nivel_impacto_operativo=NivelImpactoEnum.NULO,
                analisis_blast_radius="Activar el envío de eventos no afecta flujos de usuarios.",
                accion_recomendada_consola="En la consola de Logging del ASA, habilitar el registro global de eventos.",
            ))
        if not has_syslog:
            findings.append(HallazgoFirewall(
                id_hallazgo=next_id(),
                acl_o_componente="Monitoreo Global (Syslog)",
                linea_o_regla_afectada="Ausencia de servidor Syslog remoto (logging host)",
                severidad=SeveridadEnum.MEDIA,
                dominio="HARDENING_GLOBAL",
                categoria_problema="Hardening Global (Sin Syslog Remoto / SIEM)",
                confirmado_por_batfish=False,
                desglose_visual=[DesgloseReglaVisual(
                    rol="Telemetría Syslog",
                    secuencia="GLOBAL",
                    accion="DENY",
                    protocolo="udp/tcp",
                    origen="firewall",
                    destino="SIEM",
                    puerto="514/6514",
                    estado_flujo="Eventos solo en búfer volátil local",
                )],
                punto_critico_error="No se detectó configuración de envío de logs hacia un servidor Syslog o SIEM externo.",
                controles_normativos=[
                    "NIST CSF DE.CM-1 - Monitoreo Continuo: Exige centralizar registros de seguridad fuera del equipo.",
                    "CIS-IOS-2.2.2 - Logging Centralizado: Exige configurar 'logging host' hacia un colector confiable.",
                ],
                diagnostico_tecnico="Si el equipo se reinicia o es comprometido, el registro local se pierde impidiendo investigación forense.",
                como_mejora_la_red="Habilita correlación en tiempo real, alertas tempranas y retención forense.",
                nivel_impacto_operativo=NivelImpactoEnum.NULO,
                analisis_blast_radius="Activar el envío de logs no afecta flujos de usuarios (impacto nulo).",
                accion_recomendada_consola="En la consola de Logging/SIEM, dar de alta el colector Syslog corporativo (idealmente sobre TLS 6514).",
            ))

        # 4.4 NTP faltante
        has_ntp = any(_LC_NTP_SERVER_RE.match(l) for l in lower_lines)
        if not has_ntp:
            findings.append(HallazgoFirewall(
                id_hallazgo=next_id(),
                acl_o_componente="Sincronización Global (NTP)",
                linea_o_regla_afectada="Ausencia de 'ntp server'",
                severidad=SeveridadEnum.BAJA,
                dominio="HARDENING_GLOBAL",
                categoria_problema="Hardening Global (Sin Sincronización NTP)",
                confirmado_por_batfish=False,
                desglose_visual=[DesgloseReglaVisual(
                    rol="Reloj del Sistema",
                    secuencia="GLOBAL",
                    accion="N/A",
                    protocolo="udp",
                    origen="firewall",
                    destino="NTP",
                    puerto="eq 123",
                    estado_flujo="Sin fuente de tiempo confiable",
                )],
                punto_critico_error="No se configuró un servidor NTP para sincronizar la hora del dispositivo.",
                controles_normativos=[
                    "NIST SP 800-41 - Integridad Temporal: Exige relojes sincronizados para correlación forense y validación TLS/IPsec.",
                ],
                diagnostico_tecnico="Desfases de reloj invalidan líneas de tiempo en investigaciones y pueden romper certificados o túneles.",
                como_mejora_la_red="Asegura marcas de tiempo confiables en auditorías y eventos de seguridad.",
                nivel_impacto_operativo=NivelImpactoEnum.NULO,
                analisis_blast_radius="Sin impacto sobre el tráfico productivo.",
                accion_recomendada_consola="En la consola de sistema/tiempo, configurar al menos dos servidores NTP internos autenticados.",
            ))

        # 4.5 Banner legal faltante
        has_banner = any(_LC_BANNER_RE.match(l) for l in lower_lines)
        if not has_banner:
            findings.append(HallazgoFirewall(
                id_hallazgo=next_id(),
                acl_o_componente="Acceso Administrativo (Banner)",
                linea_o_regla_afectada="Ausencia de 'banner login' / 'banner motd'",
                severidad=SeveridadEnum.BAJA,
                dominio="HARDENING_GLOBAL",
                categoria_problema="Hardening Global (Sin Banner Legal de Advertencia)",
                confirmado_por_batfish=False,
                desglose_visual=[DesgloseReglaVisual(
                    rol="Aviso Legal",
                    secuencia="GLOBAL",
                    accion="N/A",
                    protocolo="mgmt",
                    origen="admin",
                    destino="equipo",
                    puerto="-",
                    estado_flujo="Sin notificación legal previa al inicio de sesión",
                )],
                punto_critico_error="El equipo carece de banner legal de advertencia de acceso restringido.",
                controles_normativos=[
                    "CIS-IOS-1.4.1 - Banner Legal: Exige mostrar advertencia de uso autorizado previo a la autenticación.",
                ],
                diagnostico_tecnico="La ausencia de aviso legal puede debilitar requisitos de cumplimiento o acciones frente a accesos indebidos.",
                como_mejora_la_red="Cumple con políticas de aviso legal antes de la autenticación.",
                nivel_impacto_operativo=NivelImpactoEnum.NULO,
                analisis_blast_radius="Impacto operativo nulo.",
                accion_recomendada_consola="En la consola de sistema/acceso, cargar el texto estándar de aviso legal corporativo previo al login.",
            ))

        # 4.6 Servicios globales peligrosos (incluyendo default implícito `ip source-route` en IOS)
        has_no_source_route = any(_LC_NO_SOURCE_ROUTE_RE.match(l) for l in lower_lines)
        has_source_route = any(_LC_SOURCE_ROUTE_RE.match(l) for l in lower_lines)
        if not is_asa and (has_source_route or not has_no_source_route):
            findings.append(HallazgoFirewall(
                id_hallazgo=next_id(),
                acl_o_componente="Servicios Globales del Equipo",
                linea_o_regla_afectada="ip source-route" if has_source_route else "Falta 'no ip source-route' (activo por defecto)",
                severidad=SeveridadEnum.ALTA,
                dominio="HARDENING_GLOBAL",
                categoria_problema="Hardening Global (Source Routing Habilitado (ip source-route))",
                confirmado_por_batfish=False,
                desglose_visual=[DesgloseReglaVisual(
                    rol="Servicio Riesgoso",
                    secuencia="GLOBAL",
                    accion="PERMIT",
                    protocolo="ip/mgmt",
                    origen="any",
                    destino="equipo",
                    puerto="-",
                    estado_flujo="Activo explícitamente" if has_source_route else "Activo por defecto en Cisco IOS",
                )],
                punto_critico_error="Source routing (ip source-route) está habilitado o no fue deshabilitado explícitamente.",
                controles_normativos=[
                    "CIS-IOS-2.1.1 - Deshabilitar Servicios Innecesarios: Exige configurar 'no ip source-route'.",
                ],
                diagnostico_tecnico="Permite al atacante dictar la ruta del paquete y evadir controles de segmentación.",
                como_mejora_la_red="Elimina vectores de manipulación de enrutamiento y evasión de políticas.",
                nivel_impacto_operativo=NivelImpactoEnum.NULO,
                analisis_blast_radius="Ningún servicio moderno corporativo requiere source routing.",
                accion_recomendada_consola="En la consola de servicios globales del equipo, deshabilitar 'ip source-route'.",
            ))

        for pat, title, sev_s, desc_s in _RISKY_SERVICES:
            match_l = next((s for s in (l.strip() for l in raw_lines) if pat.match(s)), None)
            if match_l:
                findings.append(HallazgoFirewall(
                    id_hallazgo=next_id(),
                    acl_o_componente="Servicios Globales del Equipo",
                    linea_o_regla_afectada=match_l,
                    severidad=sev_s,
                    dominio="HARDENING_GLOBAL",
                    categoria_problema=f"Hardening Global ({title})",
                    confirmado_por_batfish=False,
                    desglose_visual=[DesgloseReglaVisual(
                        rol="Servicio Riesgoso",
                        secuencia="GLOBAL",
                        accion="PERMIT",
                        protocolo="ip/mgmt",
                        origen="any",
                        destino="equipo",
                        puerto="-",
                        estado_flujo="Servicio legado activo innecesariamente",
                    )],
                    punto_critico_error=f"El servicio '{match_l}' está habilitado y se recomienda desactivarlo.",
                    controles_normativos=[
                        "CIS-IOS-2.1.1 - Deshabilitar Servicios Innecesarios: Exige apagar funciones legadas para reducir la superficie de ataque.",
                    ],
                    diagnostico_tecnico=desc_s,
                    como_mejora_la_red="Elimina vectores de reconocimiento y manipulación de enrutamiento.",
                    nivel_impacto_operativo=NivelImpactoEnum.NULO,
                    analisis_blast_radius="Ningún servicio moderno corporativo requiere estos protocolos legados.",
                    accion_recomendada_consola=f"En la consola de servicios globales del equipo, deshabilitar '{match_l}'.",
                ))

        # 4.7 Defaults implícitos en interfaces WAN (CDP, proxy-arp e ip redirects)
        wan_if_names = {z["interfaz"] for z in zones if z["zona"] == "WAN"}
        if wan_if_names and not is_asa:
            global_no_cdp = any(_LC_NO_CDP_RUN_RE.match(l) for l in lower_lines)
            if_state: Dict[str, Dict[str, bool]] = {
                name: {
                    "cdp_off": global_no_cdp,
                    "proxy_arp_off": False,
                    "redirects_off": False,
                    "cdp_explicit_on": False,
                }
                for name in wan_if_names
            }
            curr_if = None
            for raw_l in raw_lines:
                s_l = raw_l.strip()
                if not s_l or s_l.startswith("!"):
                    if s_l.startswith("!"):
                        curr_if = None
                    continue
                if not raw_l[0].isspace():
                    m_i = _INTERFACE_RE.match(s_l)
                    curr_if = m_i.group(1) if (m_i and m_i.group(1) in wan_if_names) else None
                    continue
                if not curr_if:
                    continue
                low = s_l.lower()
                if _LC_NO_CDP_ENABLE_RE.match(low):
                    if_state[curr_if]["cdp_off"] = True
                elif _LC_CDP_ENABLE_RE.match(low):
                    if_state[curr_if]["cdp_off"] = False
                    if_state[curr_if]["cdp_explicit_on"] = True
                elif _LC_NO_PROXY_ARP_RE.match(low):
                    if_state[curr_if]["proxy_arp_off"] = True
                elif _LC_PROXY_ARP_RE.match(low):
                    if_state[curr_if]["proxy_arp_off"] = False
                elif _LC_NO_REDIRECTS_RE.match(low):
                    if_state[curr_if]["redirects_off"] = True
                elif _LC_REDIRECTS_RE.match(low):
                    if_state[curr_if]["redirects_off"] = False

            for if_name in sorted(if_state.keys()):
                st = if_state[if_name]
                missing_items: List[str] = []
                if not st["cdp_off"]:
                    missing_items.append("cdp enable")
                if not st["proxy_arp_off"]:
                    missing_items.append("ip proxy-arp")
                if not st["redirects_off"]:
                    missing_items.append("ip redirects")
                if not missing_items:
                    continue
                joined = ", ".join(missing_items)
                findings.append(HallazgoFirewall(
                    id_hallazgo=next_id(),
                    acl_o_componente=f"interface {if_name} (WAN)",
                    linea_o_regla_afectada=f"Sin deshabilitar en {if_name}: {joined}",
                    severidad=SeveridadEnum.MEDIA,
                    dominio="HARDENING_GLOBAL",
                    categoria_problema=f"Hardening Global ({joined} activo/por defecto en WAN)",
                    confirmado_por_batfish=False,
                    desglose_visual=[DesgloseReglaVisual(
                        rol="Hardening Interfaz WAN",
                        secuencia="-",
                        accion="PERMIT",
                        protocolo="l2/icmp",
                        origen="WAN",
                        destino=if_name,
                        puerto="-",
                        estado_flujo=f"Activos por defecto o explícitamente: {joined}",
                    )],
                    punto_critico_error=f"En la interfaz externa '{if_name}' no están deshabilitados: {joined}.",
                    controles_normativos=[
                        "CIS-IOS-2.3.1 - Hardening de Interfaces Externas: Exige deshabilitar CDP, Proxy-ARP y redirecciones ICMP en WAN.",
                    ],
                    diagnostico_tecnico="En una interfaz expuesta a Internet/ISP estas funciones (activas por defecto en IOS) revelan topología o facilitan spoofing.",
                    como_mejora_la_red="Reduce reconocimiento externo y riesgos de desvío de tráfico.",
                    nivel_impacto_operativo=NivelImpactoEnum.NULO,
                    analisis_blast_radius="No afecta tráfico de usuarios ni enrutamiento normal hacia el ISP.",
                    accion_recomendada_consola=f"En la consola de la interfaz WAN '{if_name}', deshabilitar explícitamente: {joined}.",
                ))
