import ipaddress
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from src.models import BloqueVTY, ContextoInterfaz, ContextoTopologia, ReglaACL

TRUST = {"WAN": 0, "DMZ": 1, "LAN": 2, "GESTION": 3}

_ZONE_KEYWORDS = (
    ("GESTION", ("mgmt", "management", "gesti", "oob")),
    ("DMZ", ("dmz",)),
    ("WAN", ("wan", "internet", "outside", "isp", "fibra", "uplink", "extern", "edge", "borde", "enlace", "inet")),
    ("LAN", ("lan", "inside", "interna", "usuarios", "corp")),
)

_SYNTH_PUBLIC_NETS = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("198.18.0.0/15"),
)
_SYNTH_PRIVATE_NET = ipaddress.IPv4Network("100.64.0.0/10")


def classify_zone(iface: ContextoInterfaz, is_default_route: bool = False) -> str:
    """Deduce la zona de seguridad por descripción/nameif, security-level, ruta por defecto o tipo de IP."""
    text = (iface.descripcion or "").lower()
    for zone, words in _ZONE_KEYWORDS:
        if any(w in text for w in words):
            return zone
    if iface.security_level is not None:
        if iface.security_level == 0:
            return "WAN"
        return "LAN" if iface.security_level >= 100 else "DMZ"
    if is_default_route:
        return "WAN"
    if iface.ip_address:
        try:
            ip = ipaddress.IPv4Address(iface.ip_address)
            if any(ip in net for net in _SYNTH_PUBLIC_NETS):
                return "WAN"
            if ip in _SYNTH_PRIVATE_NET or ip.is_private:
                return "LAN"
            if ip.is_global:
                return "WAN"
        except ValueError:
            pass
    return "LAN"


def interface_subnet(iface: ContextoInterfaz) -> Optional[str]:
    if not iface.ip_address or not iface.mascara:
        return None
    try:
        return str(ipaddress.ip_interface(f"{iface.ip_address}/{iface.mascara}").network)
    except ValueError:
        return None


def build_zones(topology: ContextoTopologia) -> List[Dict[str, Any]]:
    """Zonas con interfaz + subred (una por interfaz con IP)."""
    zones: List[Dict[str, Any]] = []
    used: Dict[str, int] = {}
    default_route_ifs = set(topology.interfaces_ruta_default)
    for name, iface in topology.interfaces.items():
        subnet = interface_subnet(iface)
        if not subnet:
            continue
        zone = classify_zone(iface, is_default_route=(name in default_route_ifs))
        used[zone] = used.get(zone, 0) + 1
        label = zone if used[zone] == 1 else f"{zone}-{used[zone]}"
        zones.append({
            "nombre": label,
            "zona": zone,
            "interfaz": name,
            "subred": subnet,
            "confianza": TRUST[zone],
            "ip": iface.ip_address,
        })
    return zones


class CiscoTopologyExtractor:
    """
    Extractor lineal O(N) de topología y contexto para configuraciones Cisco IOS, IOS-XE y ASA.
    Prescinde de grafos pesados (CiscoConfParse) para procesar ACLs masivas en milisegundos.
    """

    # Regex precompiladas de normalización de pegado CLI
    _PROMPT_RE = re.compile(r"^\s*([A-Za-z0-9_\-]+)(?:\([^\)]+\))?[#>]\s*(.*)$")
    _PROMPT_SKIP_CMD_RE = re.compile(r"^(?:show|sh|terminal|term|enable|en|conf|exit|end|wr)\b", re.IGNORECASE)
    _IOS_SHOW_ACL_RE = re.compile(r"^\s*(Extended|Standard)\s+IP\s+access\s+list\s+(\S+)\s*$", re.IGNORECASE)
    _ASA_SUMMARY_RE = re.compile(r"^\s*access-list\s+\S+;\s+\d+\s+elements\b", re.IGNORECASE)
    _NOISE_RE = re.compile(
        r"^\s*(?:Building configuration\.\.\.|Current configuration\s*:\s*\d+\s*bytes|--\s*More\s*--)\s*$",
        re.IGNORECASE,
    )
    _ACL_HEADER_RE = re.compile(r"^(?:ip\s+access-list\s+(?:extended|standard)\s+\S+|access-list\s+\S+)", re.IGNORECASE)
    _BARE_ACE_RE = re.compile(r"^(?:\d+\s+)?(?:permit|deny|remark)\s+", re.IGNORECASE)
    _HOSTNAME_RE = re.compile(r"^hostname\s+(\S+)", re.IGNORECASE)

    # Regex precompiladas de extracción estructural
    _IFACE_RE = re.compile(r"^interface\s+(\S+)", re.IGNORECASE)
    _NAMEIF_RE = re.compile(r"^nameif\s+(\S+)", re.IGNORECASE)
    _SEC_LEVEL_RE = re.compile(r"^security-level\s+(\d+)", re.IGNORECASE)
    _DESC_RE = re.compile(r"^description\s+(.*)", re.IGNORECASE)
    _IP_ADDR_RE = re.compile(r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)(?:\s+(\d+\.\d+\.\d+\.\d+))?", re.IGNORECASE)
    _IOS_AG_RE = re.compile(r"^ip\s+access-group\s+(\S+)\s+(in|out)\b", re.IGNORECASE)
    _ASA_AG_RE = re.compile(r"^access-group\s+(\S+)\s+(in|out)\s+interface\s+(\S+)", re.IGNORECASE)
    _ASA_AG_SHORT_RE = re.compile(r"^access-group\s+(\S+)", re.IGNORECASE)
    _IOS_ACL_DECL_RE = re.compile(r"^ip\s+access-list\s+(?:extended|standard)\s+(\S+)", re.IGNORECASE)
    _NUM_ACL_DECL_RE = re.compile(r"^access-list\s+(\d+)\b", re.IGNORECASE)
    _ASA_ACL_DECL_RE = re.compile(r"^access-list\s+(\S+)", re.IGNORECASE)
    _VTY_LINE_RE = re.compile(r"^line\s+vty\b", re.IGNORECASE)
    _ACCESS_CLASS_RE = re.compile(r"^access-class\s+(\S+)(?:\s+(in|out))?\b", re.IGNORECASE)
    _HTTP_ACCESS_CLASS_RE = re.compile(r"^ip\s+http\s+access-class\s+(\S+)\b", re.IGNORECASE)
    _SNMP_ACL_RE = re.compile(
        r"^snmp-server\s+community\s+\S+(?:\s+view\s+\S+)?(?:\s+(?:RO|RW))\s+(\S+)\b", re.IGNORECASE
    )
    _TRANSPORT_INPUT_RE = re.compile(r"^transport\s+input\s+(.*)", re.IGNORECASE)
    _EXEC_TIMEOUT_RE = re.compile(r"^exec-timeout\s+(\d+)(?:\s+(\d+))?", re.IGNORECASE)
    _ASA_NAMED_ACL_RE = re.compile(
        r"^access-list\s+(?!\d+\b)\S+\s+(?:line\s+\d+\s+)?(?:extended|standard|remark)\b", re.IGNORECASE
    )
    _ASA_AG_IFACE_RE = re.compile(r"^access-group\s+\S+\s+(?:in|out)\s+interface\b", re.IGNORECASE)
    _IOS_DEFAULT_ROUTE_RE = re.compile(r"^ip\s+route\s+0\.0\.0\.0\s+0\.0\.0\.0\s+(\S+)", re.IGNORECASE)
    _ASA_DEFAULT_ROUTE_RE = re.compile(r"^route\s+(\S+)\s+0\.0\.0\.0\s+0\.0\.0\.0\b", re.IGNORECASE)
    _BLOCK_EXIT_RE = re.compile(r"^(?:interface|line|router|snmp-server|end)\b", re.IGNORECASE)

    # Detección de configuración completa vs fragmento parcial de ACLs
    _FULL_CONFIG_RE = re.compile(
        r"^(?:interface\s+|line\s+(?:vty|con)|version\s+|asa\s+version|snmp-server\b|enable\s+|router\s+|http\s+server|aaa\s+|no\s+aaa\b|service\s+|no\s+service\b)",
        re.IGNORECASE,
    )

    # Patrones de contadores de tráfico (MEJ-02)
    _HITCNT_PATTERNS = (
        re.compile(r"\(\s*hitcnt\s*=\s*(\d+)\s*\)(?:\s+0x[0-9a-fA-F]+)?", re.IGNORECASE),
        re.compile(r"\bhitcnt\s*=\s*(\d+)\b(?:\s+0x[0-9a-fA-F]+)?", re.IGNORECASE),
        re.compile(r"\(\s*(\d+)\s+match(?:es)?\s*\)", re.IGNORECASE),
    )
    _ASA_LINE_PREFIX_RE = re.compile(r"^(\s*access-list\s+\S+)\s+line\s+\d+\s+", re.IGNORECASE)
    _SVC_GRP_TYPED_RE = re.compile(r"^(\s*object-group\s+service\s+(\S+))\s+(tcp|udp|tcp-udp)\s*$", re.IGNORECASE)
    _PORT_OBJ_RE = re.compile(r"^(\s*)port-object\s+((?:eq\s+\S+)|(?:range\s+\S+\s+\S+))\s*$", re.IGNORECASE)
    _ACE_SVC_GRP_RE = re.compile(
        r"^(\s*access-list\s+\S+\s+(?:extended\s+)?(?:permit|deny))\s+(?:tcp|udp)\s+(.+?)\s+object-group\s+(\S+)(\s+.*)?$",
        re.IGNORECASE,
    )
    _ASA_REM_RE = re.compile(r"^access-list\s+(\S+)\s+(?:line\s+\d+\s+)?remark\s+(.*)", re.IGNORECASE)
    _IOS_REM_RE = re.compile(r"^(?:(\d+)\s+)?remark\s+(.*)", re.IGNORECASE)
    _ASA_ACE_RE = re.compile(
        r"^access-list\s+(\S+)\s+(?:line\s+(\d+)\s+)?(?:extended|standard)?\s*(permit|deny)\s+(\S+)",
        re.IGNORECASE,
    )
    _IOS_ACE_RE = re.compile(r"^(?:(\d+)\s+)?(permit|deny)\s+(\S+)", re.IGNORECASE)
    _PERMIT_DENY_RE = re.compile(r"\b(?:permit|deny)\b", re.IGNORECASE)
    _TEMP_KEYWORDS = ("temporal", "ticket", "vencid", "olvid", "expir", "legacy", "zombi")

    def __init__(self, config_text: str):
        self.config_text = self.normalize_cli_paste(config_text)
        self.raw_lines = self.config_text.splitlines()
        self.lines = [line.strip() for line in self.raw_lines if line.strip()]

    @classmethod
    def normalize_cli_paste(cls, raw_text: str) -> str:
        """
        Normaliza fragmentos pegados directamente desde la CLI (`Ctrl+C` / `Ctrl+V`) de un router
        o firewall Cisco (`show access-lists`, bloques `ip access-list` o ACEs sueltas) en O(N).
        """
        if not raw_text or not raw_text.strip():
            return raw_text

        prompt_host: Optional[str] = None
        has_hostname = False
        has_acl_header = False
        bare_aces: List[str] = []
        out_lines: List[str] = []

        for raw_line in raw_text.splitlines():
            line = raw_line.replace("\r", "")
            stripped = line.strip()
            if not stripped or cls._NOISE_RE.match(stripped) or cls._ASA_SUMMARY_RE.match(stripped):
                if not stripped:
                    out_lines.append(line)
                continue

            m_prompt = cls._PROMPT_RE.match(stripped)
            if m_prompt:
                candidate_host, remainder = m_prompt.group(1), m_prompt.group(2).strip()
                if not prompt_host:
                    prompt_host = candidate_host
                if not remainder or cls._PROMPT_SKIP_CMD_RE.match(remainder):
                    continue
                line = remainder
                stripped = remainder

            if cls._HOSTNAME_RE.match(stripped):
                has_hostname = True

            m_show = cls._IOS_SHOW_ACL_RE.match(stripped)
            if m_show:
                kind, acl_name = m_show.group(1).lower(), m_show.group(2)
                out_lines.append(f"ip access-list {kind} {acl_name}")
                has_acl_header = True
                continue

            if cls._ACL_HEADER_RE.match(stripped):
                has_acl_header = True

            if ", wildcard bits " in line:
                line = line.replace(", wildcard bits ", " ")
                stripped = line.strip()

            if not has_acl_header and cls._BARE_ACE_RE.match(stripped):
                bare_aces.append(f" {stripped}")
                continue

            if has_acl_header and cls._BARE_ACE_RE.match(stripped):
                line = f" {stripped}"

            out_lines.append(line)

        if bare_aces and not has_acl_header:
            out_lines.append("ip access-list extended ACL_CLI_PEGADA")
            out_lines.extend(bare_aces)

        if not has_hostname and (has_acl_header or bare_aces):
            out_lines.insert(0, f"hostname {prompt_host or 'FIREWALL-CLI-PASTE'}")

        return "\n".join(out_lines) + ("\n" if raw_text.endswith("\n") else "")

    def detect_dialect(self) -> str:
        """Determina si la configuración corresponde a Cisco ASA o Cisco IOS/IOS-XE."""
        for line in self.lines[:50]:
            lower = line.lower()
            if "asa version" in lower or ": saved" in lower or "nameif" in lower:
                return "Cisco ASA"
            if "ios" in lower or "version 15" in lower or "version 16" in lower or "version 17" in lower:
                return "Cisco IOS / IOS-XE"
        if any("security-level" in l or "nameif" in l for l in self.lines):
            return "Cisco ASA"
        # Evaluación perezosa: solo se recorre la config buscando ACLs IOS nombradas si se llega a este punto
        has_ios_named_acl = any(self._IOS_ACL_DECL_RE.match(l) for l in self.lines)
        if not has_ios_named_acl and any(
            self._ASA_AG_IFACE_RE.match(l) or self._ASA_NAMED_ACL_RE.match(l) for l in self.lines
        ):
            return "Cisco ASA"
        return "Cisco IOS / IOS-XE"

    def detect_is_full_config(self) -> bool:
        """
        Detección inteligente de contexto:
        True si contiene directivas estructurales de equipo (running-config completo).
        False si únicamente contiene ACLs o una salida parcial de `show access-lists`.
        """
        for line in self.lines:
            if self._FULL_CONFIG_RE.match(line):
                return True
        return False

    def extract_hostname(self) -> str:
        """Extrae el hostname del dispositivo."""
        for line in self.lines:
            match = self._HOSTNAME_RE.match(line)
            if match:
                return match.group(1)
        return "DISPOSITIVO-CISCO"

    def extract_interfaces(self, dialect: str) -> Dict[str, ContextoInterfaz]:
        """Extrae interfaces, IPs, descripciones y ACLs asociadas en O(N)."""
        interfaces: Dict[str, ContextoInterfaz] = {}
        curr_iface: Optional[str] = None
        asa_access_groups: List[Tuple[str, str, str]] = []

        for raw_line in self.raw_lines:
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("!"):
                if curr_iface and stripped.startswith("!"):
                    curr_iface = None
                continue

            is_indented = raw_line[0].isspace()
            if not is_indented:
                curr_iface = None
                m_iface = self._IFACE_RE.match(stripped)
                if m_iface:
                    curr_iface = m_iface.group(1)
                    interfaces[curr_iface] = ContextoInterfaz(nombre=curr_iface)
                    continue
                if dialect == "Cisco ASA":
                    m_ag = self._ASA_AG_RE.match(stripped)
                    if m_ag:
                        asa_access_groups.append((m_ag.group(1), m_ag.group(2).lower(), m_ag.group(3)))
                continue

            if not curr_iface:
                continue

            ctx = interfaces[curr_iface]
            if dialect == "Cisco ASA":
                m_name = self._NAMEIF_RE.match(stripped)
                if m_name:
                    ctx.descripcion = f"nameif: {m_name.group(1)}"
                    continue
                m_sec = self._SEC_LEVEL_RE.match(stripped)
                if m_sec:
                    ctx.security_level = int(m_sec.group(1))
                    continue
            else:
                m_desc = self._DESC_RE.match(stripped)
                if m_desc:
                    ctx.descripcion = m_desc.group(1)
                    continue
                m_ag = self._IOS_AG_RE.match(stripped)
                if m_ag:
                    if m_ag.group(2).lower() == "in":
                        ctx.acl_in = m_ag.group(1)
                    else:
                        ctx.acl_out = m_ag.group(1)
                    continue

            m_ip = self._IP_ADDR_RE.match(stripped)
            if m_ip:
                ctx.ip_address = m_ip.group(1)
                ctx.mascara = m_ip.group(2)

        if dialect == "Cisco ASA" and asa_access_groups:
            for acl_name, direction, iface_name in asa_access_groups:
                for if_obj in interfaces.values():
                    if (if_obj.descripcion and if_obj.descripcion.lower().endswith(f" {iface_name.lower()}")) or (
                        if_obj.nombre.lower() == iface_name.lower()
                    ):
                        if direction == "in":
                            if_obj.acl_in = acl_name
                        else:
                            if_obj.acl_out = acl_name

        return interfaces

    def extract_acls_and_orphans(
        self, interfaces: Dict[str, ContextoInterfaz], dialect: str
    ) -> Tuple[List[str], List[str]]:
        """Identifica ACLs activas y ACLs huérfanas en O(N)."""
        declared_acls: Set[str] = set()
        active_acls: Set[str] = set()

        if dialect == "Cisco ASA":
            for line in self.lines:
                m = self._ASA_ACL_DECL_RE.match(line)
                if m:
                    declared_acls.add(m.group(1))
                    continue
                m_ag = self._ASA_AG_SHORT_RE.match(line)
                if m_ag:
                    active_acls.add(m_ag.group(1))
        else:
            for line in self.lines:
                m_ext = self._IOS_ACL_DECL_RE.match(line)
                if m_ext:
                    declared_acls.add(m_ext.group(1))
                    continue
                m_num = self._NUM_ACL_DECL_RE.match(line)
                if m_num:
                    declared_acls.add(m_num.group(1))
                    continue
                m_vty = self._ACCESS_CLASS_RE.match(line)
                if m_vty:
                    active_acls.add(m_vty.group(1))
                    continue
                m_http = self._HTTP_ACCESS_CLASS_RE.match(line)
                if m_http:
                    active_acls.add(m_http.group(1))
                    continue
                m_snmp = self._SNMP_ACL_RE.match(line)
                if m_snmp:
                    active_acls.add(m_snmp.group(1))

            for iface in interfaces.values():
                if iface.acl_in:
                    active_acls.add(iface.acl_in)
                if iface.acl_out:
                    active_acls.add(iface.acl_out)

        if not interfaces and declared_acls and not active_acls:
            return sorted(declared_acls), []

        orphan_acls = declared_acls - active_acls
        return sorted(active_acls), sorted(orphan_acls)

    @classmethod
    def strip_hitcnt(cls, config_text: str) -> str:
        """
        Limpia contadores (`(hitcnt=N) 0x...`, `(N matches)`), `line N` de salidas
        `show access-lists` y adapta `object-group service <NAME> tcp|udp` de Cisco ASA
        a la gramática canónica de Batfish (`service-object`) manteniendo relación 1:1.
        """
        cleaned_lines: List[str] = []
        current_svc_proto: Optional[str] = None
        typed_svc_groups: Set[str] = set()

        for raw_line in config_text.splitlines():
            line = raw_line
            # `low` se recalcula solo cuando la línea cambia (evita múltiples .lower() por línea)
            low = line.lower()
            if "hitcnt" in low or "match" in low:
                for pat in cls._HITCNT_PATTERNS:
                    line = pat.sub("", line)
                if line != raw_line:
                    low = line.lower()
            if " line " in low:
                new_line = cls._ASA_LINE_PREFIX_RE.sub(r"\1 ", line)
                if new_line != line:
                    line = new_line
                    low = line.lower()

            if "object-group" in low or current_svc_proto:
                m_svc_grp = cls._SVC_GRP_TYPED_RE.match(line)
                if m_svc_grp:
                    current_svc_proto = m_svc_grp.group(3).lower()
                    typed_svc_groups.add(m_svc_grp.group(2).upper())
                    line = m_svc_grp.group(1)
                elif current_svc_proto:
                    m_port_obj = cls._PORT_OBJ_RE.match(line)
                    if m_port_obj:
                        line = f"{m_port_obj.group(1)}service-object {current_svc_proto} destination {m_port_obj.group(2)}"
                    elif not line.startswith((" ", "\t")):
                        current_svc_proto = None
                low = line.lower()

            if typed_svc_groups and "object-group" in low:
                m_ace_svc = cls._ACE_SVC_GRP_RE.match(line)
                if m_ace_svc and m_ace_svc.group(3).upper() in typed_svc_groups:
                    suffix = m_ace_svc.group(4) or ""
                    line = f"{m_ace_svc.group(1)} object-group {m_ace_svc.group(3)} {m_ace_svc.group(2)}{suffix}"

            cleaned_lines.append(line.rstrip())
        return "\n".join(cleaned_lines) + ("\n" if config_text.endswith("\n") else "")

    @classmethod
    def _parse_hit_count(cls, line: str) -> Optional[int]:
        lower = line.lower()
        if "hitcnt" not in lower and "match" not in lower:
            return None
        for pat in cls._HITCNT_PATTERNS:
            m = pat.search(line)
            if m:
                return int(m.group(1))
        return None

    def extract_zombie_rules(self, dialect: str) -> Tuple[List[ReglaACL], int]:
        """
        Detecta reglas zombi/inactivas con contador en cero (`hitcnt=0` o `(0 matches)`) en O(N),
        asociando comentarios `remark` o tickets previos para proponer su depuración.
        """
        zombies: List[ReglaACL] = []
        total_with_hits = 0
        current_acl: Optional[str] = None
        last_remark: Optional[str] = None

        for idx, raw_line in enumerate(self.raw_lines, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue

            if stripped.startswith("!"):
                comment_body = stripped.lstrip("! ").strip()
                c_low = comment_body.lower()
                if any(w in c_low for w in self._TEMP_KEYWORDS):
                    last_remark = comment_body
                continue

            m_ios_acl = self._IOS_ACL_DECL_RE.match(stripped)
            if m_ios_acl:
                current_acl = m_ios_acl.group(1)
                last_remark = None
                continue

            if not raw_line[0].isspace() and not stripped.lower().startswith("access-list"):
                if self._BLOCK_EXIT_RE.match(stripped):
                    current_acl = None
                    last_remark = None

            m_asa_rem = self._ASA_REM_RE.match(stripped)
            if m_asa_rem:
                current_acl = m_asa_rem.group(1)
                last_remark = m_asa_rem.group(2).strip()
                continue
            m_ios_rem = self._IOS_REM_RE.match(stripped)
            if m_ios_rem and current_acl:
                last_remark = m_ios_rem.group(2).strip()
                continue

            hits = self._parse_hit_count(stripped)
            if hits is None:
                if self._PERMIT_DENY_RE.search(stripped):
                    last_remark = None
                continue

            acl_name = current_acl or "ACL_GLOBAL"
            seq: Optional[str] = None
            action: Optional[str] = None
            proto: Optional[str] = None

            m_asa_ace = self._ASA_ACE_RE.match(stripped)
            if m_asa_ace:
                acl_name = m_asa_ace.group(1)
                seq = m_asa_ace.group(2)
                action = m_asa_ace.group(3).lower()
                proto = m_asa_ace.group(4).lower()
            else:
                m_ios_ace = self._IOS_ACE_RE.match(stripped)
                if m_ios_ace:
                    seq = m_ios_ace.group(1)
                    action = m_ios_ace.group(2).lower()
                    proto = m_ios_ace.group(3).lower()

            if not action:
                continue

            total_with_hits += 1
            if hits == 0:
                clean_rule = self.strip_hitcnt(stripped).strip()
                riesgo = (
                    "NULO (Regla inactiva hitcnt=0 con comentario/ticket asociado; depuración segura de TCAM)"
                    if last_remark
                    else "BAJO (0 coincidencias de tráfico registradas; candidata a limpieza de TCAM)"
                )
                zombies.append(
                    ReglaACL(
                        acl_nombre=acl_name,
                        secuencia=seq,
                        numero_linea=idx,
                        texto_crudo=clean_rule,
                        accion=action,
                        protocolo=proto,
                        comentario=last_remark,
                        hit_count=0,
                        riesgo_depuracion=riesgo,
                    )
                )
            last_remark = None

        return zombies, total_with_hits

    def extract_default_route_interfaces(
        self, interfaces: Dict[str, ContextoInterfaz], dialect: str
    ) -> List[str]:
        """Identifica interfaces que poseen la ruta por defecto (0.0.0.0/0)."""
        found: List[str] = []
        seen: Set[str] = set()
        if not interfaces:
            return found

        if dialect == "Cisco ASA":
            for line in self.lines:
                m_asa = self._ASA_DEFAULT_ROUTE_RE.match(line)
                if not m_asa:
                    continue
                target_nameif = m_asa.group(1).lower()
                for if_name, iface in interfaces.items():
                    desc_low = (iface.descripcion or "").lower()
                    if if_name.lower() == target_nameif or desc_low.endswith(f" {target_nameif}"):
                        if if_name not in seen:
                            seen.add(if_name)
                            found.append(if_name)
            return found

        # Cisco IOS / IOS-XE: por nombre de interfaz o por next-hop perteneciente a la subred de una interfaz
        iface_nets: List[Tuple[str, ipaddress.IPv4Network]] = []
        iface_by_lower: Dict[str, str] = {}
        for if_name, iface in interfaces.items():
            iface_by_lower[if_name.lower()] = if_name
            if iface.ip_address and iface.mascara:
                try:
                    net = ipaddress.ip_interface(f"{iface.ip_address}/{iface.mascara}").network
                    iface_nets.append((if_name, net))
                except ValueError:
                    pass

        for line in self.lines:
            m_ios = self._IOS_DEFAULT_ROUTE_RE.match(line)
            if not m_ios:
                continue
            target = m_ios.group(1)
            t_low = target.lower()
            if t_low in iface_by_lower:
                matched_name = iface_by_lower[t_low]
                if matched_name not in seen:
                    seen.add(matched_name)
                    found.append(matched_name)
                continue
            try:
                nh_ip = ipaddress.IPv4Address(target)
            except ValueError:
                continue
            for if_name, net in iface_nets:
                if nh_ip in net and if_name not in seen:
                    seen.add(if_name)
                    found.append(if_name)
                    break
        return found

    def extract_vty_blocks(self) -> List[BloqueVTY]:
        """Extrae cada bloque `line vty` de forma independiente para evitar sobrescrituras."""
        blocks: List[BloqueVTY] = []
        current: Optional[BloqueVTY] = None

        for raw_line in self.raw_lines:
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("!"):
                if stripped.startswith("!"):
                    current = None
                continue

            if not raw_line[0].isspace():
                if self._VTY_LINE_RE.match(stripped):
                    current = BloqueVTY(linea=stripped)
                    blocks.append(current)
                else:
                    current = None
                continue

            if current is None:
                continue

            m_ac = self._ACCESS_CLASS_RE.match(stripped)
            if m_ac:
                acl_name = m_ac.group(1)
                direction = (m_ac.group(2) or "in").lower()
                if direction == "out":
                    current.access_class_out = acl_name
                else:
                    current.access_class_in = acl_name
                continue

            m_ti = self._TRANSPORT_INPUT_RE.match(stripped)
            if m_ti:
                current.transport_input = m_ti.group(1).strip()
                continue

            m_to = self._EXEC_TIMEOUT_RE.match(stripped)
            if m_to:
                mins = int(m_to.group(1))
                secs = int(m_to.group(2) or 0)
                current.exec_timeout_segundos = mins * 60 + secs

        return blocks

    def extract_vty_security(
        self, blocks: Optional[List[BloqueVTY]] = None
    ) -> Tuple[Optional[str], Optional[str]]:
        """
        Resumen retrocompatible de seguridad VTY derivado de todos los bloques VTY.
        Acepta `blocks` ya extraídos para evitar una segunda pasada O(N) sobre la configuración.
        """
        if blocks is None:
            blocks = self.extract_vty_blocks()
        if not blocks:
            return None, None

        active_blocks = [
            b for b in blocks if (b.transport_input or "").strip().lower() != "none"
        ]
        if not active_blocks:
            return blocks[0].access_class_in, "none"

        if all(b.access_class_in for b in active_blocks):
            vty_access_class: Optional[str] = active_blocks[0].access_class_in
        else:
            vty_access_class = None

        transport_input: Optional[str] = None
        for b in active_blocks:
            ti = (b.transport_input or "").lower()
            if "telnet" in ti or "all" in ti:
                transport_input = b.transport_input
                break
        if transport_input is None:
            transport_input = next((b.transport_input for b in active_blocks if b.transport_input), None)

        return vty_access_class, transport_input

    def extract_topology(self) -> ContextoTopologia:
        """Genera el modelo consolidado de ContextoTopologia."""
        dialect = self.detect_dialect()
        is_full = self.detect_is_full_config()
        hostname = self.extract_hostname()
        interfaces = self.extract_interfaces(dialect)
        default_route_ifs = self.extract_default_route_interfaces(interfaces, dialect)
        active_acls, orphan_acls = self.extract_acls_and_orphans(interfaces, dialect)
        zombies, total_hits = self.extract_zombie_rules(dialect)
        vty_blocks = self.extract_vty_blocks()
        vty_ac, vty_ti = self.extract_vty_security(vty_blocks)

        return ContextoTopologia(
            hostname=hostname,
            dialecto=dialect,
            es_config_completa=is_full,
            interfaces=interfaces,
            acls_activas=active_acls,
            acls_huerfanas=orphan_acls,
            reglas_zombi=zombies,
            total_reglas_con_hitcnt=total_hits,
            vty_access_class=vty_ac,
            vty_transport_input=vty_ti,
            vty_bloques=vty_blocks,
            interfaces_ruta_default=default_route_ifs,
            total_lineas_config=len(self.lines),
        )
