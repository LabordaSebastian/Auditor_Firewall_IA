import ipaddress
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


class ConfigSanitizer:
    """
    Sanitizador reversible O(N) para configuraciones de routers y firewalls Cisco.

    Enmascara sin colisiones (rangos 100 % disjuntos):
    - IPs públicas WAN -> RFC 5737 (192.0.2/24, 198.51.100/24, 203.0.113/24)
      y desborde automático a RFC 2544 (198.18.0.0/15, +131.000 IPs).
    - IPs privadas RFC 1918 (10/8, 172.16/12, 192.168/16) -> RFC 6598 (100.64.0.0/10)
      preservando prefijos /24 y el último octeto de host, y excluyendo máscaras/wildcards.
    - Secretos Cisco (passwords, secrets, SNMP communities, keys) -> tokens <REDACTED_*>.
    """

    # RFC 5737 /24 (240 hosts útiles cada uno para evitar .0/.1/.255)
    _RFC5737_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.")

    IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    _PROSE_PREFIX_PATTERN = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.([xX\*])\b")
    _SECRET_KEYWORDS = ("secret", "password", "passwd", "community", "key", "snmp-server", "md5")

    MAX_DIFF_LINES = 500

    SECRET_PATTERNS = (
        (re.compile(r"(enable\s+secret(?:\s+\d+)?\s+)(\S+)", re.IGNORECASE), "SECRET"),
        (re.compile(r"(enable\s+password(?:\s+\d+)?\s+)(\S+)", re.IGNORECASE), "PASSWORD"),
        (re.compile(r"(username\s+\S+(?:\s+privilege\s+\d+)?\s+(?:secret|password)(?:\s+\d+)?\s+)(\S+)", re.IGNORECASE), "USER_SECRET"),
        (re.compile(r"(^\s*passwd\s+)(\S+)", re.IGNORECASE), "ASA_PASSWD"),
        (re.compile(r"(snmp-server\s+community\s+)(\S+)", re.IGNORECASE), "SNMP_COMMUNITY"),
        (re.compile(r"(snmp-server\s+host\s+\S+.*?\bcommunity\s+)(\S+)", re.IGNORECASE), "SNMP_HOST_COMMUNITY"),
        (
            re.compile(
                r"^(?!.*\bversion\s+3\b)(snmp-server\s+host\s+\S+(?:\s+vrf\s+\S+)?(?:\s+(?:traps|informs))?(?:\s+version\s+(?:1|2c))?\s+)"
                r"(?!version\b|vrf\b|traps\b|informs\b|poll\b|community\b|udp-port\b)(\S+)",
                re.IGNORECASE,
            ),
            "SNMP_HOST_COMMUNITY",
        ),
        (re.compile(r"(snmp-server\s+user\s+\S+.*?\bauth\s+(?:md5|sha|sha-256)\s+)(\S+)", re.IGNORECASE), "SNMPV3_AUTH"),
        (re.compile(r"(snmp-server\s+user\s+\S+.*?\bpriv\s+(?:des|3des|aes\s+\d+)\s+)(\S+)", re.IGNORECASE), "SNMPV3_PRIV"),
        (re.compile(r"(tacacs-server\s+key(?:\s+\d+)?\s+)(\S+)", re.IGNORECASE), "TACACS_KEY"),
        (re.compile(r"(radius-server\s+key(?:\s+\d+)?\s+)(\S+)", re.IGNORECASE), "RADIUS_KEY"),
        (
            re.compile(
                r"((?:ikev[12]\s+)?pre-shared-key(?:\s+(?:local|remote|both))?(?:\s+(?:hex|ascii|\d+))?\s+)(\S+)",
                re.IGNORECASE,
            ),
            "PSK_KEY",
        ),
        (re.compile(r"(crypto\s+isakmp\s+key\s+)(\S+)", re.IGNORECASE), "ISAKMP_KEY"),
        (re.compile(r"(neighbor\s+\S+\s+password(?:\s+[07])?\s+)(\S+)", re.IGNORECASE), "BGP_PASSWORD"),
        (re.compile(r"(ip\s+ospf\s+message-digest-key\s+\d+\s+md5(?:\s+[07])?\s+)(\S+)", re.IGNORECASE), "OSPF_KEY"),
        (re.compile(r"(standby\s+\d+\s+authentication\s+md5\s+key-string(?:\s+[07])?\s+)(\S+)", re.IGNORECASE), "HSRP_KEY"),
    )

    _LINE_BLOCK_RE = re.compile(r"^line\s+(?:vty|con|aux)\b", re.IGNORECASE)
    _AAA_SERVER_BLOCK_RE = re.compile(r"^(?:tacacs|radius)\s+server\b", re.IGNORECASE)
    _LINE_PASSWORD_RE = re.compile(r"(^\s+password(?:\s+[07])?\s+)(\S+)", re.IGNORECASE)
    _AAA_SERVER_KEY_RE = re.compile(r"(^\s+key(?:\s+[07])?\s+)(\S+)", re.IGNORECASE)

    def __init__(self) -> None:
        self._reset_pools()

    def _reset_pools(self) -> None:
        # Pool público: RFC 5737 primero (compatibilidad histórica) y luego RFC 2544 (198.18.0.1..198.19.255.254)
        self._pub_5737_pool = 0
        self._pub_5737_host = 10
        self._pub_2544_idx = 0

        # Pool privado en RFC 6598 (100.64.0.0/10):
        # - 10.0.0.0/8       -> 100.64..87.x.y (6.144 bloques /24 prefijo-preservado)
        #                       + 100.88..95.x.y (524.288 IPs exactas de desborde O(1))
        # - 172.16.0.0/12    -> 100.96..111.x.y (biyección exacta 1:1)
        # - 192.168.0.0/16   -> 100.112.x.y     (biyección exacta 1:1)
        self._priv10_prefix_idx = 0
        self._priv10_overflow_idx = 0
        self._priv10_prefix16: Dict[Tuple[int, int], int] = {}

    # ------------------------------------------------------------------ clasificación rápida O(1)
    @staticmethod
    def _ip_to_int(ip_str: str) -> Optional[int]:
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

    @staticmethod
    def _is_mask_or_wildcard(val: int) -> bool:
        """True si el entero representa 0.0.0.0, 255.255.255.255, máscara de red o wildcard contigua."""
        if val == 0 or val == 0xFFFFFFFF:
            return True
        # Máscara de red contigua (ej. 255.255.255.0, 255.255.255.248, 255.255.240.0, 255.0.0.0)
        inv = (~val) & 0xFFFFFFFF
        if (inv & (inv + 1)) == 0:
            return True
        # Wildcard contigua (ej. 0.0.0.7, 0.0.0.255, 0.0.15.255, 0.0.255.255, 0.255.255.255)
        if (val & (val + 1)) == 0:
            return True
        return False

    @staticmethod
    def _is_private_val(val: int) -> bool:
        """Rango RFC 1918 sobre un entero ya validado (sin chequeo de máscara/wildcard)."""
        return (
            (0x0A000000 <= val <= 0x0AFFFFFF)
            or (0xAC100000 <= val <= 0xAC1FFFFF)
            or (0xC0A80000 <= val <= 0xC0A8FFFF)
        )

    @classmethod
    def is_private_rfc1918(cls, ip_str: str) -> bool:
        """True si es IPv4 privada RFC 1918 (10/8, 172.16/12, 192.168/16) y no máscara/wildcard."""
        val = cls._ip_to_int(ip_str)
        if val is None or cls._is_mask_or_wildcard(val):
            return False
        return cls._is_private_val(val)

    @classmethod
    def is_public_ip(cls, ip_str: str) -> bool:
        """True si es IPv4 global/pública (excluye máscaras, RFC 1918, RFC 6598 y rangos reservados/sintéticos)."""
        val = cls._ip_to_int(ip_str)
        if val is None or cls._is_mask_or_wildcard(val):
            return False
        return cls._is_public_val(val)

    @staticmethod
    def _is_public_val(val: int) -> bool:
        """Clasificación pública sobre un entero ya validado (sin chequeo de máscara/wildcard)."""
        if (
            val <= 0x00FFFFFF  # 0.0.0.0/8
            or (0x0A000000 <= val <= 0x0AFFFFFF)  # 10.0.0.0/8 (RFC 1918)
            or (0x64400000 <= val <= 0x647FFFFF)  # 100.64.0.0/10 (RFC 6598 - pool sintético privado)
            or (0x7F000000 <= val <= 0x7FFFFFFF)  # 127.0.0.0/8 (loopback)
            or (0xA9FE0000 <= val <= 0xA9FEFFFF)  # 169.254.0.0/16 (link-local)
            or (0xAC100000 <= val <= 0xAC1FFFFF)  # 172.16.0.0/12 (RFC 1918)
            or (0xC0000200 <= val <= 0xC00002FF)  # 192.0.2.0/24 (RFC 5737)
            or (0xC0A80000 <= val <= 0xC0A8FFFF)  # 192.168.0.0/16 (RFC 1918)
            or (0xC6120000 <= val <= 0xC613FFFF)  # 198.18.0.0/15 (RFC 2544)
            or (0xC6336400 <= val <= 0xC63364FF)  # 198.51.100.0/24 (RFC 5737)
            or (0xCB007100 <= val <= 0xCB0071FF)  # 203.0.113.0/24 (RFC 5737)
            or val >= 0xE0000000  # 224.0.0.0/4 multicast + 240.0.0.0/4 reservado
        ):
            return False
        return True

    # ------------------------------------------------------------------ generadores sintéticos
    def _next_synthetic_public_ip(self) -> str:
        if self._pub_5737_pool < len(self._RFC5737_PREFIXES):
            prefix = self._RFC5737_PREFIXES[self._pub_5737_pool]
            ip = f"{prefix}{self._pub_5737_host}"
            self._pub_5737_host += 1
            if self._pub_5737_host >= 250:
                self._pub_5737_host = 10
                self._pub_5737_pool += 1
            return ip
        # Desborde a RFC 2544: 198.18.0.1 .. 198.19.255.254 (~130.000 direcciones)
        idx = self._pub_2544_idx
        self._pub_2544_idx += 1
        second = 18 + (idx // (256 * 254))
        rem = idx % (256 * 254)
        third = rem // 254
        fourth = (rem % 254) + 1
        if second > 19:
            second = 18 + (second % 2)
        return f"198.{second}.{third}.{fourth}"

    def _alloc_priv10_ip(
        self,
        o1: int,
        o2: int,
        o3: int,
        o4: int,
        prefix_map: Dict[str, str],
        prefix16_map: Dict[str, str],
        rev_prefix_map: Dict[str, str],
    ) -> str:
        """Asigna IP sintética en O(1) sin bucles para 10.0.0.0/8 (prefijo /24 o desborde host exacto)."""
        real_p24 = f"{o1}.{o2}.{o3}."
        if real_p24 in rev_prefix_map:
            return f"{rev_prefix_map[real_p24]}{o4}"

        # Primeros 6.144 prefijos /24 -> 100.64..87.0..255.* (preserva prefijo /24 y último octeto)
        if self._priv10_prefix_idx < 24 * 256:
            idx = self._priv10_prefix_idx
            self._priv10_prefix_idx += 1
            s2 = 64 + (idx // 256)
            s3 = idx % 256
            synth_p24 = f"100.{s2}.{s3}."
            prefix_map[synth_p24] = real_p24
            rev_prefix_map[real_p24] = synth_p24
            if o3 == 0 and (o1, o2) not in self._priv10_prefix16:
                self._priv10_prefix16[(o1, o2)] = s2
                prefix16_map[f"100.{s2}."] = f"{o1}.{o2}."
            return f"{synth_p24}{o4}"

        # Desborde O(1) sin colisiones -> 100.88..95.0..255.0..255 (524.288 IPs exactas)
        oidx = self._priv10_overflow_idx
        self._priv10_overflow_idx += 1
        s2 = 88 + ((oidx // 65536) % 8)
        s3 = (oidx // 256) % 256
        s4 = oidx % 256
        return f"100.{s2}.{s3}.{s4}"

    def _map_private_ip(
        self,
        ip_str: str,
        private_ip_mappings: Dict[str, str],
        reverse_private_map: Dict[str, str],
        prefix_map: Dict[str, str],
        prefix16_map: Dict[str, str],
        rev_prefix_map: Dict[str, str],
    ) -> str:
        if ip_str in reverse_private_map:
            return reverse_private_map[ip_str]

        parts = ip_str.split(".")
        o1, o2, o3, o4 = int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3])

        if o1 == 172 and 16 <= o2 <= 31:
            # Biyección exacta en 100.96.0.0/12
            s2 = 96 + (o2 - 16)
            synth_p24 = f"100.{s2}.{o3}."
            real_p24 = f"172.{o2}.{o3}."
            synth_ip = f"{synth_p24}{o4}"
            prefix_map[synth_p24] = real_p24
            rev_prefix_map[real_p24] = synth_p24
            prefix16_map[f"100.{s2}."] = f"172.{o2}."
        elif o1 == 10:
            synth_ip = self._alloc_priv10_ip(o1, o2, o3, o4, prefix_map, prefix16_map, rev_prefix_map)
        else:
            # 192.168.0.0/16 -> biyección exacta en 100.112.0.0/16
            synth_p24 = f"100.112.{o3}."
            real_p24 = f"192.168.{o3}."
            synth_ip = f"{synth_p24}{o4}"
            prefix_map[synth_p24] = real_p24
            rev_prefix_map[real_p24] = synth_p24

        reverse_private_map[ip_str] = synth_ip
        private_ip_mappings[synth_ip] = ip_str
        return synth_ip

    # ------------------------------------------------------------------ sanitización O(N)
    def sanitize(
        self,
        raw_config: str,
        source_filename: str = "config.cfg",
        sanitize_private: bool = True,
    ) -> Tuple[str, Dict[str, Any]]:
        """
        Sanitiza el contenido crudo en tiempo lineal O(N):
        1. Ofusca contraseñas, comunidades SNMP y llaves Cisco.
        2. Mapea IPs públicas a RFC 5737 / RFC 2544.
        3. Si `sanitize_private=True`, mapea IPs privadas RFC 1918 a RFC 6598 (100.64.0.0/10).
        """
        self._reset_pools()

        ip_mappings: Dict[str, str] = {}          # synth_pub -> real_pub
        reverse_ip_map: Dict[str, str] = {}       # real_pub -> synth_pub
        private_ip_mappings: Dict[str, str] = {}  # synth_priv -> real_priv
        reverse_priv_map: Dict[str, str] = {}     # real_priv -> synth_priv
        private_prefix_mappings: Dict[str, str] = {}    # "100.112.1." -> "192.168.50."
        private_prefix16_mappings: Dict[str, str] = {}  # "100.96." -> "172.16."
        rev_prefix_map: Dict[str, str] = {}             # "192.168.50." -> "100.112.1."
        secret_mappings: Dict[str, str] = {}            # <REDACTED_...> -> real_secret

        secret_counter = 1
        sanitized_lines: List[str] = []
        in_line_block = False
        in_aaa_server_block = False

        def _redact_match(
            line_text: str, pat: re.Pattern, sec_type: str, match: Optional[re.Match] = None
        ) -> str:
            nonlocal secret_counter
            if match is None:
                match = pat.search(line_text)
            if not match:
                return line_text
            prefix, secret_val = match.group(1), match.group(2)
            # Evitar re-enmascarar tokens ya redactados
            if secret_val.startswith("<REDACTED_"):
                return line_text
            effective_type = (
                "SNMP_DEFAULT_COMMUNITY"
                if sec_type in {"SNMP_COMMUNITY", "SNMP_HOST_COMMUNITY"}
                and secret_val.lower() in {"public", "private"}
                else sec_type
            )
            redacted_token = f"<REDACTED_{effective_type}_{secret_counter}>"
            secret_counter += 1
            secret_mappings[redacted_token] = secret_val
            # Reemplazo directo por slicing del match ya obtenido (equivale a pat.sub(count=1) sin re-escanear)
            return f"{line_text[:match.start()]}{prefix}{redacted_token}{line_text[match.end():]}"

        def _replace_ip(match: re.Match) -> str:
            ip_candidate = match.group(0)
            if ip_candidate in reverse_ip_map:
                return reverse_ip_map[ip_candidate]
            if ip_candidate in reverse_priv_map:
                return reverse_priv_map[ip_candidate]
            # Conversión y clasificación de máscara una sola vez por candidato
            val = self._ip_to_int(ip_candidate)
            if val is None or self._is_mask_or_wildcard(val):
                return ip_candidate
            if self._is_public_val(val):
                synth_ip = self._next_synthetic_public_ip()
                reverse_ip_map[ip_candidate] = synth_ip
                ip_mappings[synth_ip] = ip_candidate
                return synth_ip
            if sanitize_private and self._is_private_val(val):
                return self._map_private_ip(
                    ip_candidate,
                    private_ip_mappings,
                    reverse_priv_map,
                    private_prefix_mappings,
                    private_prefix16_mappings,
                    rev_prefix_map,
                )
            return ip_candidate

        for line in raw_config.splitlines():
            current_line = line
            stripped = current_line.strip()

            if not stripped or stripped.startswith("!"):
                if stripped.startswith("!"):
                    in_line_block = False
                    in_aaa_server_block = False
            elif not current_line[0].isspace():
                in_line_block = bool(self._LINE_BLOCK_RE.match(stripped))
                in_aaa_server_block = bool(self._AAA_SERVER_BLOCK_RE.match(stripped))

            # 1. Pre-filtro rápido de secretos (evita correr regex en 30k líneas ACL)
            lower = current_line.lower()
            if any(k in lower for k in self._SECRET_KEYWORDS):
                if in_line_block and "password" in lower:
                    current_line = _redact_match(current_line, self._LINE_PASSWORD_RE, "LINE_PASSWORD")
                elif in_aaa_server_block and "key" in lower:
                    current_line = _redact_match(current_line, self._AAA_SERVER_KEY_RE, "AAA_SERVER_KEY")
                for pattern, sec_type in self.SECRET_PATTERNS:
                    m_secret = pattern.search(current_line)
                    if m_secret:
                        current_line = _redact_match(current_line, pattern, sec_type, m_secret)

            # 2. Enmascaramiento de IPs en una sola pasada O(longitud_línea)
            if "." in current_line:
                current_line = self.IPV4_PATTERN.sub(_replace_ip, current_line)

            sanitized_lines.append(current_line)

        sanitized_text = "\n".join(sanitized_lines)
        lookup_map: Dict[str, Any] = {
            "metadata": {
                "source_file": source_filename,
                "sanitization_version": "2.0",
                "total_public_ips_masked": len(ip_mappings),
                "total_private_ips_masked": len(private_ip_mappings),
                "total_secrets_masked": len(secret_mappings),
                "sanitize_private": sanitize_private,
            },
            "ip_mappings": ip_mappings,
            "private_ip_mappings": private_ip_mappings,
            "private_prefix_mappings": private_prefix_mappings,
            "private_prefix16_mappings": private_prefix16_mappings,
            "net_mappings": {},
            "secret_mappings": secret_mappings,
        }
        return sanitized_text, lookup_map

    @classmethod
    def apply_lookup(cls, text: str, lookup_map: Dict[str, Any]) -> str:
        """
        Traduce texto local (real -> sintético) en una sola pasada O(N) usando un `lookup_map`
        existente, incluyendo subredes derivadas de interfaces (ej. 192.168.1.0/24 -> 100.112.1.0/24).
        Se usa para garantizar Zero-Leak total antes de enviar cualquier payload a Gemini.
        """
        if not text:
            return text

        result = text
        for token, original_secret in lookup_map.get("secret_mappings", {}).items():
            if original_secret and original_secret in result:
                result = result.replace(original_secret, token)

        rev_pub = {real: synth for synth, real in lookup_map.get("ip_mappings", {}).items()}
        rev_priv = {real: synth for synth, real in lookup_map.get("private_ip_mappings", {}).items()}
        rev_net = {real: synth for synth, real in lookup_map.get("net_mappings", {}).items()}
        rev_p24 = {real: synth for synth, real in lookup_map.get("private_prefix_mappings", {}).items()}
        rev_p16 = {real: synth for synth, real in lookup_map.get("private_prefix16_mappings", {}).items()}

        if not (rev_pub or rev_priv or rev_net or rev_p24 or rev_p16):
            return result

        def _mask_ip(match: re.Match) -> str:
            ip = match.group(0)
            if ip in rev_pub:
                return rev_pub[ip]
            if ip in rev_priv:
                return rev_priv[ip]
            if ip in rev_net:
                return rev_net[ip]
            parts = ip.split(".")
            p24 = f"{parts[0]}.{parts[1]}.{parts[2]}."
            if p24 in rev_p24:
                return f"{rev_p24[p24]}{parts[3]}"
            if parts[2] == "0" and parts[3] == "0":
                p16 = f"{parts[0]}.{parts[1]}."
                if p16 in rev_p16:
                    return f"{rev_p16[p16]}0.0"
            return ip

        result = cls.IPV4_PATTERN.sub(_mask_ip, result)
        return result

    @classmethod
    def desanitize(cls, text: str, lookup_map: Dict[str, Any]) -> str:
        """
        Restaura valores reales (sintético -> real) en una sola pasada O(N) evitando colisiones:
        1. Secretos (<REDACTED_*>).
        2. IPs exactas públicas, privadas y subredes derivadas (net_mappings).
        3. Prefijos privados /24 y /16 (cubre subredes como 100.112.1.0/24 emitidas por la IA).
        4. Notación en prosa (ej. 100.112.1.x -> 192.168.50.x).
        """
        if not text:
            return text

        result = text

        secret_mappings = lookup_map.get("secret_mappings", {})
        for token, original_secret in secret_mappings.items():
            if token in result:
                result = result.replace(token, original_secret)

        ip_mappings = lookup_map.get("ip_mappings", {})
        private_ip_mappings = lookup_map.get("private_ip_mappings", {})
        net_mappings = lookup_map.get("net_mappings", {})
        prefix_mappings = lookup_map.get("private_prefix_mappings", {})
        prefix16_mappings = lookup_map.get("private_prefix16_mappings", {})

        if not (ip_mappings or private_ip_mappings or net_mappings or prefix_mappings or prefix16_mappings):
            return result

        def _restore_ip(match: re.Match) -> str:
            ip = match.group(0)
            if ip in ip_mappings:
                return ip_mappings[ip]
            if ip in private_ip_mappings:
                return private_ip_mappings[ip]
            if ip in net_mappings:
                return net_mappings[ip]
            if prefix_mappings or prefix16_mappings:
                parts = ip.split(".")
                p24 = f"{parts[0]}.{parts[1]}.{parts[2]}."
                if p24 in prefix_mappings:
                    return f"{prefix_mappings[p24]}{parts[3]}"
                if parts[2] == "0" and parts[3] == "0":
                    p16 = f"{parts[0]}.{parts[1]}."
                    if p16 in prefix16_mappings:
                        return f"{prefix16_mappings[p16]}0.0"
            return ip

        result = cls.IPV4_PATTERN.sub(_restore_ip, result)

        if prefix_mappings:
            def _restore_prose(match: re.Match) -> str:
                p24 = f"{match.group(1)}."
                if p24 in prefix_mappings:
                    return f"{prefix_mappings[p24]}{match.group(2)}"
                return match.group(0)

            result = cls._PROSE_PREFIX_PATTERN.sub(_restore_prose, result)

        return result

    @staticmethod
    def _mask_secret(value: str) -> str:
        """Enmascara un secreto para mostrarlo en UI sin exponerlo (RNF-01)."""
        if len(value) <= 4:
            return "***"
        return f"{value[:2]}***{value[-1:]}"

    @classmethod
    def build_sanitization_view(
        cls, raw_config: str, sanitized_config: str, lookup_map: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Construye la vista transparente de reemplazos en O(N): conteos separados de IPs
        públicas, privadas RFC 1918 y secretos, más diff acotado a MAX_DIFF_LINES.
        """
        ip_map: Dict[str, str] = lookup_map.get("ip_mappings", {})
        priv_map: Dict[str, str] = lookup_map.get("private_ip_mappings", {})
        secret_map: Dict[str, str] = lookup_map.get("secret_mappings", {})

        ip_counts = Counter(cls.IPV4_PATTERN.findall(raw_config))

        replacements: List[Dict[str, Any]] = []
        for synth, real in ip_map.items():
            replacements.append({
                "tipo": "IP Pública WAN",
                "categoria": "ip_publica",
                "original": real,
                "reemplazo": synth,
                "ocurrencias": ip_counts.get(real, 0),
            })
        for synth, real in priv_map.items():
            replacements.append({
                "tipo": "IP Privada RFC 1918",
                "categoria": "ip_privada",
                "original": real,
                "reemplazo": synth,
                "ocurrencias": ip_counts.get(real, 0),
            })
        for token, secret in secret_map.items():
            replacements.append({
                "tipo": "Secreto Cisco (" + token.strip("<>").split("_", 1)[-1].rsplit("_", 1)[0] + ")",
                "categoria": "secreto",
                "original": cls._mask_secret(secret),
                "reemplazo": token,
                "ocurrencias": raw_config.count(secret),
            })

        raw_lines = raw_config.splitlines()
        san_lines = sanitized_config.splitlines()
        secrets_values = list(secret_map.values())

        diff: List[Dict[str, Any]] = []
        total_modified = 0
        for idx, (raw_line, san_line) in enumerate(zip(raw_lines, san_lines), start=1):
            if raw_line == san_line:
                continue
            total_modified += 1
            if len(diff) < cls.MAX_DIFF_LINES:
                shown_raw = raw_line
                for secret in secrets_values:
                    if secret in shown_raw:
                        shown_raw = shown_raw.replace(secret, cls._mask_secret(secret))
                diff.append({"linea": idx, "original": shown_raw, "sanitizado": san_line})

        return {
            "total_ips_publicas": len(ip_map),
            "total_ips_privadas": len(priv_map),
            "total_ips": len(ip_map) + len(priv_map),
            "total_secretos": len(secret_map),
            "total_lineas": len(raw_lines),
            "lineas_modificadas": total_modified,
            "diff_truncado": total_modified > cls.MAX_DIFF_LINES,
            "reemplazos": replacements,
            "diff": diff,
        }

    @staticmethod
    def add_network_mappings(topology: Any, lookup_map: Dict[str, Any]) -> None:
        """
        Deriva mapeos de direcciones de red públicas y privadas (incluyendo prefijos no-/24
        como 10.20.1.1/22 -> 10.20.0.0) a partir de las IPs de interfaz enmascaradas.
        """
        ip_mappings: Dict[str, str] = lookup_map.get("ip_mappings", {})
        priv_mappings: Dict[str, str] = lookup_map.get("private_ip_mappings", {})
        rev_all = {real: synth for synth, real in ip_mappings.items()}
        rev_all.update({real: synth for synth, real in priv_mappings.items()})

        nets: Dict[str, str] = dict(lookup_map.get("net_mappings", {}))
        for iface in getattr(topology, "interfaces", {}).values():
            real = getattr(iface, "ip_address", None) or ""
            mask = getattr(iface, "mascara", None)
            synth = rev_all.get(real)
            if not synth or not mask:
                continue
            try:
                s_net = str(ipaddress.ip_network(f"{synth}/{mask}", strict=False).network_address)
                r_net = str(ipaddress.ip_network(f"{real}/{mask}", strict=False).network_address)
            except ValueError:
                continue
            if s_net not in ip_mappings and s_net not in priv_mappings:
                nets[s_net] = r_net
        lookup_map["net_mappings"] = nets

    @staticmethod
    def save_lookup_map(lookup_map: Dict[str, Any], filepath: Path) -> None:
        filepath.parent.mkdir(parents=True, exist_ok=True)
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(lookup_map, f, indent=2, ensure_ascii=False)

    @staticmethod
    def load_lookup_map(filepath: Path) -> Dict[str, Any]:
        with open(filepath, "r", encoding="utf-8") as f:
            return json.load(f)
