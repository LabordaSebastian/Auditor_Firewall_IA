from src.deterministic_advisor import DeterministicFirewallAdvisor
from src.models import ExposicionPuertoFormal, HallazgoMatematico
from src.topology_extractor import CiscoTopologyExtractor


def test_full_config_detects_all_four_domains():
    cfg = """hostname FW-ALL
no service password-encryption
enable password ClearPass
enable secret 5 $1$abc$hashmd5
username admin password 7 0822455D0A16
no aaa new-model
ip http server
ip http secure-server
ip ssh version 1
ip source-route
service finger
ip bootp server
service pad
interface GigabitEthernet0/0
 description WAN-INTERNET
 ip address 200.45.112.18 255.255.255.248
 cdp enable
 ip proxy-arp
 ip redirects
 ip access-group ACL_WAN_IN in
interface GigabitEthernet0/1
 description DMZ-WEB
 ip address 172.16.10.1 255.255.255.0
interface GigabitEthernet0/2
 description LAN-USERS
 ip address 192.168.1.1 255.255.255.0
 ip access-group ACL_LAN_IN in
ip access-list extended ACL_WAN_IN
 10 permit tcp any host 200.45.112.18 eq 23
 20 permit tcp any 172.16.10.0 0.0.255.255 range 1000 5000
 30 remark Regla temporal ticket INC-2023-100
 40 permit tcp host 190.10.10.10 host 172.16.10.20 eq 9999
 50 permit tcp host 190.10.10.11 host 172.16.10.30 eq 8080 (0 matches)
ip access-list extended ACL_LAN_IN
 10 permit ip any any
ip access-list extended ACL_ORPHAN
 10 permit ip any any
snmp-server community public RW
line con 0
 exec-timeout 0 0
line vty 0 4
 transport input telnet ssh
end
"""
    topo = CiscoTopologyExtractor(cfg).extract_topology()
    assert topo.es_config_completa is True

    math = [
        HallazgoMatematico(
            tipo="CRITICAL_SHADOWING",
            filtro_nombre="ACL_WAN_IN",
            linea_afectada="20 deny tcp any host 172.16.10.50 eq 443",
            indice_linea=1,
            linea_bloqueadora="10 permit tcp any 172.16.10.0 0.0.0.255 eq 443",
            descripcion="Shadowing crítico",
        )
    ]
    exp = [
        ExposicionPuertoFormal(acl="ACL_WAN_IN", servicio="Telnet", protocolo="TCP", puerto=23, regla="permit tcp any eq 23")
    ]
    rep = DeterministicFirewallAdvisor().analyze(cfg, topo, math, exp)
    domains = {h.dominio for h in rep.hallazgos}
    assert domains == {"DATA_PLANE", "HIGIENE", "MANAGEMENT_PLANE", "HARDENING_GLOBAL"}

    cats = " | ".join(h.categoria_problema.lower() for h in rep.hallazgos)
    for kw in (
        "shadowing", "puertos críticos abiertos", "zombi", "huérfana", "logging", "any any",
        "wildcard", "rango de puertos", "temporal", "sin acl inbound",
        "vty", "timeout", "sshv1", "http sin cifrar", "https admin", "aaa",
        "enable password", "md5", "tipo 7", "snmp", "syslog", "ntp", "banner",
        "source routing", "finger", "bootp", "pad", "cdp enable", "proxy-arp", "redirects",
    ):
        assert kw in cats, f"Falta detección esperada: '{kw}'"
    assert any("Telnet" in h.diagnostico_tecnico for h in rep.hallazgos if h.categoria_problema == "Puertos Críticos Abiertos en WAN")

    # Ningún hallazgo debe traer comandos CLI
    for h in rep.hallazgos:
        assert h.accion_recomendada_consola
        assert "configure terminal" not in h.accion_recomendada_consola.lower()


def test_partial_acl_paste_suppresses_global_and_management_findings():
    snippet = """Extended IP access list ACL_SOLO
 10 permit tcp any any eq 23 (0 matches)
 20 permit ip any any
"""
    topo = CiscoTopologyExtractor(snippet).extract_topology()
    assert topo.es_config_completa is False
    rep = DeterministicFirewallAdvisor().analyze(snippet, topo, [], [])
    domains = {h.dominio for h in rep.hallazgos}
    assert "MANAGEMENT_PLANE" not in domains
    assert "HARDENING_GLOBAL" not in domains
    assert "DATA_PLANE" in domains or "HIGIENE" in domains
