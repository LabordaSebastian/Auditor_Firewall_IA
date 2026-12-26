"""
Golden Benchmark y suite de regresiones de confiabilidad para Cisco AI Firewall Auditor.

Cubre exclusivamente el alcance existente:
- Data Plane IPv4 (Batfish formal + reglas ACL IOS/ASA)
- Higiene y ciclo de vida (zombis, huérfanas, temporales, deny any log)
- Management Plane (múltiples bloques VTY, access-class, paridad ASA)
- Hardening Global (defaults implícitos IOS, SNMP view, paridad ASA)
- Privacidad Zero-Leak (secretos Cisco, PSK IKEv2, SNMPv3, ruteo, subredes no-/24)
"""
from src.batfish_analyzer import BatfishAnalyzer
from src.deterministic_advisor import DeterministicFirewallAdvisor
from src.models import SeveridadEnum
from src.sanitizer import ConfigSanitizer
from src.topology_extractor import CiscoTopologyExtractor, build_zones


def test_bug1_temp_remark_on_critical_wan_port_reports_both():
    cfg = """hostname FW-TEMP-PORT
interface GigabitEthernet0/0
 description WAN-INTERNET
 ip address 200.45.112.18 255.255.255.248
 ip access-group ACL_WAN_IN in
ip access-list extended ACL_WAN_IN
 10 remark Regla temporal soporte ticket INC-2024-1122
 20 permit tcp any host 172.16.10.20 eq 3389
 30 deny ip any any log
end
"""
    topo = CiscoTopologyExtractor(cfg).extract_topology()
    rep = DeterministicFirewallAdvisor().analyze(cfg, topo, [], [])
    cats = [h.categoria_problema for h in rep.hallazgos]
    assert any("Puertos Críticos Abiertos en WAN" == c for c in cats), f"Se perdió el puerto crítico: {cats}"
    assert any("Temporal" in c or "Ticket Vencido" in c for c in cats), f"Se perdió la regla temporal: {cats}"


def test_bug2_asa_show_access_lists_paste_detected_as_asa():
    snippet = """access-list OUTSIDE_IN line 1 extended permit tcp any4 host 172.16.50.10 eq 23
access-list OUTSIDE_IN line 2 extended permit ip any4 any4
"""
    topo = CiscoTopologyExtractor(snippet).extract_topology()
    assert topo.dialecto == "Cisco ASA"
    assert topo.es_config_completa is False
    assert "OUTSIDE_IN" in topo.acls_activas

    rep = DeterministicFirewallAdvisor().analyze(snippet, topo, [], [])
    cats = " | ".join(h.categoria_problema.lower() for h in rep.hallazgos)
    assert "puertos críticos abiertos" in cats
    assert "any any" in cats
    assert all(h.dominio not in {"MANAGEMENT_PLANE", "HARDENING_GLOBAL"} for h in rep.hallazgos)


def test_bug3_multiple_vty_blocks_access_class_direction_and_acl_content():
    # Bloque 0 4 inseguro + bloque 5 15 seguro (antes se sobrescribía y desaparecía el hallazgo)
    cfg_first_bad = """hostname FW-VTY-1
service password-encryption
ip access-list standard ACL_MGMT
 10 permit 192.168.99.0 0.0.0.255
line con 0
 exec-timeout 5 0
line vty 0 4
 transport input telnet
 exec-timeout 5 0
line vty 5 15
 access-class ACL_MGMT in
 transport input ssh
 exec-timeout 5 0
end
"""
    topo1 = CiscoTopologyExtractor(cfg_first_bad).extract_topology()
    assert len(topo1.vty_bloques) == 2
    assert topo1.vty_access_class is None
    assert "telnet" in (topo1.vty_transport_input or "").lower()
    rep1 = DeterministicFirewallAdvisor().analyze(cfg_first_bad, topo1, [], [])
    vty1 = [h for h in rep1.hallazgos if "VTY con Telnet o sin ACL" in h.categoria_problema]
    assert len(vty1) == 1
    assert "line vty 0 4" in vty1[0].acl_o_componente

    # Bloque con access-class out y bloque con ACL que tiene permit any
    cfg_out_and_any = """hostname FW-VTY-2
ip access-list standard ACL_ALLOW_ALL
 10 permit any
line con 0
 exec-timeout 5 0
line vty 0 4
 access-class ACL_ALLOW_ALL in
 transport input ssh
 exec-timeout 5 0
line vty 5 15
 access-class ACL_OUT_ONLY out
 transport input ssh
 exec-timeout 5 0
end
"""
    topo2 = CiscoTopologyExtractor(cfg_out_and_any).extract_topology()
    rep2 = DeterministicFirewallAdvisor().analyze(cfg_out_and_any, topo2, [], [])
    vty2 = [h for h in rep2.hallazgos if "VTY con Telnet o sin ACL" in h.categoria_problema]
    assert len(vty2) == 1
    assert "permit any" in vty2[0].linea_o_regla_afectada
    assert "out" in vty2[0].linea_o_regla_afectada

    # Bloque con transport input none NO debe generar falso positivo
    cfg_none = """hostname FW-VTY-NONE
line con 0
 exec-timeout 5 0
line vty 0 4
 transport input none
end
"""
    topo3 = CiscoTopologyExtractor(cfg_none).extract_topology()
    rep3 = DeterministicFirewallAdvisor().analyze(cfg_none, topo3, [], [])
    assert not any("VTY con Telnet o sin ACL" in h.categoria_problema for h in rep3.hallazgos)
    assert not any("timeout" in h.categoria_problema.lower() for h in rep3.hallazgos)


def test_bug4_ios_implicit_defaults_flagged_when_missing():
    cfg_defaults = """hostname FW-DEFAULTS
interface GigabitEthernet0/0
 description WAN-INTERNET
 ip address 200.45.112.18 255.255.255.248
 ip access-group ACL_WAN in
ip access-list extended ACL_WAN
 10 deny ip any any log
end
"""
    topo = CiscoTopologyExtractor(cfg_defaults).extract_topology()
    rep = DeterministicFirewallAdvisor().analyze(cfg_defaults, topo, [], [])
    cats = " | ".join(h.categoria_problema.lower() for h in rep.hallazgos)
    assert "password-encryption" in cats
    assert "source routing" in cats
    assert "cdp enable" in cats
    assert "ip proxy-arp" in cats
    assert "ip redirects" in cats


def test_bug5_batfish_tcp139_smart_install_redundant_deny_and_init_issues():
    cfg = """hostname FW-BF
interface GigabitEthernet0/0
 description WAN-INTERNET
 ip address 200.45.112.18 255.255.255.248
 ip access-group ACL_WAN_IN in
ip access-list extended ACL_WAN_IN
 10 permit tcp any host 172.16.10.10 eq 139
 20 permit tcp any host 172.16.10.10 eq 4786
 30 deny tcp any host 172.16.10.50 eq 80
 40 deny tcp any host 172.16.10.50 eq 80
 50 deny ip any any log
comando-invalido-inexistente foo bar
end
"""
    bf = BatfishAnalyzer()
    bf.connect()
    math_findings, exposed_ports = bf.analyze_snapshot_full(
        cfg, config_filename="fw_bf_rel.cfg", wan_acls=["ACL_WAN_IN"]
    )
    ports = {(e.protocolo, e.puerto) for e in exposed_ports}
    assert ("TCP", 139) in ports, f"TCP/139 no detectado: {ports}"
    assert ("TCP", 4786) in ports, f"TCP/4786 (Cisco Smart Install) no detectado: {ports}"
    assert any(m.tipo == "REDUNDANT" for m in math_findings)
    assert not any(m.tipo == "CRITICAL_SHADOWING" for m in math_findings)
    assert bf.last_warnings, "Debió reportar advertencia de sintaxis por initIssues"


def test_bug6_asa_parity_controls_and_any4_deny_log():
    cfg = """ASA Version 9.12(4)
hostname ASA-PARITY
enable password ClearAsaPassword
passwd ClearTelnetPass
username admin password WeakAdminPass
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 181.30.22.100 255.255.255.240
access-list ACL_OUT extended permit ip any4 any4
access-list ACL_OUT extended deny ip any4 any4 log
access-group ACL_OUT in interface outside
telnet 10.0.0.0 255.255.255.0 inside
ssh 198.51.100.0 255.255.0.0 outside
snmp-server host outside 198.51.100.50 community SecretTrap
logging host inside 192.168.10.50
: end
"""
    topo = CiscoTopologyExtractor(cfg).extract_topology()
    rep = DeterministicFirewallAdvisor().analyze(cfg, topo, [], [])
    cats = " | ".join(h.categoria_problema.lower() for h in rep.hallazgos)
    assert "any any" in cats
    # `deny ip any4 any4 log` aparece DESPUES de `permit ip any4 any4` -> shadowed, debe alertar falta de logging
    assert "falta de logging forense" in cats
    assert "telnet sin cifrar" in cats
    assert "subred amplia en outside" in cats
    assert "credenciales sin pbkdf2" in cats
    assert "snmp host en interfaz wan/outside" in cats
    assert "logging enable" in cats
    assert "aaa" in cats


def test_bug7_default_route_identifies_wan_behind_cgnat():
    ios_cfg = """hostname FW-CGNAT
interface GigabitEthernet0/0
 description ENLACE-CLARO
 ip address 100.64.10.2 255.255.255.252
 ip access-group ACL_UPLINK in
interface GigabitEthernet0/1
 description CORP
 ip address 192.168.10.1 255.255.255.0
ip route 0.0.0.0 0.0.0.0 100.64.10.1
ip access-list extended ACL_UPLINK
 10 permit tcp any host 192.168.10.5 eq 23
 20 deny ip any any log
end
"""
    topo = CiscoTopologyExtractor(ios_cfg).extract_topology()
    assert "GigabitEthernet0/0" in topo.interfaces_ruta_default
    zones = {z["interfaz"]: z["zona"] for z in build_zones(topo)}
    assert zones["GigabitEthernet0/0"] == "WAN"
    rep = DeterministicFirewallAdvisor().analyze(ios_cfg, topo, [], [])
    assert any(h.categoria_problema == "Puertos Críticos Abiertos en WAN" for h in rep.hallazgos)


def test_bug8_src_vs_dst_port_wildcards_snmp_view_and_dynamic_year():
    cfg = """hostname FW-PARSING
interface GigabitEthernet0/0
 description WAN-INTERNET
 ip address 200.45.112.18 255.255.255.248
 ip access-group ACL_WAN in
ip access-list extended ACL_WAN
 10 permit tcp any eq 23 host 172.16.10.10 eq 443
 20 permit tcp any eq 443 host 172.16.10.10 eq 22
 30 permit tcp 10.0.0.0 0.15.255.255 host 172.16.10.20 eq 443
 40 permit tcp 10.0.0.0 0.0.254.0 host 172.16.10.30 eq 443
 50 remark temp acceso proveedor 2024
 60 permit tcp host 190.10.20.30 host 172.16.10.40 eq 9999
 70 deny ip any any log
snmp-server community MyViewComm view READONLY RW
end
"""
    topo = CiscoTopologyExtractor(cfg).extract_topology()
    rep = DeterministicFirewallAdvisor().analyze(cfg, topo, [], [])
    port_findings = [h for h in rep.hallazgos if h.categoria_problema == "Puertos Críticos Abiertos en WAN"]
    assert len(port_findings) == 1
    assert "SSH (TCP/22)" in port_findings[0].diagnostico_tecnico
    assert "Telnet (TCP/23)" not in port_findings[0].diagnostico_tecnico

    cats = " | ".join(h.categoria_problema.lower() for h in rep.hallazgos)
    assert "/12" in cats
    assert "wildcard no contigua" in cats
    assert "temporal" in cats
    assert "snmp sin acl o con permiso rw" in cats


def test_bug9_zero_leak_extended_secrets_and_non24_private_subnet():
    raw_cfg = """hostname FW-SECRETS
passwd AsaRootSecret1!
interface GigabitEthernet0/0
 ip address 10.20.1.1 255.255.252.0
crypto ikev2 keyring KR
 peer P1
  pre-shared-key local MyLocalPsk2!
  pre-shared-key remote MyRemotePsk3!
snmp-server host 198.51.100.5 traps version 2c TrapComm4!
snmp-server host 198.51.100.6 community AsaHostComm5!
snmp-server user mon v3group v3 auth sha AuthKey6! priv aes 128 PrivKey7!
tacacs server ISE1
 key TacacsKey8!
!
router bgp 65001
 neighbor 203.0.113.2 password BgpPass9!
!
interface GigabitEthernet0/1
 ip ospf message-digest-key 1 md5 OspfKey10!
 standby 1 authentication md5 key-string HsrpKey11!
!
line vty 0 4
 password LinePass12!
!
"""
    san, lookup = ConfigSanitizer().sanitize(raw_cfg, sanitize_private=True)
    for secret in (
        "AsaRootSecret1!", "MyLocalPsk2!", "MyRemotePsk3!", "TrapComm4!", "AsaHostComm5!",
        "AuthKey6!", "PrivKey7!", "TacacsKey8!", "BgpPass9!", "OspfKey10!", "HsrpKey11!", "LinePass12!",
    ):
        assert secret not in san, f"Fuga de secreto: {secret}"
    assert ConfigSanitizer.desanitize(san, lookup) == raw_cfg.rstrip("\n")

    topo = CiscoTopologyExtractor(raw_cfg).extract_topology()
    ConfigSanitizer.add_network_mappings(topo, lookup)
    masked_subnet = ConfigSanitizer.apply_lookup("Subred interna 10.20.0.0/22", lookup)
    assert "10.20.0.0" not in masked_subnet
    assert ConfigSanitizer.desanitize(masked_subnet, lookup) == "Subred interna 10.20.0.0/22"


def test_golden_benchmark_hardened_ios_and_asa_zero_false_positives():
    ios_hardened = """hostname FW-IOS-HARDENED
service password-encryption
no ip source-route
ip ssh version 2
aaa new-model
logging host 192.168.99.10
ntp server 192.168.99.11
banner login ^ Acceso autorizado ^
interface GigabitEthernet0/0
 description WAN-INTERNET
 ip address 200.45.112.18 255.255.255.248
 no cdp enable
 no ip proxy-arp
 no ip redirects
 ip access-group ACL_WAN_IN in
ip access-list extended ACL_WAN_IN
 10 permit tcp any host 172.16.10.10 eq 443
 20 deny ip any any log
ip access-list standard ACL_MGMT_VTY
 10 permit 192.168.99.0 0.0.0.255
line con 0
 exec-timeout 5 0
line vty 0 4
 access-class ACL_MGMT_VTY in
 transport input ssh
 exec-timeout 5 0
end
"""
    topo_ios = CiscoTopologyExtractor(ios_hardened).extract_topology()
    rep_ios = DeterministicFirewallAdvisor().analyze(ios_hardened, topo_ios, [], [])
    assert rep_ios.hallazgos == [], f"Falsos positivos en IOS endurecido: {[h.categoria_problema for h in rep_ios.hallazgos]}"

    asa_hardened = """ASA Version 9.12(4)
hostname ASA-HARDENED
enable password $pbkdf2-sha512$dummyhash pbkdf2
aaa authentication ssh console LOCAL
ssh version 2
ssh timeout 10
console timeout 10
ssh 192.168.99.0 255.255.255.0 inside
logging enable
logging host inside 192.168.99.10
ntp server 192.168.99.11
banner login Acceso autorizado
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 181.30.22.100 255.255.255.240
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 192.168.99.1 255.255.255.0
access-list ACL_OUT extended permit tcp any4 host 172.16.50.10 eq 443
access-list ACL_OUT extended deny ip any4 any4 log
access-group ACL_OUT in interface outside
: end
"""
    topo_asa = CiscoTopologyExtractor(asa_hardened).extract_topology()
    rep_asa = DeterministicFirewallAdvisor().analyze(asa_hardened, topo_asa, [], [])
    assert rep_asa.hallazgos == [], f"Falsos positivos en ASA endurecido: {[h.categoria_problema for h in rep_asa.hallazgos]}"


def test_golden_benchmark_recall_100_percent_critical_high():
    corpus = [
        (
            "ios_wan_telnet_no_acl_log",
            """hostname G1
service password-encryption
no ip source-route
ip ssh version 2
aaa new-model
logging host 10.0.0.10
ntp server 10.0.0.11
banner login ^x^
interface Gi0/0
 description WAN
 ip address 200.45.112.18 255.255.255.248
 no cdp enable
 no ip proxy-arp
 no ip redirects
 ip access-group ACL_W in
ip access-list extended ACL_W
 10 permit tcp any host 172.16.10.1 eq 23
ip access-list standard ACL_M
 10 permit 10.0.0.0 0.0.0.255
line con 0
 exec-timeout 5 0
line vty 0 4
 access-class ACL_M in
 transport input ssh
 exec-timeout 5 0
end
""",
            {"Puertos Críticos Abiertos en WAN", "Falta de Logging Forense"},
        ),
        (
            "ios_unprotected_dmz_and_vty",
            """hostname G2
service password-encryption
no ip source-route
ip ssh version 2
aaa new-model
logging host 10.0.0.10
ntp server 10.0.0.11
banner login ^x^
interface Gi0/0
 description DMZ
 ip address 172.16.10.1 255.255.255.0
line con 0
 exec-timeout 5 0
line vty 0 4
 transport input telnet ssh
 exec-timeout 5 0
end
""",
            {"DMZ sin ACL inbound", "VTY con Telnet o sin ACL"},
        ),
    ]
    detected = 0
    total_expected = 0
    for name, cfg, expected_markers in corpus:
        topo = CiscoTopologyExtractor(cfg).extract_topology()
        rep = DeterministicFirewallAdvisor().analyze(cfg, topo, [], [])
        cats = " | ".join(h.categoria_problema for h in rep.hallazgos)
        for marker in expected_markers:
            total_expected += 1
            if marker in cats:
                detected += 1
            else:
                raise AssertionError(f"[{name}] Recall < 100%: faltó '{marker}' en {cats}")
        # Ningún hallazgo crítico/alta sin descripción ni acción
        for h in rep.hallazgos:
            if h.severidad in {SeveridadEnum.CRITICA, SeveridadEnum.ALTA}:
                assert h.diagnostico_tecnico and h.accion_recomendada_consola
    assert detected == total_expected
