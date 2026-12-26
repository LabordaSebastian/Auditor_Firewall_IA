from pathlib import Path

from src.deterministic_advisor import DeterministicFirewallAdvisor
from src.models import ExposicionPuertoFormal, SeveridadEnum
from src.topology_extractor import CiscoTopologyExtractor


def test_deterministic_detects_wan_rdp_without_remark_or_sequences():
    cfg = """hostname R-LAB
interface GigabitEthernet0/0
 description WAN
 ip address 200.45.112.18 255.255.255.248
 ip access-group ACL_WAN_IN in
ip access-list extended ACL_WAN_IN
 permit tcp any host 172.16.10.20 eq 3389
 permit tcp any any established
"""
    topo = CiscoTopologyExtractor(cfg).extract_topology()
    rep = DeterministicFirewallAdvisor().analyze(cfg, topo, [], [])
    port_findings = [h for h in rep.hallazgos if h.categoria_problema == "Puertos Críticos Abiertos en WAN"]
    assert len(port_findings) == 1
    assert "RDP" in port_findings[0].diagnostico_tecnico
    assert "3389" in port_findings[0].diagnostico_tecnico


def test_deterministic_detects_asa_wan_ssh_and_open_management():
    cfg = """ASA Version 9.8(4)
hostname ASA-LAB
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 181.30.22.100 255.255.255.240
access-list ACL_OUT extended permit tcp any host 181.30.22.100 eq 22
access-group ACL_OUT in interface outside
http server enable
http 0.0.0.0 0.0.0.0 outside
ssh 0.0.0.0 0.0.0.0 outside
same-security-traffic permit inter-interface
: end
"""
    topo = CiscoTopologyExtractor(cfg).extract_topology()
    rep = DeterministicFirewallAdvisor().analyze(cfg, topo, [], [])
    cats = " | ".join(h.categoria_problema.lower() for h in rep.hallazgos)
    assert "ssh" in cats
    assert "http abierto a 0.0.0.0/0" in cats
    assert "ssh abierto a 0.0.0.0/0" in cats
    assert "same-security" in cats


def test_open_wan_ports_are_consolidated_into_single_vulnerability_per_acl():
    cfg = Path("snapshots/lab_cisco_vuln/configs/fw-borde-asa.cfg").read_text(encoding="utf-8")
    topo = CiscoTopologyExtractor(cfg).extract_topology()
    broad_rule = "permit ip any 172.16.50.0 255.255.255.0"
    ssh_rule = "permit tcp any host 181.30.22.100 eq 22"
    exposures = [
        ExposicionPuertoFormal(acl="ACL_OUTSIDE_IN", servicio="Telnet", protocolo="TCP", puerto=23, regla=broad_rule),
        ExposicionPuertoFormal(acl="ACL_OUTSIDE_IN", servicio="SMB", protocolo="TCP", puerto=445, regla=broad_rule),
        ExposicionPuertoFormal(acl="ACL_OUTSIDE_IN", servicio="MySQL", protocolo="TCP", puerto=3306, regla=broad_rule),
        ExposicionPuertoFormal(acl="ACL_OUTSIDE_IN", servicio="RDP", protocolo="TCP", puerto=3389, regla=broad_rule),
        ExposicionPuertoFormal(acl="ACL_OUTSIDE_IN", servicio="SSH", protocolo="TCP", puerto=22, regla=ssh_rule),
    ]
    rep = DeterministicFirewallAdvisor().analyze(cfg, topo, [], exposures)
    port_findings = [h for h in rep.hallazgos if h.categoria_problema == "Puertos Críticos Abiertos en WAN"]
    assert len(port_findings) == 1
    pf = port_findings[0]
    assert pf.severidad == SeveridadEnum.CRITICA
    assert pf.confirmado_por_batfish is True
    for expected in ("Telnet", "SMB", "MySQL", "RDP", "SSH", "22", "23", "445", "3306", "3389"):
        assert expected in pf.diagnostico_tecnico
    assert len(pf.desglose_visual) == 5


def test_preview_toggle_buttons_have_styles():
    css = Path("src/web/static/css/styles.css").read_text(encoding="utf-8")
    assert ".pv-seg {" in css
    assert ".pv-seg button.on {" in css
    assert ".audit-loading {" in css


def test_donut_legend_uses_styled_items_without_truncation():
    js = Path("src/web/static/js/app.js").read_text(encoding="utf-8")
    assert 'class="legend-item"' in js
    assert "data.slice(0, 8)" not in js
    assert "items.slice(0, 6)" not in js

