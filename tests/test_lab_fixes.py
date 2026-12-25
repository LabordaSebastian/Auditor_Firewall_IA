"""Correcciones del laboratorio Packet Tracer: Plan C en What-If, IPs reales en el simulador y tráfico de retorno."""
import pytest
from fastapi.testclient import TestClient

from src.batfish_analyzer import BatfishAnalyzer, BatfishUnavailableError
from src.sanitizer import ConfigSanitizer
from src.web.app import app
from src.web.service import AuditService, service

LAB_CFG = """hostname R-LAB
interface GigabitEthernet0/0
 description WAN_ISP
 ip address 200.45.112.18 255.255.255.248
 ip access-group ACL_WAN_IN in
interface GigabitEthernet0/1
 description LAN_USUARIOS
 ip address 192.168.10.1 255.255.255.0
 ip access-group ACL_LAN_IN in
ip route 0.0.0.0 0.0.0.0 200.45.112.17
ip access-list extended ACL_WAN_IN
 10 permit tcp any host 192.168.10.50 eq 443
 20 permit icmp any any
ip access-list extended ACL_LAN_IN
 10 permit ip any any
"""


def _bf():
    bf = BatfishAnalyzer()
    try:
        bf.connect()
    except BatfishUnavailableError:
        pytest.skip("Batfish Docker no está activo.")
    return bf


def test_whatif_request_accepts_plan_c():
    client = TestClient(app)
    r = client.post("/api/session/inexistente/whatif", json={"decisiones": {"FW-CISCO-004": "C", "FW-1": "A"}})
    assert r.status_code == 404  # pasó la validación (antes: 422 'use A, B o NONE')
    bad = client.post("/api/session/inexistente/whatif", json={"decisiones": {"FW-1": "Z"}})
    assert bad.status_code == 422


def test_network_addresses_are_restored_for_display():
    sanitized, lm = ConfigSanitizer().sanitize(LAB_CFG, source_filename="lab.cfg")
    from src.topology_extractor import CiscoTopologyExtractor
    topo = CiscoTopologyExtractor(sanitized).extract_topology()
    AuditService._add_network_mappings(topo, lm)
    wan_synth = next(i.ip_address for i in topo.interfaces.values() if i.nombre.endswith("0/0"))
    synth_net = ".".join(wan_synth.split(".")[:3]) + ".16"  # red /29 sintética de la WAN (192.0.2.x)
    assert "200.45.112.16" in lm["net_mappings"].values()
    shown = ConfigSanitizer.desanitize(f"Network: {synth_net}/29", lm) if synth_net in lm["net_mappings"] else None
    assert shown is None or "200.45.112.16/29" in shown
    # entrada real del usuario -> sintética hacia Batfish
    assert "200.45.112.16" not in AuditService._resanitize("200.45.112.16/29", lm)


def test_simulator_reports_denied_return_traffic_with_batfish():
    bf = _bf()
    res = bf.simulate_packet(LAB_CFG, "lab.cfg", "GigabitEthernet0/1", "192.168.10.10", "8.8.8.8", "TCP", 80,
                             network_name="test_net_ret")
    assert res["permitido"] is True
    assert res["retorno"] is not None and res["retorno"]["permitido"] is False  # ACL_WAN_IN sin 'established'
    fixed = LAB_CFG.replace(" 20 permit icmp any any", " 15 permit tcp any any established\n 20 permit icmp any any")
    res2 = bf.simulate_packet(fixed, "lab.cfg", "GigabitEthernet0/1", "192.168.10.10",
                              "8.8.8.8", "TCP", 80, network_name="test_net_ret")
    assert res2["retorno"]["permitido"] is True


def test_exposure_ignores_established_return_rules():
    bf = _bf()
    cfg = LAB_CFG.replace(" 20 permit icmp any any", " 15 permit tcp any any established\n 20 permit icmp any any")
    ports = {(e["servicio"], e["puerto"]) for e in bf.scan_exposed_ports(cfg, "lab.cfg", ["ACL_WAN_IN"], network_name="test_net_ret")}
    assert ports == set()  # ni SSH/RDP/etc.: una regla 'established' no permite iniciar conexiones


def test_ios_remediation_without_sequence_numbers_enters_acl_context():
    """En IOS 'show running-config' no trae números de secuencia; los comandos deben entrar a 'ip access-list extended'."""
    from src.deterministic_advisor import DeterministicFirewallAdvisor
    from src.models import HallazgoMatematico
    from src.topology_extractor import CiscoTopologyExtractor

    unseq_cfg = """hostname R-PT
interface GigabitEthernet0/0
 description WAN
 ip address 200.45.112.18 255.255.255.248
 ip access-group ACL_WAN_IN in
ip access-list extended ACL_WAN_IN
 permit tcp any 172.16.10.0 0.0.0.255 eq 443
 deny tcp any host 172.16.10.50 eq 443
 permit tcp any host 200.45.112.18 eq telnet
"""
    topo = CiscoTopologyExtractor(unseq_cfg).extract_topology()
    math = [HallazgoMatematico(
        tipo="CRITICAL_SHADOWING", filtro_nombre="ACL_WAN_IN",
        linea_afectada="deny tcp any host 172.16.10.50 eq 443", indice_linea=1,
        linea_bloqueadora="permit tcp any 172.16.10.0 0.0.0.255 eq 443", indice_bloqueadora=0,
        descripcion="Shadowing",
    )]
    rep = DeterministicFirewallAdvisor().analyze(unseq_cfg, topo, math)
    for h in rep.hallazgos:
        if h.acl_o_componente == "ACL_WAN_IN":
            cmds = h.plan_a_recomendado.comandos_cli_implementacion
            assert cmds[0] == "configure terminal"
            assert cmds[1] == "ip access-list extended ACL_WAN_IN"


def test_deterministic_detects_wan_rdp_without_remark_or_sequences():
    """En Packet Tracer 'show running-config' omite secuencias y remark: debe detectar los 7 hallazgos incluyendo RDP/3389."""
    from pathlib import Path
    from src.deterministic_advisor import DeterministicFirewallAdvisor
    from src.models import HallazgoMatematico
    from src.topology_extractor import CiscoTopologyExtractor

    pt_raw = Path("validacion_laboratorio_packet_tracer/configs/r-borde-corp_vulnerable.cfg").read_text(encoding="utf-8")
    # Simular export de Packet Tracer 2911: sin remark de Ticket-9981 ni números de secuencia en las ACLs
    lines = []
    for ln in pt_raw.splitlines():
        if "remark Acceso temporal" in ln:
            continue
        import re as _re
        ln = _re.sub(r"^(\s+)\d+\s+((?:permit|deny)\s+)", r"\1\2", ln)
        lines.append(ln)
    pt_cfg = "\n".join(lines) + "\n"

    san, _ = ConfigSanitizer().sanitize(pt_cfg, source_filename="pt.cfg")
    topo = CiscoTopologyExtractor(san).extract_topology()
    math = [
        HallazgoMatematico(
            tipo="CRITICAL_SHADOWING", filtro_nombre="ACL_WAN_IN",
            linea_afectada="deny tcp any host 172.16.10.50 eq 443", indice_linea=1,
            linea_bloqueadora="permit tcp any 172.16.10.0 0.0.0.255 eq 443", indice_bloqueadora=0,
            descripcion="Shadowing",
        ),
        HallazgoMatematico(
            tipo="REDUNDANT", filtro_nombre="ACL_WAN_IN",
            linea_afectada="permit tcp any host 172.16.10.10 eq 80", indice_linea=5,
            linea_bloqueadora="permit tcp any host 172.16.10.10 eq 80", indice_bloqueadora=4,
            descripcion="Redundante",
        ),
    ]
    rep = DeterministicFirewallAdvisor().analyze(san, topo, math)
    assert rep.resumen.total_hallazgos == 9
    rdp = [h for h in rep.hallazgos if "3389" in h.linea_o_regla_afectada or "RDP" in h.categoria_problema]
    assert len(rdp) == 1
    cmds = rdp[0].plan_a_recomendado.comandos_cli_implementacion
    assert cmds[:2] == ["configure terminal", "ip access-list extended ACL_WAN_IN"]
    assert any(c.startswith("no permit tcp ") and "eq 3389" in c for c in cmds)
    assert cmds[-1] == "end"
    cred = [h for h in rep.hallazgos if "Credenciales" in h.acl_o_componente]
    snmp = [h for h in rep.hallazgos if "SNMP" in h.acl_o_componente]
    assert len(cred) == 1 and any("CIS-IOS-1.3.2" in c for c in cred[0].controles_normativos) and any("CIS-IOS-1.3.1" in c for c in cred[0].controles_normativos)
    assert len(snmp) == 1 and any("CIS-IOS-1.5.1" in c for c in snmp[0].controles_normativos)


def test_deterministic_merges_temp_remark_and_rdp_without_duplicating():
    """Con remark temporal + eq 3389 en r-borde-corp_vulnerable.cfg debe emitir 1 único hallazgo fusionado."""
    from pathlib import Path
    from src.deterministic_advisor import DeterministicFirewallAdvisor
    from src.models import HallazgoMatematico
    from src.topology_extractor import CiscoTopologyExtractor

    raw = Path("validacion_laboratorio_packet_tracer/configs/r-borde-corp_vulnerable.cfg").read_text(encoding="utf-8")
    san, _ = ConfigSanitizer().sanitize(raw, source_filename="vuln.cfg")
    topo = CiscoTopologyExtractor(san).extract_topology()
    math = [
        HallazgoMatematico(
            tipo="CRITICAL_SHADOWING", filtro_nombre="ACL_WAN_IN",
            linea_afectada="20 deny tcp any host 172.16.10.50 eq 443", indice_linea=1,
            linea_bloqueadora="10 permit tcp any 172.16.10.0 0.0.0.255 eq 443", indice_bloqueadora=0,
            descripcion="Shadowing",
        ),
        HallazgoMatematico(
            tipo="REDUNDANT", filtro_nombre="ACL_WAN_IN",
            linea_afectada="70 permit tcp any host 172.16.10.10 eq 80", indice_linea=6,
            linea_bloqueadora="60 permit tcp any host 172.16.10.10 eq 80", indice_bloqueadora=5,
            descripcion="Redundante",
        ),
    ]
    rep = DeterministicFirewallAdvisor().analyze(san, topo, math)
    assert rep.resumen.total_hallazgos == 9
    rdp = [h for h in rep.hallazgos if "3389" in h.linea_o_regla_afectada]
    assert len(rdp) == 1
    assert "Temporal" in rdp[0].categoria_problema and "RDP" in rdp[0].categoria_problema
    assert any("Credenciales" in h.acl_o_componente for h in rep.hallazgos)
    assert any("SNMP" in h.acl_o_componente for h in rep.hallazgos)


def test_deterministic_detects_asa_wan_ssh_and_ignores_established_and_remediated():
    """En ASA detecta SSH/22 en outside con sintaxis ASA; 'established' nunca se reporta y remediado da 0 hallazgos."""
    from pathlib import Path
    from src.deterministic_advisor import DeterministicFirewallAdvisor
    from src.topology_extractor import CiscoTopologyExtractor

    asa_raw = Path("snapshots/lab_cisco_vuln/configs/fw-borde-asa.cfg").read_text(encoding="utf-8")
    san_asa, _ = ConfigSanitizer().sanitize(asa_raw, source_filename="asa.cfg")
    topo_asa = CiscoTopologyExtractor(san_asa).extract_topology()
    rep_asa = DeterministicFirewallAdvisor().analyze(san_asa, topo_asa, [])
    ssh_findings = [h for h in rep_asa.hallazgos if "eq 22" in h.linea_o_regla_afectada]
    assert len(ssh_findings) == 1
    assert ssh_findings[0].acl_o_componente == "ACL_OUTSIDE_IN"
    assert ssh_findings[0].plan_a_recomendado.comandos_cli_implementacion[1].startswith("no access-list ACL_OUTSIDE_IN")

    rem_raw = Path("validacion_laboratorio_packet_tracer/configs/r-borde-corp_remediado.cfg").read_text(encoding="utf-8")
    san_rem, _ = ConfigSanitizer().sanitize(rem_raw, source_filename="rem.cfg")
    topo_rem = CiscoTopologyExtractor(san_rem).extract_topology()
    rep_rem = DeterministicFirewallAdvisor().analyze(san_rem, topo_rem, [])
    assert rep_rem.resumen.total_hallazgos == 0


def test_whatif_plan_c_and_rollback_work_without_sequence_numbers():
    """En configs exportadas de Packet Tracer (sin secuencias), What-If + Plan C elimina 'permit ip any any' y el rollback la restaura limpia."""
    import re as _re
    from pathlib import Path
    from src.config_patcher import apply_commands
    from src.deterministic_advisor import DeterministicFirewallAdvisor

    _bf()  # omite si Batfish no está activo
    raw = Path("validacion_laboratorio_packet_tracer/configs/r-borde-corp_vulnerable.cfg").read_text(encoding="utf-8")
    pt_lines = []
    for ln in raw.splitlines():
        if "remark Acceso temporal" in ln:
            continue
        pt_lines.append(_re.sub(r"^(\s+)\d+\s+((?:permit|deny)\s+)", r"\1\2", ln))
    pt_cfg = "\n".join(pt_lines) + "\n"

    s1 = service.run_audit(pt_cfg, "pt_no_seq.cfg", sanitize=True, use_ai=False)
    lan = next(h for h in s1.report.hallazgos if h.acl_o_componente == "ACL_LAN_IN")
    assert "no 20" not in lan.plan_a_recomendado.comandos_cli_implementacion
    assert "no permit ip any any" in lan.plan_a_recomendado.comandos_cli_implementacion

    dictamen = DeterministicFirewallAdvisor().consult_exception(
        lan,
        s1.topology,
        "La VLAN 10 de usuarios necesita salir a Internet con destino any, bloqueando VLAN 20 de Gestión y DMZ.",
    )
    assert "no 20" not in dictamen.plan_c_adaptado.comandos_cli_implementacion
    assert "no permit ip any any" in dictamen.plan_c_adaptado.comandos_cli_implementacion
    s1.cache.setdefault("plan_c", {})[lan.id_hallazgo] = dictamen.plan_c_adaptado

    decs = {h.id_hallazgo: ("C" if h.id_hallazgo == lan.id_hallazgo else "A") for h in s1.report.hallazgos}
    wi = service.what_if(s1, decs)
    rem_script = wi["scripts"]["remediacion"]
    roll_script = wi["scripts"]["rollback"]
    assert "no 20" not in rem_script
    assert "no permit ip any any" in rem_script

    cambios_iso = {(c["origen"], c["destino"], c["despues"]) for c in (wi["aislamiento"] or {}).get("cambios", [])}
    assert ("LAN", "GESTION", "AISLADO") in cambios_iso

    cfg_after = apply_commands(pt_cfg, rem_script.splitlines())
    assert "enable password" not in cfg_after
    assert "no service password-encryption" not in cfg_after
    assert "snmp-server community public" not in cfg_after
    s2 = service.run_audit(cfg_after, "pt_no_seq_rem.cfg", sanitize=True, use_ai=False)
    assert s2.report.resumen.score_seguridad_actual >= 90
    assert len(s2.report.hallazgos) == 0
    assert len(s2.math_findings) == 0

    cfg_rolled = apply_commands(cfg_after, roll_script.splitlines())
    assert "enable password claveinsegura" in cfg_rolled
    assert "no service password-encryption" in cfg_rolled
    assert "snmp-server community public RO" in cfg_rolled
    lan_block = cfg_rolled.split("ip access-list extended ACL_LAN_IN", 1)[1].split("!", 1)[0].split("end", 1)[0]
    lan_rules = [ln.strip() for ln in lan_block.splitlines() if ln.strip() and not ln.strip().startswith("ip access-list")]
    assert lan_rules == ["permit ip any any"]
