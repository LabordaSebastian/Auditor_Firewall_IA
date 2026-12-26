from pathlib import Path
from src.topology_extractor import CiscoTopologyExtractor, build_zones, classify_zone
from src.models import ContextoInterfaz


def test_topology_extractor_ios_and_full_config_detection():
    cfg_path = Path("snapshots/lab_cisco_vuln/configs/fw-borde-ios.cfg")
    ext = CiscoTopologyExtractor(cfg_path.read_text(encoding="utf-8"))
    topo = ext.extract_topology()

    assert topo.hostname == "R-BORDE-CORP"
    assert topo.dialecto == "Cisco IOS / IOS-XE"
    assert topo.es_config_completa is True
    assert "ACL_WAN_IN" in topo.acls_activas
    assert "ACL_LEGACY_MIGRACION_2022" in topo.acls_huerfanas
    assert topo.vty_transport_input is not None
    assert "telnet" in topo.vty_transport_input.lower()
    assert len(topo.reglas_zombi) == 1

    zones = build_zones(topo)
    assert {z["zona"] for z in zones} >= {"WAN", "LAN", "DMZ"}


def test_topology_extractor_asa():
    cfg_path = Path("snapshots/lab_cisco_vuln/configs/fw-borde-asa.cfg")
    ext = CiscoTopologyExtractor(cfg_path.read_text(encoding="utf-8"))
    topo = ext.extract_topology()

    assert topo.hostname == "ASA-PERIMETRAL-CORP"
    assert topo.dialecto == "Cisco ASA"
    assert topo.es_config_completa is True
    assert "ACL_OUTSIDE_IN" in topo.acls_activas
    assert "ACL_TEST_ORPHAN" in topo.acls_huerfanas
    assert len(topo.reglas_zombi) == 1


def test_partial_acl_paste_is_detected_as_not_full_config():
    snippet = """Extended IP access list ACL_SOLO
 10 permit tcp any any eq 23 (0 matches)
 20 permit ip any any
"""
    topo = CiscoTopologyExtractor(snippet).extract_topology()
    assert topo.es_config_completa is False
    assert "ACL_SOLO" in topo.acls_activas
    assert len(topo.reglas_zombi) == 1


def test_classify_zone_recognizes_synthetic_ranges():
    wan_synth = ContextoInterfaz(nombre="Gi0/0", ip_address="192.0.2.10", mascara="255.255.255.248")
    lan_synth = ContextoInterfaz(nombre="Gi0/1", ip_address="100.112.1.1", mascara="255.255.255.0")
    assert classify_zone(wan_synth) == "WAN"
    assert classify_zone(lan_synth) == "LAN"


def test_strip_hitcnt_adapts_asa_typed_service_object_group():
    raw = """object-group service GRP_WEB tcp
 port-object eq www
access-list ACL_IN extended permit tcp any host 10.0.0.10 object-group GRP_WEB (hitcnt=0) 0xdeadbeef
"""
    cleaned = CiscoTopologyExtractor.strip_hitcnt(raw)
    assert "hitcnt" not in cleaned
    assert "service-object tcp destination eq www" in cleaned
    assert "permit object-group GRP_WEB any host 10.0.0.10" in cleaned
