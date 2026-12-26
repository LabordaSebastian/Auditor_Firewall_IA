from src.batfish_analyzer import BatfishAnalyzer, BatfishUnavailableError


def test_batfish_analyzer_connection_or_handled_error():
    analyzer = BatfishAnalyzer()
    try:
        analyzer.connect()
        assert analyzer.session is not None
    except BatfishUnavailableError as exc:
        assert "Batfish" in str(exc)


def test_batfish_analyze_snapshot_full_single_pass():
    cfg = """hostname FW-SINGLE
interface GigabitEthernet0/0
 description WAN-INTERNET
 ip address 200.45.112.18 255.255.255.248
 ip access-group ACL_WAN_IN in
interface GigabitEthernet0/1
 description DMZ
 ip address 172.16.10.1 255.255.255.0
ip access-list extended ACL_WAN_IN
 10 permit tcp any 172.16.10.0 0.0.0.255 eq 443
 20 deny tcp any host 172.16.10.50 eq 443
 30 permit tcp any host 200.45.112.18 eq 23
 40 permit tcp any any established
 50 permit tcp host 198.51.100.5 host 172.16.10.80 eq 80
 60 permit tcp host 198.51.100.5 host 172.16.10.80 eq 80
end
"""
    analyzer = BatfishAnalyzer()
    analyzer.connect()
    math_findings, exposed_ports = analyzer.analyze_snapshot_full(
        cfg, config_filename="fw_single.cfg", wan_acls=["ACL_WAN_IN"]
    )
    assert any(m.tipo == "CRITICAL_SHADOWING" for m in math_findings)
    assert any(m.tipo in {"SHADOWED", "REDUNDANT"} for m in math_findings)

    # Telnet/23 y HTTP/80 expuestos; established NO debe abrir SSH/22 ni RDP/3389
    ports = {(e.acl, e.puerto) for e in exposed_ports}
    assert ("ACL_WAN_IN", 23) in ports
    assert ("ACL_WAN_IN", 80) in ports
    assert ("ACL_WAN_IN", 22) not in ports
    assert ("ACL_WAN_IN", 3389) not in ports
