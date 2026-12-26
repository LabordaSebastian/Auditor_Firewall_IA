"""Regresiones de la optimización de rendimiento (ADR-014): mismas salidas con menos trabajo."""
from src.deterministic_advisor import _lower_config_lines
from src.sanitizer import ConfigSanitizer
from src.topology_extractor import CiscoTopologyExtractor

IOS_VTY = """hostname R1
line vty 0 4
 access-class MGMT in
 transport input ssh
 exec-timeout 5 0
line vty 5 15
 transport input telnet
!
"""


def test_extract_vty_security_reuses_blocks_with_identical_result():
    ext = CiscoTopologyExtractor(IOS_VTY)
    blocks = ext.extract_vty_blocks()
    assert ext.extract_vty_security(blocks) == ext.extract_vty_security() == (None, "telnet")
    topo = ext.extract_topology()
    assert (topo.vty_access_class, topo.vty_transport_input) == (None, "telnet")
    assert len(topo.vty_bloques) == 2


def test_strip_hitcnt_line_prefix_and_typed_service_groups():
    raw = (
        "object-group service SVC_WEB tcp\n"
        " port-object eq 80\n"
        "access-list OUT line 3 extended permit tcp any any object-group SVC_WEB (hitcnt=0) 0x1a2b3c4d\n"
        "access-list OUT extended permit tcp any any eq 22 (5 matches)\n"
    )
    assert CiscoTopologyExtractor.strip_hitcnt(raw) == (
        "object-group service SVC_WEB\n"
        " service-object tcp destination eq 80\n"
        "access-list OUT extended permit object-group SVC_WEB any any\n"
        "access-list OUT extended permit tcp any any eq 22\n"
    )


def test_sanitizer_single_pass_redaction_and_ip_classification():
    cfg = (
        "snmp-server host 8.8.8.8 version 2c c0mmun1ty\n"
        "username admin privilege 15 secret 5 $1$hash\n"
        "ip address 10.1.1.1 255.255.255.0\n"
        "access-list 10 permit 0.0.0.255\n"
    )
    san, lm = ConfigSanitizer().sanitize(cfg)
    assert "c0mmun1ty" not in san and "$1$hash" not in san and "8.8.8.8" not in san
    assert "<REDACTED_SNMP_HOST_COMMUNITY_1>" in san and "<REDACTED_USER_SECRET_2>" in san
    assert "255.255.255.0" in san and "0.0.0.255" in san  # máscaras/wildcards intactas
    assert ConfigSanitizer.desanitize(san, lm) == cfg.rstrip("\n")
    assert ConfigSanitizer.is_public_ip("8.8.8.8") and not ConfigSanitizer.is_public_ip("255.255.255.0")
    assert ConfigSanitizer.is_private_rfc1918("10.1.1.1") and not ConfigSanitizer.is_private_rfc1918("8.8.8.8")


def test_lower_config_lines_skips_blank_and_comments():
    assert _lower_config_lines(["  Hostname R1 ", "", "  ! comment", "NTP Server 1.1.1.1"]) == [
        "hostname r1",
        "ntp server 1.1.1.1",
    ]
