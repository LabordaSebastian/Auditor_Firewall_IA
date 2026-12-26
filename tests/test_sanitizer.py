import time

from src.sanitizer import ConfigSanitizer
from src.topology_extractor import CiscoTopologyExtractor
from src.deterministic_advisor import DeterministicFirewallAdvisor


def test_sanitizer_masks_public_and_private_ips_preserving_masks_and_wildcards():
    raw_cfg = """hostname FW-CORP
interface GigabitEthernet0/0
 ip address 200.45.112.18 255.255.255.248
interface GigabitEthernet0/1
 ip address 192.168.50.1 255.255.255.0
interface GigabitEthernet0/2
 ip address 172.16.10.1 255.255.240.0
interface GigabitEthernet0/3
 ip address 10.0.0.1 255.0.0.0
ip access-list extended ACL_TEST
 10 permit tcp 10.20.30.0 0.0.15.255 host 172.16.10.50 eq 443
 20 permit tcp 192.168.50.10 0.0.0.0 host 181.30.22.100 eq 80
 30 permit ip 10.0.0.0 0.255.255.255 any
"""
    sanitizer = ConfigSanitizer()
    sanitized, lookup = sanitizer.sanitize(raw_cfg, sanitize_private=True)

    # Ninguna IP real pública ni privada debe sobrevivir
    for real_ip in ("200.45.112.18", "181.30.22.100", "192.168.50.1", "192.168.50.10",
                    "172.16.10.1", "172.16.10.50", "10.0.0.1", "10.20.30.0", "10.0.0.0"):
        assert real_ip not in sanitized, f"Fuga de IP real: {real_ip}"

    # Máscaras y wildcards deben mantenerse intactas
    for mask in ("255.255.255.248", "255.255.255.0", "255.255.240.0", "255.0.0.0",
                 "0.0.15.255", "0.0.0.0", "0.255.255.255"):
        assert mask in sanitized, f"Máscara/wildcard alterada: {mask}"

    # Rangos sintéticos correctos (públicas RFC 5737, privadas RFC 6598 100.64.0.0/10)
    assert "192.0.2." in sanitized
    assert "100." in sanitized
    assert lookup["metadata"]["total_public_ips_masked"] == 2
    assert lookup["metadata"]["total_private_ips_masked"] >= 7

    # Round-trip exacto lossless
    restored = ConfigSanitizer.desanitize(sanitized, lookup)
    assert restored == raw_cfg.rstrip("\n")


def test_sanitizer_can_keep_private_ips_when_disabled():
    raw_cfg = "ip address 200.45.112.18 255.255.255.0\nip address 192.168.1.1 255.255.255.0\n"
    sanitized, lookup = ConfigSanitizer().sanitize(raw_cfg, sanitize_private=False)
    assert "200.45.112.18" not in sanitized
    assert "192.168.1.1" in sanitized
    assert lookup["metadata"]["total_private_ips_masked"] == 0


def test_sanitizer_obfuscates_secrets_and_default_snmp():
    raw_cfg = """enable secret 5 $1$eR2p$K8s9xyz
enable password ClearTextPassword
username admin privilege 15 secret AdminSuperSecret!
snmp-server community public RO
snmp-server community CorpSecret2025 RW
crypto isakmp key SuperVpnKey99 address 200.45.112.10
"""
    sanitized, lookup = ConfigSanitizer().sanitize(raw_cfg)
    assert "$1$eR2p$K8s9xyz" not in sanitized
    assert "ClearTextPassword" not in sanitized
    assert "AdminSuperSecret!" not in sanitized
    assert "public" not in sanitized
    assert "CorpSecret2025" not in sanitized
    assert "SuperVpnKey99" not in sanitized
    assert "SNMP_DEFAULT_COMMUNITY" in sanitized
    assert ConfigSanitizer.desanitize(sanitized, lookup) == raw_cfg.rstrip("\n")


def test_apply_lookup_and_desanitize_ai_response_with_derived_subnets_and_prose():
    raw_cfg = """hostname FW-LAB
interface GigabitEthernet0/0
 ip address 200.45.112.18 255.255.255.248
interface GigabitEthernet0/1
 ip address 192.168.50.1 255.255.255.0
"""
    _, lookup = ConfigSanitizer().sanitize(raw_cfg, sanitize_private=True)
    # Simular subred pública derivada de /29
    lookup["net_mappings"] = {"192.0.2.8": "200.45.112.16"}

    local_payload = "La interfaz WAN 200.45.112.18/29 y la subred LAN 192.168.50.0/24 requieren segmentación."
    outbound = ConfigSanitizer.apply_lookup(local_payload, lookup)
    assert "200.45.112.18" not in outbound
    assert "192.168.50.0" not in outbound
    assert "192.0.2.10" in outbound

    # Encontrar prefijo sintético asignado a 192.168.50.
    synth_p24 = next(k for k, v in lookup["private_prefix_mappings"].items() if v == "192.168.50.")
    simulated_ai_json = (
        f'{{"conclusion": "Revisar WAN 192.0.2.10, red 192.0.2.8/29, '
        f'subred LAN {synth_p24}0/24 y hosts {synth_p24}x"}}'
    )
    restored = ConfigSanitizer.desanitize(simulated_ai_json, lookup)
    assert "200.45.112.18" in restored
    assert "200.45.112.16/29" in restored
    assert "192.168.50.0/24" in restored
    assert "192.168.50.x" in restored
    assert synth_p24 not in restored
    assert "192.0.2." not in restored


def test_sanitizer_rfc2544_overflow_for_many_public_ips():
    # Más de 750 IPs públicas distintas -> desborde limpio a 198.18.0.0/15
    lines = [f"permit ip host 45.{i // 200}.{i % 200}.5 any" for i in range(1, 900)]
    raw_cfg = "\n".join(lines)
    sanitized, lookup = ConfigSanitizer().sanitize(raw_cfg)
    assert lookup["metadata"]["total_public_ips_masked"] == 899
    assert "198.18." in sanitized
    assert ConfigSanitizer.desanitize(sanitized, lookup) == raw_cfg


def test_performance_10k_lines_under_3_seconds():
    lines = [
        "hostname FW-BIG",
        "interface GigabitEthernet0/0",
        " description WAN",
        " ip address 200.45.112.18 255.255.255.248",
        " ip access-group ACL_BIG in",
        "ip access-list extended ACL_BIG",
    ]
    for i in range(1, 10000):
        lines.append(
            f" {i * 10} permit tcp 10.{(i // 250) % 250}.{i % 250}.0 0.0.0.255 "
            f"host 192.168.{(i // 250) % 250}.{(i % 250) + 1} eq 443"
        )
    lines.append("end")
    big_cfg = "\n".join(lines)

    t0 = time.perf_counter()
    sanitized, lookup = ConfigSanitizer().sanitize(big_cfg, sanitize_private=True)
    topo = CiscoTopologyExtractor(big_cfg).extract_topology()
    report = DeterministicFirewallAdvisor().analyze(big_cfg, topo, [], [])
    elapsed = time.perf_counter() - t0

    assert topo.hostname == "FW-BIG"
    assert lookup["metadata"]["total_private_ips_masked"] > 0
    assert report.resumen.total_hallazgos >= 1
    assert len(sanitized.splitlines()) == len(lines)
    assert elapsed < 3.0, f"Procesamiento de 10k líneas demasiado lento: {elapsed:.2f}s"
