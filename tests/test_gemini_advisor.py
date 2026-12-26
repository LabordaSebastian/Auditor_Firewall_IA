from unittest.mock import MagicMock

from src.deterministic_advisor import DeterministicFirewallAdvisor
from src.gemini_advisor import GeminiFirewallAdvisor, MAX_DETAILED_FINDINGS_FOR_AI
from src.models import AnalisisRemediacionIA, ExposicionPuertoFormal
from src.sanitizer import ConfigSanitizer
from src.topology_extractor import CiscoTopologyExtractor


def test_compact_inventory_caps_detailed_findings_and_groups_remainder():
    lines = ["hostname FW-LARGE", "interface Gi0/0", " description WAN", " ip address 200.45.112.18 255.255.255.248",
             " ip access-group ACL_W in", "ip access-list extended ACL_W"]
    for i in range(1, 120):
        lines.append(f" {i * 10} permit tcp host 10.0.0.{i} host 192.168.1.{i} eq 8080 (0 matches)")
    cfg = "\n".join(lines)

    topo = CiscoTopologyExtractor(cfg).extract_topology()
    rep = DeterministicFirewallAdvisor().analyze(cfg, topo, [], [])
    inv = GeminiFirewallAdvisor.build_compact_inventory(rep, topo, [])

    assert len(inv["hallazgos_detallados"]) == MAX_DETAILED_FINDINGS_FOR_AI
    assert inv["resumen_numerico"]["total_hallazgos"] == len(rep.hallazgos)
    assert len(inv["hallazgos_adicionales_agrupados"]) >= 1


def test_gemini_plan_sends_only_sanitized_ips_and_restores_real_ips(sample_ai_plan):
    raw_cfg = """hostname FW-ZEROLEAK
enable secret TopSecretPass!
interface GigabitEthernet0/0
 description WAN-INTERNET
 ip address 200.45.112.18 255.255.255.248
 ip access-group ACL_WAN_IN in
interface GigabitEthernet0/1
 description LAN-USERS
 ip address 192.168.50.1 255.255.255.0
ip access-list extended ACL_WAN_IN
 10 permit tcp any host 200.45.112.18 eq 23
 20 permit ip 192.168.50.0 0.0.0.255 any
"""
    _, lookup = ConfigSanitizer().sanitize(raw_cfg, sanitize_private=True)
    topo = CiscoTopologyExtractor(raw_cfg).extract_topology()
    exp = [ExposicionPuertoFormal(acl="ACL_WAN_IN", servicio="Telnet", protocolo="TCP", puerto=23, regla="permit tcp any host 200.45.112.18 eq 23")]
    rep = DeterministicFirewallAdvisor().analyze(raw_cfg, topo, [], exp)

    san_rep = type(rep).model_validate_json(ConfigSanitizer.apply_lookup(rep.model_dump_json(), lookup))
    san_topo = type(topo).model_validate_json(ConfigSanitizer.apply_lookup(topo.model_dump_json(), lookup))
    san_exp = [ExposicionPuertoFormal.model_validate_json(ConfigSanitizer.apply_lookup(e.model_dump_json(), lookup)) for e in exp]

    # Verificar que el prompt saliente no filtra ninguna IP real ni secreto
    advisor = GeminiFirewallAdvisor(api_key="fake-key")
    inv = advisor.build_compact_inventory(san_rep, san_topo, san_exp)
    inv_str = str(inv)
    assert "200.45.112.18" not in inv_str
    assert "192.168.50.1" not in inv_str
    assert "192.168.50.0" not in inv_str
    assert "TopSecretPass!" not in inv_str

    # Simular respuesta de Gemini con IPs sintéticas y validar desanitización exacta
    san_ai_json = ConfigSanitizer.apply_lookup(sample_ai_plan.model_dump_json(), lookup)
    mock_resp = MagicMock()
    mock_resp.text = san_ai_json
    advisor.client = MagicMock()
    advisor.client.models.generate_content.return_value = mock_resp

    raw_ai_plan = advisor.generate_remediation_plan(san_rep, san_topo, san_exp)
    restored_ai = AnalisisRemediacionIA.model_validate_json(
        ConfigSanitizer.desanitize(raw_ai_plan.model_dump_json(), lookup)
    )
    assert "200.45.112.18" in restored_ai.conclusion_ejecutiva
    assert "192.0.2." not in restored_ai.conclusion_ejecutiva
