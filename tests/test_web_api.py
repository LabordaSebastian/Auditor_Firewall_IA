from unittest.mock import patch

from fastapi.testclient import TestClient

from src.batfish_analyzer import BatfishUnavailableError
from src.models import ContextoTopologia
from src.web.app import app
from src.web.routes import MAX_CONFIG_BYTES
from src.web.service import AuditSession, service

client = TestClient(app)


def test_max_upload_limit_is_15mb():
    assert MAX_CONFIG_BYTES == 15 * 1024 * 1024


def test_index_and_demos_served():
    assert client.get("/").status_code == 200
    demos = client.get("/api/demos")
    assert demos.status_code == 200
    assert {d["id"] for d in demos.json()} >= {"ios", "asa"}


def test_removed_endpoints_return_404():
    for path in ("/api/session/abc/whatif", "/api/session/abc/traceroute",
                 "/api/session/abc/reachability", "/api/session/abc/testfilter",
                 "/api/session/abc/model", "/api/session/abc/isolation",
                 "/api/session/abc/diff", "/api/session/abc/cli/remediacion",
                 "/api/session/abc/cli/rollback", "/api/session/abc/advisor/exception"):
        res = client.post(path, json={}) if any(k in path for k in ("whatif", "traceroute", "reachability", "testfilter", "diff", "exception")) else client.get(path)
        assert res.status_code in (404, 405), f"{path} debería estar eliminado (got {res.status_code})"


def test_status_reports_batfish_down():
    with patch("src.web.service.BatfishAnalyzer.connect", side_effect=BatfishUnavailableError("down")):
        res = client.get("/api/status")
    assert res.status_code == 200
    assert res.json()["batfish"]["ok"] is False


def test_audit_exports_pdf_markdown_json_and_sanitization(sample_report, sample_topology):
    raw = "enable secret UltraSecret\nip address 200.45.112.18 255.255.255.248\nip address 192.168.1.1 255.255.255.0\n"
    from src.sanitizer import ConfigSanitizer
    san, lookup = ConfigSanitizer().sanitize(raw, sanitize_private=True)
    sess = AuditSession(
        id="sess_test_1",
        filename="fw.cfg",
        base_name="fw",
        sanitize=True,
        use_ai=True,
        raw_config=raw,
        sanitized_config=san,
        lookup_map=lookup,
        topology=sample_topology,
        math_findings=[],
        exposed_ports=[],
        report=sample_report,
        ai_error=None,
    )
    service.sessions[sess.id] = sess

    assert client.get(f"/api/session/{sess.id}").status_code == 200
    assert client.get(f"/api/session/{sess.id}/pdf").content.startswith(b"%PDF")
    assert "R-TEST" in client.get(f"/api/session/{sess.id}/markdown").text
    assert client.get(f"/api/session/{sess.id}/json").json()["resumen"]["hostname_detectado"] == "R-TEST"
    san_res = client.get(f"/api/session/{sess.id}/sanitization").json()
    assert san_res["total_ips_publicas"] == 1
    assert san_res["total_ips_privadas"] == 1
    assert "UltraSecret" not in str(san_res)


def test_demo_end_to_end_without_ai_uses_real_batfish():
    res = client.post("/api/demo/ios?sanitize=true&use_ai=false")
    assert res.status_code == 200
    body = res.json()
    assert body["hostname"] == "R-BORDE-CORP"
    assert body["ia_generada"] is False
    assert body["sanitizacion"]["ips_publicas"] > 0
    assert body["sanitizacion"]["ips_privadas"] > 0
    assert len(body["matematicos"]) >= 1
    assert len(body["exposiciones_puertos"]) >= 1
    assert len(body["zombis"]) >= 1
    assert body["hallazgos"]


def test_demo_asa_end_to_end_consolidates_open_ports_and_vectors():
    res = client.post("/api/demo/asa?sanitize=true&use_ai=false")
    assert res.status_code == 200
    body = res.json()
    assert body["hostname"] == "ASA-PERIMETRAL-CORP"
    assert len(body["exposiciones_puertos"]) >= 4
    port_findings = [h for h in body["hallazgos"] if h["categoria_problema"] == "Puertos Críticos Abiertos en WAN"]
    assert len(port_findings) == 1
    assert "SSH" in port_findings[0]["diagnostico_tecnico"]
    assert "MySQL" in port_findings[0]["diagnostico_tecnico"]
    assert len(body["hallazgos"]) <= 15
    vec = body["distribucion"]["vector"]
    assert sum(vec.values()) == len(body["hallazgos"])
    assert len(vec) <= 8

