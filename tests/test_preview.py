from pathlib import Path

from fastapi.testclient import TestClient

from src.web.app import app
from src.web.demo_guides import DEMO_GUIDES, guide_lines

client = TestClient(app)


def test_guide_lines_point_inside_demo_files():
    for sample_id, guide in DEMO_GUIDES.items():
        path = Path(f"snapshots/lab_cisco_vuln/configs/fw-borde-{sample_id}.cfg")
        total = len(path.read_text(encoding="utf-8").splitlines())
        hl = guide_lines(guide)
        assert hl
        assert all(1 <= ln <= total for ln in hl)


def test_preview_upload_returns_public_and_private_sanitization_counts():
    cfg = (
        "hostname FW-PREV\n"
        "enable secret TopSecret!\n"
        "interface Gi0/0\n"
        " ip address 200.45.112.18 255.255.255.248\n"
        "interface Gi0/1\n"
        " ip address 192.168.10.1 255.255.255.0\n"
    )
    res = client.post("/api/preview", files={"archivo": ("fw.cfg", cfg.encode("utf-8"), "text/plain")})
    assert res.status_code == 200
    body = res.json()
    assert body["hostname"] == "FW-PREV"
    assert body["es_config_completa"] is True
    assert body["sanitizacion"]["ips_publicas"] == 1
    assert body["sanitizacion"]["ips_privadas"] == 1
    assert body["sanitizacion"]["secretos"] == 1
    assert "TopSecret!" not in body["config_sanitizada"]
    assert "200.45.112.18" not in body["config_sanitizada"]
    assert "192.168.10.1" not in body["config_sanitizada"]


def test_preview_demo_includes_guide_and_highlights():
    res = client.get("/api/demo/ios/preview")
    assert res.status_code == 200
    body = res.json()
    assert body["guia"] is not None
    assert body["lineas_resaltadas"]
    assert body["sintaxis"]["disponible"] is True


def test_preview_rejects_oversized_or_non_utf8():
    res = client.post("/api/preview", files={"archivo": ("bad.cfg", b"\xff\xfe", "text/plain")})
    assert res.status_code == 400
