from src.report_builder import ReportBuilder
from src.sanitizer import ConfigSanitizer


def test_report_builder_generates_md_pdf_json_without_cli(tmp_path, sample_report, sample_topology):
    # Enmascarar IP pública y privada y comprobar que se restauran en los entregables
    lookup = {
        "ip_mappings": {"192.0.2.10": "200.45.112.18"},
        "private_ip_mappings": {"100.112.1.1": "192.168.1.1"},
        "private_prefix_mappings": {"100.112.1.": "192.168.1."},
        "private_prefix16_mappings": {},
        "net_mappings": {},
        "secret_mappings": {"<REDACTED_SECRET_1>": "RealPass99"},
    }
    san_report = type(sample_report).model_validate_json(
        ConfigSanitizer.apply_lookup(sample_report.model_dump_json(), lookup)
    )
    builder = ReportBuilder(tmp_path)
    paths = builder.generate_all(san_report, sample_topology, lookup, base_name="fw_test")

    assert set(paths.keys()) == {"markdown", "json", "pdf"}
    assert paths["markdown"].exists()
    assert paths["json"].exists()
    assert paths["pdf"].exists()
    assert not list(tmp_path.glob("*.cli"))

    md = paths["markdown"].read_text(encoding="utf-8")
    assert "200.45.112.18" in md
    assert "192.168.1.0/24" in md
    assert "192.0.2.10" not in md
    assert "100.112.1." not in md
    assert "Conclusión Ejecutiva y Plan de Remediación Profesional (IA)" in md
    assert "Qué Vulnerabilidades Atacar Primero" in md
    assert "Plan de Remediación en 4 Fases" in md
    assert "configure terminal" not in md.lower()
    assert "rollback" not in md.lower()
