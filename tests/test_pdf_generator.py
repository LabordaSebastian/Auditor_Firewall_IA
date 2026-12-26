from src.pdf_generator import build_pdf


def test_pdf_is_valid_with_ai_plan_and_no_cli(sample_report, sample_topology):
    data = build_pdf(sample_report, sample_topology)
    assert data.startswith(b"%PDF")
    assert len(data) > 2000


def test_pdf_is_valid_without_ai_plan(sample_report, sample_topology):
    sample_report.analisis_ia = None
    data = build_pdf(sample_report, sample_topology)
    assert data.startswith(b"%PDF")
    assert len(data) > 1500
