import re
from pathlib import Path

from fastapi.testclient import TestClient

from src.web.app import app

HTML = Path("src/web/templates/index.html").read_text(encoding="utf-8")
JS = Path("src/web/static/js/app.js").read_text(encoding="utf-8")


def test_only_two_tabs_exist_hallazgos_and_reporte():
    tab_buttons = re.findall(r'data-tab="([^"]+)"[^>]*role="tab"|role="tab"[^>]*data-tab="([^"]+)"', HTML)
    ids = [a or b for a, b in tab_buttons]
    assert ids == ["hallazgos", "reporte"]
    assert 'id="panel-hallazgos"' in HTML
    assert 'id="panel-reporte"' in HTML
    assert "whatif" not in HTML.lower()
    assert "herramientas batfish" not in HTML.lower()
    assert "rollback" not in HTML.lower()
    assert "remediación .cli" not in HTML.lower()


def test_all_html_ids_are_unique():
    ids = re.findall(r'\bid="([^"]+)"', HTML)
    assert len(ids) == len(set(ids)), f"IDs duplicados: {[i for i in ids if ids.count(i) > 1]}"


def test_every_static_id_referenced_by_js_exists_in_html():
    html_ids = set(re.findall(r'\bid="([^"]+)"', HTML))
    # IDs creados dinámicamente dentro de innerHTML en app.js
    dynamic_ids = set(re.findall(r'id=\\"([^"\\]+)\\"|id="([^"]+)"', JS))
    known = html_ids | {a or b for a, b in dynamic_ids}
    refs = set(re.findall(r"\$\('([^']+)'\)", JS))
    missing = sorted(r for r in refs if r not in known)
    assert not missing, f"IDs referenciados por JS inexistentes: {missing}"


def test_assets_served():
    client = TestClient(app)
    assert client.get("/").status_code == 200
    assert client.get("/static/js/app.js").status_code == 200
    assert client.get("/static/css/styles.css").status_code == 200


def test_results_and_stages_classes_match_css():
    css = Path("src/web/static/css/styles.css").read_text(encoding="utf-8")
    assert "#results.visible {" in css
    assert ".stages.active {" in css
    assert "$('results').classList.add('visible')" in JS
    assert "$('stages').classList.add('active')" in JS
    assert "$('results').classList.add('show')" not in JS
    assert "$('stages').classList.add('show')" not in JS

