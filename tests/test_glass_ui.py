"""Red/black glass design contract; independent of SOC model/data."""
from pathlib import Path
import re
from fastapi.testclient import TestClient
from backend.main import app


def test_glass_theme_is_served_on_all_workspaces_without_external_assets():
    client = TestClient(app)
    index = client.get("/")
    assert index.status_code == 200
    html = index.text
    assert '<link rel="stylesheet" href="/styles.css">' in html
    assert '<link rel="stylesheet" href="/glass.css">' in html
    assert html.index("/glass.css") > html.index("/styles.css")
    assert 'content="#0b0b0f"' in html
    for name in ("overview","network","ingestion","soc","fraud","intelligence","incident"):
        assert f'id="{name}"' in html
    assert 'id="hub-status-chart"' in html
    assert 'id="hub-case-total"' in html
    assert 'id="hub-severity-chart"' in html
    assert 'id="hub-timeline-chart"' in html
    css = client.get("/glass.css")
    assert css.status_code == 200
    assert "--red:#f04454" in css.text
    assert "--lime:#f04454" in css.text  # old code token retained, new palette
    assert "--glass:rgba(" in css.text
    assert "backdrop-filter:blur(7px)" in css.text
    assert "prefers-reduced-transparency" in css.text
    assert "prefers-reduced-motion" in css.text
    assert ".workspace-header" in css.text
    assert ".hub-case-donut" in css.text
    assert "#d2ff00" not in css.text
    # No non-data gradient backgrounds are introduced by the theme.
    assert "linear-gradient(" not in css.text
    assert "radial-gradient(" not in css.text
    assert "repeating-linear-gradient(" not in css.text


def test_real_pie_source_and_safe_empty_state():
    client = TestClient(app)
    script = client.get("/app.js").text
    assert "function renderHubStatusPie(data)" in script
    assert "data.by_status[status.name]" in script
    assert "data.by_severity[item.name]" in script
    assert "byId('hub-case-total').textContent = total.toLocaleString()" in script
    assert "byId('hub-case-total')" in script
    assert "chart.style.background = slices.length ? 'conic-gradient('" in script
    assert "byId('hub-status-chart').style.background = '#28242b'" in script
    assert "Math.random" not in script
    assert "setInterval(" not in script


def test_glass_theme_avoids_remote_images_and_heavy_css_animation():
    css = (Path(__file__).resolve().parents[1] / "frontend" / "glass.css").read_text()
    assert "@import" not in css
    assert "url(" not in css
    assert "animation:" not in css.replace("animation:none!important", "")
    assert "blur(30px)" not in css
    assert "backdrop-filter:none" in css
