"""Analyst workstation shell: structural and responsive UI contract.

Assertions cover layout hierarchy rather than only theme colors. Real desktop
and mobile geometry is additionally exercised in Chromium browser CI.
"""
from fastapi.testclient import TestClient
from backend.main import app


def test_navigation_is_persistent_analyst_rail_not_old_horizontal_hero():
    client=TestClient(app)
    page=client.get("/")
    assert page.status_code==200
    html=page.text
    assert 'class="site-header ops-sidebar"' in html
    assert 'class="ops-sidebar-top"' in html
    assert 'class="header-end ops-sidebar-bottom"' in html
    assert 'class="global-nav"' in html
    assert 'class="hub-banner ops-pagebar"' in html
    assert 'class="hub-intro ops-intro"' in html
    assert 'id="overview-heading">Security overview' in html
    for view in ("overview","soc","network","ingestion","fraud","intelligence","incident"):
        assert f'data-view="{view}"' in html
    assert html.count('class="ops-nav-icon"') == 7
    assert '<link rel="stylesheet" href="/ops.css">' in html
    assert html.index('href="/ops.css"') > html.index('href="/glass.css"')


def test_real_workstation_layout_css_is_responsive_and_low_noise():
    result=TestClient(app).get("/ops.css")
    assert result.status_code==200
    css=result.text
    for marker in (
        '.site>.site-header.ops-sidebar',
        '#main,.site>.footer{margin-left:var(--ops-rail-width)',
        '.site-header .global-nav .nav-link',
        '.hub-intro.ops-intro h1',
        '.hub-visual-grid',
        '@media(max-width:930px)',
        '@media(max-width:560px)',
        'prefers-reduced-transparency:reduce',
        'background:var(--ops-surface)',
    ):
        assert marker in css
    assert 'linear-gradient(' not in css
    assert 'radial-gradient(' not in css
    assert '@keyframes' not in css
    assert 'url(' not in css
    assert 'animation:' not in css


def test_existing_research_safeguards_and_chart_endpoints_preserved():
    client=TestClient(app)
    html=client.get("/").text
    for marker in (
        'id="hub-timeline-chart"',
        'id="hub-severity-chart"',
        'id="hub-status-chart"',
        'id="hub-recent"',
        'id="local-auth-badge"',
        'id="hub-key"',
        'id="soc-key"',
        'id="capture-file"',
        'id="network-json"',
    ):
        assert marker in html
    assert 'RESEARCH ONLY' in html
    js=client.get("/app.js").text
    assert '/api/v1/soc/analytics?days=' in js
    assert '/api/v1/auth/local-bootstrap' in js
    assert 'Math.random' not in js
