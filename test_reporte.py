"""Tests for the HTML report generator (F7 step 93).

Run:  ../.venv/bin/python -m pytest test_reporte.py -q
"""
from core.modelo import Store
from core.correlacion import Finding
from core.reporte import generate_report


def _store_demo():
    store = Store()
    d = store.create('domain', 'target.com', properties={'org': 'ACME'})
    ip = store.create('ip', '93.184.216.34', properties={'country': 'US'})
    ip.tag('threat-listed')
    store.relate(d.id, ip.id, 'resuelve')
    return store, d, ip


def test_report_has_sections():
    store, d, ip = _store_demo()
    h = [Finding('ip-listed', 'high', 'IP en feed de amenazas', [ip.id])]
    html = generate_report(store, findings=h, score=20,
                           meta={'workspace': 'caso-1', 'target': 'target.com'})
    for txt in ('Risk summary', 'Findings', 'Entity inventory',
                'target.com', '93.184.216.34', 'ip-listed', '20/100', 'caso-1'):
        assert txt in html, f'missing from the report: {txt}'


def test_report_no_findings():
    store, _, _ = _store_demo()
    html = generate_report(store, findings=[], score=0)
    assert 'No risks detected' in html
    assert '0/100' in html


def test_report_empty_store():
    html = generate_report(Store(), findings=[], score=0)
    assert 'No entities' in html


def test_report_escapes_xss():
    """Raw target data with a payload → must come out escaped, never executable."""
    store = Store()
    store.create('domain', 'malo.com',
              properties={'nota': '<script>alert(1)</script>'})
    h = [Finding('r', 'critical', 'injection <img src=x onerror=alert(1)>', [])]
    html = generate_report(store, findings=h, score=40)
    assert '<script>alert(1)</script>' not in html
    assert '&lt;script&gt;' in html
    assert '<img src=x onerror' not in html
    assert '&lt;img src=x' in html


def test_report_embedded_graph():
    store, d, ip = _store_demo()
    html = generate_report(store, findings=[], score=0, vis_js='/*VISLIB*/')
    assert 'Relationship graph' in html
    assert '/*VISLIB*/' in html
    assert 'vis.Network' in html
    assert d.id in html and ip.id in html


def test_report_grafo_no_cierra_script():
    """Valor del objetivo con '</script>' no debe escapar del bloque del grafo."""
    s = Store()
    s.create('tech', '</script><script>alert(1)</script>')
    html = generate_report(s, vis_js='/*vis*/')
    bloque = html.split('new vis.DataSet(', 1)[1].split('</script>', 1)[0]
    assert 'alert(1)' in bloque and '<script>alert' not in html
