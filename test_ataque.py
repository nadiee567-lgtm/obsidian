"""Rutas de ataque + MITRE ATT&CK."""
from core.ataque import rutas, tecnicas, POR_REGLA, TECNICAS, RUTAS
from core.correlacion import Finding, correlate
from core.modelo import Store


def F(rule, sev='high', ents=('x',)):
    return Finding(rule, sev, f'{rule} msg', list(ents))


def test_todas_las_tecnicas_existen_en_la_tabla():
    usadas = {t for ts in POR_REGLA.values() for t in ts}
    assert usadas <= set(TECNICAS)
    t = tecnicas('subdomain-takeover')[0]
    assert t['id'] == 'T1584.001' and t['url'].endswith('/T1584/001/')


def test_reglas_de_las_rutas_existen():
    """Cada regla usada en una ruta debe tener mapeo MITRE (si no, es un typo)."""
    for _, _, etapas in RUTAS:
        for _, reglas in etapas:
            assert reglas <= set(POR_REGLA), reglas - set(POR_REGLA)


def test_ruta_completa_y_parcial():
    rs = rutas([F('domain-spoofable', 'medium'), F('email-leaked'), F('login-exposed', 'critical')])
    r = next(x for x in rs if x['id'] == 'phishing-to-account')
    assert r['complete'] and r['severity'] == 'critical' and r['stages_hit'] == 3
    assert 'T1566 Phishing' in r['steps'][0]['techniques']
    assert rs[0]['severity'] == 'critical'
    parcial = rutas([F('domain-spoofable', 'medium'), F('email-leaked', 'medium')])
    p = next(x for x in parcial if x['id'] == 'phishing-to-account')
    assert not p['complete'] and p['severity'] == 'medium'


def test_un_hallazgo_solo_no_es_ruta():
    # software-eol esta en 2 etapas de exploit-public, spoofable-with-leaks en 2 de phishing
    assert rutas([F('software-eol')]) == []
    assert rutas([F('spoofable-with-leaks')]) == []
    assert rutas([]) == []


def test_correlate_pone_mitre_y_yaml_puede_agregar():
    s = Store()
    s.create('subdomain', 'a.example.com').tag('takeover', 'custom')
    reglas = [{'name': 'mia', 'severity': 'low', 'mitre': ['T1595'], 'when': {'tag': 'custom'}}]
    hs = {h.rule: h for h in correlate(s, yaml_rules=reglas)}
    assert hs['subdomain-takeover'].mitre == ['T1584.001'] and hs['mia'].mitre == ['T1595']
    assert 'mitre' in hs['mia'].to_dict()


def test_reporte_y_api(monkeypatch):
    from core.reporte import generate_report
    s = Store()
    e = s.create('email', 'a@example.com'); e.tag('leaked')
    s.create('subdomain', 'login.example.com').tag('login-panel')
    hs = correlate(s, yaml_rules=[])
    html = generate_report(s, hs, 50)
    assert 'Attack paths' in html and 'Leaked or hardcoded credentials' in html and 'T1078' in html
    import obsidian_web as W
    monkeypatch.setattr(W, '_store', s)
    cl = W.app.test_client()
    with cl.session_transaction() as ses:
        ses['auth'] = True
    paths = cl.get('/api/v2/attack_paths').get_json()['paths']
    assert any(p['id'] == 'leaked-creds' for p in paths)


def test_toda_regla_conocida_tiene_remediacion():
    import re
    from core import correlacion as C
    from core.remediacion import POR_REGLA as REM
    src = open(C.__file__, encoding='utf-8').read()
    reglas = set(re.findall(r"Finding\('([a-z0-9-]+)'", src)) | {t[1] for t in C._TAGS_HOST}
    reglas |= {r['name'] for r in C._PACK_RULES}
    assert not reglas - set(REM), sorted(reglas - set(REM))


def test_reporte_pentest_secciones_y_evidencia():
    from core.reporte import generate_report
    s = Store()
    e = s.create('email', 'a@example.com'); e.tag('leaked'); e.sources.add('breaches_xon')
    s.create('subdomain', 'login.example.com').tag('login-panel')
    hs = correlate(s, yaml_rules=[])
    html = generate_report(s, hs, 50, {'target': 'example.com'})
    for sec in ('Executive summary', 'Attack paths', 'Remediation plan', 'Fix:', 'via breaches_xon'):
        assert sec in html, sec
    assert html.index('Executive summary') < html.index('Attack paths') < html.index('Remediation plan')
    assert 'enforce MFA' in html and 'now (24-72 h)' in html
    vacio = generate_report(Store(), [], 0)
    assert 'No risks were detected' in vacio and 'Nothing to remediate' in vacio


def test_stix_incluye_attack_patterns():
    import json
    from core.exportar import export_stix
    s = Store()
    s.create('subdomain', 'a.example.com').tag('takeover')
    e = s.create('email', 'x@example.com'); e.tag('leaked')
    hs = correlate(s, yaml_rules=[])
    b = json.loads(export_stix(s, hs))
    aps = [o for o in b['objects'] if o['type'] == 'attack-pattern']
    ids = {o['external_references'][0]['external_id'] for o in aps}
    assert {'T1584.001', 'T1589.001'} <= ids and len(aps) == len(ids)       # uno por tecnica
    nota = next(o for o in b['objects'] if o['type'] == 'note' and 'takeover' in o['abstract'])
    ap = next(o for o in aps if o['external_references'][0]['external_id'] == 'T1584.001')
    assert ap['id'] in nota['object_refs'] and ap['kill_chain_phases'][0]['phase_name'] == 'resource-development'


def test_ruta_completa_de_puros_low_no_es_high():
    rs = rutas([F('dangling-dns', 'low'), F('weak-security-headers', 'low')])
    r = next(x for x in rs if x['id'] == 'subdomain-takeover')
    assert r['complete'] and r['severity'] == 'medium'
