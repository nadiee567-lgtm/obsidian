"""Motor YAML v2: operadores, condiciones sobre vecinos, agregacion y paquete por defecto."""
from core import correlacion as C
from core.modelo import Store


def _reglas(txt):
    specs, errores = C.parse_yaml_rules(txt)
    assert not errores, errores
    return specs


def _rules(store, txt):
    return [f for f in C.correlate(store, yaml_rules=_reglas(txt)) if f.rule.startswith('t-')]


def test_operadores_tags_y_propiedades():
    s = Store()
    a = s.create('subdomain', 'dev.example.com', properties={'http_status': 503, 'server': 'nginx/1.2'})
    a.tag('http-live')
    b = s.create('subdomain', 'www2.example.com', properties={'http_status': 200})
    b.tag('http-live', 'discarded')
    txt = """
- name: t-dev
  when:
    type: [subdomain]
    value_regex: '^dev\\.'
    tags_any: [http-live, x]
    not_tags: [discarded]
    properties:
      - {name: http_status, op: gte, value: 500}
      - {name: server, op: regex, value: 'nginx/1\\.'}
      - {name: nada, op: exists, value: false}
"""
    hs = _rules(s, txt)
    assert [h.entities for h in hs] == [[a.id]]
    assert not _rules(s, txt.replace('gte, value: 500', 'lte, value: 100'))


def test_related_vecinos_en_ambas_direcciones():
    s = Store()
    d = s.create('domain', 'example.com')
    d.tag('spoofable')
    e1 = s.create('email', 'a@example.com')
    e2 = s.create('email', 'b@example.com')
    s.relate(d, e1, 'email')
    s.relate(e2, d, 'email')        # direccion inversa tambien cuenta
    txt = """
- name: t-rel
  message: "{value} pivot"
  when:
    type: domain
    tag: spoofable
    related: {type: email, tags_any: [leaked], min: 2}
"""
    assert not _rules(s, txt)
    e1.tag('leaked')
    assert not _rules(s, txt)       # solo 1 de 2
    e2.tag('leaked')
    hs = _rules(s, txt)
    assert len(hs) == 1 and hs[0].message == 'example.com pivot'


def test_agregacion_group_by_y_min_count():
    s = Store()
    for i in range(4):
        s.create('subdomain', f's{i}.example.com', properties={'ip': '1.2.3.4' if i < 3 else '5.6.7.8'})
    txt = """
- name: t-grupo
  severity: low
  message: "{count} en {value}: {values}"
  when: {type: subdomain}
  group_by: ip
  min_count: 3
"""
    hs = _rules(s, txt)
    assert len(hs) == 1 and hs[0].message.startswith('3 en 1.2.3.4:') and len(hs[0].entities) == 3
    # sin group_by: un solo grupo con todo
    hs = _rules(s, txt.replace('  group_by: ip\n', '').replace('min_count: 3', 'min_count: 4'))
    assert len(hs) == 1 and '4 en *' in hs[0].message


def test_validacion_reporta_errores():
    specs, err = C.parse_yaml_rules("""
- {name: a, when: {value_regex: '('}}
- {name: b, when: {properties: [{name: x, op: raro}]}}
- {name: c, when: {properties: [{op: eq}]}}
- {name: d, min_count: muchos}
- {name: ok, when: {tag: x}}
""")
    assert [s['name'] for s in specs] == ['ok'] and len(err) == 4
    assert C.parse_yaml_rules('{a: 1}')[1]          # no es lista
    assert C.parse_yaml_rules('[: :')[1]            # ilegible


def test_paquete_por_defecto_carga_y_dispara():
    assert len(C._PACK_RULES) >= 22
    nombres = [r['name'] for r in C._PACK_RULES]
    assert len(nombres) == len(set(nombres))
    s = Store()
    cve = s.create('cve', 'CVE-2021-44228')
    cve.tag('actively-exploited', 'high-exploit-probability')
    for i in range(3):
        s.create('email', f'u{i}@example.com').tag('leaked')
    reglas = {f.rule for f in C.correlate(s, yaml_rules=[])}
    assert 'cve-actively-exploited' in reglas and 'mass-leak' in reglas
    assert 'cve-high-epss' not in reglas            # not_tags evita el duplicado


def test_paquete_sin_duplicar_reglas_python():
    """Ningun tag que ya cubre una regla Python debe disparar tambien en el paquete."""
    s = Store()
    s.create('subdomain', 'a.example.com').tag('takeover', 'login-panel', 'phishing')
    pack = {r['name'] for r in C._PACK_RULES}
    assert not pack & {f.rule for f in C.correlate(s, yaml_rules=[])}


def test_api_rules(monkeypatch, tmp_path):
    import obsidian_web as W
    monkeypatch.setattr(W, '_RULES_FILE', str(tmp_path / 'reglas.yaml'))
    monkeypatch.setattr(C, '_YAML_RULES', [])
    cl = W.app.test_client()
    with cl.session_transaction() as ses:
        ses['auth'] = True
    r = cl.post('/api/v2/rules', json={'yaml': "- {name: ok, when: {tag: x}}\n- {name: mal, when: {value_regex: '('}}\n"})
    j = r.get_json()
    assert r.status_code == 200 and j['cargadas'] == 1 and len(j['errores']) == 1
    bueno = (tmp_path / 'reglas.yaml').read_text()
    # todo invalido -> 400 y NO pisa el archivo bueno
    r = cl.post('/api/v2/rules', json={'yaml': '[: :'})
    assert r.status_code == 400 and (tmp_path / 'reglas.yaml').read_text() == bueno
    j = cl.get('/api/v2/rules').get_json()
    assert j['yaml'] == bueno and 'exposed-secret' in j['paquete'] and j['reglas'][0]['name'] == 'ok'
    assert cl.post('/api/v2/rules', json={'yaml': 5}).status_code == 400


def test_regex_larga_rechazada_y_regla_sin_nombre_no_truena():
    _, err = C.parse_yaml_rules("- {name: x, when: {value_regex: '" + 'a' * 301 + "'}}")
    assert err and 'too long' in err[0]
    s = Store(); s.create('domain', 'x.com')
    assert any(f.rule == 'ok' for f in C.correlate(s, yaml_rules=[{'when': {}}, {'name': 'ok', 'when': {'type': 'domain'}}]))
