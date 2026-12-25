"""Resolucion de identidad: agrupa user/email/person con evidencia; enlazar no destruye."""
from core.identidad import resolver, enlazar
from core.modelo import Store


def _caso():
    s = Store()
    u = s.create('user', 'ana_lopez')
    e1 = s.create('email', 'ana.lopez+x@gmail.com')
    e2 = s.create('email', 'analopez@example.org')
    p = s.create('person', 'Ana López')
    s.create('email', 'info@example.org')          # buzon de rol: nunca agrupa
    s.create('user', 'admin')
    otro = s.create('user', 'zeta99')
    return s, u, e1, e2, p, otro


def test_agrupa_por_forma_y_explica():
    s, u, e1, e2, p, otro = _caso()
    gs = resolver(s)
    assert len(gs) == 1
    g = gs[0]
    assert set(g['ids']) == {u.id, e1.id, e2.id, p.id} and g['confianza'] >= 0.5
    assert any('email local part = username' in x for x in g['evidencia'])
    assert any('name matches' in x for x in g['evidencia'])
    assert otro.id not in g['ids']


def test_relacion_en_el_grafo_cuenta():
    s = Store()
    u = s.create('user', 'octocat')
    e = s.create('email', 'mona@nowhere.com')     # forma distinta, pero un transform la saco del user
    s.relate(u, e, 'git commit')
    gs = resolver(s)
    assert gs and set(gs[0]['ids']) == {u.id, e.id} and gs[0]['confianza'] == 0.7


def test_solo_personas_o_formas_cortas_no_agrupan():
    s = Store()
    s.create('person', 'Ana Lopez')
    s.create('person', 'Ana  López')               # 2 personas iguales sin user/email: no es caso
    s.create('user', 'bob')
    s.create('email', 'bob@x.com')                 # < 4 letras: demasiado ambiguo
    assert resolver(s) == []


def test_enlazar_crea_persona_y_es_reversible():
    s = Store()
    u = s.create('user', 'ana_lopez')
    e = s.create('email', 'ana_lopez@example.org')
    g = resolver(s)[0]
    out = enlazar(s, g['ids'])
    ancla = s.get(out['persona'])
    assert ancla.type == 'person' and ancla.properties.get('identidad_sintetica') and out['enlaces'] == 2
    assert {r.label for r in s.relations} == {'same identity'} and s.get(u.id) and s.get(e.id)
    for r in list(s.relations):                    # deshacer = borrar los enlaces
        s.unrelate(r.id)
    assert s.get(u.id) and s.get(e.id)


def test_enlazar_usa_la_persona_existente():
    s, u, e1, e2, p, _ = _caso()
    out = enlazar(s, [u.id, e1.id, p.id, 'no-existe'])
    assert out['persona'] == p.id and out['enlaces'] == 2


def test_rutas(monkeypatch):
    import obsidian_web as W
    s, u, e1, *_ = _caso()
    monkeypatch.setattr(W, '_store', s)
    monkeypatch.setattr(W, '_ws_activo', None)
    cl = W.app.test_client()
    with cl.session_transaction() as ses:
        ses['auth'] = True
    g = cl.get('/api/v2/identities').get_json()['grupos'][0]
    r = cl.post('/api/v2/identities/link', json={'ids': g['ids']})
    assert r.status_code == 200 and r.get_json()['enlaces'] == 3
    assert cl.post('/api/v2/identities/link', json={'ids': [u.id]}).status_code == 400
    assert cl.post('/api/v2/identities/link', json={'ids': 'x'}).status_code == 400
