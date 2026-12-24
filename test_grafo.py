from core.modelo import Store
from core import grafo


def _caso():
    s = Store()
    a = s.create('domain', 'a.com'); b = s.create('domain', 'b.com')
    ip = s.create('ip', '1.2.3.4'); em = s.create('email', 'x@a.com')
    sola = s.create('user', 'solitario')
    s.relate(a.id, ip.id, 'A'); s.relate(b.id, ip.id, 'A'); s.relate(a.id, em.id, 'email')
    ip.note_provenance('resolve', a.id)
    return s, a, b, ip, em, sola


def test_convergencia_misma_ip_dos_dominios():
    s, a, b, ip, *_ = _caso()
    c = grafo.convergencias(s)
    assert c[0]['id'] == ip.id and {d['id'] for d in c[0]['desde']} == {a.id, b.id}


def test_camino_cruza_la_ip():
    s, a, b, ip, em, sola = _caso()
    assert [x['id'] for x in grafo.camino(s, em.id, b.id)] == [em.id, a.id, ip.id, b.id]
    assert grafo.camino(s, a.id, sola.id) == []
    assert grafo.camino(s, a.id, 'no-existe') == []


def test_sin_explorar_omite_usados_y_sin_modulos():
    s, a, b, ip, em, sola = _caso()
    ids = {x['id'] for x in grafo.sin_explorar(s, lambda e: 0 if e.type == 'email' else 3)}
    assert a.id not in ids          # ya se uso como input
    assert em.id not in ids         # sin modulos
    assert {b.id, ip.id, sola.id} <= ids


def test_islas_y_hubs():
    s, a, b, ip, em, sola = _caso()
    i = grafo.insights(s, lambda e: 1)
    assert i['total_islas'] == 2 and i['islas'][0]['tamano'] == 4
    assert {h['id'] for h in i['hubs']} == {a.id, ip.id}


def test_sin_explorar_intercala_tipos():
    s = Store()
    for i in range(30):
        s.create('subdomain', f's{i}.a.com')
    s.create('email', 'x@a.com')
    tipos = [x['type'] for x in grafo.sin_explorar(s, lambda e: 1, n=5)]
    assert 'email' in tipos and len(tipos) == 5



def test_emit_descarta_basura_pero_no_subdominios_reales():
    from core.transforms import Context
    s = Store(); seed = s.create('domain', 'ex.com')
    ctx = Context(s, seed, 'prueba')
    assert ctx.emit('domain', '[Timeout 10s]') is None
    assert ctx.emit('subdomain', '_dmarc.ex.com') is not None
    assert ctx.emit('ip', 'no-es-ip') is None
    assert ctx.emit('user', 'ñandú') is not None
