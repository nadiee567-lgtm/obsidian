"""Edicion manual del grafo: borrar nodos/enlaces y enlazar a mano, y que persista."""
from core.modelo import Store
from core.persistencia import save_store, load_store


def _caso():
    s = Store()
    a, b, c = s.create('domain', 'example.com'), s.create('ip', '93.184.216.34'), s.create('email', 'a@example.com')
    s.relate(a, b, 'A')
    s.relate(a, c, 'mx')
    return s, a, b, c


def test_borrar_persiste(tmp_path):
    db = str(tmp_path / 'c.db')
    s, a, b, c = _caso()
    save_store(s, db)
    assert s.remove(b.id) and not s.remove(b.id)
    assert len(s.relations) == 1
    save_store(s, db)
    s2 = load_store(db)
    assert s2.get(b.id) is None and len(s2.relations) == 1 and len(s2) == 2


def test_unrelate_y_volver_a_enlazar(tmp_path):
    db = str(tmp_path / 'c.db')
    s, a, b, c = _caso()
    save_store(s, db)
    rid = next(r.id for r in s.relations if r.label == 'mx')
    assert s.unrelate(rid) and not s.unrelate(rid)
    save_store(s, db)
    assert len(load_store(db).relations) == 1
    s.relate(a, c, 'mx')            # el analista lo vuelve a enlazar: NO se pierde al guardar
    s.create('ip', '93.184.216.34')  # y si un transform re-descubre lo borrado, se queda
    s.remove(b.id)
    s.create('ip', '93.184.216.34')
    save_store(s, db)
    s2 = load_store(db)
    assert len(s2.relations) == 1 and s2.find('ip', '93.184.216.34') is not None
    assert any(r.label == 'mx' for r in s2.relations)


def test_rutas(monkeypatch):
    import obsidian_web as W
    s, a, b, c = _caso()
    monkeypatch.setattr(W, '_store', s)
    monkeypatch.setattr(W, '_ws_activo', None)
    cl = W.app.test_client()
    with cl.session_transaction() as ses:
        ses['auth'] = True
    r = cl.post('/api/v2/relation', json={'source': b.id, 'target': c.id, 'label': 'misma persona'})
    assert r.status_code == 200 and any(x.label == 'misma persona' for x in s.relations)
    assert cl.post('/api/v2/relation', json={'source': b.id, 'target': b.id}).status_code == 400
    assert cl.post('/api/v2/relation', json={'source': 'x', 'target': c.id}).status_code == 404
    assert cl.post('/api/v2/relation/delete', json={'id': r.get_json()['id']}).status_code == 200
    assert cl.post('/api/v2/relation/delete', json={'id': 'nada'}).status_code == 404
    assert cl.post('/api/v2/entity/delete', json={'id': a.id}).status_code == 200
    assert s.get(a.id) is None and not s.relations
    assert cl.post('/api/v2/entity/delete', json={'id': a.id}).status_code == 404
