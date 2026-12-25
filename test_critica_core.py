"""Regresiones de la critica externa 25-dic (tanda 3: datos, persistencia, import/export)."""
import json
import os
import pytest
import obsidian_web as ob
from core.modelo import Store, Entity, registrable, host_tipo
from core import exportar, importar
from core.persistencia import save_store, load_store
from core.correlacion import Finding


def _demo():
    s = Store()
    a = s.create('domain', 'example.com', properties={'http_status': 200, 'registrar': 'IANA'},
                 confidence=0.7)
    a.note_provenance('crtsh')
    for t, v in [('subdomain', '_dmarc.example.com'), ('subdomain', '*.example.com'),
                 ('user', 'josé_ñ'), ('user', 'a' * 45), ('ip', '2001:db8::1'),
                 ('port', '1.2.3.4:443'), ('tech', 'nginx 1.2')]:
        s.relate(a, s.create(t, v), 'x')
    a.tag('important')
    return s


def _iguales(a, b):
    assert {(e.type, e.value) for e in a.entities} == {(e.type, e.value) for e in b.entities}
    assert len(a.relations) == len(b.relations)
    ea, eb = a.find('domain', 'example.com'), b.find('domain', 'example.com')
    assert eb.properties.get('http_status') == 200 and eb.properties.get('registrar') == 'IANA'
    assert 'important' in eb.tags and eb.confidence == ea.confidence


def test_roundtrip_json():
    s = _demo()
    b, info = importar.importar('c.json', exportar.export_json(s).encode())
    _iguales(s, b)
    assert info['saltadas'] == 0


def test_roundtrip_graphml():
    s = _demo()
    b, _ = importar.importar('c.graphml', exportar.export_graphml(s).encode())
    _iguales(s, b)


def test_roundtrip_mtgx_conserva_properties_y_procedencia():
    s = _demo()
    b, _ = importar.importar('c.mtgx', exportar.export_mtgx(s))
    _iguales(s, b)
    prov = [p.get('transform') for p in b.find('domain', 'example.com').provenance]
    assert 'crtsh' in prov


def test_import_json_basura_no_tumba_el_import():
    d = {'entities': [{'type': 'domain', 'value': 'ok.com', 'confidence': None, 'provenance': ['x'],
                       'properties': 'no-dict'},
                      {'type': 'dominio', 'value': 'x.com'}, 'no-es-dict',
                      {'type': 'ip', 'value': 5}],
         'relations': [{'source': 1}, 'x']}
    st, info = importar.importar('b.json', json.dumps(d).encode())
    e = st.find('domain', 'ok.com')
    assert e and e.confidence == 1.0 and e.provenance == [] and info['saltadas'] == 3
    e.merge(Entity('domain', 'ok.com', confidence=0.5))   # antes: TypeError con confidence None


def test_stix_ipv6_y_object_refs():
    s = _demo()
    b = json.loads(exportar.export_stix(s, [Finding('r', 'high', 'm', [s.find('port', '1.2.3.4:443').id])]))
    assert [o['type'] for o in b['objects'] if o.get('value') == '2001:db8::1'] == ['ipv6-addr']
    assert all(o.get('object_refs') for o in b['objects'] if o['type'] == 'note')


def test_autosave_no_repite_borrados(tmp_path):
    s = Store()
    es = [s.create('subdomain', f'h{i}.example.com') for i in range(50)]
    db = str(tmp_path / 'c.db')
    save_store(s, db)
    for e in es[:10]:
        s.remove(e.id)
    save_store(s, db)
    assert not s._pend_db and len(s._borradas) == 10   # _borradas se conserva para _correr_aislado
    assert len(load_store(db)) == 40


def test_explorado_string_no_se_parte_en_letras():
    x = Entity('domain', 'q.com', properties={'explorado': ['dns']})
    x.merge(Entity('domain', 'q.com', properties={'explorado': 'whois'}))
    assert x.properties['explorado'] == ['dns', 'whois']


def test_borrar_caso_borra_snapshots_y_no_resucita(tmp_path):
    from core.workspaces import Manager
    g = Manager(str(tmp_path))
    st = g.create('caso')
    st.create('domain', 'a.com')
    g.save('caso', st)
    g.snapshot('caso')
    assert g.list_snapshots('caso')
    assert g.delete('caso')
    with pytest.raises(KeyError):
        g.save('caso', st)   # el autosave de un recon en vuelo ya no recrea el .db
    assert not g.exists('caso')
    g.create('caso')
    assert g.list_snapshots('caso') == []   # el caso nuevo no hereda snapshots ajenos


def test_delete_caso_inexistente_404():
    c = ob.app.test_client()
    with c.session_transaction() as s:
        s['auth'] = True
    assert c.delete('/api/v2/workspaces', json={'name': 'no-existe-zz'}).status_code == 404


def test_run_batch_no_resucita_lo_borrado(monkeypatch):
    from core import transforms as T
    s = Store()
    seed = s.create('domain', 'example.com')
    victima = s.create('subdomain', 'borrar.example.com')

    def fake(entity, ctx):
        s.remove(victima.id)   # el analista borra mientras corre la red
        ctx.emit('subdomain', 'borrar.example.com')
        ctx.emit('subdomain', 'nuevo.example.com')
    t = T.Transform(name='zz_fake', input='domain', outputs=('subdomain',), fn=fake)
    T.REGISTRO.registrar(t)
    try:
        T.run_batch([('domain', 'example.com', 'zz_fake')], s)
    finally:
        T.REGISTRO.quitar('zz_fake')
    assert s.find('subdomain', 'borrar.example.com') is None
    assert s.find('subdomain', 'nuevo.example.com') is not None
    assert seed


def test_plugin_que_falla_a_medias_no_deja_transforms(tmp_path):
    from core.transforms import load_plugins, REGISTRO
    p = tmp_path / 'malo.py'
    p.write_text("from core.transforms import transform\n"
                 "@transform(input='domain', name='zz_medio')\n"
                 "def f(e, c): pass\n"
                 "raise SystemExit(3)\n")
    os.chmod(p, 0o600)
    errores = []
    assert load_plugins(str(tmp_path), errores=errores) == []
    assert errores and REGISTRO.by_name('zz_medio') is None


def test_key_legacy_shodan_va_a_la_boveda(monkeypatch):
    guardado = {}
    monkeypatch.setattr(ob._boveda, 'save', lambda s, v: guardado.update({s: v}))
    c = ob.app.test_client()
    with c.session_transaction() as s:
        s['auth'] = True
    assert c.post('/api/shodan/key', json={'key': 'abc123'}).status_code == 200
    assert guardado == {'shodan': 'abc123'}


def test_enlace_de_busqueda_no_se_pivota():
    from core.transforms import en_alcance
    seed = Entity('user', 'alice')
    u = Entity('url', 'https://vk.com/alice', tags={'search-link'})
    assert not en_alcance(seed, u)


@pytest.mark.parametrize('h,reg,tipo', [('foo.github.io', 'foo.github.io', 'domain'),
                                         ('a.foo.github.io', 'foo.github.io', 'subdomain'),
                                         ('x.example.co.uk', 'example.co.uk', 'subdomain'),
                                         ('b.s3.amazonaws.com', 'b.s3.amazonaws.com', 'domain'),
                                         ('www2.example.com', 'example.com', 'subdomain')])
def test_sufijos_privados(h, reg, tipo):
    assert registrable(h) == reg and host_tipo(h) == tipo


def test_vault_markdown_escapa_valores_del_objetivo():
    s = Store()
    s.create('domain', 'x.com', properties={'txt': 'a` ![](http://evil/x.png) `b'})
    files = exportar.export_obsidian_vault(s, [], 0, {'workspace': 'c'})
    nota = next(v for k, v in files.items() if 'x.com' in k)
    assert '![](http://evil' not in nota


def test_422_solo_si_el_fallo_es_de_entrada():
    try:
        exec(compile("raise TypeError('x')", ob.__file__, 'exec'))
    except TypeError as e:
        assert ob._error_de_entrada(e)   # nacio en obsidian_web.py
    try:
        json.loads(None)
    except TypeError as e:
        assert not ob._error_de_entrada(e)   # nacio en una libreria: fallo interno -> 500


def test_webhook_no_corre_playbook_activo_sin_permiso(monkeypatch):
    monkeypatch.setattr(ob, '_webhook_token', lambda: 'x' * 20)
    c = ob.app.test_client()
    r = c.post('/api/v2/webhook/run', json={'playbook': 'bug_bounty', 'value': 'example.com'},
               headers={'X-OBSIDIAN-Token': 'x' * 20})
    assert r.status_code == 400 and 'ACTIVE' in r.get_json()['error']
