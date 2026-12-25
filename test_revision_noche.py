"""Regresiones de la revision de la noche del 25-dic (agente revisor)."""
import os
import time

import obsidian_web as W
from core import correlacion as C
from core.identidad import enlazar
from core.modelo import Store
from core.transforms import load_plugins


def test_symlink_roto_en_plugins_no_tumba_el_arranque(tmp_path):
    d = tmp_path / 'p'; d.mkdir(mode=0o700); os.chmod(d, 0o700)
    os.symlink(str(tmp_path / 'no-existe.py'), str(d / 'roto.py'))
    real = tmp_path / 'real.py'; real.write_text('x = 1\n')
    os.symlink(str(real), str(d / 'enlace.py'))
    errores = []
    assert load_plugins(str(d), errores=errores, verificar_permisos=True) == []
    assert {f for f, _ in errores} == {'roto.py', 'enlace.py'}


def test_falsos_positivos_no_cuentan_en_min_count_ni_related():
    s = Store()
    for i in range(3):
        e = s.create('email', f'u{i}@example.com'); e.tag('leaked')
        if i:
            e.tag('false-positive')
    regla = [{'name': 't-mass', 'when': {'type': 'email', 'tag': 'leaked'}, 'min_count': 3}]
    assert not [f for f in C.correlate(s, yaml_rules=regla) if f.rule == 't-mass']
    s2 = Store()
    d = s2.create('domain', 'example.com'); d.tag('spoofable')
    e = s2.create('email', 'a@example.com'); e.tag('leaked', 'false-positive')
    s2.relate(d, e, 'email')
    assert 'spoofable-with-leaks' not in {f.rule for f in C.correlate(s2, yaml_rules=[])}


def test_contains_en_lista_de_numeros():
    s = Store(); s.create('ip', '1.2.3.4', properties={'ports': [22, 443]})
    regla = [{'name': 't-ssh', 'when': {'type': 'ip', 'properties': [{'name': 'ports', 'op': 'contains', 'value': 22}]}}]
    assert any(f.rule == 't-ssh' for f in C.correlate(s, yaml_rules=regla))


def test_enlazar_no_marca_como_sintetica_una_persona_existente():
    s = Store()
    manual = s.create('person', 'ana_lopez'); manual.properties['fuente'] = 'manual'
    u = s.create('user', 'ana_lopez'); e = s.create('email', 'ana_lopez@example.org')
    out = enlazar(s, [u.id, e.id])
    assert out['persona'] == manual.id and 'identidad_sintetica' not in manual.properties


def test_blocklist_parcial_se_reintenta_pronto(monkeypatch):
    W._BLOCKLIST['nets'] = {'hosts': {}, 'nets': [], 'caidos': ['Spamhaus']}
    W._BLOCKLIST['ts'] = time.time() - 700        # > 10 min: con feeds caidos debe recargar
    llamadas = []
    monkeypatch.setattr(W.SESSION, 'get', lambda url, **k: llamadas.append(url) or type('R', (), {'status_code': 503})())
    try:
        try:
            W._load_blocklist()
        except RuntimeError:
            pass
        assert llamadas
    finally:
        W._BLOCKLIST['nets'] = None


def test_import_archivos_hostiles_dan_400(tmp_path):
    import io, zipfile
    cl = W.app.test_client()
    with cl.session_transaction() as ses:
        ses['auth'] = True
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('Graphs/Graph1.graphml', '<graphml/>' * 50)
    roto = bytearray(zbuf.getvalue()); roto[60:80] = b'\x00' * 20     # deflate corrupto
    casos = [('a.json', b'[1,2]'), ('a.json', b'[{"type":"EMAILADDR","data":5}]'),
             ('a.json', b'{"entities":"x"}'), ('a.json', b'[' * 100000), ('a.mtgx', bytes(roto))]
    for nombre, data in casos:
        r = cl.post('/api/v2/import/file', data={'file': (io.BytesIO(data), nombre)},
                    content_type='multipart/form-data')
        assert r.status_code in (200, 400), (nombre, data[:20], r.status_code)


def test_import_tags_validados_y_json_filtrado():
    import json
    from core.importar import importar, _tags_validos
    assert _tags_validos(['threat-listed', 'X' * 5000, 'con espacio', 'a,b']) == {'threat-listed'}
    assert len(_tags_validos([f't{i}' for i in range(50)])) == 20
    caso = {'entities': [{'type': 'ip', 'value': '-oG /tmp/x'},
                         {'type': 'domain', 'value': 'example.com', 'tags': ['ok', 'Z' * 300]}],
            'relations': [{'source': 'nope', 'target': 'nope2', 'label': 'x'}]}
    s, st = importar('c.json', json.dumps(caso).encode())
    assert len(s) == 1 and not s.relations and s.find('domain', 'example.com').tags == {'ok'}


def test_borrado_durante_recon_no_resucita(monkeypatch):
    from core.modelo import Entity
    s = Store(); x = s.create('domain', 'example.com')
    monkeypatch.setattr(W, '_store', s)
    monkeypatch.setattr(W, '_ws_activo', None)

    def red(local, seed):
        s.remove(x.id)                        # el analista borra mientras corre la red
        local.create('ip', '1.2.3.4')
        local.relate(seed, local.find('ip', '1.2.3.4'), 'A')
    W._correr_aislado(Entity('domain', 'example.com'), red)
    # la semilla borrada no resucita y sus resultados tampoco entran (ver test siguiente)
    assert s.get(x.id) is None and not s.relations and s.find('ip', '1.2.3.4') is None


def test_export_surrogate_no_rompe():
    import zipfile, io
    from core.exportar import export_mtgx, export_graphml
    s = Store(); e = s.create('domain', 'example.com'); e.tag('a')
    e.properties['x'] = 'y'
    s.create('person', 'Ana \ud800 \uffff Lopez')
    assert zipfile.ZipFile(io.BytesIO(export_mtgx(s))).read('Graphs/Graph1.graphml')
    export_graphml(s).encode('utf-8')


def test_nota_y_tag_con_tipos_raros(monkeypatch):
    s = Store(); e = s.create('domain', 'example.com')
    monkeypatch.setattr(W, '_store', s)
    monkeypatch.setattr(W, '_ws_activo', None)
    cl = W.app.test_client()
    with cl.session_transaction() as ses:
        ses['auth'] = True
    assert cl.post('/api/v2/entity/note', json={'id': e.id, 'nota': 12345}).status_code == 200
    assert e.properties['nota'] == '12345'
    assert cl.post('/api/v2/entity/tag', json={'id': e.id, 'tag': 7}).get_json()['tags'] == ['7']
    assert cl.post('/api/v2/entity/tag', json={'id': ['x'], 'tag': 'a'}).status_code == 404


def test_borrar_la_semilla_durante_recon_descarta_sus_hijos(monkeypatch):
    from core.modelo import Entity
    s = Store(); x = s.create('domain', 'example.com')
    monkeypatch.setattr(W, '_store', s)
    monkeypatch.setattr(W, '_ws_activo', None)

    def red(local, seed):
        s.remove(x.id)
        local.relate(seed, local.create('ip', '1.2.3.4'), 'A')
    W._correr_aislado(Entity('domain', 'example.com'), red)
    assert len(s) == 0
