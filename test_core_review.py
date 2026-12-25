"""Regresiones de la revision del motor (core/): merge, snapshots, migracion legacy,
batch, tareas SSE, monitor y reglas YAML."""
import random
import sqlite3
import threading
import time

import pytest

from core import correlacion, persistencia, tasks, transforms
from core.grafo import camino
from core.modelo import Entity, Store, normalize
from core.monitor import Monitor, diff, snapshot
from core.workspaces import Manager


# ── modelo ───────────────────────────────────────────────────────────────────

def test_merge_igual_confianza_gana_lo_nuevo_menos_la_nota():
    a = Entity('domain', 'x.com', properties={'cert_expires': '2025', 'nota': 'mia', 'explorado': ['ssl']})
    a.merge(Entity('domain', 'x.com', properties={
        'cert_expires': '2030', 'nota': 'importada', 'explorado': ['dns'], 'title': ''}))
    assert a.properties == {'cert_expires': '2030', 'nota': 'mia', 'explorado': ['dns', 'ssl']}
    a.merge(Entity('domain', 'x.com', properties={'cert_expires': '1999'}, confidence=0.5))
    assert a.properties['cert_expires'] == '2030'


@pytest.mark.parametrize('tipo', ['user', 'domain', 'subdomain', 'email', 'url', 'hash', 'phone', 'ip', 'org'])
def test_normalize_idempotente(tipo):
    raros = ['@ bob', '@@bob', '@ @bob', 'http://a.com/x /', 'http://a.com/ / /', 'example.com .',
             'www. example.com', '.www.a.com', 'www.www.com', 'a@b.com. .', 'ẞ.de', 'İ.com', 'ǰ.com',
             'http://a.com:80:80/', '。www.a.com。', '::ffff:1.2.3.4', 'a.com/ ', '']
    rnd = random.Random(7)
    raros += [''.join(rnd.choice('@./ ÅßİΣa:w-。\t') for _ in range(rnd.randint(1, 12))) for _ in range(5000)]
    raros += ['www.' * rnd.randint(0, 3) + v for v in raros[-500:]]
    for v in raros:
        una = normalize(tipo, v)
        assert normalize(tipo, una) == una, (tipo, v, una)


def test_normalize_www_registrable_e_ipv4_mapeada():
    assert normalize('domain', 'www.com') == 'www.com'
    assert normalize('domain', 'www.gov.uk') == 'www.gov.uk'
    assert normalize('domain', 'www.example.co.uk') == 'example.co.uk'
    assert normalize('ip', '::ffff:1.2.3.4') == '1.2.3.4'


def test_relacion_sobrevive_recarga_con_valor_raro(tmp_path):
    s = Store()
    a, u, e = s.create('domain', 'x.com'), s.create('user', '@ bob'), s.create('email', 'z@x.com')
    s.relate(a, u, 'r')
    s.relate(u, e, 'm')
    db = str(tmp_path / 'a.db')
    persistencia.save_store(s, db)
    assert [n['value'] for n in camino(persistencia.load_store(db), a.id, e.id)] == ['x.com', 'bob', 'z@x.com']


def test_camino_ignora_extremos_ausentes():
    s = Store()
    a, b = s.create('ip', '1.1.1.1'), s.create('ip', '8.8.8.8')
    s.relate(a.id, 'fantasma')
    s.relate('fantasma', b.id)
    assert camino(s, a.id, b.id) == []


def test_provenance_dedup_tras_carga_y_no_es_campo():
    e = Entity.from_dict({'type': 'ip', 'value': '1.1.1.1', 'provenance': [{'transform': 'a', 'input': '1'}]})
    e.note_provenance('a', '1')
    e.note_provenance('b', '1')
    otra = Entity('ip', '1.1.1.1')
    otra.note_provenance('b', '1')
    otra.note_provenance('c', '1')
    e.merge(otra)
    assert [p['transform'] for p in e.provenance] == ['a', 'b', 'c']
    assert not [k for k in e.to_dict() if k.startswith('_')]


# ── persistencia / workspaces ────────────────────────────────────────────────

def _db_legacy(path, filas):
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE entidades (id TEXT PRIMARY KEY, tipo TEXT NOT NULL, valor TEXT NOT NULL,
            propiedades TEXT, origenes TEXT, tags TEXT, procedencia TEXT, confianza REAL, creada TEXT);
        CREATE TABLE relaciones (id TEXT PRIMARY KEY, origen TEXT NOT NULL, destino TEXT NOT NULL, etiqueta TEXT);
        CREATE TABLE historial (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, transform TEXT,
            entrada TEXT, salidas INTEGER);
        INSERT INTO historial VALUES (1,'t','dns','x.com',3);
        INSERT INTO relaciones VALUES ('R','0','1','de');
    """)
    for i, (t, v, props, creada) in enumerate(filas):
        con.execute("INSERT INTO entidades VALUES (?,?,?,?,'[]','[]','[]',1.0,?)", (str(i), t, v, props, creada))
    con.commit()
    con.close()


def test_migracion_legacy_no_pierde_filas(tmp_path):
    db = str(tmp_path / 'leg.db')
    _db_legacy(db, [('dominio', 'X.com', '{}', '2020'), ('usuario', 'bob', '{"bio": "nueva"}', '2022'),
                    ('objetivo', 'X', '{}', '2020'), ('subdominio', 'a.x.com', '{}', '2020'),
                    ('username', 'Bob', '{"bio": "vieja"}', '2019'),
                    ('dominio', '   ', '{}', '2020'), ('dominio', 'mala.com', '{roto', '2020')])
    for _ in range(2):   # la segunda carga no toca nada
        s = persistencia.load_store(db)
        assert {(e.type, e.value) for e in s.entities} == {
            ('domain', 'x.com'), ('user', 'bob'), ('target', 'X'), ('subdomain', 'a.x.com')}
        assert s.find('user', 'bob').properties['bio'] == 'nueva'
        r, = s.relations
        assert s.get(r.source).value == 'x.com' and s.get(r.target).value == 'bob'
        h, = persistencia.read_history(db)
        assert h['input'] == 'x.com' and h['outputs'] == 3
    con = sqlite3.connect(db)
    valores = {v for v, in con.execute("SELECT value FROM entities")}
    con.close()
    assert {'   ', 'mala.com'} <= valores   # lo no migrable sigue en el archivo


def test_bd_moderna_no_se_reescribe(tmp_path):
    db = tmp_path / 'm.db'
    s = Store()
    s.create('domain', 'x.com')
    persistencia.save_store(s, str(db))
    antes = db.read_bytes()
    persistencia.load_store(str(db))
    assert db.read_bytes() == antes


def test_fila_danada_no_impide_abrir(tmp_path):
    db = str(tmp_path / 'b.db')
    s = Store()
    s.create('ip', '1.1.1.1')
    s.create('ip', '8.8.8.8')
    persistencia.save_store(s, db)
    con = sqlite3.connect(db)
    con.execute("UPDATE entities SET properties='{bad' WHERE value='1.1.1.1'")
    con.commit()
    con.close()
    assert [e.value for e in persistencia.load_store(db).entities] == ['8.8.8.8']


def test_snapshot_durante_autosave_es_integro(tmp_path):
    g = Manager(str(tmp_path))
    s = g.create('caso')
    for i in range(3000):
        s.create('subdomain', f'h{i}.x.com')
    g.save('caso', s)
    parar, errores = threading.Event(), []

    def guardar():
        while not parar.is_set():
            try:
                g.save('caso', s)
            except Exception as e:
                errores.append(e)
    h = threading.Thread(target=guardar)
    h.start()
    try:
        ids = [g.snapshot('caso') for _ in range(15)]
    finally:
        parar.set()
        h.join()
    assert not errores
    for sid in ids:
        assert len(g.load_snapshot('caso', sid)) == 3000
    assert sorted(ids, reverse=True) == g.list_snapshots('caso')


def test_snapshot_fallido_no_deja_archivo(tmp_path, monkeypatch):
    g = Manager(str(tmp_path))
    g.create('caso')

    def lleno(origen, destino):
        open(destino, 'w').close()
        raise sqlite3.OperationalError('database or disk is full')
    monkeypatch.setattr('core.workspaces._copiar_db', lleno)
    with pytest.raises(sqlite3.OperationalError):
        g.snapshot('caso')
    assert g.list_snapshots('caso') == [] and not list(tmp_path.glob('_snapshots/caso/*'))


# ── transforms ───────────────────────────────────────────────────────────────

@pytest.fixture
def registro(monkeypatch):
    monkeypatch.setattr(transforms, 'REGISTRO', transforms._Registry())


def test_semaforo_ocupado_da_error_y_no_congela(registro, monkeypatch):
    @transforms.transform(input='domain', name='lento')
    def _f(entity, ctx):
        pass
    transforms.set_limite('lento', 1)
    monkeypatch.setattr(transforms, 'ESPERA_LIMITE', 0.05)
    t, s = transforms.REGISTRO.by_name('lento'), Store()
    d = s.create('domain', 'x.com')
    sem = transforms._SEMAFOROS['lento']
    try:
        sem.acquire()
        _, status, error = transforms.run_with_status(t, d, s)
        assert status == 'error' and 'TimeoutError' in error and 'explorado' not in d.properties
        sem.release()
        assert transforms.run_with_status(t, d, s)[1] == 'empty'
        assert sem.acquire(blocking=False)   # el turno se devolvio
    finally:
        transforms.set_limite('lento', 0)


def test_batch_entrega_cada_resultado_al_terminar(registro):
    soltar = threading.Event()

    @transforms.transform(input='domain', name='cuelga')
    def _c(entity, ctx):
        soltar.wait(10)

    @transforms.transform(input='domain', outputs=('ip',), name='rapido')
    def _r(entity, ctx):
        ctx.emit('ip', '1.1.1.1')
    s, visto = Store(), []

    def prog(name, n, hechas, total, status, error):
        visto.append((name, status, len(s.of_type('ip'))))
        soltar.set()   # el colgado solo termina DESPUES de que el rapido ya se fusiono
    transforms.run_batch([('domain', 'x.com', 'cuelga'), ('domain', 'x.com', 'rapido')], s,
                         lock=threading.RLock(), on_progreso=prog)
    assert visto == [('rapido', 'ok', 1), ('cuelga', 'empty', 1)]


def test_batch_workers_daemon_y_pendientes_no_arrancan(registro):
    soltar, corridos = threading.Event(), []

    @transforms.transform(input='domain', name='cuelga')
    def _c(entity, ctx):
        corridos.append(threading.current_thread().daemon)
        soltar.wait(10)
    try:
        res = transforms.run_batch([('domain', f'{i}.com', 'cuelga') for i in range(3)], Store(),
                                   max_workers=1, task_timeout=-0.6)   # presupuesto total: 0.2 s
    finally:
        soltar.set()
    time.sleep(0.1)
    assert res == [('cuelga', 0)] * 3 and corridos == [True]


# ── tareas / monitor ─────────────────────────────────────────────────────────

def test_segundo_consumidor_sse_no_se_cuelga():
    g = tasks.TaskManager()
    tid = g.create(lambda emit: emit({'type': 'inicio'}))
    assert [e['type'] for e in g.stream(tid)] == ['inicio', 'fin']
    out = []
    h = threading.Thread(target=lambda: out.extend(g.stream(tid)), daemon=True)
    h.start()
    h.join(3)
    assert [e['type'] for e in out] == ['fin']


def test_tareas_terminadas_se_purgan_las_vivas_no(monkeypatch):
    g, soltar = tasks.TaskManager(), threading.Event()
    viva = g.create(lambda emit: soltar.wait(10))
    vieja = g.create(lambda emit: None)
    list(g.stream(vieja))
    monkeypatch.setattr(tasks, '_TTL', -1)
    g.create(lambda emit: None)
    try:
        assert g.estado(vieja) is None and g.estado(viva)
    finally:
        soltar.set()


def test_monitor_ignora_contabilidad_y_orden_de_listas():
    s = Store()
    d = s.create('domain', 'x.com', properties={'txt': ['a', 'b']})
    antes = snapshot(s)
    d.properties.update(txt=['b', 'a'], explorado=['ssl'], nota='ojo')
    assert not diff(antes, snapshot(s)).has_changes()
    d.properties['txt'] = ['a', 'c']
    assert [c['field'] for c in diff(antes, snapshot(s)).prop_changes] == ['txt']


def test_monitor_sobrevive_a_un_snapshot_fallido(caplog):
    llamadas, dos = [], threading.Event()

    def boom():
        llamadas.append(1)
        if len(llamadas) >= 2:
            dos.set()
        raise RuntimeError('boom')
    m = Monitor(boom, lambda: None, interval=0.01)
    m.start()
    try:
        assert dos.wait(3) and m.active
    finally:
        m.stop()
    assert 'boom' in caplog.text


# ── correlacion ──────────────────────────────────────────────────────────────

def test_regla_yaml_mala_no_apaga_las_demas(monkeypatch, caplog):
    monkeypatch.setattr(correlacion, '_YAML_RULES', [])
    n = correlacion.load_yaml_rules(
        "- {name: rota, when: domain}\n- {name: sev, severity: [high]}\n"
        "- {name: tipo, when: {type: [domain]}}\n- {name: ok, when: {type: domain}}\n")
    s = Store()
    s.create('domain', 'x.com')
    # type como lista ya es valido (motor YAML v2): 'tipo' tambien dispara
    assert n == 2 and [h.rule for h in correlacion.correlate(s)] == ['tipo', 'ok']
    assert "'rota'" in caplog.text and "'sev'" in caplog.text


def test_cert_vencido_en_subdominio():
    s = Store()
    s.create('subdomain', 'a.x.com', properties={'cert_expires': 'Jan 15 12:00:00 2020 GMT'})
    assert [h.rule for h in correlacion.correlate(s, [])] == ['cert-expired']


def test_error_de_transform_no_filtra_api_key():
    from core.modelo import Store
    from core.transforms import Transform, run_with_status
    def falla(e, ctx):
        raise RuntimeError('GET https://api.ejemplo.com/q?ip=1.1.1.1&key=SUPERSECRETO 401')
    s = Store(); d = s.create('domain', 'example.com')
    _, st, err = run_with_status(Transform('fuga_prueba', 'domain', (), falla), d, s)
    assert st == 'error' and 'SUPERSECRETO' not in err and 'key=***' in err


def test_misp_hash_por_longitud_y_stix_con_relaciones():
    import json
    from core.modelo import Store
    from core.exportar import export_misp, export_stix
    s = Store()
    d = s.create('domain', 'example.com'); ip = s.create('ip', '93.184.216.34')
    s.relate(d, ip, 'A')
    s.create('hash', 'd41d8cd98f00b204e9800998ecf8427e')   # md5
    s.create('hash', '-1234567')                            # favicon mmh3
    tipos = {a['type'] for a in json.loads(export_misp(s))['Event']['Attribute']}
    assert 'md5' in tipos and 'sha256' not in tipos
    rel = [o for o in json.loads(export_stix(s))['objects'] if o['type'] == 'relationship']
    assert len(rel) == 1 and rel[0]['description'] == 'A'


def test_migracion_caso_json_en_espanol():
    """Casos de antes de la traduccion migraban a nada."""
    from core.migracion import migrate_case
    viejo = {'objetivo': 'ejemplo.com', 'datos': {
        'dominio_ejemplo.com': {'tipo': 'dominio', 'objetivo': 'ejemplo.com', 'resultados': {
            'dns': {'A': '93.184.216.34'}, 'subdominios': ['www.ejemplo.com']}},
        'typo': {'tipo': 'typosquatting', 'objetivo': 'ejemplo.com', 'resultados': {
            'registrados': [{'dominio': 'ejemplo.co'}]}}}}
    s = migrate_case(viejo)
    assert s.find('domain', 'ejemplo.com') and s.find('ip', '93.184.216.34')
    assert s.find('domain', 'ejemplo.co') is not None
