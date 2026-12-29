"""Casos simultaneos (una pestana = un caso), deshacer/rehacer y guardado incremental."""
import json
import sqlite3
import threading

import pytest

import obsidian_web as W
from core import deshacer
from core.modelo import Entity, Store
from core.persistencia import load_store, save_store
from core.workspaces import Manager


@pytest.fixture
def cl(tmp_path, monkeypatch):
    monkeypatch.setattr(W, '_gestor', Manager(str(tmp_path / 'ws')))
    monkeypatch.setattr(W, '_OPSEC_PROFILES', str(tmp_path / 'perfiles.json'))
    monkeypatch.setattr(W, '_store', Store())
    monkeypatch.setattr(W, '_ws_activo', None)
    monkeypatch.setitem(W._red, 'ws', None)
    c = W.app.test_client()
    with c.session_transaction() as s:
        s['auth'] = True
    return c


def en(caso):
    return {'X-Obsidian-Case': caso}


def valores(c, caso):
    return sorted(e['value'] for e in c.get('/api/v2/grafo', headers=en(caso)).json['entities'])


def test_dos_pestanas_en_casos_distintos_no_se_mezclan(cl):
    cl.post('/api/v2/workspaces', json={'name': 'uno'})
    cl.post('/api/v2/workspaces', json={'name': 'dos'})   # el activo por defecto pasa a ser "dos"
    cl.post('/api/v2/entity', json={'type': 'domain', 'value': 'uno.com'}, headers=en('uno'))
    cl.post('/api/v2/entity', json={'type': 'domain', 'value': 'dos.com'}, headers=en('dos'))
    assert valores(cl, 'uno') == ['uno.com'] and valores(cl, 'dos') == ['dos.com']
    assert [e.value for e in W._gestor.load('uno').entities] == ['uno.com']   # y en disco igual
    assert cl.get('/api/v2/export/json?case=uno').data.count(b'dos.com') == 0
    assert [e['value'] for e in cl.get('/api/v2/grafo').json['entities']] == ['dos.com']   # sin cabecera: el ultimo


def test_efimero_sigue_vivo_al_abrir_un_caso_en_otra_pestana(cl):
    cl.post('/api/v2/entity', json={'type': 'domain', 'value': 'suelto.com'}, headers=en('~'))
    cl.post('/api/v2/workspaces', json={'name': 'uno'})
    assert valores(cl, '~') == ['suelto.com'] and valores(cl, 'uno') == []


def test_caso_borrado_es_410_y_no_cae_en_otro(cl):
    cl.post('/api/v2/workspaces', json={'name': 'uno'})
    cl.post('/api/v2/workspaces', json={'name': 'dos'})
    assert cl.delete('/api/v2/workspaces', json={'name': 'uno'}, headers=en('uno')).json['active'] is None
    r = cl.post('/api/v2/entity', json={'type': 'domain', 'value': 'x.com'}, headers=en('uno'))
    assert r.status_code == 410 and valores(cl, 'dos') == [] and W._gestor.list_ws() == ['dos']
    assert cl.get('/api/v2/workspaces', headers=en('uno')).status_code == 200   # la UI puede elegir otro


def test_recon_en_un_caso_no_bloquea_ni_contamina_otro(cl, monkeypatch):
    cl.post('/api/v2/workspaces', json={'name': 'uno'})
    seguir, dentro = threading.Event(), threading.Event()
    def lento(store, type, value, *a, **k):
        dentro.set(); seguir.wait(10)
        store.create('ip', '9.9.9.9')
        return {'results': [], 'saltos': [1], 'agotado': False}
    monkeypatch.setattr(W, 'run_recursivo', lento)
    job = cl.post('/api/v2/recon_async', json={'type': 'domain', 'value': 'a.com'}, headers=en('uno')).json['job_id']
    assert dentro.wait(5)
    assert cl.delete('/api/v2/workspaces', json={'name': 'uno'}).status_code == 409   # en uso
    assert cl.post('/api/v2/workspaces', json={'name': 'dos'}).status_code == 200
    seguir.set()
    list(W._tareas.stream(job))
    assert valores(cl, 'uno') == ['9.9.9.9'] and valores(cl, 'dos') == []
    assert [e.value for e in W._gestor.load('uno').entities] == ['9.9.9.9']
    assert W._red['casos'] == {}


def test_perfil_opsec_distinto_no_cambia_la_red_de_un_caso_en_curso(cl):
    cl.post('/api/v2/workspaces', json={'name': 'normal'})
    cl.post('/api/v2/workspaces', json={'name': 'oculto'})
    with open(W._OPSEC_PROFILES, 'w') as f:
        json.dump({'oculto': {'proxies': ['socks5h://127.0.0.1:1']}}, f)
    cl.post('/api/v2/workspaces/open', json={'name': 'oculto'})
    assert W.SESSION.proxies['https'] == 'socks5h://127.0.0.1:1'
    with W._red_de('oculto'):
        cl.post('/api/v2/workspaces/open', json={'name': 'normal'})
        r = cl.post('/api/v2/recon_async', json={'type': 'domain', 'value': 'a.com'}, headers=en('normal'))
        assert r.status_code in (403, 409) and 'oculto' in r.json['error']
        assert W._OPSEC['requiere_anon'] and W.SESSION.proxies   # sigue protegido
        with W._red_de('oculto'):   # el mismo caso si puede correr en paralelo
            pass
    W._red_asegurar('normal')       # libre: ahora si cambia
    assert not W._OPSEC['requiere_anon']


def test_monitor_sigue_en_su_caso_al_abrir_otro(cl, monkeypatch):
    cl.post('/api/v2/workspaces', json={'name': 'uno'})
    monkeypatch.setattr(W, '_monitor_caso', W.Caso(W._store, 'uno'))
    monkeypatch.setattr(W, '_monitor_tareas', [{'type': 'domain', 'value': 'a.com', 'transform': 'x'}])
    monkeypatch.setattr(W, '_monitor', None)
    cl.post('/api/v2/workspaces', json={'name': 'dos'})
    vistos = []
    monkeypatch.setattr(W, '_run_transform_internal', lambda *a, **k: vistos.append((W._ws(), k)))
    W._monitor_refrescar()
    assert vistos == [('uno', {'deshacible': False})] and W._ws() == 'dos'


def test_reabrir_recarga_si_la_cli_cambio_el_archivo(cl):
    cl.post('/api/v2/workspaces', json={'name': 'uno'})
    cl.post('/api/v2/entity', json={'type': 'domain', 'value': 'web.com'})
    mio = W._casos['uno']
    cl.post('/api/v2/workspaces/open', json={'name': 'uno'})
    assert W._store is mio   # nada cambio fuera: se conserva (y con el, el deshacer)
    cli = W._gestor.load('uno'); cli.create('domain', 'cli.com'); W._gestor.save('uno', cli)
    cl.post('/api/v2/workspaces/open', json={'name': 'uno'})
    assert valores(cl, 'uno') == ['cli.com', 'web.com']


def test_podar_no_suelta_el_activo_ni_el_ocupado(cl):
    for i in range(W._CASOS_MAX + 4):
        cl.post('/api/v2/workspaces', json={'name': f'c{i}'})
        if i == 0:
            W._red_tomar('c0')
    assert len(W._casos) <= W._CASOS_MAX and 'c0' in W._casos and W._ws_activo in W._casos
    assert cl.get('/api/v2/grafo', headers=en('c1')).status_code == 200   # soltado: se relee del disco


# ── deshacer ─────────────────────────────────────────────────────────────────
def foto(s):
    d = s.to_dict()
    return (sorted(d['entities'], key=lambda e: e['id']), sorted(d['relations'], key=lambda r: r['id']))


def caso_base():
    s = Store()
    a = s.create('domain', 'a.com', properties={'x': 1}, tags={'t'}, confidence=0.5)
    b, c = s.create('ip', '1.1.1.1'), s.create('ip', '2.2.2.2')
    s.relate(a, b, 'dns'); s.relate(a, c, 'dns')
    return s, a, b


def test_deshacer_borrado_devuelve_nodo_enlaces_y_propiedades():
    s, a, _ = caso_base(); antes = foto(s)
    with deshacer.paso(s, 'del'):
        s.remove(a.id)
    despues = foto(s)
    assert deshacer.deshacer(s) == 'del' and foto(s) == antes
    assert a.id not in s._borradas   # un recon posterior puede volver a tocarlo
    assert deshacer.rehacer(s) == 'del' and foto(s) == despues
    assert deshacer.deshacer(s) and foto(s) == antes
    assert deshacer.deshacer(s) is None


def test_deshacer_alta_y_cambio_de_propiedades():
    s, a, b = caso_base(); antes = foto(s)
    with deshacer.paso(s, 'run', [a.id]):
        s.relate(a, s.create('ip', '3.3.3.3'), 'n')
        s.add(Entity('domain', 'a.com', properties={'x': 2, 'y': 3}, tags={'u'}))
    despues = foto(s)
    deshacer.deshacer(s); assert foto(s) == antes
    deshacer.rehacer(s); assert foto(s) == despues


def test_paso_nuevo_borra_rehacer_y_paso_vacio_no_cuenta():
    s, a, b = caso_base()
    with deshacer.paso(s, '1'):
        s.remove(b.id)
    deshacer.deshacer(s)
    with deshacer.paso(s, 'nada'):
        pass
    assert s.rehechos and not s.pasos
    with deshacer.paso(s, '2'):
        s.create('user', 'z')
    assert not s.rehechos and deshacer.estado(s)['undo'] == '2'


def test_deshacer_recon_no_se_lleva_lo_que_el_analista_agrego_mientras():
    s, a, b = caso_base()
    ini = deshacer.foto(s)
    s.create('ip', '7.7.7.7')
    with deshacer.paso(s, 'manual'):
        s.create('user', 'mio')
    s.create('ip', '8.8.8.8')
    deshacer.registrar_altas(s, 'recon', ini)
    deshacer.deshacer(s)
    vals = {e.value for e in s.entities}
    assert 'mio' in vals and not vals & {'7.7.7.7', '8.8.8.8'}


def test_deshacer_por_api_persiste(cl):
    cl.post('/api/v2/workspaces', json={'name': 'uno'})
    ids = [cl.post('/api/v2/entity', json={'type': 'domain', 'value': f'd{i}.com'}).json['id'] for i in range(3)]
    cl.post('/api/v2/entity/tag', json={'ids': ids, 'tag': 'vip'})
    cl.post('/api/v2/entity/delete', json={'ids': ids})
    assert W._gestor.load('uno').entities == []
    r = cl.post('/api/v2/undo')
    assert r.json['done'].startswith('delete') and r.json['redo'].startswith('delete')
    assert all('vip' in e.tags for e in W._gestor.load('uno').entities) and len(W._gestor.load('uno')) == 3
    cl.post('/api/v2/undo')
    assert not any(e.tags for e in W._gestor.load('uno').entities)
    cl.post('/api/v2/redo'); cl.post('/api/v2/redo')
    assert len(W._gestor.load('uno')) == 0 and cl.post('/api/v2/redo').status_code == 400


# ── guardado incremental ─────────────────────────────────────────────────────
def test_guardado_solo_escribe_lo_que_cambio(tmp_path):
    p = str(tmp_path / 'c.db')
    s, a, b = caso_base(); save_store(s, p)
    con = sqlite3.connect(p); con.execute("CREATE TABLE reg (id)")
    con.execute("CREATE TRIGGER t AFTER INSERT ON entities BEGIN INSERT INTO reg VALUES (new.id); END"); con.commit(); con.close()
    a.properties['anidado'] = {'k': [1]}   # mutacion directa, sin avisar al Store
    save_store(s, p)
    s = load_store(p); save_store(s, p)      # recien cargado: nada que escribir
    s.get(a.id).properties['anidado']['k'].append(2); save_store(s, p)
    con = sqlite3.connect(p)
    assert [r[0] for r in con.execute('SELECT id FROM reg')] == [a.id, a.id]
    con.close()
    assert foto(load_store(p)) == foto(s)


def test_guardado_tras_borrar_recrear_y_en_otro_archivo(tmp_path):
    p, q = str(tmp_path / 'c.db'), str(tmp_path / 'd.db')
    s, a, b = caso_base(); save_store(s, p)
    with deshacer.paso(s, 'x'):
        s.remove(a.id)
    save_store(s, p); assert foto(load_store(p)) == foto(s)
    deshacer.deshacer(s); save_store(s, p); assert foto(load_store(p)) == foto(s)
    save_store(s, q); assert foto(load_store(q)) == foto(s)   # archivo nuevo: volcado completo
    import os
    os.remove(p); save_store(s, p); assert foto(load_store(p)) == foto(s)


def test_guardado_fallido_se_reintenta(tmp_path, monkeypatch):
    p = str(tmp_path / 'c.db')
    s, a, b = caso_base(); save_store(s, p)
    s.create('ip', '5.5.5.5'); s.remove(b.id)
    con = sqlite3.connect(p); con.execute("CREATE TRIGGER no BEFORE DELETE ON entities BEGIN SELECT RAISE(ABORT,'x'); END"); con.commit()
    with pytest.raises(sqlite3.DatabaseError):
        save_store(s, p)
    con.execute('DROP TRIGGER no'); con.commit(); con.close()
    save_store(s, p)
    assert foto(load_store(p)) == foto(s)


def test_un_cve_se_agrega_a_mano_y_uno_mal_escrito_no():
    from core.modelo import Entity
    assert Entity('cve', 'CVE-2026-145459').well_formed() and Entity('cve', 'cve-2021-44228').well_formed()
    assert not Entity('cve', 'log4shell').well_formed()


def test_el_icono_no_es_la_pagina_a_la_que_se_vuelve_tras_entrar():
    import obsidian_web as W
    c = W.app.test_client()
    c.get('/v2')
    c.get('/favicon.ico')
    c.get('/v2/es.js', headers={'Sec-Fetch-Dest': 'script'})
    with c.session_transaction() as s:
        assert s['next'] == '/v2'


def test_arreglos_de_seguridad_de_la_2_3_1(monkeypatch, tmp_path):
    import dataclasses
    import ipaddress
    import obsidian_web as W
    from core import alcance
    from core.modelo import Store
    from core.persistencia import record_event, save_store
    from core.transforms import REGISTRO, run_with_status
    a, red = {'in': ['1.2.3.0/24'], 'out': ['1.2.3.4']}, ipaddress.ip_network
    assert alcance.decidir(a, red('::ffff:1.2.3.4/128')) == alcance.decidir(a, red('1.2.3.4/32')) != ''
    nmap = {'placeholder': 'IP / domain', 'cmd': 'nmap {arg}'}
    assert W._blancos('127.1', nmap) == [('127.1', None)]
    monkeypatch.setitem(W._PROXIES, 'pool', ['socks5://p:1080'])
    monkeypatch.setattr(W.SESSION, 'proxies', {})
    assert W._rotate_proxy() == 'socks5h://p:1080'
    s = Store()
    falso = dataclasses.replace(REGISTRO.by_name('gravatar'), fn=lambda e, c: c.emit('user', '--proxy=http://malo'), toca_objetivo=False)
    run_with_status(falso, s.create('email', 'a@b.com'), s)
    assert not s.of_type('user')
    f = str(tmp_path / 'c.db')
    save_store(s, f)
    record_event(f, 'x', 'medio \ud83d', 0)
    preguntas = []
    monkeypatch.setattr(W, '_rotating_key', lambda x: 'k')
    monkeypatch.setattr(W, '_get_json', lambda n, u, params=None, **k: preguntas.append(params['q']) or {'total_count': 1})
    run_with_status(REGISTRO.by_name('pastes_github'), s.create('domain', 'x.com'), s)
    assert preguntas and not any('(' in q for q in preguntas)
