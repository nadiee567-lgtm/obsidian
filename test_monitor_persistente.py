"""Monitor persistente: sobrevive al reinicio, avisa primero de hallazgos graves nuevos."""
import json
import pytest

import obsidian_web as W
from core.modelo import Store


@pytest.fixture
def cl(monkeypatch, tmp_path):
    monkeypatch.setattr(W, '_MONITOR_FILE', str(tmp_path / 'monitor.json'))
    c = W.app.test_client()
    with c.session_transaction() as ses:
        ses['auth'] = True
    yield c
    if W._monitor:
        W._monitor.stop()


TAREA = [{'type': 'domain', 'value': 'example.com', 'transform': 'dns_a'}]


def test_start_persiste_y_stop_borra(cl, monkeypatch):
    monkeypatch.setattr(W, '_ws_activo', 'caso-x')
    r = cl.post('/api/v2/monitor/start', json={'interval': 600, 'tasks': TAREA})
    assert r.status_code == 200 and r.get_json()['persistent']
    cfg = json.load(open(W._MONITOR_FILE))
    assert cfg == {'workspace': 'caso-x', 'interval': 600, 'tasks': TAREA}
    assert cl.get('/api/v2/monitor').get_json()['persistent']
    cl.post('/api/v2/monitor/stop')
    assert not cl.get('/api/v2/monitor').get_json()['persistent']


def test_caso_sin_nombre_no_persiste(cl, monkeypatch):
    monkeypatch.setattr(W, '_ws_activo', None)
    r = cl.post('/api/v2/monitor/start', json={'interval': 600, 'tasks': TAREA})
    assert r.get_json()['persistent'] is False


def test_tareas_invalidas(cl):
    for malo in ([{'type': 'domain', 'value': 'x.com', 'transform': 'no-existe'}], 'x', [5]):
        assert cl.post('/api/v2/monitor/start', json={'tasks': malo}).status_code == 400
    assert cl.post('/api/v2/monitor/start', json={'tasks': TAREA, 'interval': 'rapido'}).status_code == 400


def test_reanudar_abre_el_caso(cl, monkeypatch):
    s = Store(); s.create('domain', 'example.com')
    monkeypatch.setattr(W._gestor, 'exists', lambda ws: ws == 'caso-x')
    monkeypatch.setattr(W._gestor, 'load', lambda ws: s)
    monkeypatch.setattr(W, '_store', Store())
    monkeypatch.setattr(W, '_ws_activo', None)
    json.dump({'workspace': 'caso-x', 'interval': 900, 'tasks': TAREA}, open(W._MONITOR_FILE, 'w'))
    assert W._monitor_reanudar()
    assert W._ws_activo == 'caso-x' and W._store is s and W._monitor.active and W._monitor.interval == 900
    W._monitor.stop()
    # caso borrado: no reanuda y limpia la config
    json.dump({'workspace': 'ya-no', 'interval': 900, 'tasks': TAREA}, open(W._MONITOR_FILE, 'w'))
    assert not W._monitor_reanudar()
    import os
    assert not os.path.exists(W._MONITOR_FILE)
    open(W._MONITOR_FILE, 'w').write('{roto')
    assert not W._monitor_reanudar()


def test_alerta_destaca_hallazgo_grave_nuevo(cl, monkeypatch):
    s = Store(); sub = s.create('subdomain', 'a.example.com')
    monkeypatch.setattr(W, '_store', s)
    monkeypatch.setattr(W, '_ntfy_topic', lambda: 'topic')
    monkeypatch.setattr(W, '_monitor_caso', None)
    enviados = []
    monkeypatch.setattr(W, 'send_ntfy', lambda topic, texto, **k: enviados.append((texto, k)))
    W._monitor_vistos.clear(); W._monitor_vistos.update(W._hallazgos_graves())
    from core.monitor import Changes
    W._monitor_alerta(Changes(new_entities=[{'type': 'ip', 'value': '1.2.3.4'}]))
    assert enviados[-1][1]['titulo'].endswith('change detected')
    sub.tag('takeover')
    W._monitor_alerta(Changes(prop_changes=[{'entity': 'a.example.com', 'field': 'tag', 'now': 'takeover'}]))
    texto, k = enviados[-1]
    assert texto.startswith('[HIGH]') and 'takeover' in texto and k['titulo'].endswith('NEW FINDING')
    W._monitor_alerta(Changes(prop_changes=[{'entity': 'x', 'field': 'y', 'now': 'z'}]))
    assert not enviados[-1][0].startswith('[HIGH]')   # ya avisado: no se repite
