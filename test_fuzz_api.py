"""Fuzz de la API: ninguna ruta mutante responde 500 a JSON con tipos inesperados.

Sin red (SESSION/requests/IA/herramientas bloqueadas). Excluye rutas que ejecutan cosas
en el host (terminal, distro, msf) o cambian el estado OPSEC global del proceso."""
import json

import pytest
import requests

import obsidian_web as W
from core import ia
from core.modelo import Store

EXCL = ('/api/v2/terminal', '/api/v2/distro/run', '/api/v2/msf', '/api/v2/opsec/', '/api/v2/monitor/start')
CLAVES = ['id', 'value', 'type', 'name', 'yaml', 'tasks', 'text', 'source', 'target', 'ids', 'playbook',
          'tag', 'nota', 'label', 'topic', 'url', 'method', 'headers', 'body', 'query', 'phone', 'key',
          'service', 'interval', 'campos', 'q', 'lang', 'tz', 'image', 'prompt', 'texto', 'pregunta']
RAROS = [None, 5, -1, 1e308, 'x', '', [], [1, 'a'], {}, {'a': [1]}, True]
PAYLOADS = [None, [], 5, 'x'] + [{k: v for k in CLAVES} for v in RAROS]


def _boom(*a, **k):
    raise requests.ConnectionError('fuzz: sin red')


@pytest.fixture
def cl(monkeypatch, tmp_path):
    for obj, attr in ((W.SESSION, 'get'), (W.SESSION, 'post'), (W.SESSION, 'request'),
                      (requests, 'get'), (requests, 'post')):
        monkeypatch.setattr(obj, attr, _boom)
    monkeypatch.setattr(W, 'run_tool', lambda *a, **k: '')
    monkeypatch.setattr(W, 'send_ntfy', lambda *a, **k: False)
    monkeypatch.setattr(ia, 'available', lambda: True)
    monkeypatch.setattr(ia, 'ask', _boom)
    monkeypatch.setattr(W, '_store', Store())
    monkeypatch.setattr(W, '_ws_activo', None)
    monkeypatch.setattr(W, '_RULES_FILE', str(tmp_path / 'r.yaml'))
    monkeypatch.setattr(W, '_PLAYBOOKS_FILE', str(tmp_path / 'p.yaml'))
    c = W.app.test_client()
    with c.session_transaction() as s:
        s['auth'] = True
    yield c


def test_ninguna_ruta_mutante_da_500(cl):
    rutas = sorted({r.rule for r in W.app.url_map.iter_rules()
                    if r.rule.startswith('/api') and (r.methods & {'POST', 'PUT', 'DELETE'})})
    assert len(rutas) > 30
    fallos = []
    for r in rutas:
        if r.startswith(EXCL):
            continue
        url = r.replace('<modo>', 'escenario').replace('<token>', 'abc')
        for p in PAYLOADS:
            st = cl.post(url, data=json.dumps(p), content_type='application/json').status_code
            if st >= 500 and st != 502 and st != 503:
                fallos.append((r, json.dumps(p)[:50], st))
    assert not fallos, fallos[:10]
