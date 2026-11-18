"""Tests for the multi-engine search transforms (F8 steps 108-113).

The APIs need a key, so here the response is MOCKED with each engine's documented
schema. It verifies parsing and entity emission, plus the keyless degradation.
Verification against the real API is pending a key.

Run:  OBSIDIAN_PASSWORD=x ../.venv/bin/python -m pytest test_buscadores.py -q
"""
import obsidian_web as ob
from core.modelo import Store
from core.transforms import run_by_name


class FakeResp:
    def __init__(self, data, status_code=200):
        self._data = data
        self.status_code = status_code   # los motores ahora miran el status (H4)
        self.headers = {}
    def json(self):
        return self._data


def _run_one(name, type, value):
    store = Store()
    e = store.create(type, value)
    return run_by_name(name, e, store)


def _with_key(monkeypatch, resp, key='fakekey'):
    monkeypatch.setattr(ob._boveda, 'get', lambda s: key)
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: FakeResp(resp))


def test_censys(monkeypatch):
    resp = {'result': {
        'autonomous_system': {'name': 'ACME', 'asn': 64500},
        'services': [{'port': 443, 'service_name': 'HTTP'},
                     {'port': 22, 'service_name': 'SSH'}]}}
    _with_key(monkeypatch, resp, key='id:secret')
    prod = _run_one('censys', 'ip', '1.2.3.4')
    assert {e.value for e in prod if e.type == 'port'} == {'1.2.3.4:443', '1.2.3.4:22'}
    assert {e.value for e in prod if e.type == 'tech'} == {'HTTP', 'SSH'}
    assert any(e.type == 'asn' and e.value == 'AS64500' for e in prod)
    assert any(e.type == 'org' and e.value == 'ACME' for e in prod)


def test_censys_without_key(monkeypatch):
    monkeypatch.setattr(ob._boveda, 'get', lambda s: None)
    monkeypatch.setenv('CENSYS_API', '')
    assert _run_one('censys', 'ip', '1.2.3.4') == []


def test_zoomeye(monkeypatch):
    resp = {'matches': [{'portinfo': {'port': 80, 'service': 'http', 'app': 'nginx'}},
                        {'portinfo': {'port': 443, 'service': 'https', 'app': 'nginx'}}]}
    _with_key(monkeypatch, resp)
    prod = _run_one('zoomeye', 'ip', '1.2.3.4')
    assert {e.value for e in prod if e.type == 'port'} == {'1.2.3.4:80', '1.2.3.4:443'}
    assert 'nginx' in {e.value for e in prod if e.type == 'tech'}


def test_zoomeye_without_key(monkeypatch):
    monkeypatch.setattr(ob._boveda, 'get', lambda s: None)
    monkeypatch.setenv('ZOOMEYE_KEY', '')
    assert _run_one('zoomeye', 'ip', '1.2.3.4') == []


def test_fofa(monkeypatch):
    resp = {'error': False, 'results': [
        ['1.2.3.4', '443', 'site.com'],
        ['1.2.3.4', '80', 'other.com']]}
    _with_key(monkeypatch, resp, key='correo@x.com:apikey')
    prod = _run_one('fofa', 'ip', '1.2.3.4')
    assert {e.value for e in prod if e.type == 'port'} == {'1.2.3.4:443', '1.2.3.4:80'}
    assert {e.value for e in prod if e.type == 'domain'} == {'site.com', 'other.com'}


def test_fofa_error_api(monkeypatch):
    _with_key(monkeypatch, {'error': True, 'errmsg': 'quota'}, key='a@b.com:k')
    assert _run_one('fofa', 'ip', '1.2.3.4') == []


def test_fofa_without_key(monkeypatch):
    monkeypatch.setattr(ob._boveda, 'get', lambda s: None)
    monkeypatch.setenv('FOFA_KEY', '')
    assert _run_one('fofa', 'ip', '1.2.3.4') == []


def test_quake(monkeypatch):
    resp = {'data': [{'port': 443, 'service': {'name': 'http/ssl'}},
                     {'port': 22, 'service': {'name': 'ssh'}}]}
    monkeypatch.setattr(ob._boveda, 'get', lambda s: 'fakekey')
    monkeypatch.setattr(ob.SESSION, 'post', lambda *a, **k: FakeResp(resp))
    prod = _run_one('quake', 'ip', '1.2.3.4')
    assert {e.value for e in prod if e.type == 'port'} == {'1.2.3.4:443', '1.2.3.4:22'}
    assert {e.value for e in prod if e.type == 'tech'} == {'http/ssl', 'ssh'}


def test_quake_without_key(monkeypatch):
    monkeypatch.setattr(ob._boveda, 'get', lambda s: None)
    monkeypatch.setenv('QUAKE_KEY', '')
    assert _run_one('quake', 'ip', '1.2.3.4') == []


def test_hunter(monkeypatch):
    resp = {'data': {'list': [{'port': 443, 'domain': 'a.com'}, {'port': 80, 'domain': 'b.com'}]}}
    _with_key(monkeypatch, resp)
    prod = _run_one('hunter', 'ip', '1.2.3.4')
    assert {e.value for e in prod if e.type == 'port'} == {'1.2.3.4:443', '1.2.3.4:80'}
    assert {e.value for e in prod if e.type == 'domain'} == {'a.com', 'b.com'}


def test_netlas(monkeypatch):
    resp = {'items': [{'data': {'port': 443}}, {'data': {'port': 22}}]}
    _with_key(monkeypatch, resp)
    prod = _run_one('netlas', 'ip', '1.2.3.4')
    assert {e.value for e in prod if e.type == 'port'} == {'1.2.3.4:443', '1.2.3.4:22'}


def test_hunter_netlas_without_key(monkeypatch):
    monkeypatch.setattr(ob._boveda, 'get', lambda s: None)
    monkeypatch.setenv('HUNTER_KEY', '')
    monkeypatch.setenv('NETLAS_KEY', '')
    assert _run_one('hunter', 'ip', '1.2.3.4') == []
    assert _run_one('netlas', 'ip', '1.2.3.4') == []


def test_criminalip(monkeypatch):
    resp = {'port': {'data': [{'open_port_no': 443, 'app_name': 'HTTPS'},
                              {'open_port_no': 8080, 'app_name': 'HTTP'}]}}
    _with_key(monkeypatch, resp)
    prod = _run_one('criminalip', 'ip', '1.2.3.4')
    assert {e.value for e in prod if e.type == 'port'} == {'1.2.3.4:443', '1.2.3.4:8080'}


def test_binaryedge(monkeypatch):
    resp = {'events': [{'port': 443}, {'port': 22}, {'port': 443}]}
    _with_key(monkeypatch, resp)
    prod = _run_one('binaryedge', 'ip', '1.2.3.4')
    assert {e.value for e in prod if e.type == 'port'} == {'1.2.3.4:443', '1.2.3.4:22'}


def test_criminalip_binaryedge_without_key(monkeypatch):
    monkeypatch.setattr(ob._boveda, 'get', lambda s: None)
    monkeypatch.setenv('CRIMINALIP_KEY', '')
    monkeypatch.setenv('BINARYEDGE_KEY', '')
    assert _run_one('criminalip', 'ip', '1.2.3.4') == []
    assert _run_one('binaryedge', 'ip', '1.2.3.4') == []


def test_favicon_pivot(monkeypatch):
    monkeypatch.setattr(ob._boveda, 'get',
                        lambda s: {'fofa': 'a@b.com:k', 'shodan': 'sk'}.get(s))
    def fake_get(url, *a, **k):
        if 'fofa' in url:
            return FakeResp({'error': False, 'results': [['9.9.9.9'], ['8.8.8.8']]})
        return FakeResp({'matches': [{'ip_str': '7.7.7.7'}, {'ip_str': '9.9.9.9'}]})
    monkeypatch.setattr(ob.SESSION, 'get', fake_get)
    store = Store()
    h = store.create('hash', '123456', properties={'hash_type': 'favicon'})
    prod = run_by_name('favicon_pivot', h, store)
    ips = {e.value for e in prod if e.type == 'ip'}
    assert ips == {'9.9.9.9', '8.8.8.8', '7.7.7.7'}


def test_favicon_pivot_ignores_hash_no_favicon(monkeypatch):
    monkeypatch.setattr(ob._boveda, 'get', lambda s: 'a@b.com:k')
    store = Store()
    h = store.create('hash', 'abc', properties={'hash_type': 'sha1'})
    assert run_by_name('favicon_pivot', h, store) == []


def test_cert_pivot(monkeypatch):
    monkeypatch.setattr(ob._boveda, 'get',
                        lambda s: {'fofa': 'a@b.com:k', 'shodan': 'sk'}.get(s))
    def fake_get(url, *a, **k):
        if 'fofa' in url:
            return FakeResp({'error': False, 'results': [['5.5.5.5']]})
        return FakeResp({'matches': [{'ip_str': '6.6.6.6'}]})
    monkeypatch.setattr(ob.SESSION, 'get', fake_get)
    store = Store()
    d = store.create('domain', 'ejemplo.com', properties={'cert_cn': '*.ejemplo.com'})
    prod = run_by_name('cert_pivot', d, store)
    assert {e.value for e in prod if e.type == 'ip'} == {'5.5.5.5', '6.6.6.6'}


def test_dedup_cross_engine(monkeypatch):
    """Same host/port reported by 2 engines = 1 entity with 2 sources."""
    monkeypatch.setattr(ob._boveda, 'get', lambda s: 'id:secret')
    store = Store()
    ip = store.create('ip', '1.2.3.4')
    monkeypatch.setattr(ob.SESSION, 'get',
                        lambda *a, **k: FakeResp({'data': [{'port': 443, 'product': 'nginx'}]}))
    run_by_name('shodan', ip, store)
    monkeypatch.setattr(ob.SESSION, 'get',
                        lambda *a, **k: FakeResp({'result': {'services': [{'port': 443, 'service_name': 'HTTP'}]}}))
    run_by_name('censys', ip, store)
    ports = [e for e in store.entities if e.type == 'port' and e.value == '1.2.3.4:443']
    assert len(ports) == 1
    assert {'shodan', 'censys'} <= ports[0].sources


def test_all_engines_registrados():
    """The 9 engines in core.motores each have a registered transform."""
    from core.transforms import REGISTRO
    from core.motores import MOTORES
    nombres = {t.name for t in REGISTRO.applicable('ip')}
    faltan = set(MOTORES) - nombres
    assert not faltan, f'engines without a transform: {faltan}'


# ── auditoria 2, H4: los motores de exposicion no reportan "sin servicios
# expuestos" por un fallo de fuente ni por falta de key. Regresiones. ──

def _status(name, type, value):
    from core.transforms import REGISTRO, run_with_status
    store = Store()
    e = store.create(type, value)
    return run_with_status(REGISTRO.by_name(name), e, store)


def test_motores_sin_key_es_error(monkeypatch):
    """Un motor con key ausente no corrio -> 'error', no 'empty' (silencioso)."""
    monkeypatch.setattr(ob._boveda, 'get', lambda s: None)
    for env in ('SHODAN_API_KEY', 'CENSYS_API', 'ZOOMEYE_KEY', 'FOFA_KEY',
                'QUAKE_KEY', 'HUNTER_KEY', 'NETLAS_KEY', 'CRIMINALIP_KEY', 'BINARYEDGE_KEY'):
        monkeypatch.delenv(env, raising=False)
    for name in ('shodan', 'censys', 'zoomeye', 'fofa', 'quake',
                 'hunter', 'netlas', 'criminalip', 'binaryedge'):
        _, status, err = _status(name, 'ip', '1.2.3.4')
        assert status == 'error' and 'requiere' in err.lower(), name


def test_motores_rate_limit_es_error(monkeypatch):
    """Con key pero un 429/5xx del motor -> 'error', no 'sin servicios'."""
    monkeypatch.setattr(ob._boveda, 'get', lambda s: 'id:secret')
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: FakeResp({}, status_code=429))
    monkeypatch.setattr(ob.SESSION, 'post', lambda *a, **k: FakeResp({}, status_code=429))
    for name in ('shodan', 'censys', 'zoomeye', 'quake', 'netlas', 'criminalip', 'binaryedge'):
        _, status, err = _status(name, 'ip', '1.2.3.4')
        assert status == 'error' and '429' in err, name


def test_shodan_404_es_vacio(monkeypatch):
    """Shodan 404 = sin datos de esa IP -> empty legitimo, no error."""
    monkeypatch.setattr(ob._boveda, 'get', lambda s: 'fakekey')
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: FakeResp({}, status_code=404))
    _, status, _ = _status('shodan', 'ip', '1.2.3.4')
    assert status == 'empty'


def test_internetdb_404_es_vacio_pero_429_es_error(monkeypatch):
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: FakeResp({}, status_code=404))
    _, status, _ = _status('internetdb', 'ip', '1.2.3.4')
    assert status == 'empty'
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: FakeResp({}, status_code=429))
    _, status, err = _status('internetdb', 'ip', '1.2.3.4')
    assert status == 'error' and '429' in err
