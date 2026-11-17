"""Integration tests for the main transforms, with the APIs MOCKED (F7 step 101).
They don't touch the network: they patch run_tool (dig/nmap) and SESSION.get.

Run:  OBSIDIAN_PASSWORD=x ../.venv/bin/python -m pytest test_transforms_integracion.py -q
"""
import pytest
import obsidian_web as ob
from core.modelo import Store
from core.transforms import run_by_name


class FakeResp:
    def __init__(self, data, status_code=200, ctype='application/json'):
        self._data = data
        self.status_code = status_code
        self.headers = {'Content-Type': ctype}
    def json(self):
        return self._data


def _run_one(name, type, value):
    store = Store()
    e = store.create(type, value)
    return run_by_name(name, e, store)


def test_dns_a(monkeypatch):
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: '1.2.3.4\n5.6.7.8\n')
    prod = _run_one('dns_a', 'domain', 'ejemplo.com')
    assert {e.value for e in prod} == {'1.2.3.4', '5.6.7.8'}
    assert all(e.type == 'ip' for e in prod)


def test_dns_a_without_resultados(monkeypatch):
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: '')
    assert _run_one('dns_a', 'domain', 'ejemplo.com') == []


def test_dns_a_ignores_garbage(monkeypatch):
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: ';; connection timed out\n1.2.3.4\n')
    prod = _run_one('dns_a', 'domain', 'ejemplo.com')
    assert {e.value for e in prod} == {'1.2.3.4'}


def test_ptr(monkeypatch):
    # host.ejemplo.com is a SUBDOMAIN of ejemplo.com -- the PSL classifier (trans #7)
    # now types it correctly instead of always emitting 'domain'.
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: 'host.ejemplo.com.\n')
    prod = _run_one('ptr', 'ip', '1.2.3.4')
    assert prod[0].type == 'subdomain' and prod[0].value == 'host.ejemplo.com'


def test_ptr_apex_is_domain(monkeypatch):
    """A PTR that resolves to a registrable name is a domain; one under a
    multi-label suffix (co.uk) is still correctly a domain, not a subdomain."""
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: 'ejemplo.com.\n')
    assert _run_one('ptr', 'ip', '1.2.3.4')[0].type == 'domain'
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: 'ejemplo.co.uk.\n')
    assert _run_one('ptr', 'ip', '1.2.3.5')[0].type == 'domain'


def test_crtsh(monkeypatch):
    monkeypatch.setattr(ob.SESSION, 'get',
                        lambda *a, **k: FakeResp([{'name_value': 'a.ejemplo.com\n*.b.ejemplo.com'}]))
    prod = _run_one('crtsh', 'domain', 'ejemplo.com')
    vals = {e.value for e in prod}
    assert 'a.ejemplo.com' in vals and 'b.ejemplo.com' in vals
    assert all(e.type == 'subdomain' for e in prod)


def test_geo_ip(monkeypatch):
    monkeypatch.setattr(ob.SESSION, 'get',
                        lambda *a, **k: FakeResp({'status': 'success', 'country': 'United States',
                                                  'org': 'ACME', 'as': 'AS123 ACME'}))
    prod = _run_one('geo_ip', 'ip', '1.2.3.4')
    assert {e.type for e in prod} == {'country', 'org', 'asn'}


def test_geo_ip_status_fail(monkeypatch):
    monkeypatch.setattr(ob.SESSION, 'get',
                        lambda *a, **k: FakeResp({'status': 'fail'}))
    assert _run_one('geo_ip', 'ip', '1.2.3.4') == []


def test_ipapi_cache_colapsa_llamadas(monkeypatch):
    """trans #3: el mismo IP se consulta a ip-api UNA sola vez, y geo_ip + ip_reputation
    comparten esa única llamada (lo que antes disparaba el ban de 45 req/min)."""
    calls = {'n': 0}

    def fake_get(url, *a, **k):
        calls['n'] += 1
        return FakeResp({'status': 'success', 'country': 'US', 'as': 'AS15169 Google',
                         'proxy': True, 'hosting': False})

    monkeypatch.setattr(ob.SESSION, 'get', fake_get)
    _run_one('geo_ip', 'ip', '9.9.9.9')
    _run_one('ip_reputation', 'ip', '9.9.9.9')
    _run_one('geo_ip', 'ip', '9.9.9.9')
    assert calls['n'] == 1, 'geo_ip + ip_reputation + re-run comparten una sola llamada'


def test_favicon_pivot_salta_favicon_comun(monkeypatch):
    """trans #11: un favicon compartido por demasiados hosts (default framework) no
    inunda el grafo; se marca 'common-favicon'. Uno con pocos hosts sí pivotea."""
    from core.modelo import Entity
    monkeypatch.setattr(ob, '_pivot_ips', lambda campos: {f'1.2.3.{i}' for i in range(60)})
    store = Store()
    h = store.add(Entity('hash', '123456', properties={'hash_type': 'favicon'}))
    assert run_by_name('favicon_pivot', h, store) == []
    assert 'common-favicon' in h.tags and 'pivot_skipped' in h.properties

    monkeypatch.setattr(ob, '_pivot_ips', lambda campos: {'9.9.9.9', '9.9.9.10'})
    store2 = Store()
    h2 = store2.add(Entity('hash', '789abc', properties={'hash_type': 'favicon'}))
    prod = run_by_name('favicon_pivot', h2, store2)
    assert {e.value for e in prod} == {'9.9.9.9', '9.9.9.10'}


def test_ipapi_falla_fuente_se_propaga(monkeypatch):
    """Un fallo de FUENTE (HTTP != 200) se propaga como excepción (el runner lo marca
    'error', no 'objetivo limpio') y NO se cachea."""
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: FakeResp({}, status_code=500))
    with pytest.raises(Exception):
        ob._ipapi_get('9.9.9.9')
    assert '9.9.9.9' not in ob._ipapi_cache


def test_shodan(monkeypatch):
    monkeypatch.setattr(ob._boveda, 'get', lambda s: 'fakekey')
    host = {'org': 'ACME Corp', 'data': [
        {'port': 443, 'product': 'nginx'},
        {'port': 22, 'product': 'OpenSSH'},
        {'port': 8443, 'product': 'nginx'}]}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: FakeResp(host))
    prod = _run_one('shodan', 'ip', '1.2.3.4')
    ports = {e.value for e in prod if e.type == 'port'}
    techs = {e.value for e in prod if e.type == 'tech'}
    orgs = {e.value for e in prod if e.type == 'org'}
    assert ports == {'1.2.3.4:443', '1.2.3.4:22', '1.2.3.4:8443'}
    assert techs == {'nginx', 'OpenSSH'}
    assert orgs == {'ACME Corp'}


def test_shodan_without_key_no_does_nothing(monkeypatch):
    monkeypatch.setattr(ob._boveda, 'get', lambda s: None)
    monkeypatch.setenv('SHODAN_API_KEY', '')
    assert _run_one('shodan', 'ip', '1.2.3.4') == []


def test_transform_with_api_caida_no_propagate(monkeypatch):
    """If the API blows up, the transform catches it and returns empty (isolation)."""
    def boom(*a, **k):
        raise RuntimeError('network down')
    monkeypatch.setattr(ob.SESSION, 'get', boom)
    assert _run_one('crtsh', 'domain', 'ejemplo.com') == []
