"""Tests for F12 -- continuous attack surface (EASM).

Run:  OBSIDIAN_PASSWORD=x ../.venv/bin/python -m pytest test_easm.py -q
"""
import pytest
import obsidian_web as ob
from core.modelo import Store
from core.transforms import run_by_name


class _R:
    def __init__(self, data=None, status_code=200):
        self._data = data
        self.status_code = status_code
    def json(self):
        return self._data


def _cliente_with(store, monkeypatch):
    monkeypatch.setattr(ob, '_store', store)
    c = ob.app.test_client()
    with c.session_transaction() as s:
        s['auth'] = True
    return c


def test_inventory(monkeypatch):
    store = Store()
    store.create('domain', 'x.com')
    store.create('ip', '1.2.3.4')
    store.create('port', '1.2.3.4:443')
    store.create('email', 'a@x.com')
    c = _cliente_with(store, monkeypatch)
    d = c.get('/api/v2/inventory').get_json()
    assert d['total_activos'] == 3
    assert set(d['inventario']) == {'domain', 'ip', 'port'}


def test_discovery_changes_via_monitor():
    from core.monitor import snapshot, diff
    store = Store()
    d = store.create('domain', 'x.com', properties={'cert_expires': '2027'})
    before = snapshot(store)
    store.create('subdomain', 'nuevo.x.com')
    store.create('port', '1.2.3.4:22')
    d.properties['cert_expires'] = '2020'
    changes = diff(before, snapshot(store))
    valores = {e['value'] for e in changes.new_entities}
    assert {'nuevo.x.com', '1.2.3.4:22'} <= valores
    assert any(c['field'] == 'cert_expires' for c in changes.prop_changes)


def test_infra_shared():
    from core.correlacion import correlate
    store = Store()
    store.create('domain', 'a.com', properties={'favicon_hash': '123456'})
    store.create('domain', 'b.com', properties={'favicon_hash': '123456'})
    store.create('domain', 'c.com', properties={'favicon_hash': '999'})
    r = [x for x in correlate(store) if x.rule == 'shared-infra']
    assert len(r) == 1 and len(r[0].entities) == 2


def test_infra_shared_without_group():
    from core.correlacion import correlate
    store = Store()
    store.create('domain', 'solo.com', properties={'favicon_hash': '111'})
    assert not [x for x in correlate(store) if x.rule == 'shared-infra']


def _cve(cid, cpe, sev):
    return {'cve': {'id': cid,
                    'metrics': {'cvssMetricV31': [{'cvssData': {'baseSeverity': sev}}]},
                    'configurations': [{'nodes': [{'cpeMatch': [{'criteria': cpe}]}]}]}}


def test_cve_lookup_tech(monkeypatch):
    """Filtra por CPE aplicable Y por severidad: CRITICAL/HIGH de nginx entran,
    MEDIUM se descarta, y un CVE de otro producto (apache) tampoco entra."""
    resp = {'vulnerabilities': [
        _cve('CVE-2021-1234', 'cpe:2.3:a:nginx:nginx:1.0', 'CRITICAL'),
        _cve('CVE-2021-5555', 'cpe:2.3:a:nginx:nginx:1.2', 'HIGH'),
        _cve('CVE-2021-0001', 'cpe:2.3:a:nginx:nginx:1.3', 'MEDIUM'),   # severidad baja -> fuera
        _cve('CVE-2021-9999', 'cpe:2.3:a:apache:httpd:2.4', 'CRITICAL'),  # otro producto -> fuera
    ]}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _R(data=resp))
    store = Store()
    prod = run_by_name('cve_lookup', store.create('tech', 'nginx'), store)
    cids = {x.value for x in prod if x.type == 'cve'}
    assert cids == {'CVE-2021-1234', 'CVE-2021-5555'}   # HIGH ya no se pierde


def test_cve_cpe_match_preciso(monkeypatch):
    """trans #8: el match de CPE es por campo vendor/product exacto; una coincidencia
    en el campo de version (substring del blob viejo) ya NO cuenta como aplicable."""
    resp = {'vulnerabilities': [
        _cve('CVE-A', 'cpe:2.3:a:apache:http_server:2.4', 'HIGH'),         # vendor=apache -> dentro
        _cve('CVE-B', 'cpe:2.3:a:vendor:product:apache:*:*:*', 'HIGH'),    # apache solo en version -> fuera
    ]}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _R(data=resp))
    store = Store()
    prod = run_by_name('cve_lookup', store.create('tech', 'apache'), store)
    assert {x.value for x in prod if x.type == 'cve'} == {'CVE-A'}


def test_nvd_cache_colapsa_llamadas(monkeypatch):
    """trans #8: el mismo keyword no re-consulta NVD (cache TTL) -> no agota el
    limite keyless 5/30s entre varias techs o al re-correr."""
    calls = {'n': 0}

    def fake(*a, **k):
        calls['n'] += 1
        return _R({'vulnerabilities': []})

    monkeypatch.setattr(ob.SESSION, 'get', fake)
    ob._nvd_cves('nginx')
    ob._nvd_cves('nginx')
    assert calls['n'] == 1


def test_nvd_falla_fuente_se_propaga(monkeypatch):
    """Un 429/non-200 de NVD (rate limit) se propaga como error, no vacio silencioso."""
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _R({}, status_code=429))
    with pytest.raises(Exception):
        ob._nvd_cves('nginx')
    assert 'nginx' not in ob._NVD_CACHE


def test_score_exposure():
    from core.correlacion import exposure_score
    assert exposure_score({}, 0) == 0
    assert exposure_score({'subdomain': 10, 'port': 3}, 40) == 36
    assert exposure_score({'subdomain': 999}, 100) == 100


def test_exposure_endpoint(monkeypatch):
    store = Store()
    for i in range(5):
        store.create('subdomain', f's{i}.x.com')
    c = _cliente_with(store, monkeypatch)
    d = c.get('/api/v2/exposure').get_json()
    assert d['surface']['subdomain'] == 5 and 0 <= d['exposicion'] <= 100


def test_shadow_it():
    from core.correlacion import correlate
    store = Store()
    store.create('bucket', 'acme-backups').tag('public')
    store.create('subdomain', 'viejo.acme.com', properties={'http_status': 503})
    store.create('subdomain', 'vivo.acme.com', properties={'http_status': 200})
    r = [x for x in correlate(store) if x.rule == 'shadow-it']
    sev = {x.severity for x in r}
    assert len(r) == 2 and sev == {'high', 'medium'}


def test_diff_history(tmp_path):
    from core.workspaces import Manager
    g = Manager(str(tmp_path))
    g.create('caso')
    store = Store()
    store.create('subdomain', 'a.x.com')
    g.save('caso', store)
    sid = g.snapshot('caso')
    store.create('subdomain', 'b.x.com')
    g.save('caso', store)
    viejo = g.load_snapshot('caso', sid)
    assert len(viejo) == 1
    nuevos = {e.id for e in g.load('caso').entities} - {e.id for e in viejo.entities}
    assert len(nuevos) == 1
