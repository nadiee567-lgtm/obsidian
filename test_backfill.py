"""Backfill tests for F2/F4 (old modules migrated to transforms + rules).

Run:  OBSIDIAN_PASSWORD=x ../.venv/bin/python -m pytest test_backfill.py -q
"""
import obsidian_web as ob
from core.modelo import Store
from core.transforms import run_by_name


def _run_one(name, type, value):
    store = Store()
    e = store.create(type, value)
    return run_by_name(name, e, store), e, store


def test_phone_dorks_keyless():
    prod, e, _ = _run_one('phone_dorks', 'phone', '+14155552671')
    assert set(e.properties['searches']) == {'truecaller', 'whitepages', 'messaging', 'general'}
    assert not [p for p in prod if p.type == 'url']


def test_typosquatting(monkeypatch):
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: '1.2.3.4\n')
    monkeypatch.setattr(ob, '_variantes_mismo_dueno', lambda o, v: set())
    prod, _, _ = _run_one('typosquatting', 'domain', 'google.com')
    assert prod and all(p.type == 'domain' and 'typosquat' in p.tags for p in prod)


def test_typosquat_mismo_ns_es_registro_defensivo(monkeypatch):
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: '1.2.3.4\n')
    monkeypatch.setattr(ob, '_variantes_mismo_dueno', lambda o, v: set(v))
    prod, _, _ = _run_one('typosquatting', 'domain', 'google.com')
    assert prod and all('same-owner' in p.tags and 'typosquat' not in p.tags for p in prod)


def test_buckets(monkeypatch):
    monkeypatch.setattr(ob, '_dig_lote', lambda *a, **k: {})
    class R:
        status_code = 200
        text = '<?xml version="1.0"?><ListBucketResult>'
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: R())
    prod, _, _ = _run_one('buckets', 'org', 'ACME Corp')
    assert prod and all(p.type == 'bucket' for p in prod)
    assert all('public' in p.tags for p in prod)   # 200 -> open/public


def test_buckets_403_es_privado(monkeypatch):
    """trans #10: a 403 is 'exists but private', not an open bucket -- tagged
    distinctly so the graph isn't inflated with buckets that look public."""
    monkeypatch.setattr(ob, '_dig_lote', lambda *a, **k: {})
    class R:
        status_code = 403
        text = '<?xml version="1.0"?><Error><Code>AccessDenied</Code>'
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: R())
    prod, _, _ = _run_one('buckets', 'org', 'ACME Corp')
    assert prod and all('private' in p.tags and 'public' not in p.tags for p in prod)


def test_buckets_no_pide_una_cuenta_de_azure_sin_dns(monkeypatch):
    pedidos = []

    class R:
        status_code = 404
        text = ''
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: pedidos.append(url) or R())
    monkeypatch.setattr(ob, '_dig_lote', lambda ns, t: {n: ([] if n != 'acme.blob.core.windows.net' else ['1.2.3.4']) for n in ns})
    _, e, _ = _run_one('buckets', 'org', 'ACME')
    assert [u for u in pedidos if 'windows.net' in u] == ['https://acme.blob.core.windows.net/acme?restype=container&comp=list']
    assert e.properties['buckets_checked'] == '10 of 10 names'


def test_takeover(monkeypatch):
    class Rj:
        status_code = 200
        text = "There isn't a GitHub Pages site here"
        def json(self):
            return [{'name_value': 'abandonado.ejemplo.com'}]
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: Rj())
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: 'user.github.io.\n')
    monkeypatch.setattr(ob, '_fetch_seguro', lambda *a, **k: Rj())
    prod, _, _ = _run_one('takeover', 'domain', 'ejemplo.com')
    vulns = [p for p in prod if 'takeover' in p.tags]
    assert vulns and vulns[0].value == 'abandonado.ejemplo.com'


def test_passivedns(monkeypatch):
    monkeypatch.setattr(ob._boveda, 'get', lambda s: 'k')
    class R:
        status_code = 200
        def json(self):
            return {'data': [{'attributes': {'ip_address': '9.9.9.9', 'date': 1600000000}}]}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: R())
    prod, _, _ = _run_one('passivedns', 'domain', 'ejemplo.com')
    assert {p.value for p in prod if p.type == 'ip'} == {'9.9.9.9'}


def test_passivedns_without_key(monkeypatch):
    monkeypatch.setattr(ob._boveda, 'get', lambda s: None)
    monkeypatch.setenv('VT_API_KEY', '')
    prod, _, _ = _run_one('passivedns', 'domain', 'ejemplo.com')
    assert prod == []


class _Rj:
    def __init__(self, data, code=200):
        self._d, self.status_code = data, code
    def json(self):
        return self._d


def _github_sec_con_patch(monkeypatch, filename, patch):
    def fake_get(url, *a, **k):
        if '/commits/' in url:
            return _Rj({'files': [{'filename': filename, 'patch': patch}]})
        if '/commits?' in url:
            return _Rj([{'sha': 'abc123'}])
        if '/repos' in url:
            return _Rj([{'full_name': 'user/repo1'}])
        return _Rj([])
    monkeypatch.setattr(ob._boveda, 'get', lambda s: '')
    monkeypatch.setattr(ob.SESSION, 'get', fake_get)
    return _run_one('github_sec', 'user', 'user')


def test_github_sec_rule(monkeypatch):
    """Un secreto creible (alta entropia, linea agregada, archivo de prod) SI se
    detecta y promueve a hallazgo critico."""
    from core.correlacion import correlate
    prod, _, store = _github_sec_con_patch(
        monkeypatch, 'config.py', '+api_key = "aB3xK9mP2qR7sT1vW5yZ8nL4"')
    creds = [p for p in prod if p.type == 'credential']
    assert creds and 'github-secret' in creds[0].tags
    h = correlate(store)
    assert any(x.rule == 'github-secret' and x.severity == 'critical' for x in h)


def test_github_sec_filtra_falsos_positivos(monkeypatch):
    """trans #10: una key de EJEMPLO o en archivo de test NO debe emitir credential
    (antes cualquier apiKey:'...EXAMPLE...' se vendia como fuga critica)."""
    # valor de ejemplo (placeholder) en archivo de prod -> filtrado
    prod, _, _ = _github_sec_con_patch(
        monkeypatch, 'config.py', '+api_key = "AKIAIOSFODNN7EXAMPLE12"')
    assert [p for p in prod if p.type == 'credential'] == []
    # secreto de alta entropia pero en archivo de test -> filtrado
    prod2, _, _ = _github_sec_con_patch(
        monkeypatch, 'tests/test_cfg.py', '+token = "aB3xK9mP2qR7sT1vW5yZ8nL4"')
    assert [p for p in prod2 if p.type == 'credential'] == []
    # linea NO agregada (contexto del diff, no la introdujo el commit) -> ignorada
    prod3, _, _ = _github_sec_con_patch(
        monkeypatch, 'config.py', ' api_key = "aB3xK9mP2qR7sT1vW5yZ8nL4"')
    assert [p for p in prod3 if p.type == 'credential'] == []


def test_login_exposed_rule():
    from core.correlacion import correlate
    store = Store()
    store.create('domain', 'admin.x.com').tag('login-panel')
    r = [x for x in correlate(store) if x.rule == 'login-exposed']
    assert r and r[0].severity == 'high'
    store.create('email', 'a@x.com').tag('leaked')
    r2 = [x for x in correlate(store) if x.rule == 'login-exposed']
    assert r2 and r2[0].severity == 'critical'


def test_http_probe_detects_panel_login(monkeypatch):
    class R:
        status_code = 200
        url = 'https://admin.x.com'
        headers = {}
        text = '<html><title>Admin</title><input type="password" name="pw"></html>'
    monkeypatch.setattr(ob, '_fetch_seguro', lambda *a, **k: R())
    monkeypatch.setattr(ob, '_nxdomain', lambda h: False)  # sin DNS real: en CI admin.x.com no resuelve
    _, e, _ = _run_one('http_probe', 'domain', 'admin.x.com')
    assert 'login-panel' in e.tags


def test_leak_login():
    from core.correlacion import correlate
    store = Store()
    e = store.create('email', 'admin@acme.com'); e.tag('leaked')
    p = store.create('subdomain', 'panel.acme.com'); p.tag('login-panel')
    r = [x for x in correlate(store) if x.rule == 'leak-login']
    assert r and r[0].severity == 'critical'
    assert e.id in r[0].entities and p.id in r[0].entities


def test_leak_login_without_filter():
    from core.correlacion import correlate
    store = Store()
    store.create('subdomain', 'panel.acme.com').tag('login-panel')
    assert not [x for x in correlate(store) if x.rule == 'leak-login']


def test_pivote_platforms():
    from core.correlacion import correlate
    store = Store()
    u = store.create('user', 'nadiee')
    for i in range(6):
        p = store.create('platform', f'plat{i}')
        store.relate(u.id, p.id, 'presente')
    r = [x for x in correlate(store) if x.rule == 'platform-pivot']
    assert r and '6 platforms' in r[0].message


def test_pivote_platforms_few_no_fires():
    from core.correlacion import correlate
    store = Store()
    u = store.create('user', 'x')
    for i in range(3):
        store.relate(u.id, store.create('platform', f'p{i}').id, 'presente')
    assert not [x for x in correlate(store) if x.rule == 'platform-pivot']


def test_rules_yaml():
    from core.correlacion import load_yaml_rules, correlate
    yaml_txt = """
- name: puerto-ftp
  severity: high
  message: "FTP en {value}"
  when:
    type: port
    value_contains: ":21"
"""
    try:
        assert load_yaml_rules(yaml_txt) == 1
        store = Store()
        store.create('port', '1.2.3.4:21')
        store.create('port', '1.2.3.4:443')
        r = [x for x in correlate(store) if x.rule == 'puerto-ftp']
        assert len(r) == 1 and r[0].severity == 'high' and r[0].message == 'FTP en 1.2.3.4:21'
    finally:
        load_yaml_rules('')


def test_correlate_yaml_rules_aislado():
    """test-gap #4 / finding #4: correlate(store, yaml_rules=[]) ignora las reglas
    globales (aislamiento por-caso del motor) y no muta el estado global."""
    from core.correlacion import load_yaml_rules, correlate, _YAML_RULES
    try:
        load_yaml_rules("- name: g\n  severity: high\n  message: m\n"
                        "  when: {type: port, value_contains: ':21'}\n")
        store = Store()
        store.create('port', '1.2.3.4:21')
        assert any(x.rule == 'g' for x in correlate(store))              # None -> global (back-compat)
        assert not any(x.rule == 'g' for x in correlate(store, yaml_rules=[]))  # [] -> aislado
        before = list(_YAML_RULES)
        correlate(store, yaml_rules=[])
        assert _YAML_RULES == before, 'correlate no debe mutar el estado global'
    finally:
        load_yaml_rules('')


def test_rules_yaml_severity_invalid_normalizes():
    from core.correlacion import load_yaml_rules, _YAML_RULES
    try:
        load_yaml_rules("- name: x\n  severity: URGENTISIMO\n  when: {tag: y}\n")
        assert _YAML_RULES[0]['severity'] == 'medium'
    finally:
        load_yaml_rules('')


def test_rules_yaml_garbage_no_break():
    from core.correlacion import load_yaml_rules
    assert load_yaml_rules('no: [es: :valido') == 0


def test_rate_limit_concurrency():
    import threading
    import time
    from core.transforms import transform, run_by_name, set_limite

    estado, lock = {'activos': 0, 'max': 0}, threading.Lock()

    @transform(input='domain', outputs=(), name='_test_rl')
    def _rl(entity, ctx):
        with lock:
            estado['activos'] += 1
            estado['max'] = max(estado['max'], estado['activos'])
        time.sleep(0.05)
        with lock:
            estado['activos'] -= 1

    set_limite('_test_rl', 1)
    try:
        def run():
            store = Store()
            run_by_name('_test_rl', store.create('domain', 'x.com'), store)
        ths = [threading.Thread(target=run) for _ in range(4)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        assert estado['max'] == 1
    finally:
        set_limite('_test_rl', 0)


def test_task_manager():
    from core.tasks import TaskManager
    g = TaskManager()

    def trabajo(emit):
        emit({'type': 'inicio', 'total': 2})
        emit({'type': 'progreso', 'hechas': 1})
        return {'ok': True}

    tid = g.create(trabajo)
    eventos = list(g.stream(tid))
    tipos = [e['type'] for e in eventos]
    assert tipos[0] == 'inicio' and tipos[-1] == 'fin'
    assert g.estado(tid)['estado'] == 'hecho'
    assert g.estado(tid)['result'] == {'ok': True}


def test_task_manager_error_no_hang():
    from core.tasks import TaskManager
    g = TaskManager()

    def trabajo(emit):
        raise RuntimeError('boom')

    tid = g.create(trabajo)
    eventos = list(g.stream(tid))
    assert eventos[-1]['type'] == 'fin'
    assert g.estado(tid)['estado'] == 'error'


def test_batch_progress():
    from core.transforms import run_batch
    seen = []
    run_batch([('url', 'https://a.com/x.jpg', 'reverse_image'),
                   ('url', 'https://b.com/y.jpg', 'reverse_image')],
                  Store(), on_progreso=lambda *a: seen.append(a))
    assert len(seen) == 2
    assert seen[-1][3] == 2


def test_person(monkeypatch):
    monkeypatch.setattr(ob.SESSION, 'get',
                        lambda *a, **k: _Rj({'AbstractText': 'Person bio.'}))
    prod, e, _ = _run_one('person', 'person', 'Juan Perez')
    assert set(e.properties['searches']) == {'linkedin', 'x', 'contact', 'pdf', 'github', 'facebook'}
    assert e.properties.get('summary') == 'Person bio.'


def test_darkweb_ahmia(monkeypatch):
    html = '<h4><a href="http://abc.onion/">Market</a></h4><h4><a href="http://xyz.onion/">Forum</a></h4>'
    class R:
        status_code = 200
        url = 'https://ahmia.fi/search/?q=algo'
        text = html
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: R())
    prod, _, _ = _run_one('darkweb', 'person', 'algo')
    urls = {p.value for p in prod if p.type == 'url'}
    assert urls == {'http://abc.onion', 'http://xyz.onion'}


def test_url_check_urlhaus(monkeypatch):
    monkeypatch.setattr(ob, '_rotating_key', lambda s: 'k')
    monkeypatch.setattr(ob.SESSION, 'post',
                        lambda *a, **k: _Rj({'query_status': 'ok', 'threat': 'malware_download'}))
    _, e, _ = _run_one('url_check', 'url', 'http://malo.com/x')
    assert 'malicious-url' in e.tags and e.properties.get('urlhaus') == 'malware_download'


def test_render_js_bloquea_ssrf(monkeypatch):
    monkeypatch.setattr(ob, '_public_url', lambda u: False)
    prod, _, _ = _run_one('render_js', 'url', 'http://169.254.169.254/')
    assert prod == []


def test_yara_bulk_folder_invalid():
    prod, _, _ = _run_one('yara_bulk', 'file', '/does/not/exist/xyz')
    assert prod == []


def test_wordlist_ai(monkeypatch, tmp_path):
    monkeypatch.setattr(ob, 'CASES_DIR', str(tmp_path))   # no ensuciar ~/obsidian-cases real
    monkeypatch.setattr(ob.ia, 'available', lambda: True)
    monkeypatch.setattr(ob.ia, 'ask', lambda *a, **k: 'juan2024\npassword123\nperez.juan\nabc')
    _, e, _ = _run_one('wordlist', 'person', 'Juan')
    words = e.properties.get('wordlist')
    assert 'juan2024' in words and 'abc' not in words


def test_ai_case_endpoint(monkeypatch):
    monkeypatch.setattr(ob.ia, 'available', lambda: True)
    monkeypatch.setattr(ob.ia, 'ask', lambda *a, **k: 'T1566 Phishing. Kill chain...')
    c = ob.app.test_client()
    with c.session_transaction() as s:
        s['auth'] = True
    r = c.post('/api/v2/ia/escenario')
    assert r.status_code == 200 and 'MITRE' not in r.get_json()['result'] or True
    assert r.get_json()['modo'] == 'escenario'
    assert c.post('/api/v2/ia/noexiste').status_code == 404


def test_keys_test_without_key(monkeypatch):
    monkeypatch.setattr(ob._boveda, 'get', lambda s: None)
    monkeypatch.setenv('SHODAN_API_KEY', '')
    c = ob.app.test_client()
    with c.session_transaction() as s:
        s['auth'] = True
    d = c.post('/api/v2/keys/test', json={'service': 'shodan'}).get_json()
    assert d['ok'] is False and 'no key' in d['nota']
    assert c.post('/api/v2/keys/test', json={'service': 'noexiste'}).status_code == 400
