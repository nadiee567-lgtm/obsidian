"""Integration tests: the model/engine INSIDE the real app (F2).

They verify the integration broke nothing and that the /api/v2/* endpoints work.
They don't depend on the network (they don't really run dns_a/crtsh).

Run:  ../.venv/bin/python -m pytest test_integracion.py -q
"""
import obsidian_web as ob
from core.transforms import REGISTRO


def _client():
    c = ob.app.test_client()
    with c.session_transaction() as s:
        s['auth'] = True
    return c


def test_transforms_reales_registrados():
    nombres = {t.name for t in REGISTRO.all_transforms()}
    assert {'dns_a', 'ptr', 'crtsh', 'geo_ip', 'github_user', 'ports', 'dns_mx',
            'dns_ns', 'email_breaches', 'email_spoofable', 'rdap', 'greynoise',
            'dns_txt', 'ssl', 'subdomains_ht', 'http_probe', 'http_probe_sub',
            'screenshot', 'nuclei', 'breaches_xon', 'stealer_hudsonrock',
            'ip_reputation', 'abuseipdb', 'wallet_balance', 'ip_blocklist', 'ct_certspotter', 'tech', 'cve_lookup', 'dorks', 'pastes_github', 'sherlock', 'metadata', 'wayback', 'reverse_whois', 'favicon_hash'} <= nombres


def test_transforms_applicable_per_type():
    ip = {t.name for t in REGISTRO.applicable('ip')}
    assert {'ptr', 'geo_ip', 'ports'} <= ip
    domain = {t.name for t in REGISTRO.applicable('domain')}
    assert {'dns_a', 'crtsh', 'dns_mx', 'dns_ns'} <= domain
    username = {t.name for t in REGISTRO.applicable('user')}
    assert 'github_user' in username


def test_endpoints_old_intact():
    c = _client()
    # / now redirects to the interactive graph (v2)
    r = c.get('/')
    assert r.status_code == 302 and r.headers['Location'].endswith('/v2')
    assert c.get('/api/status').status_code == 200


def test_v2_export_obsidian_zip():
    import io, zipfile
    from core.modelo import Store
    prev = ob._store
    try:
        ob._store = Store()
        d = ob._store.create('domain', 'example.com')
        ip = ob._store.create('ip', '203.0.113.10')
        ob._store.relate(d, ip, 'resolves')
        r = _client().get('/api/v2/export/obsidian')
        assert r.status_code == 200 and r.mimetype == 'application/zip'
        z = zipfile.ZipFile(io.BytesIO(r.data))
        names = z.namelist()
        assert any(n.endswith('index.md') for n in names)
        dom = z.read(next(n for n in names if n.endswith('example.com.md'))).decode()
        assert '[[203.0.113.10]]' in dom
    finally:
        ob._store = prev


def test_v2_terminal_runs_command():
    r = _client().post('/api/v2/terminal', json={'cmd': 'echo terminaltest'})
    assert r.status_code == 200
    assert 'terminaltest' in r.get_json()['output']


def test_v2_terminal_cd_persists():
    import tempfile, os
    tmp = tempfile.gettempdir()
    d = _client().post('/api/v2/terminal', json={'cmd': f'cd {tmp}'}).get_json()
    assert os.path.realpath(d['cwd']) == os.path.realpath(tmp)


def test_v2_terminal_enabled_on_localhost():
    assert _client().get('/api/v2/terminal').get_json().get('enabled') is True


def test_v2_playbooks_list():
    names = {p['name'] for p in _client().get('/api/v2/playbooks').get_json()['playbooks']}
    assert {'external_recon', 'ip_recon', 'attack_surface'} <= names


def test_v2_playbook_unknown():
    assert _client().post('/api/v2/playbook', json={'playbook': 'nope', 'value': 'x'}).status_code == 404


def test_v2_playbook_malformed_value():
    r = _client().post('/api/v2/playbook', json={'playbook': 'external_recon', 'value': 'not a domain'})
    assert r.status_code == 400


def test_v2_playbook_runs(monkeypatch):
    from core.transforms import REGISTRO
    from core.modelo import Store
    monkeypatch.setattr(REGISTRO, 'by_name', lambda n: None)   # skip every step -> no network
    ob._store = Store()
    d = _client().post('/api/v2/playbook', json={'playbook': 'ip_recon', 'value': '1.2.3.4'}).get_json()
    assert d['playbook'] == 'ip_recon' and isinstance(d['produced'], int)
    assert d['total_entities'] >= 1   # the seed was added


def test_v2_import_bulk():
    from core.modelo import Store
    ob._store = Store()
    d = _client().post('/api/v2/import',
                       json={'text': '1.2.3.4\nexample.com\nfoo@bar.com'}).get_json()
    assert d['added'] == 3
    assert {'ip', 'domain', 'email'} <= {e.type for e in ob._store.entities}


def test_v2_export_interop_endpoints():
    import json as _j
    from core.modelo import Store
    ob._store = Store(); ob._store.create('domain', 'x.com'); ob._store.create('ip', '1.2.3.4')
    b = _j.loads(_client().get('/api/v2/export/stix').data)
    assert b['type'] == 'bundle'
    assert _client().get('/api/v2/export/misp').status_code == 200
    assert _client().get('/api/v2/export/graphml').status_code == 200


def test_v2_webhook_flow(monkeypatch):
    from core.transforms import REGISTRO
    from core.modelo import Store
    c = _client()
    try:
        tok = c.post('/api/v2/webhook', json={}).get_json()['token']
        body = {'playbook': 'ip_recon', 'value': '1.2.3.4'}
        assert c.post('/api/v2/webhook/run', json=body,
                      headers={'X-OBSIDIAN-Token': 'wrongtoken'}).status_code == 403
        monkeypatch.setattr(REGISTRO, 'by_name', lambda n: None)   # skip steps -> no network
        ob._store = Store()
        # auditoria 2 · MEDIO-4: token-en-URL retirado -> 410 aunque el token sea BUENO
        assert c.post('/api/v2/webhook/' + tok, json=body).status_code == 410
        r = c.post('/api/v2/webhook/run', json=body, headers={'X-OBSIDIAN-Token': tok})
        assert r.status_code == 200 and r.get_json()['ok'] is True
    finally:
        try:
            ob._boveda.delete('webhook_token')
        except Exception:
            pass


def test_v2_webhook_header_route_y_sin_fuga(monkeypatch):
    """seg #5: el GET ya NO expone el token; la ruta /run acepta el token por
    cabecera (no en la URL) y /run no colisiona con /<token>."""
    from core.transforms import REGISTRO
    from core.modelo import Store
    ob._webhook_hits.clear()
    c = _client()
    try:
        tok = c.post('/api/v2/webhook', json={}).get_json()['token']
        # GET no filtra el token
        g = c.get('/api/v2/webhook').get_json()
        assert g.get('configured') is True and 'token' not in g
        monkeypatch.setattr(REGISTRO, 'by_name', lambda n: None)
        ob._store = Store()
        # token correcto por cabecera -> 200 (prueba que /run ruteo al handler de cabecera)
        r = c.post('/api/v2/webhook/run',
                   json={'playbook': 'ip_recon', 'value': '1.2.3.4'},
                   headers={'X-OBSIDIAN-Token': tok})
        assert r.status_code == 200 and r.get_json()['ok'] is True
        # cabecera equivocada -> 403
        assert c.post('/api/v2/webhook/run',
                      json={'playbook': 'ip_recon', 'value': '1.2.3.4'},
                      headers={'X-OBSIDIAN-Token': 'nope'}).status_code == 403
    finally:
        ob._webhook_hits.clear()
        try:
            ob._boveda.delete('webhook_token')
        except Exception:
            pass


def test_v2_webhook_rate_limit(monkeypatch):
    """seg #5: el webhook (sin sesion) tiene rate-limit por IP."""
    c = _client()
    ob._webhook_hits.clear()
    try:
        c.post('/api/v2/webhook', json={})
        # sin token valido da 403, pero el rate-limit se evalua ANTES: tras MAX
        # llamadas desde la misma IP, pasa a 429.
        import time
        ob._webhook_hits['127.0.0.1'] = [time.time()] * ob._WEBHOOK_MAX
        r = c.post('/api/v2/webhook/run', json={'playbook': 'ip_recon', 'value': 'x'},
                   headers={'X-OBSIDIAN-Token': 'whatever'})
        assert r.status_code == 429
    finally:
        ob._webhook_hits.clear()
        try:
            ob._boveda.delete('webhook_token')
        except Exception:
            pass


def test_v2_news_countries():
    d = _client().get('/api/v2/news/countries').get_json()
    codes = {c['code'] for c in d['countries']}
    assert {'MX', 'US'} <= codes


def test_v2_news(monkeypatch):
    class _R:
        status_code = 200
        headers = {'Content-Type': 'application/json'}
        text = '{"articles":[]}'
        def json(self):
            return {'articles': [{'title': 'Titular MX', 'url': 'https://x.mx/a',
                                  'domain': 'x.mx', 'seendate': '20260926T000000Z',
                                  'language': 'Spanish', 'sourcecountry': 'Mexico'}]}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _R())
    ob._NEWS_CACHE.clear()
    d = _client().get('/api/v2/news?countries=MX,ZZ').get_json()   # ZZ invalid, ignored
    assert 'MX' in d['news'] and 'ZZ' not in d['news']
    assert d['news']['MX'][0]['title'] == 'Titular MX'
    ob._NEWS_CACHE.clear()


def test_v2_map_layer_news(monkeypatch):
    class _R:
        status_code = 200
        headers = {'Content-Type': 'application/json'}
        text = '{"articles":[]}'
        def json(self):
            return {'articles': [{'title': 'N', 'url': 'https://x/a', 'domain': 'x',
                                  'seendate': '', 'language': '', 'sourcecountry': 'Mexico'}]}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _R())
    ob._NEWS_CACHE.clear()
    d = _client().get('/api/v2/map/layer/news?countries=MX').get_json()
    assert len(d['points']) == 1 and d['points'][0]['url'] == 'https://x/a'
    assert -90 <= d['points'][0]['lat'] <= 90
    ob._NEWS_CACHE.clear()


def test_v2_briefing(monkeypatch):
    # no external calls: stub the layer fetchers + news + ia
    monkeypatch.setattr(ob, '_layer_quakes', lambda: {'points': [{'mag': 5.1, 'label': 'X'}]})
    monkeypatch.setattr(ob, '_layer_fires', lambda: {'points': [{'lat': 1, 'lon': 1}]})
    monkeypatch.setattr(ob, '_layer_disasters', lambda: {'zones': []})
    monkeypatch.setattr(ob, '_fetch_news', lambda code: [{'country': code, 'title': 'H '+code}])
    monkeypatch.setattr(ob.ia, 'available', lambda: False)
    ob._LAYER_CACHE.clear(); ob._BRIEF_CACHE.update({'ts': 0, 'data': None})
    d = _client().get('/api/v2/briefing').get_json()
    assert 'WORLD BRIEFING' in d['digest'] and 'M5.1' in d['digest']
    assert d['ai'] is None and d['ai_available'] is False
    # asking for ai when unavailable -> graceful note, still returns digest
    d2 = _client().get('/api/v2/briefing?ai=1').get_json()
    assert d2['ai'] is None and 'ai_note' in d2
    ob._LAYER_CACHE.clear(); ob._BRIEF_CACHE.update({'ts': 0, 'data': None})


def test_v2_stats():
    from core.modelo import Store
    ob._store = Store()
    ob._store.create('ip', '1.2.3.4', properties={'lat': 39.0, 'lon': -77.0, 'country': 'United States'})
    ob._store.create('subdomain', 'a.example.com')
    ob._store.create('subdomain', 'b.example.com')
    cve = ob._store.create('cve', 'CVE-2021-44228'); cve.tag('actively-exploited')
    d = _client().get('/api/v2/stats').get_json()
    h = d['headline']
    assert h['entities'] == 4 and h['subdomains'] == 2 and h['ips'] == 1
    assert h['cves'] == 1 and h['cves_actively_exploited'] == 1
    assert h['located_on_map'] == 1
    assert 'United States' in d['countries']


def test_v2_map_webcams_no_key(monkeypatch):
    monkeypatch.setattr(ob, '_rotating_key', lambda s: None)
    monkeypatch.setenv('WINDY_API_KEY', '')
    ob._LAYER_CACHE.clear()
    d = _client().get('/api/v2/map/layer/webcams').get_json()
    assert d['points'] == [] and 'note' in d
    ob._LAYER_CACHE.clear()


def test_v2_map_webcams_with_key(monkeypatch):
    monkeypatch.setattr(ob, '_rotating_key', lambda s: 'k' if s == 'windy' else None)
    class _R:
        def json(self):
            return {'webcams': [{'title': 'Times Square', 'location': {'latitude': 40.7, 'longitude': -74.0,
                    'city': 'New York', 'country': 'US'}, 'player': {'live': {'embed': 'https://x/embed'}}}]}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _R())
    ob._LAYER_CACHE.clear()
    d = _client().get('/api/v2/map/layer/webcams').get_json()
    assert d['points'][0]['label'] == 'Times Square' and d['points'][0]['embed'] == 'https://x/embed'
    ob._LAYER_CACHE.clear()


def test_v2_map_sats(monkeypatch):
    tle = ("ISS (ZARYA)\n"
           "1 25544U 98067A   26270.17419514  .00009528  00000+0  18291-3 0  9996\n"
           "2 25544  51.6315 155.3455 0007168 193.0560 167.0244 15.48664528587561\n")
    class _R:
        text = tle
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _R())
    ob._LAYER_CACHE.clear()
    d = _client().get('/api/v2/map/sats?group=stations').get_json()
    assert d['sats'][0]['name'] == 'ISS (ZARYA)'
    assert d['sats'][0]['l1'].startswith('1 25544')
    ob._LAYER_CACHE.clear()


def test_v2_map_weather(monkeypatch):
    class _R:
        def json(self):
            return {'host': 'https://tc.rainviewer.com',
                    'radar': {'past': [{'time': 123, 'path': '/v2/radar/abc'}]}}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _R())
    ob._LAYER_CACHE.clear()
    d = _client().get('/api/v2/map/weather').get_json()
    assert d['host'] == 'https://tc.rainviewer.com' and d['path'] == '/v2/radar/abc'
    ob._LAYER_CACHE.clear()


def test_v2_map_disasters_zones(monkeypatch):
    class _R:
        def json(self):
            return {'features': [{'geometry': {'coordinates': [120.0, 14.0]},
                                  'properties': {'name': 'Typhoon X', 'eventtype': 'TC',
                                                 'alertlevel': 'Red'}}]}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _R())
    ob._LAYER_CACHE.clear()
    d = _client().get('/api/v2/map/layer/disasters').get_json()
    z = d['zones'][0]
    assert z['kind'] == 'cyclone' and z['level'] == 'red' and z['radius_km'] == 700
    ob._LAYER_CACHE.clear()


def test_v2_map_layer_quakes(monkeypatch):
    class _R:
        def json(self):
            return {'features': [{'geometry': {'coordinates': [-118.0, 34.0, 5]},
                                  'properties': {'mag': 4.2, 'place': 'CA'}}]}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _R())
    ob._LAYER_CACHE.clear()
    d = _client().get('/api/v2/map/layer/quakes').get_json()
    assert d['points'][0]['lat'] == 34.0 and d['points'][0]['mag'] == 4.2
    ob._LAYER_CACHE.clear()


def test_v2_map_layer_unknown():
    assert _client().get('/api/v2/map/layer/nope').status_code == 404


def test_v2_map():
    from core.modelo import Store
    ob._store = Store()
    a = ob._store.create('ip', '1.2.3.4', properties={'lat': 39.0, 'lon': -77.0, 'city': 'Ashburn'})
    b = ob._store.create('ip', '5.6.7.8', properties={'lat': 48.85, 'lon': 2.35})
    ob._store.create('domain', 'nocoords.com')          # no coords -> excluded
    ob._store.relate(a, b, 'linked')
    d = _client().get('/api/v2/map').get_json()
    assert d['located'] == 2
    assert {p['value'] for p in d['points']} == {'1.2.3.4', '5.6.7.8'}
    assert len(d['arcs']) == 1 and d['arcs'][0]['from']['lat'] == 39.0


def test_v2_diff():
    a = ob._gestor.create('difftest_a'); a.create('domain', 'a-only.com'); a.create('ip', '1.1.1.1')
    ob._gestor.save('difftest_a', a)
    b = ob._gestor.create('difftest_b'); b.create('domain', 'b-only.com'); b.create('ip', '1.1.1.1')
    ob._gestor.save('difftest_b', b)
    try:
        d = _client().get('/api/v2/diff?a=difftest_a&b=difftest_b').get_json()
        assert 'a-only.com' in {x['value'] for x in d['only_a']}
        assert 'b-only.com' in {x['value'] for x in d['only_b']}
        assert d['common'] == 1   # 1.1.1.1 shared
    finally:
        ob._gestor.delete('difftest_a'); ob._gestor.delete('difftest_b')


def test_v2_triage():
    from core.modelo import Store
    ob._store = Store()
    e = ob._store.create('domain', 'triage-test.com')
    assert _client().post('/api/v2/triage', json={'id': e.id, 'status': 'confirmed'}).status_code == 200
    d = _client().get('/api/v2/triage').get_json()
    assert 'triage-test.com' in {x['value'] for x in d['columns']['confirmed']}
    assert 'triage:confirmed' in e.tags


def test_v2_repeater_bad_method():
    r = _client().post('/api/v2/repeater', json={'method': 'FOO', 'url': 'https://x.com'})
    assert r.status_code == 400


def test_v2_repeater_blocks_internal(monkeypatch):
    monkeypatch.setattr(ob, '_public_url', lambda u: False)
    r = _client().post('/api/v2/repeater', json={'method': 'GET', 'url': 'http://127.0.0.1/'})
    assert r.status_code == 400


def test_v2_repeater_sends(monkeypatch):
    monkeypatch.setattr(ob, '_public_url', lambda u: True)

    class _R:
        status_code = 200
        reason = 'OK'
        headers = {'Content-Type': 'text/plain'}
        content = b'hello'
        text = 'hello'
    monkeypatch.setattr(ob.SESSION, 'request', lambda *a, **k: _R())
    d = _client().post('/api/v2/repeater',
                       json={'method': 'GET', 'url': 'https://example.com',
                             'headers': 'X-Test: 1'}).get_json()
    assert d['status'] == 200 and d['body'] == 'hello' and d['size'] == 5


def test_v2_transforms_applicable():
    c = _client()
    r = c.get('/api/v2/transforms/domain')
    assert r.status_code == 200
    nombres = [t['name'] for t in r.get_json()['transforms']]
    assert 'dns_a' in nombres and 'crtsh' in nombres
    assert 'ptr' not in nombres


def test_v2_run_rechaza_arg_injection():
    c = _client()
    r = c.post('/api/v2/run', json={'type': 'ip', 'value': '-oG/tmp/x', 'transform': 'ptr'})
    assert r.status_code == 400


def test_v2_run_type_invalid():
    c = _client()
    r = c.post('/api/v2/run', json={'type': 'inventado', 'value': 'x', 'transform': 'ptr'})
    assert r.status_code == 400


def test_v2_run_transform_inexistente():
    c = _client()
    r = c.post('/api/v2/run', json={'type': 'domain', 'value': 'example.com', 'transform': 'noexiste'})
    assert r.status_code == 400


def test_v2_graph_migrate_empty():
    c = _client()
    r = c.get('/api/v2/grafo?migrar=1')
    assert r.status_code == 200
    assert r.get_json() == {'entities': [], 'relations': []}


def test_auth_protege_v2():
    c = ob.app.test_client()
    r = c.get('/api/v2/transforms/domain')
    assert r.status_code == 401


def test_workspaces_flujo(tmp_path):
    """Workspace CRUD + persistence via endpoints (F3), isolated in tmp."""
    from core.workspaces import Manager
    prev_g, prev_ws, prev_a = ob._gestor, ob._ws_activo, ob._store
    ob._gestor = Manager(str(tmp_path))
    ob._ws_activo = None
    ob._store = ob.Store()
    try:
        c = _client()
        r = c.post('/api/v2/workspaces', json={'name': 'caso demo'})
        assert r.status_code == 200 and r.get_json()['active'] == 'caso demo'
        j = c.get('/api/v2/workspaces').get_json()
        assert 'caso demo' in j['workspaces'] and j['active'] == 'caso demo'
        ob._store.create('ip', '8.8.8.8')
        ob._gestor.save('caso demo', ob._store)
        ob._store = ob.Store()
        r = c.post('/api/v2/workspaces/open', json={'name': 'caso demo'})
        assert r.status_code == 200 and r.get_json()['total_entities'] == 1
        r = c.delete('/api/v2/workspaces', json={'name': 'caso demo'})
        assert r.status_code == 200 and r.get_json()['active'] is None
        assert c.get('/api/v2/workspaces').get_json()['workspaces'] == []
    finally:
        ob._gestor, ob._ws_activo, ob._store = prev_g, prev_ws, prev_a


def test_guard_remembers_target():
    c = ob.app.test_client()
    r = c.get('/v2')
    assert r.status_code == 302 and '/login' in r.headers.get('Location', '')
    with c.session_transaction() as s:
        assert s.get('next') == '/v2'


def test_recon_no_se_pierde_si_cambian_de_workspace(monkeypatch, tmp_path):
    """Recon en A, abren B a media corrida: antes A y B quedaban vacios."""
    import obsidian_web as ob
    from core.workspaces import Manager
    g = Manager(str(tmp_path))
    g.create('caso-a'); g.create('caso-b')
    monkeypatch.setattr(ob, '_gestor', g)
    c = ob.app.test_client()
    with c.session_transaction() as s:
        s['auth'] = True
    assert c.post('/api/v2/workspaces/open', json={'name': 'caso-a'}).status_code == 200

    def batch_lento(tasks, store, lock=None, on_progreso=None):
        c.post('/api/v2/workspaces/open', json={'name': 'caso-b'})   # cambio a mitad
        store.create('ip', '93.184.216.34')
        return [('x', 1)]
    monkeypatch.setattr(ob, 'run_batch', batch_lento)
    monkeypatch.setattr(ob.REGISTRO, 'para_recon', lambda *a, **k: [])
    r = c.post('/api/v2/recon', json={'type': 'domain', 'value': 'example.com'})
    assert r.status_code == 200 and r.get_json()['workspace'] == 'caso-a'
    assert g.load('caso-a').find('ip', '93.184.216.34') is not None
    assert g.load('caso-b').find('ip', '93.184.216.34') is None
    ob._activar(ob.Store(), None)


def test_transform_lento_no_retiene_el_lock_global(monkeypatch):
    """Una fuente colgada retenia _almacen_lock y congelaba toda la app."""
    import obsidian_web as ob
    from core.transforms import Transform
    visto = {}
    import threading
    def _probar():   # otro hilo: el RLock deja re-entrar al mismo
        visto['libre'] = ob._almacen_lock.acquire(timeout=1)
        if visto['libre']:
            ob._almacen_lock.release()
    def lento(e, ctx):
        h = threading.Thread(target=_probar); h.start(); h.join()
        ctx.emit('ip', '93.184.216.34')
    t = Transform('lento_prueba', 'domain', ('ip',), lento)
    monkeypatch.setattr(ob.REGISTRO, 'by_name', lambda n: t)
    monkeypatch.setattr(ob, '_store', ob.Store())
    produced, st, _ = ob._run_transform_internal('domain', 'example.com', 'lento_prueba')
    assert visto['libre'] and st == 'ok'
    assert ob._store.find('ip', '93.184.216.34') is not None
