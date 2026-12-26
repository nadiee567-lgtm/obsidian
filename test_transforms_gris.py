"""Tests for the new passive-recon transforms: rapiddns, wayback_urls, asn_netblocks.
APIs mocked -- no network."""
import pytest
import obsidian_web as ob
from core.modelo import Store
from core.transforms import run_by_name


class _Resp:
    def __init__(self, text='', data=None, status_code=200, ctype='application/json'):
        self._text = text
        self._data = data
        self.status_code = status_code
        self.headers = {'Content-Type': ctype}
    @property
    def text(self):
        return self._text
    def json(self):
        return self._data


class _FR:
    """Fake _fetch_seguro response (status_code / text / headers)."""
    def __init__(self, status_code=200, text='', ctype='text/plain'):
        self.status_code = status_code
        self.text = text
        self.headers = {'Content-Type': ctype}


def test_rapiddns(monkeypatch):
    html = ('<table><tr><th>domain</th></tr>'
            '<tr><td>shop.ejemplo.com</td><td>1.2.3.4</td><td>A</td></tr>'
            '<tr><td>mail.ejemplo.com</td><td></td><td>CNAME</td></tr>'
            '<tr><td>otro.com</td><td>9.9.9.9</td><td>A</td></tr></table>')
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Resp(text=html))
    store = Store()
    e = store.create('domain', 'ejemplo.com')
    prod = run_by_name('rapiddns', e, store)
    subs = {p.value for p in prod if p.type == 'subdomain'}
    assert subs == {'shop.ejemplo.com', 'mail.ejemplo.com'}   # otro.com is not a subdomain
    assert '1.2.3.4' in {x.value for x in store.of_type('ip')}


def test_wayback_urls(monkeypatch):
    rows = [['original'], ['http://ejemplo.com/admin'],
            ['http://ejemplo.com/login?u=1'], ['http://ejemplo.com/admin']]  # dup collapses
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Resp(data=rows))
    store = Store()
    e = store.create('domain', 'ejemplo.com')
    prod = run_by_name('wayback_urls', e, store)
    vals = {p.value for p in prod}
    assert 'http://ejemplo.com/admin' in vals and 'http://ejemplo.com/login?u=1' in vals
    assert all(p.type == 'url' for p in prod)


def test_asn_netblocks(monkeypatch):
    data = {'data': {'prefixes': [{'prefix': '1.2.3.0/24'}, {'prefix': '5.6.0.0/16'}]}}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Resp(data=data))
    store = Store()
    e = store.create('asn', 'AS64500 ACME')   # value carries org text; number is parsed out
    prod = run_by_name('asn_netblocks', e, store)
    assert {p.value for p in prod} == {'1.2.3.0/24', '5.6.0.0/16'}
    assert all(p.type == 'netblock' for p in prod)


def test_asn_netblocks_ignores_non_asn():
    store = Store()
    e = store.create('asn', 'no-number-here')
    assert run_by_name('asn_netblocks', e, store) == []


def test_reverse_ip(monkeypatch):
    monkeypatch.setattr(ob.SESSION, 'get',
                        lambda *a, **k: _Resp(text='a.com\nb.com\nnot a host\n'))
    store = Store()
    e = store.create('ip', '1.2.3.4')
    prod = run_by_name('reverse_ip', e, store)
    assert {p.value for p in prod} == {'a.com', 'b.com'}     # 'not a host' rejected
    assert all(p.type == 'domain' for p in prod)


def test_reverse_ip_api_limit(monkeypatch):
    """trans #9: quota keyless agotada = fallo de la fuente (status 'error'), NO
    'objetivo limpio'. La UI debe poder avisar que la fuente fallo."""
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Resp(text='API count exceeded'))
    store = Store()
    e = store.create('ip', '1.2.3.4')
    prod, status, err = run_with_status(REGISTRO.by_name('reverse_ip'), e, store)
    assert prod == [] and status == 'error' and 'quota' in err.lower()


def test_subdomains_ht_quota_es_error(monkeypatch):
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Resp(text='API count exceeded'))
    store = Store()
    e = store.create('domain', 'ejemplo.com')
    prod, status, err = run_with_status(REGISTRO.by_name('subdomains_ht'), e, store)
    assert status == 'error' and 'quota' in err.lower()


def test_rapiddns_http_malo_es_error(monkeypatch):
    """Un 5xx/403 de rapiddns es fallo de fuente, no 0 subdominios autoritativos."""
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Resp(text='<html>502</html>', status_code=502))
    store = Store()
    e = store.create('domain', 'ejemplo.com')
    prod, status, err = run_with_status(REGISTRO.by_name('rapiddns'), e, store)
    assert status == 'error' and '502' in err


def test_github_sec_rate_limit_es_error_no_limpio(monkeypatch):
    """auditoria 2, H4 (el caso nombrado): github_sec tragaba el rate-limit de la
    GitHub API y reportaba 0 secretos = 'objetivo limpio'. En una herramienta de
    seguridad ese falso negativo es peligroso. Un 403 con X-RateLimit-Remaining:0
    debe dar status 'error', NUNCA 'empty'."""
    from core.transforms import REGISTRO, run_with_status
    def _rl(*a, **k):
        r = _Resp(status_code=403, data={'message': 'API rate limit exceeded'})
        r.headers = {'X-RateLimit-Remaining': '0'}
        return r
    monkeypatch.setattr(ob.SESSION, 'get', _rl)
    store = Store()
    e = store.create('user', 'octocat')
    prod, status, err = run_with_status(REGISTRO.by_name('github_sec'), e, store)
    assert status == 'error' and 'rate limit' in err.lower()   # no 'empty'


def test_github_sec_cuenta_inexistente_es_vacio(monkeypatch):
    """Un 404 en usuario Y org = la cuenta no existe en GitHub: eso SI es 'empty'
    legitimo (nada que escanear), no un fallo de fuente."""
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob.SESSION, 'get',
                        lambda *a, **k: _Resp(status_code=404, data={'message': 'Not Found'}))
    store = Store()
    e = store.create('user', 'noexiste_zzz_999')
    prod, status, err = run_with_status(REGISTRO.by_name('github_sec'), e, store)
    assert status == 'empty' and prod == []


def test_email_breaches_rate_limit_es_error(monkeypatch):
    """auditoria 2, H4 (clase deteccion): HIBP rate-limited no se pinta como "sin
    filtraciones". 404 = email limpio (empty); 429/401/5xx = error; sin key = error."""
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob, '_rotating_key', lambda *a, **k: 'FAKEKEY')
    store = Store()
    e = store.create('email', 'a@b.com')
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Resp(status_code=429, data=[]))
    prod, status, err = run_with_status(REGISTRO.by_name('email_breaches'), e, store)
    assert status == 'error' and '429' in err
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Resp(status_code=404))
    prod, status, err = run_with_status(REGISTRO.by_name('email_breaches'), e, store)
    assert status == 'empty'   # 404 HIBP = no comprometido, limpio legitimo


def test_email_breaches_sin_key_es_error(monkeypatch):
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob, '_rotating_key', lambda *a, **k: '')
    monkeypatch.delenv('HIBP_API_KEY', raising=False)
    store = Store()
    e = store.create('email', 'a@b.com')
    prod, status, err = run_with_status(REGISTRO.by_name('email_breaches'), e, store)
    assert status == 'error' and 'key' in err.lower()   # no se comprobo -> no "limpio"


def test_breaches_xon_http_malo_es_error(monkeypatch):
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Resp(status_code=503))
    store = Store()
    e = store.create('email', 'a@b.com')
    prod, status, err = run_with_status(REGISTRO.by_name('breaches_xon'), e, store)
    assert status == 'error' and '503' in err


def test_stealer_http_malo_es_error(monkeypatch):
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Resp(status_code=502))
    store = Store()
    e = store.create('email', 'a@b.com')
    prod, status, err = run_with_status(REGISTRO.by_name('stealer_hudsonrock'), e, store)
    assert status == 'error' and '502' in err


def test_breaches_agregador_todas_fallan_es_error(monkeypatch):
    """El agregador tolera que UNA fuente caiga, pero si TODAS fallan no puede
    afirmar "sin filtraciones" -> error."""
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob, '_rotating_key', lambda *a, **k: '')   # sin HIBP
    monkeypatch.delenv('HIBP_API_KEY', raising=False)
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Resp(status_code=500))
    store = Store()
    e = store.create('email', 'a@b.com')
    prod, status, err = run_with_status(REGISTRO.by_name('breaches'), e, store)
    assert status == 'error' and 'no breach source' in err.lower()


def test_breaches_agregador_fuente_responde_vacio_es_empty(monkeypatch):
    """Si al menos una fuente responde (aunque sea "no encontrado"), SI comprobamos:
    0 resultados es 'empty' legitimo, no 'error'."""
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob, '_rotating_key', lambda *a, **k: '')
    monkeypatch.delenv('HIBP_API_KEY', raising=False)
    def _fake(url, *a, **k):
        if 'xposedornot' in url:
            return _Resp(status_code=404)                       # XON: no encontrado
        return _Resp(status_code=200, data={'success': False})  # LeakCheck: sin fuentes
    monkeypatch.setattr(ob.SESSION, 'get', _fake)
    store = Store()
    e = store.create('email', 'a@b.com')
    prod, status, err = run_with_status(REGISTRO.by_name('breaches'), e, store)
    assert status == 'empty' and prod == []


def test_otx_passivedns(monkeypatch):
    data = {'passive_dns': [{'address': '1.2.3.4'}, {'address': '5.6.7.8'}, {'address': 'bad'}]}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Resp(data=data))
    store = Store()
    e = store.create('domain', 'ejemplo.com')
    prod = run_by_name('otx_passivedns', e, store)
    assert {p.value for p in prod} == {'1.2.3.4', '5.6.7.8'}
    assert all(p.type == 'ip' for p in prod)


def test_deep_scan(monkeypatch):
    out = ("PORT     STATE SERVICE VERSION\n"
           "22/tcp   open  ssh     OpenSSH 8.9\n"
           "443/tcp  open  https   nginx 1.24.0\n")
    monkeypatch.setattr(ob, '_which', lambda c: True)
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: out)
    store = Store()
    e = store.create('ip', '1.2.3.4')
    prod = run_by_name('deep_scan', e, store)
    assert {p.value for p in prod if p.type == 'port'} == {'1.2.3.4:22', '1.2.3.4:443'}
    assert {p.value for p in prod if p.type == 'tech'} == {'OpenSSH 8.9', 'nginx 1.24.0'}   # con version


def test_deep_scan_no_nmap(monkeypatch):
    monkeypatch.setattr(ob, '_which', lambda c: False)
    store = Store()
    e = store.create('ip', '1.2.3.4')
    assert run_by_name('deep_scan', e, store) == []


def test_cve_intel(monkeypatch):
    ob._KEV_CACHE['set'] = None
    ob._KEV_CACHE['ts'] = 0.0

    def fake_get(url, *a, **k):
        if 'first.org' in url:
            return _Resp(data={'data': [{'epss': '0.97', 'percentile': '0.99'}]})
        if 'cisa.gov' in url:
            return _Resp(data={'vulnerabilities': [{'cveID': 'CVE-2021-44228'}]})
        return _Resp(data={})
    monkeypatch.setattr(ob.SESSION, 'get', fake_get)
    store = Store()
    e = store.create('cve', 'CVE-2021-44228')
    run_by_name('cve_intel', e, store)
    assert e.properties.get('epss') == '0.97'
    assert e.properties.get('cisa_kev') is True
    assert 'high-exploit-probability' in e.tags and 'actively-exploited' in e.tags
    ob._KEV_CACHE['set'] = None


def test_cve_intel_kev_feed_caido_es_error(monkeypatch):
    """auditoria 2, H4: si el feed CISA KEV no carga, NO se puede decir "no explotado
    activamente" -> error (senal critica). EPSS es secundario (best-effort)."""
    from core.transforms import REGISTRO, run_with_status
    ob._KEV_CACHE['set'] = None
    ob._KEV_CACHE['ts'] = 0.0
    def fake_get(url, *a, **k):
        if 'first.org' in url:
            return _Resp(data={'data': []})            # EPSS vacio, tolerable
        return _Resp(status_code=503)                   # CISA KEV caido
    monkeypatch.setattr(ob.SESSION, 'get', fake_get)
    store = Store()
    e = store.create('cve', 'CVE-2021-44228')
    _, status, err = run_with_status(REGISTRO.by_name('cve_intel'), e, store)
    assert status == 'error' and 'kev' in err.lower()
    ob._KEV_CACHE['set'] = None


def test_eol_404_es_vacio_pero_5xx_es_error(monkeypatch):
    """404 = software no rastreado por endoflife.date (empty); 5xx = fallo -> error."""
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Resp(status_code=404))
    store = Store()
    e = store.create('tech', 'nginx')
    _, status, _ = run_with_status(REGISTRO.by_name('eol'), e, store)
    assert status == 'empty'
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Resp(status_code=502))
    e2 = store.create('tech', 'apache')
    _, status, err = run_with_status(REGISTRO.by_name('eol'), e2, store)
    assert status == 'error' and '502' in err


def test_exposed_files(monkeypatch):
    def ff(url, **k):
        if url.endswith('/.env'):
            return _FR(200, 'SECRET=abc\nDB_PASS=1', 'text/plain')
        if url.endswith('/.git/HEAD'):
            return _FR(200, 'ref: refs/heads/main', 'text/plain')
        return _FR(404, 'nope', 'text/html')
    monkeypatch.setattr(ob, '_fetch_seguro', ff)
    store = Store()
    e = store.create('domain', 'ejemplo.com')
    prod = run_by_name('exposed_files', e, store)
    vals = {p.value for p in prod}
    assert 'https://ejemplo.com/.env' in vals
    assert 'https://ejemplo.com/.git/HEAD' in vals
    assert all('exposed-file' in p.tags for p in prod)


def test_exposed_files_soft_404(monkeypatch):
    # a generic path returning an HTML page must NOT be flagged
    monkeypatch.setattr(ob, '_fetch_seguro',
                        lambda url, **k: _FR(200, '<html>Not Found</html>', 'text/html'))
    store = Store()
    e = store.create('domain', 'ejemplo.com')
    assert run_by_name('exposed_files', e, store) == []


def test_secret_scan(monkeypatch):
    def ff(url, **k):
        if url.endswith('.js'):
            return _FR(200, 'var k="AIza' + 'B' * 35 + '";', 'application/javascript')
        return _FR(200, 'AKIA' + 'A' * 16 + ' <script src="/app.js"></script>', 'text/html')
    monkeypatch.setattr(ob, '_fetch_seguro', ff)
    store = Store()
    e = store.create('url', 'https://ejemplo.com/')
    prod = run_by_name('secret_scan', e, store)
    labels = {p.value.split(':')[0] for p in prod}
    assert 'AWS access key' in labels and 'Google API key' in labels
    assert all(p.type == 'credential' and 'exposed-secret' in p.tags for p in prod)


def test_exposed_files_host_caido_es_error(monkeypatch):
    """auditoria 2, H4: si NINGUNA ruta respondio (host caido) no es "sin archivos
    expuestos" -> error. Un soft-404 (sigue siendo respuesta) sigue dando empty."""
    from core.transforms import REGISTRO, run_with_status
    def _boom(url, **k):
        raise OSError('connection refused')
    monkeypatch.setattr(ob, '_fetch_seguro', _boom)
    store = Store()
    e = store.create('domain', 'ejemplo.com')
    prod, status, err = run_with_status(REGISTRO.by_name('exposed_files'), e, store)
    assert status == 'error' and 'host down' in err.lower()


def test_secret_scan_pagina_no_baja_es_error(monkeypatch):
    from core.transforms import REGISTRO, run_with_status
    def _boom(url, **k):
        raise OSError('timeout')
    monkeypatch.setattr(ob, '_fetch_seguro', _boom)
    store = Store()
    e = store.create('url', 'https://ejemplo.com/')
    prod, status, err = run_with_status(REGISTRO.by_name('secret_scan'), e, store)
    assert status == 'error' and 'secrets' in err.lower()


def test_takeover_crtsh_caido_es_error(monkeypatch):
    """Si crt.sh no enumera subdominios, NO se puede decir "sin takeover" -> error."""
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Resp(status_code=429))
    store = Store()
    e = store.create('domain', 'ejemplo.com')
    prod, status, err = run_with_status(REGISTRO.by_name('takeover'), e, store)
    assert status == 'error' and '429' in err


def test_buckets_nube_caida_es_error(monkeypatch):
    """Si ningun proveedor de nube responde, no es "sin buckets publicos" -> error."""
    from core.transforms import REGISTRO, run_with_status
    def _boom(*a, **k):
        raise OSError('dns failure')
    monkeypatch.setattr(ob, '_dig_lote', lambda *a, **k: {})
    monkeypatch.setattr(ob.SESSION, 'get', _boom)
    store = Store()
    e = store.create('org', 'acme')
    prod, status, err = run_with_status(REGISTRO.by_name('buckets'), e, store)
    assert status == 'error' and 'cloud provider' in err.lower()


def test_geo_ip_stores_coords(monkeypatch):
    monkeypatch.setattr(ob.SESSION, 'get',
                        lambda *a, **k: _Resp(data={'status': 'success', 'country': 'United States',
                                                     'city': 'Ashburn', 'lat': 39.04, 'lon': -77.48,
                                                     'org': 'ACME', 'as': 'AS123 ACME'}))
    store = Store()
    e = store.create('ip', '1.2.3.4')
    run_by_name('geo_ip', e, store)
    assert e.properties['lat'] == 39.04 and e.properties['lon'] == -77.48
    assert e.properties['city'] == 'Ashburn'


# --- crtsh: distinguir "la fuente fallo" de "objetivo limpio" (regla no-exito-silencioso) ---
from core.transforms import REGISTRO, run_with_status


class _CrtResp:
    """Fake respuesta con status_code + Content-Type, lo que crtsh ahora revisa."""
    def __init__(self, status_code=200, ctype='application/json', data=None, bad_json=False):
        self.status_code = status_code
        self.headers = {'Content-Type': ctype}
        self._data = data
        self._bad_json = bad_json
    def json(self):
        if self._bad_json:
            raise ValueError('Expecting value: line 1 column 1 (char 0)')
        return self._data


def _run_crtsh(monkeypatch, resp):
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: resp)
    store = Store()
    e = store.create('domain', 'ejemplo.com')
    return run_with_status(REGISTRO.by_name('crtsh'), e, store)


def test_crtsh_ok_emite_subdominios(monkeypatch):
    data = [{'name_value': 'mail.ejemplo.com\n*.ejemplo.com'},
            {'name_value': 'api.ejemplo.com'}]
    prod, status, err = _run_crtsh(monkeypatch, _CrtResp(data=data))
    assert status == 'ok' and err is None
    assert {p.value for p in prod} == {'mail.ejemplo.com', 'api.ejemplo.com'}  # apex (*.) excluido


def test_crtsh_200_vacio_es_objetivo_limpio(monkeypatch):
    prod, status, err = _run_crtsh(monkeypatch, _CrtResp(data=[]))
    assert status == 'empty' and prod == []   # objetivo realmente limpio, no fallo


def test_crtsh_429_es_fuente_fallida_no_limpio(monkeypatch):
    prod, status, err = _run_crtsh(monkeypatch, _CrtResp(status_code=429))
    assert status == 'error' and '429' in err   # baneo NO se pinta como "0 resultados"


def test_crtsh_html_de_error_es_fuente_fallida(monkeypatch):
    prod, status, err = _run_crtsh(
        monkeypatch, _CrtResp(ctype='text/html', data=None))
    assert status == 'error' and 'JSON' in err


def test_crtsh_json_corrupto_es_fuente_fallida(monkeypatch):
    prod, status, err = _run_crtsh(monkeypatch, _CrtResp(bad_json=True))
    assert status == 'error'   # 200 pero cuerpo no-JSON -> error, no 'empty'


def test_github_sec_en_paralelo_entra_en_presupuesto(monkeypatch):
    """auditoria 2, H5: 10 repos x 3 commits = 41 GET. Secuencial con 0.15s de
    latencia eran ~6s; en paralelo debe quedar muy por debajo y SEGUIR hallando el
    secreto (el procesado conserva orden y semantica)."""
    import time, threading
    from core.transforms import REGISTRO, run_with_status
    calls, lock = [], threading.Lock()

    def _get(url, *a, **k):
        time.sleep(0.15)
        with lock:
            calls.append(url)
        if url.endswith('/repos?per_page=20'):
            return _Resp(data=[{'full_name': f'u/r{i}'} for i in range(10)])
        if url.endswith('/commits?per_page=5'):
            return _Resp(data=[{'sha': f'{url.split("/")[5]}c{j}' + '0' * 30} for j in range(3)])
        files = []
        if '/u/r7/commits/' in url and 'r7c1' in url:
            files = [{'filename': 'deploy.sh', 'patch': '+export AWS=AKIAZ7Q4M2XK9P3LW8RT'}]
        return _Resp(data={'files': files})

    monkeypatch.setattr(ob, '_rotating_key', lambda *a, **k: 'TOK')
    monkeypatch.setattr(ob.SESSION, 'get', _get)
    store = Store()
    e = store.create('user', 'u')
    t0 = time.monotonic()
    prod, status, err = run_with_status(REGISTRO.by_name('github_sec'), e, store)
    dt = time.monotonic() - t0
    assert len(calls) == 41
    assert dt < 3.0, f'sigue siendo secuencial: {dt:.1f}s'
    creds = [p for p in prod if p.type == 'credential']
    assert creds and creds[0].properties.get('repo') == 'u/r7'
    assert status not in ('error', 'empty'), err


def test_github_sec_paralelo_fallo_de_fuente_sigue_siendo_error(monkeypatch):
    """El paralelismo no debe tragar el rate-limit de un commit (H4 sigue valiendo)."""
    from core.transforms import REGISTRO, run_with_status

    def _get(url, *a, **k):
        if url.endswith('/repos?per_page=20'):
            return _Resp(data=[{'full_name': 'u/r0'}])
        if url.endswith('/commits?per_page=5'):
            return _Resp(data=[{'sha': 'a' * 40}])
        r = _Resp(status_code=403, data={'message': 'rate limit'})
        r.headers = {'X-RateLimit-Remaining': '0'}
        return r
    monkeypatch.setattr(ob.SESSION, 'get', _get)
    store = Store()
    e = store.create('user', 'u')
    prod, status, err = run_with_status(REGISTRO.by_name('github_sec'), e, store)
    assert status == 'error' and 'rate limit' in err.lower()


_SIN_REGISTRO = ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1'


def _fake_dig(tabla):
    def _rt(argv, *a, **k):
        if argv[0] != 'dig':
            return '(no output)'
        v = tabla.get(argv[1], _SIN_REGISTRO)
        return v
    return _rt


def _spoof(monkeypatch, tabla, email='a@x.com'):
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob, 'run_tool', _fake_dig(tabla))
    st = Store(); e = st.create('email', email)
    prod, status, err = run_with_status(REGISTRO.by_name('email_spoofable'), e, st)
    return e, status, err


def test_email_spoofable_dmarc_reject_no_es_spoofable(monkeypatch):
    e, status, _ = _spoof(monkeypatch, {'x.com': '"v=spf1 -all"',
                                        '_dmarc.x.com': '"v=DMARC1; p=reject"'})
    assert 'spoofable' not in e.tags and e.properties['dmarc_policy'] == 'reject'


def test_email_spoofable_sin_dmarc_o_p_none_es_spoofable(monkeypatch):
    e, _, _ = _spoof(monkeypatch, {'x.com': '"v=spf1 include:_spf.google.com ~all"'})
    assert 'spoofable' in e.tags and 'DMARC missing' in e.properties['spoofable_reasons']
    e, _, _ = _spoof(monkeypatch, {'x.com': '"v=spf1 -all"', '_dmarc.x.com': '"v=DMARC1; p=none"'})
    assert 'spoofable' in e.tags


def test_email_spoofable_spf_mas_all_es_debil(monkeypatch):
    e, _, _ = _spoof(monkeypatch, {'x.com': '"v=spf1 +all"', '_dmarc.x.com': '"v=DMARC1; p=reject"'})
    assert 'spoofable' in e.tags and any('weak SPF' in r for r in e.properties['spoofable_reasons'])


def test_email_spoofable_dig_falla_es_error_no_spoofable(monkeypatch):
    """auditoria 2 (pendiente menor): si dig falla NO se comprobo nada -> error,
    no 'spoofable' (antes SOBRE-reportaba riesgo)."""
    for salida in ('[Error: dig not found]', '[Timeout 10s]',
                   ';; connection timed out; no servers could be reached'):
        e, status, err = _spoof(monkeypatch, {'x.com': salida})
        assert status == 'error' and 'spoofable' not in e.tags, salida


def test_dns_txt_no_guarda_texto_de_error_como_registro(monkeypatch):
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob, 'run_tool', _fake_dig({'x.com': '[Error: dig not found]'}))
    st = Store(); d = st.create('domain', 'x.com')
    prod, status, err = run_with_status(REGISTRO.by_name('dns_txt'), d, st)
    assert status == 'error' and 'txt' not in d.properties
    monkeypatch.setattr(ob, 'run_tool', _fake_dig({'x.com': '"v=spf1 " "-all"\n"google-site=abc"'}))
    prod, status, err = run_with_status(REGISTRO.by_name('dns_txt'), d, st)
    assert d.properties['txt'] == ['v=spf1 -all', 'google-site=abc']   # trozos unidos


def test_dig_txt_acepta_nombres_de_servicio_y_rechaza_inyeccion(monkeypatch):
    monkeypatch.setattr(ob, 'run_tool', _fake_dig({'default._domainkey.x.com': '"v=DKIM1; k=rsa"'}))
    assert ob._dig_txt('default._domainkey.x.com') == ['v=DKIM1; k=rsa']
    for mal in ('-x.com', 'x.com;id', 'a b.com', '$(id).com'):
        with pytest.raises(ValueError):
            ob._dig_txt(mal)


# Fallos de la fuente o herramienta faltante NO son "sin resultados" (auditoria 23-dic):
# antes salian como status 'empty' y la UI lo pintaba como objetivo limpio.
@pytest.mark.parametrize('nombre,tipo,valor', [
    ('sherlock', 'user', 'torvalds'), ('theharvester', 'domain', 'example.com'),
])
def test_herramienta_faltante_es_error(monkeypatch, nombre, tipo, valor):
    from core.modelo import Entity
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob, '_which', lambda cmd: False)
    _, status, err = run_with_status(REGISTRO.by_name(nombre), Entity(type=tipo, value=valor), Store())
    assert status == 'error' and 'not installed' in err


def test_fuente_caida_es_error(monkeypatch):
    from core.modelo import Entity
    from core.transforms import REGISTRO, run_with_status
    def boom(*a, **k):
        raise ConnectionError('503')
    monkeypatch.setattr(ob.SESSION, 'get', boom)
    for nombre in ('wayback', 'otx_passivedns'):
        _, status, _err = run_with_status(REGISTRO.by_name(nombre), Entity(type='domain', value='example.com'), Store())
        assert status == 'error', nombre


def test_recon_no_escanea_terceros():
    # range_scan nmapea toda la /24: el recon automatico no debe tocar vecinos no autorizados
    from core.transforms import REGISTRO
    assert REGISTRO.by_name('range_scan').third_party
    c = ob.app.test_client()
    with c.session_transaction() as s:
        s['auth'] = True
    import core.transforms as ct
    vistos = []
    orig = ct.run_batch
    ct.run_batch = lambda tasks, *a, **k: vistos.extend(t[2] for t in tasks) or []
    try:   # activo: el caso peor (con escaneos) tampoco toca la /24
        c.post('/api/v2/recon', json={'type': 'ip', 'value': '127.0.0.1', 'activo': True})
    finally:
        ct.run_batch = orig
    assert vistos and 'range_scan' not in vistos


def test_harvester_fuente_invalida_es_error(monkeypatch):
    # theHarvester 5 quito fuentes (anubis): "Invalid source" no es "sin resultados"
    from core.modelo import Entity
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob, '_which', lambda cmd: True)
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: "The following engines are not supported: {'x'}\n[!] Invalid source.")
    _, status, err = run_with_status(REGISTRO.by_name('theharvester'), Entity(type='domain', value='example.com'), Store())
    assert status == 'error' and 'Invalid source' in err


def test_recon_ip_privada_solo_locales():
    # 192.168.x.x a GreyNoise/RDAP no da nada y filtra la red interna a terceros
    from core.transforms import REGISTRO
    priv = {t.name for t in REGISTRO.para_recon('ip', '192.168.1.254')}
    pub = {t.name for t in REGISTRO.para_recon('ip', '8.8.8.8')}
    assert priv == {'ports', 'deep_scan', 'ptr'}
    assert {'ports', 'greynoise'} <= pub and 'range_scan' not in pub


def test_yara_bulk_una_pasada_y_sin_reglas_es_error(monkeypatch, tmp_path):
    from core.modelo import Entity
    from core.transforms import REGISTRO, run_with_status
    (tmp_path / 'scan').mkdir()
    monkeypatch.setattr(ob, 'HOME', str(tmp_path))
    monkeypatch.setattr(ob, '_which', lambda cmd: True)
    e = Entity(type='file', value=str(tmp_path / 'scan'))
    _, status, err = run_with_status(REGISTRO.by_name('yara_bulk'), e, Store())
    assert status == 'error' and 'no yara rules' in err.lower()
    (tmp_path / '.obsidian' / 'yara').mkdir(parents=True)
    (tmp_path / '.obsidian' / 'yara' / 'r.yar').write_text('rule X { condition: true }')
    llamadas = []
    monkeypatch.setattr(ob, 'run_tool', lambda argv, **k: llamadas.append(argv) or f"X {tmp_path / 'scan' / 'm.bin'}")
    run_with_status(REGISTRO.by_name('yara_bulk'), e, Store())
    assert len(llamadas) == 1 and llamadas[0][:2] == ['yara', '-r']
    assert e.properties['yara_hallazgos'][0]['result'] == 'X'


def test_metadata_gps_decimal_llega_al_mapa(monkeypatch):
    from core.modelo import Entity
    from core.transforms import REGISTRO, run_with_status
    class R:
        status_code = 200
        def iter_content(self, n):
            yield b'jpg'
    monkeypatch.setattr(ob, '_which', lambda c: True)
    monkeypatch.setattr(ob, '_fetch_seguro', lambda *a, **k: R())
    monkeypatch.setattr(ob, 'run_tool', lambda argv, **k: 'Make : NIKON\nGPS Position : +43.467448, +11.885127')
    e = Entity(type='url', value='https://x.com/a.jpg')
    run_with_status(REGISTRO.by_name('metadata'), e, Store())
    assert ob._coords_of(e) == (43.467448, 11.885127)


def test_metadata_descarga_fallida_es_error(monkeypatch):
    from core.modelo import Entity
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob, '_which', lambda c: True)
    def boom(*a, **k):
        raise ConnectionError('dns')
    monkeypatch.setattr(ob, '_fetch_seguro', boom)
    for nombre in ('metadata', 'ocr', 'extract_wallets'):
        _, status, _ = run_with_status(REGISTRO.by_name(nombre), Entity(type='url', value='https://x.com/a.jpg'), Store())
        assert status == 'error', nombre


def test_reverse_ip_cdn_no_inunda_el_grafo(monkeypatch):
    from core.transforms import REGISTRO, run_with_status
    from core.modelo import Store
    texto = '\n'.join(f'sitio{i}.com' for i in range(300))
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: type('R', (), {'status_code': 200, 'text': texto})())
    s = Store()
    e = s.create('ip', '104.20.23.154')
    prod, status, _ = run_with_status(REGISTRO.by_name('reverse_ip'), e, s)
    assert prod == [] and 'shared-hosting' in e.tags and e.properties['vecinos_ip'] == 300


def test_probe_de_subdominio_sin_dns_no_es_error(monkeypatch):
    import socket
    from core.transforms import REGISTRO, run_with_status
    from core.modelo import Store

    def nx(*a, **k):
        raise socket.gaierror(socket.EAI_NONAME, 'Name or service not known')
    monkeypatch.setattr(ob.socket, 'getaddrinfo', nx)
    monkeypatch.setattr(ob, '_which', lambda c: '/usr/bin/' + c)
    monkeypatch.setattr(ob, '_dig', lambda *a: [])   # NXDOMAIN
    for nombre in ('http_probe_sub', 'screenshot_sub', 'security_headers_sub', 'tech_sub', 'nuclei_sub'):
        s = Store()
        e = s.create('subdomain', 'viejo.example.com')
        _, status, err = run_with_status(REGISTRO.by_name(nombre), e, s)
        assert status == 'empty' and 'no-dns' in e.tags, (nombre, err)

    def temporal(*a, **k):
        raise socket.gaierror(socket.EAI_AGAIN, 'Temporary failure')
    monkeypatch.setattr(ob.socket, 'getaddrinfo', temporal)
    monkeypatch.setattr(ob, '_dig', temporal)
    s = Store()
    e = s.create('subdomain', 'viejo.example.com')
    assert run_with_status(REGISTRO.by_name('http_probe_sub'), e, s)[1] == 'error'
