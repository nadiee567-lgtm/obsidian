"""Regresiones de la revision de transforms (24-dic): respuestas falsas dadas por buenas
(C*, W*) y fallos de la fuente pintados como 'empty' (H4). Todo mockeado, sin red."""
import ssl
import types

import pytest
import obsidian_web as ob
from core.modelo import Store
from core.transforms import REGISTRO, run_with_status

BTC = '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'
ETH = '0x' + 'a' * 40


class R:
    def __init__(self, data=None, status_code=200, text='', ctype='application/json', url='', content=b''):
        self._d, self.status_code, self.text = data, status_code, text
        self.headers, self.url, self.content = {'Content-Type': ctype}, url, content
    def json(self):
        return self._d
    def iter_content(self, n):
        yield self.content or b'x'


def run(name, type, value, **props):
    store = Store()
    e = store.create(type, value, properties=props)
    prod, status, err = run_with_status(REGISTRO.by_name(name), e, store)
    return types.SimpleNamespace(vals={p.value for p in prod}, status=status, err=err or '', e=e, prod=prod)


def _get(monkeypatch, *a, **k):
    monkeypatch.setattr(ob.SESSION, 'get', lambda *_a, **_k: R(*a, **k))


def _post(monkeypatch, *a, **k):
    monkeypatch.setattr(ob.SESSION, 'post', lambda *_a, **_k: R(*a, **k))


def _tool(monkeypatch, out):
    monkeypatch.setattr(ob, '_which', lambda c: True)
    monkeypatch.setattr(ob, 'run_tool', out if callable(out) else lambda *a, **k: out)


def _dig(status, *answer):
    return '\n'.join([f';; ->>HEADER<<- opcode: QUERY, status: {status}, id: 1', ';; ANSWER SECTION:', *answer])


# ── C: respuestas falsas ──────────────────────────────────────────────────────

def test_c1_email_limpio_no_es_stealer(monkeypatch):
    # el mensaje del email LIMPIO contiene "infected by an info-stealer"
    _get(monkeypatch, {'message': 'This email address is not associated with a computer infected by an '
                                  'info-stealer.', 'stealers': []})
    assert 'stealer-infected' not in run('stealer_hudsonrock', 'email', 'a@b.com').e.tags
    _get(monkeypatch, {'message': 'x', 'stealers': [{'computer_name': 'PC'}]})
    assert 'stealer-infected' in run('stealer_hudsonrock', 'email', 'a@b.com').e.tags
    _get(monkeypatch, {'message': 'otra cosa'})
    assert run('stealer_hudsonrock', 'email', 'a@b.com').status == 'error'


def test_c2_stealer_domain_lee_la_raiz(monkeypatch):
    _get(monkeypatch, {'employees': 343, 'users': 2764827, 'data': {'employees_urls': []}})
    r = run('stealer_domain', 'domain', 'github.com')
    assert 'stealer-exposed' in r.e.tags and r.e.properties['stealer_employees'] == 343
    _get(monkeypatch, {'data': {}})
    assert run('stealer_domain', 'domain', 'github.com').status == 'error'


def test_c3_ransomwhere_caido_no_es_limpia_ni_se_cachea(monkeypatch):
    monkeypatch.setattr(ob, '_RANSOM', {'addrs': None, 'ts': 0})
    for resp in (R({'message': 'Missing Authentication Token'}, 403), R({'result': []})):
        monkeypatch.setattr(ob.SESSION, 'get', lambda *a, _r=resp, **k: _r)
        assert run('wallet_risk', 'wallet', BTC).status == 'error'
        assert ob._RANSOM['addrs'] is None
    _get(monkeypatch, {'result': [{'address': BTC}]})
    assert 'ransomware' in run('wallet_risk', 'wallet', BTC).e.tags


def test_c4_wallet_balance_error_no_es_saldo_cero(monkeypatch):
    for resp in (R({'error': 'x'}, 429), R({'error': 'x'})):
        monkeypatch.setattr(ob.SESSION, 'get', lambda *a, _r=resp, **k: _r)
        r = run('wallet_balance', 'wallet', BTC)
        assert r.status == 'error' and 'btc_balance' not in r.e.properties
    _get(monkeypatch, {'final_balance': 150000000, 'n_tx': 2, 'total_received': 150000000})
    assert run('wallet_balance', 'wallet', BTC).e.properties['btc_balance'] == 1.5
    assert 'btc_balance' not in run('wallet_balance', 'wallet', ETH).e.properties   # ETH no es BTC


def test_c5_eth_balance_error_rpc_no_es_cero(monkeypatch):
    _post(monkeypatch, {'jsonrpc': '2.0', 'error': {'message': 'rate limit'}})
    r = run('eth_balance', 'wallet', ETH)
    assert r.status == 'error' and 'eth_balance' not in r.e.properties
    _post(monkeypatch, {'result': '0x0'})
    assert run('eth_balance', 'wallet', ETH).e.properties['eth_balance'] == 0


def test_c6_ocr_imagen_en_blanco_404_e_ilegible(monkeypatch):
    monkeypatch.setattr(ob, '_fetch_seguro', lambda *a, **k: R())
    _tool(monkeypatch, '(no output)')
    r = run('ocr', 'url', 'https://x.com/a.png')
    assert r.status == 'empty' and 'has-text' not in r.e.tags and 'ocr' not in r.e.properties
    _tool(monkeypatch, lambda argv, discard_stderr=False, **k:
          '(no output)' if discard_stderr else 'Leptonica Error in pixRead: image file not found')
    r = run('ocr', 'url', 'https://x.com/a.png')
    assert r.status == 'error' and 'ocr' not in r.e.properties
    _tool(monkeypatch, 'HOLA')
    assert run('ocr', 'url', 'https://x.com/a.png').e.properties['ocr'] == 'HOLA'
    monkeypatch.setattr(ob, '_fetch_seguro', lambda *a, **k: R(status_code=404))
    assert run('ocr', 'url', 'https://x.com/a.png').status == 'error'


def test_c7_null_mx_y_timeout_no_emiten_basura(monkeypatch):
    _tool(monkeypatch, _dig('NOERROR', 'example.com.\t300\tIN\tMX\t0 .'))
    r = run('dns_mx', 'domain', 'example.com')
    assert r.status == 'empty' and not r.vals
    _tool(monkeypatch, _dig('NOERROR', 'x.com.\t300\tIN\tMX\t10 mail.x.com.'))
    assert run('dns_mx', 'domain', 'x.com').vals == {'mail.x.com'}


# ── H1: un solo helper de dig ─────────────────────────────────────────────────

@pytest.mark.parametrize('salida', [
    '[Timeout 10s]', '[Error: dig not found]', '(no output)', _dig('SERVFAIL'), _dig('REFUSED'),
    ';; communications error to 1.1.1.1#53: timed out\n;; no servers could be reached'])
@pytest.mark.parametrize('nombre,tipo,valor', [
    ('dns_a', 'domain', 'x.com'), ('ptr', 'ip', '1.2.3.4'), ('dns_mx', 'domain', 'x.com'),
    ('dns_ns', 'domain', 'x.com'), ('dns_txt', 'domain', 'x.com'), ('email_spoofable', 'email', 'a@x.com')])
def test_h1_dig_fallido_es_error(monkeypatch, nombre, tipo, valor, salida):
    _tool(monkeypatch, salida)
    r = run(nombre, tipo, valor)
    assert r.status == 'error' and not r.vals and 'spoofable' not in r.e.tags


def test_h1_nxdomain_es_vacio_y_el_cname_previo_se_ignora(monkeypatch):
    _tool(monkeypatch, _dig('NXDOMAIN'))
    assert run('dns_a', 'domain', 'x.com').status == 'empty'
    _tool(monkeypatch, _dig('NOERROR', 'www.x.com. 60 IN CNAME x.net.', 'x.net. 60 IN A 9.9.9.9'))
    assert ob._dig('www.x.com', 'A') == ['9.9.9.9']
    with pytest.raises(ValueError):
        ob._dig('-f/etc/passwd', 'A')


# ── W: resultados equivocados o perdidos ──────────────────────────────────────

def test_w1_host_con_error_en_el_nombre_no_borra_todo(monkeypatch):
    _get(monkeypatch, text='errors.x.com,1.2.3.4\nmail.x.com,1.2.3.5')
    assert run('subdomains_ht', 'domain', 'x.com').vals == {'errors.x.com', 'mail.x.com'}
    _get(monkeypatch, text='terror.com\nb.com')
    assert run('reverse_ip', 'ip', '1.2.3.4').vals == {'terror.com', 'b.com'}
    _get(monkeypatch, text='error invalid host')
    assert run('subdomains_ht', 'domain', 'x.com').status == 'empty'


def test_w2_gps_decimal_de_metadata_sirve_para_satelite():
    for nombre in ('satellite', 'chronolocation'):
        r = run(nombre, 'url', 'https://x.com/a.jpg', gps='+43.467448, +11.885127')
        assert any('43.467448' in v and '11.885127' in v for v in r.vals), nombre


def test_w3_repo_vacio_no_aborta_github_sec(monkeypatch):
    def fake(url, *a, **k):
        if '/users/' in url:
            return R([{'full_name': 'u/vacio'}, {'full_name': 'u/r'}])
        if 'u/vacio/commits' in url:
            return R({'message': 'Git Repository is empty.'}, 409)
        if '/commits?' in url:
            return R([{'sha': 'a' * 40}])
        return R({'files': [{'filename': 'deploy.sh', 'patch': '+export AWS=AKIAZ7Q4M2XK9P3LW8RT'}]})
    monkeypatch.setattr(ob.SESSION, 'get', fake)
    r = run('github_sec', 'user', 'u')
    assert r.status == 'ok' and 'credential' in {p.type for p in r.prod}


def _cve(cid, vendor, product, metric='cvssMetricV31'):
    return {'cve': {'id': cid, 'metrics': {metric: [{'cvssData': {'baseSeverity': 'HIGH'}}]},
                    'configurations': [{'nodes': [{'cpeMatch': [
                        {'criteria': f'cpe:2.3:a:{vendor}:{product}:1.0'}]}]}]}}


def test_w4_cves_recientes_multipalabra_y_cvss4(monkeypatch):
    inicios = []
    def fake(url, params=None, **k):
        inicios.append(params['startIndex'])
        if params['startIndex'] == 0:
            return R({'totalResults': 533, 'vulnerabilities': [_cve('CVE-2009-2629', 'f5', 'nginx')]})
        return R({'totalResults': 533, 'vulnerabilities': [
            _cve('CVE-2025-1111', 'f5', 'nginx'), _cve('CVE-2025-3333', 'f5', 'big-ip'),
            _cve('CVE-2026-2222', 'f5', 'nginx', 'cvssMetricV40')]})
    monkeypatch.setattr(ob.SESSION, 'get', fake)
    r = run('cve_lookup', 'tech', 'f5 nginx')
    assert inicios == [0, 533 - ob._NVD_PAGE]
    assert [p.value for p in r.prod] == ['CVE-2026-2222', 'CVE-2025-1111']   # nuevos primero


def test_w5_urlscan_solo_paginas_del_dominio(monkeypatch):
    q = {}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, params=None, **k: q.update(params) or R({'results': []}))
    run('urlscan', 'domain', 'x.com')
    assert q['q'] == 'page.domain:x.com'


def test_w6_takeover_revisa_todos_y_dice_cuantos(monkeypatch):
    _get(monkeypatch, [{'name_value': f's{i:03}.x.com'} for i in range(150)] + [{'name_value': 'notx.com'}])
    vistos = []
    _tool(monkeypatch, lambda argv, **k: vistos.append(argv[1]) or _dig('NXDOMAIN'))
    r = run('takeover', 'domain', 'x.com')
    assert sorted(vistos) == [f's{i:03}.x.com' for i in range(100)]   # siempre los mismos
    assert r.status == 'empty' and r.e.properties['takeover_checked'] == '100 of 150'


@pytest.mark.parametrize('nombre', ['takeover', 'typosquatting', 'dnstwister'])
def test_h23_dns_caido_es_error(monkeypatch, nombre):
    data = {'fuzzy_domains': [{'domain': 'y.com'}]} if nombre == 'dnstwister' else [{'name_value': 'a.xyz.com'}]
    _get(monkeypatch, data)
    _tool(monkeypatch, '[Timeout 4s]')
    assert run(nombre, 'domain', 'xyz.com').status == 'error'


def test_w7_dmarc_heredado_del_dominio_organizacional(monkeypatch):
    def con(dmarc):
        zona = {'mail.x.com': '"v=spf1 -all"', '_dmarc.x.com': f'"{dmarc}"'}
        _tool(monkeypatch, lambda argv, **k: _dig('NOERROR', *(
            [f'{argv[1]}. 60 IN TXT {zona[argv[1]]}'] if argv[1] in zona else [])))
        return run('email_spoofable', 'email', 'a@mail.x.com').e
    e = con('v=DMARC1; p=reject')
    assert 'spoofable' not in e.tags and e.properties['dmarc_policy'] == 'reject'
    assert 'spoofable' in con('v=DMARC1; p=reject; sp=none').tags   # sp= manda en subdominios


@pytest.mark.parametrize('nombre,data', [
    ('crtsh', [{'name_value': 'notx.com\na.x.com'}]),
    ('ct_certspotter', [{'dns_names': ['notx.com', 'a.x.com']}]),
    ('anubis_subdomains', ['notx.com', 'a.x.com']),
    ('wayback', [['original'], ['http://notx.com/'], ['http://a.x.com/']])])
def test_w8_sufijo_exige_punto(monkeypatch, nombre, data):
    # el snapshot de wayback pide un dict; la lista cae en su except best-effort
    _get(monkeypatch, data)
    assert run(nombre, 'domain', 'x.com').vals == {'a.x.com'}


def test_w9_retry_after_del_servidor_tiene_tope():
    resp = types.SimpleNamespace(headers={'Retry-After': '3600'})
    retry = ob.SESSION.get_adapter('https://x.com').max_retries
    assert retry.get_retry_after(resp) == 10
    assert retry.new(total=1).get_retry_after(resp) == 10   # cada reintento clona el objeto
    assert retry.get_retry_after(types.SimpleNamespace(headers={'Retry-After': '2'})) == 2


# ── H4: la fuente fallo != objetivo limpio ────────────────────────────────────

@pytest.mark.parametrize('nombre,tipo,valor', [
    ('wayback', 'domain', 'x.com'), ('wayback_urls', 'domain', 'x.com'), ('asn_netblocks', 'asn', 'AS1'),
    ('otx_passivedns', 'domain', 'x.com'), ('anubis_subdomains', 'domain', 'x.com'),
    ('ct_certspotter', 'domain', 'x.com'), ('ripe_netinfo', 'ip', '1.2.3.4'), ('dnstwister', 'domain', 'x.com'),
    ('tx_graph', 'wallet', BTC), ('cluster_wallets', 'wallet', BTC), ('rdap', 'domain', 'x.com'),
    ('ip_rdap', 'ip', '1.2.3.4'), ('gravatar', 'email', 'a@b.com'), ('github_user', 'user', 'u'),
    ('reverse_whois', 'domain', 'x.com'), ('passivedns', 'domain', 'x.com'), ('pastes_github', 'domain', 'x.com'),
    ('pastes_github_email', 'email', 'a@b.com'), ('favicon_pivot', 'hash', '123'), ('cert_pivot', 'domain', 'x.com'),
    ('darkweb', 'person', 'Ana'), ('person', 'person', 'Ana'), ('phone_dorks', 'phone', '+14155552671')])
def test_h4_429_es_error(monkeypatch, nombre, tipo, valor):
    monkeypatch.setattr(ob, '_rotating_key', lambda s: 'e@x.com:key')
    _get(monkeypatch, {'message': 'Too many requests'}, 429)
    r = run(nombre, tipo, valor, hash_type='favicon', cert_cn='x.com')
    assert r.status == 'error' and not r.vals
    if nombre in ('person', 'phone_dorks'):
        assert r.e.properties['searches']   # los dorks sobreviven al fallo


@pytest.mark.parametrize('nombre,tipo,valor', [
    ('rdap', 'domain', 'x.com'), ('ip_rdap', 'ip', '1.2.3.4'), ('gravatar', 'email', 'a@b.com'),
    ('github_user', 'user', 'u')])
def test_h7_404_sigue_siendo_vacio(monkeypatch, nombre, tipo, valor):
    _get(monkeypatch, {'message': 'Not Found'}, 404)
    assert run(nombre, tipo, valor).status == 'empty'


@pytest.mark.parametrize('nombre,tipo,valor', [
    ('pastes_github', 'domain', 'x.com'), ('url_check', 'url', 'http://x.com/'),
    ('favicon_pivot', 'hash', '123'), ('cert_pivot', 'domain', 'x.com')])
def test_h4_sin_key_es_error(monkeypatch, nombre, tipo, valor):
    monkeypatch.setattr(ob, '_rotating_key', lambda s: '')
    for env in ('GITHUB_TOKEN', 'ABUSECH_KEY', 'FOFA_KEY', 'SHODAN_API_KEY'):
        monkeypatch.delenv(env, raising=False)
    assert run(nombre, tipo, valor, hash_type='favicon', cert_cn='x.com').status == 'error'


def test_error_de_red_no_filtra_la_key(monkeypatch):
    def boom(*a, **k):
        raise ob.requests.ConnectionError('Max retries exceeded with url: /?apikey=SECRETA')
    monkeypatch.setattr(ob, '_rotating_key', lambda s: 'SECRETA')
    monkeypatch.setattr(ob.SESSION, 'get', boom)
    r = run('reverse_whois', 'domain', 'x.com')
    assert r.status == 'error' and 'SECRETA' not in r.err


@pytest.mark.parametrize('resp,esperado', [
    (R({'error': 'Unauthorized'}, 401), 'error'), (R({'query_status': 'invalid_url'}), 'error'),
    (R({'query_status': 'no_results'}), 'empty')])
def test_h10_url_check(monkeypatch, resp, esperado):
    monkeypatch.setattr(ob, '_rotating_key', lambda s: 'k')
    monkeypatch.setattr(ob.SESSION, 'post', lambda *a, **k: resp)
    assert run('url_check', 'url', 'http://x.com/').status == esperado


def test_h11_ahmia_redirigido_a_portada_y_desenvuelve_enlace(monkeypatch):
    _get(monkeypatch, text='<html>', url='https://ahmia.fi/')
    assert run('darkweb', 'person', 'Ana').status == 'error'
    _get(monkeypatch, url='https://ahmia.fi/search/?q=Ana', text=(
        '<h4><a href="/search/redirect?search_term=a&amp;redirect_url=http://abc.onion/x">T</a></h4>'))
    assert run('darkweb', 'person', 'Ana').vals == {'http://abc.onion/x'}


def test_h14_favicon(monkeypatch):
    pytest.importorskip('mmh3')
    for resp, status in ((R(status_code=503), 'error'), (R(status_code=404), 'empty'),
                         (R(content=b'<html>', ctype='text/html; charset=utf-8'), 'empty'),
                         (R(content=b'ico', ctype='image/x-icon'), 'ok')):
        monkeypatch.setattr(ob, '_fetch_seguro', lambda *a, _r=resp, **k: _r)
        assert run('favicon_hash', 'domain', 'x.com').status == status


def test_h15_cert_invalido_es_hallazgo(monkeypatch):
    err = ssl.SSLCertVerificationError(1, 'x')
    err.verify_message = 'certificate has expired'
    def boom(*a, **k):
        raise err
    monkeypatch.setattr(ob.socket, 'create_connection', boom)
    r = run('ssl', 'domain', 'x.com')
    assert 'invalid-cert' in r.e.tags and r.e.properties['cert_error'] == 'certificate has expired'


@pytest.mark.parametrize('nombre,cuerpo', [
    ('hunter', {'code': 401, 'data': None}), ('criminalip', {'status': 403, 'data': {}})])
def test_h16_fallo_dentro_de_un_200(monkeypatch, nombre, cuerpo):
    monkeypatch.setattr(ob, '_rotating_key', lambda s: 'k')
    _get(monkeypatch, cuerpo)
    assert run(nombre, 'ip', '1.2.3.4').status == 'error'


@pytest.mark.parametrize('nombre', ['secret_scan', 'extract_wallets', 'metadata', 'ela', 'phash'])
def test_h20_h21_pagina_403_no_es_el_objetivo(monkeypatch, nombre):
    monkeypatch.setattr(ob, '_which', lambda c: True)
    monkeypatch.setattr(ob, '_fetch_seguro', lambda *a, **k: R(status_code=403, text='Forbidden'))
    assert run(nombre, 'url', 'https://x.com/a').status == 'error'


@pytest.mark.parametrize('nombre', ['ela', 'phash'])
def test_h20_no_es_imagen(monkeypatch, nombre):
    monkeypatch.setattr(ob, '_fetch_seguro', lambda *a, **k: R(content=b'<html>'))
    assert run(nombre, 'url', 'https://x.com/a').status == 'error'


@pytest.mark.parametrize('nombre', ['http_probe', 'tech'])
def test_h4_host_inalcanzable(monkeypatch, nombre):
    def boom(*a, **k):
        raise OSError('refused')
    monkeypatch.setattr(ob, '_fetch_seguro', boom)
    assert run(nombre, 'domain', 'x.com').status == 'error'


def test_h2_nuclei_timeout_o_host_que_no_resuelve(monkeypatch):
    _tool(monkeypatch, '[Timeout 150s]')
    monkeypatch.setattr(ob, '_public_url', lambda u: True)
    assert run('nuclei', 'domain', 'x.com').status == 'error'
    monkeypatch.setattr(ob, '_public_url', lambda u: False)
    def no_resuelve(*a, **k):
        raise ob.socket.gaierror('Name or service not known')
    monkeypatch.setattr(ob.socket, 'getaddrinfo', no_resuelve)
    assert run('nuclei', 'domain', 'x.com').status == 'error'
    monkeypatch.setattr(ob.socket, 'getaddrinfo', lambda *a, **k: [])
    assert run('nuclei', 'domain', 'x.com').status == 'empty'   # interno: guard SSRF


@pytest.mark.parametrize('nombre,tipo,valor', [
    ('screenshot', 'domain', 'x.com'), ('render_js', 'url', 'https://x.com')])
def test_h3_sin_playwright_es_error(monkeypatch, nombre, tipo, valor):
    monkeypatch.setitem(__import__('sys').modules, 'playwright.sync_api', None)
    monkeypatch.setattr(ob, '_public_url', lambda u: True)
    r = run(nombre, tipo, valor)
    assert r.status == 'error' and 'playwright' in r.err


def test_h22_waf_403_en_todo_no_es_limpio(monkeypatch):
    monkeypatch.setattr(ob, '_fetch_seguro', lambda *a, **k: R(status_code=403))
    assert run('exposed_files', 'domain', 'x.com').status == 'error'


def test_h24_yara_archivo_suelto_e_ilegibles(monkeypatch, tmp_path):
    reglas = tmp_path / '.obsidian' / 'yara'
    reglas.mkdir(parents=True)
    (reglas / 'r.yar').write_text('rule X { condition: true }')
    f = tmp_path / 'm.bin'
    f.write_text('x')
    monkeypatch.setattr(ob, 'HOME', str(tmp_path))
    _tool(monkeypatch, f'error scanning {tmp_path}/z: could not open file\nX {f}')
    r = run('yara_bulk', 'file', str(tmp_path))
    assert 'yara-match' in r.e.tags and r.e.properties['yara_no_leidos'] == 1
    _tool(monkeypatch, f'X {f}')
    assert 'yara-match' in run('yara_bulk', 'file', str(f)).e.tags
    _tool(monkeypatch, f'error scanning {f}: could not open file')
    assert run('yara_bulk', 'file', str(f)).status == 'error'
    assert run('yara_bulk', 'file', str(tmp_path / 'nada')).status == 'error'


def test_h25_wordlist_sin_ia(monkeypatch):
    monkeypatch.setattr(ob.ia, 'available', lambda: False)
    assert run('wordlist', 'person', 'Ana').status == 'error'
    monkeypatch.setattr(ob.ia, 'available', lambda: True)
    monkeypatch.setattr(ob.ia, 'ask', lambda *a, **k: '')
    assert run('wordlist', 'person', 'Ana').status == 'error'


def test_h26_nmap_ipv6_y_host_que_no_responde(monkeypatch):
    llamadas = []
    _tool(monkeypatch, lambda argv, **k: llamadas.append(argv) or 'Nmap done: 1 IP address (1 host up)')
    assert run('ports', 'ip', '2001:db8::1').status == 'empty' and '-6' in llamadas[0]
    assert run('ports', 'ip', '1.2.3.4').status == 'empty' and '-6' not in llamadas[1]
    assert run('range_scan', 'ip', '2001:db8::1').status == 'error'
    _tool(monkeypatch, 'Note: Host seems down.\nNmap done: 1 IP address (0 hosts up) scanned')
    for nombre in ('ports', 'deep_scan', 'range_scan'):
        assert run(nombre, 'ip', '1.2.3.4').status == 'error', nombre


@pytest.mark.parametrize('nombre,tipo,valor,salida', [
    ('sherlock', 'user', 'ana', 'ERROR:  Problem while attempting to access data file URL'),
    ('maigret', 'user', 'ana', '[!] Too many errors of type "Connecting failure (DNS)" (94.0%)'),
    ('theharvester', 'domain', 'x.com', 'Cert Spotter stopped early; results may be incomplete.'),
    ('holehe', 'email', 'a@b.com', '[x] adobe.com\n[x] ebay.com\n[-] nike.com\n[+] Email used, [x] Rate limit')])
def test_h27_h28_herramienta_sin_red(monkeypatch, nombre, tipo, valor, salida):
    _tool(monkeypatch, salida)
    assert run(nombre, tipo, valor).status == 'error'


def test_h28_holehe_linea_con_datos_extra(monkeypatch):
    _tool(monkeypatch, '[+] github.com  a***@b.com / FullName Ana\n[-] nike.com')
    assert run('holehe', 'email', 'a@b.com').vals == {'github.com'}


def test_h29_intelx_sin_id_es_error(monkeypatch):
    monkeypatch.setattr(ob, '_rotating_key', lambda s: 'k')
    _post(monkeypatch, {'status': 1})
    assert run('intelx', 'email', 'a@b.com').status == 'error'


def test_perfil_pasivo_salta_escaneos_activos():
    from core.transforms import REGISTRO
    activos = {'ports', 'deep_scan', 'nuclei', 'exposed_files'}
    todo = {t.name for t in REGISTRO.para_recon('ip', '93.184.216.34')} | \
           {t.name for t in REGISTRO.para_recon('domain', 'example.com')}
    pas = {t.name for t in REGISTRO.para_recon('ip', '93.184.216.34', pasivo=True)} | \
          {t.name for t in REGISTRO.para_recon('domain', 'example.com', pasivo=True)}
    assert activos <= todo and not (activos & pas) and 'dns_a' in pas
