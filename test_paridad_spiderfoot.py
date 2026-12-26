"""Transforms de paridad con SpiderFoot (t10): contrato H4 y parsing, sin red."""
import pytest

import obsidian_web as ob
from core.modelo import Store
from core.transforms import REGISTRO, run_with_status
from types import SimpleNamespace

# el loader de plugins registra el modulo con su propio nombre: sus globals via el fn
t10 = SimpleNamespace(**REGISTRO.by_name('tor_exit').fn.__globals__)


class _R:
    def __init__(self, status=200, text='', headers=None, js=None, url=''):
        self.status_code, self.text, self.headers, self._js, self.url = status, text, headers or {}, js, url

    def json(self):
        return self._js


def _run(nombre, tipo, valor):
    s = Store()
    e = s.create(tipo, valor)
    ents, status, err = run_with_status(REGISTRO.by_name(nombre), e, s)
    return e, ents, status, err


@pytest.fixture(autouse=True)
def _sin_cache():
    t10._CACHE.clear()
    yield
    t10._CACHE.clear()


def test_security_headers(monkeypatch):
    monkeypatch.setattr(ob, '_fetch_ok', lambda *a, **k: _R(headers={
        'Content-Security-Policy': "frame-ancestors 'none'", 'X-Content-Type-Options': 'nosniff',
        'Server': 'nginx/1.18.0'}))
    e, _, st, _ = _run('security_headers', 'domain', 'example.com')
    assert 'HSTS' in e.properties['headers_faltan'] and 'X-Frame-Options' not in e.properties['headers_faltan']
    assert {'weak-headers', 'version-leak'} <= e.tags


def test_web_caido_es_error(monkeypatch):
    def boom(*a, **k):
        raise ConnectionError('x')
    monkeypatch.setattr(ob, '_fetch_ok', boom)
    assert _run('security_headers', 'domain', 'example.com')[2] == 'error'


def test_dns_posture(monkeypatch):
    monkeypatch.setattr(ob, '_dig_lote', lambda ns, t: {'example.com': ['"v=spf1 -all"'],
                                                       '_dmarc.example.com': ['"v=DMARC1; p=none"']})
    monkeypatch.setattr(ob, '_dig', lambda n, t, **k: [])
    e, _, st, _ = _run('dns_posture', 'domain', 'example.com')
    assert st == 'empty' and {'spoofable', 'no-caa', 'no-dnssec'} <= e.tags
    assert e.properties['postura']['dmarc'] == 'none'
    # sin respuesta del TXT del apex: error, nunca "spoofable" inventado
    monkeypatch.setattr(ob, '_dig_lote', lambda ns, t: {'_dmarc.example.com': []})
    e, _, st, _ = _run('dns_posture', 'domain', 'example.com')
    assert st == 'error' and 'spoofable' not in e.tags


def test_security_txt(monkeypatch):
    txt = 'Contact: mailto:sec@example.com?subject=x\nPolicy: https://example.com/policy\n'
    monkeypatch.setattr(ob, '_fetch_ok', lambda *a, **k: _R(text=txt))
    _, ents, st, _ = _run('security_txt', 'domain', 'example.com')
    assert {(x.type, x.value) for x in ents} == {('email', 'sec@example.com'), ('url', 'https://example.com/policy')}
    monkeypatch.setattr(ob, '_fetch_ok', lambda *a, **k: _R(text='<html>spa</html>'))
    e, ents, st, _ = _run('security_txt', 'domain', 'example.com')
    assert st == 'empty' and e.properties['security_txt'] is False


def test_robots_no_sale_del_dominio(monkeypatch):
    txt = 'Disallow: /admin\nDisallow: /\nSitemap: https://evilexample.com/s.xml\nSitemap: https://cdn.example.com/s.xml'
    monkeypatch.setattr(ob, '_fetch_ok', lambda *a, **k: _R(text=txt, url='https://example.com/robots.txt'))
    _, ents, _, _ = _run('robots_sitemap', 'domain', 'example.com')
    assert {x.value for x in ents} == {'https://example.com/admin', 'https://cdn.example.com/s.xml'}


def test_web_links(monkeypatch):
    html = ('<a href="mailto:hola@example.com">x</a> <a href="tel:+52 55 1234 5678">t</a>'
            '<a href="https://twitter.com/ejemplo">tw</a> <a href="https://api.example.com/v1">api</a>'
            "<script>gtag('config','G-ABCDEF1234'); fbq('init', '123456789012345');</script>")
    monkeypatch.setattr(ob, '_fetch_ok', lambda *a, **k: _R(text=html))
    e, ents, _, _ = _run('web_links', 'domain', 'example.com')
    vals = {(x.type, x.value) for x in ents}
    assert ('email', 'hola@example.com') in vals and ('subdomain', 'api.example.com') in vals
    assert ('url', 'https://twitter.com/ejemplo') in vals
    assert e.properties['analytics_ids'] == ['G-ABCDEF1234', 'fb:123456789012345']


def test_dns_srv(monkeypatch):
    monkeypatch.setattr(ob, '_dig_lote', lambda ns, t: {'_sip._tls.example.com': ['100 1 443 sip.example.com.'],
                                                       '_xmpp-server._tcp.example.com': ['0 0 0 .']})
    _, ents, _, _ = _run('dns_srv', 'domain', 'example.com')
    assert [(x.type, x.value) for x in ents] == [('subdomain', 'sip.example.com')]


def test_dnsbl_codigos(monkeypatch):
    # 127.0.0.1 (URIBL) y 127.255.255.254 (Spamhaus) = resolver rechazado, NO listado
    monkeypatch.setattr(ob, '_dig_lote', lambda ns, t: {n: (['127.0.0.1'] if 'uribl' in n else
                                                           ['127.255.255.254'] if 'spamhaus' in n else
                                                           ['127.0.0.2']) for n in ns})
    e, _, st, _ = _run('dnsbl_domain', 'domain', 'example.com')
    assert e.properties['dnsbl'] == {'multi.surbl.org': '127.0.0.2'} and 'threat-listed' in e.tags
    assert sorted(e.properties['dnsbl_sin_respuesta']) == ['dbl.spamhaus.org', 'multi.uribl.com']
    monkeypatch.setattr(ob, '_dig_lote', lambda ns, t: {n: ['127.255.255.254'] for n in ns})
    assert _run('dnsbl_ip', 'ip', '8.8.8.8')[2] == 'error'
    assert _run('dnsbl_ip', 'ip', '2001:4860:4860::8888')[2] == 'error'
    assert REGISTRO.by_name('dnsbl_ip').requires_key   # fuera del recon automatico


def test_listas_tor_disposable_openphish(monkeypatch):
    textos = {'torbulkexitlist': '1.2.3.4\n', 'disposable': 'mailinator.com\n',
              'openphish': 'https://login.example.com/x\nhttps://otro.com/y\n'}
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: _R(text=next(v for k, v in textos.items() if k in url)))
    assert 'tor-exit' in _run('tor_exit', 'ip', '1.2.3.4')[0].tags
    assert _run('tor_exit', 'ip', '5.6.7.8')[2] == 'empty'
    assert 'disposable' in _run('disposable_email', 'email', 'a@mailinator.com')[0].tags
    assert 'freemail' in _run('disposable_email', 'email', 'a@gmail.com')[0].tags
    e, ents, _, _ = _run('openphish', 'domain', 'example.com')
    assert 'phishing' in e.tags and [x.value for x in ents] == ['https://login.example.com/x']
    t10._CACHE.clear()
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: _R(status=503))
    assert _run('tor_exit', 'ip', '1.2.3.4')[2] == 'error'


def test_pgp_y_hashlookup(monkeypatch):
    mr = 'info:1:1\npub:ABCDEF0123456789ABCD:1:2048:1576954850::\nuid:Ana%20P%C3%A9rez%20<a@b.com>:1576954850::\n'
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: _R(text=mr))
    e, ents, _, _ = _run('pgp_keys', 'email', 'a@b.com')
    assert [(x.type, x.value) for x in ents] == [('person', 'Ana Pérez')] and 'pgp-key' in e.tags
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: _R(status=404))
    assert _run('pgp_keys', 'email', 'a@b.com')[2] == 'empty'
    assert _run('hashlookup', 'hash', 'a' * 32)[2] == 'empty'
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: _R(js={'FileName': 'kernel32.dll', 'SHA-1': 'B' * 40}))
    assert 'known-file' in _run('hashlookup', 'hash', 'b' * 40)[0].tags
    # el catalogo tambien tiene malware (WannaCry, EICAR): nunca "archivo conocido" a secas
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: _R(js={'FileName': 'x', 'SHA-256': 'C' * 64, 'KnownMalicious': 'malshare.com'}))
    e = _run('hashlookup', 'hash', 'c' * 64)[0]
    assert 'malicious' in e.tags and 'known-file' not in e.tags and e.properties['malware_segun'] == 'malshare.com'


def test_identidades(monkeypatch):
    def get(url, **k):
        if 'gitlab' in url:
            return _R(js=[{'username': 'Ana', 'name': 'Ana Lopez', 'web_url': 'https://gitlab.com/Ana'}])
        if 'firebaseio' in url:
            return _R(js={'karma': 5, 'created': 0, 'about': 'mail me ana&#x40;example.com https:&#x2F;&#x2F;ana.dev'})
        return _R(status=404)
    monkeypatch.setattr(ob.SESSION, 'get', get)
    _, ents, _, _ = _run('gitlab_user', 'user', 'ana')
    assert ('person', 'Ana Lopez') in {(x.type, x.value) for x in ents}
    _, ents, _, _ = _run('hackernews_user', 'user', 'ana')
    assert {('email', 'ana@example.com'), ('url', 'https://ana.dev')} <= {(x.type, x.value) for x in ents}
    assert _run('dockerhub_user', 'user', 'ana')[2] == 'empty'


def test_phone_info():
    e, ents, st, _ = _run('phone_info', 'phone', '+525512345678')
    assert st == 'ok' and e.properties['valido'] and ents[0].value == 'Mexico'


def test_activos_cors_y_metodos(monkeypatch):
    assert REGISTRO.by_name('cors_check').activo and REGISTRO.by_name('http_methods').activo
    monkeypatch.setattr(ob, '_fetch_ok', lambda *a, **k: _R(headers={
        'Access-Control-Allow-Origin': t10._ORIGEN_FALSO, 'Access-Control-Allow-Credentials': 'true'}))
    assert {'cors-reflects-origin', 'cors-credentials'} <= _run('cors_check', 'domain', 'example.com')[0].tags

    def f(url, method='GET', **k):
        if method == 'OPTIONS':
            return _R(headers={'Allow': 'GET, POST, PUT, TRACE'})
        return _R(text='TRACE / HTTP/1.1\r\nX-Obsidian-Trace: eco')
    monkeypatch.setattr(ob, '_fetch_ok', f)
    e = _run('http_methods', 'domain', 'example.com')[0]
    assert e.properties['metodos_riesgo'] == ['PUT', 'TRACE'] and 'trace-enabled' in e.tags

    def no_options(url, method='GET', **k):
        raise RuntimeError('HTTP 405')
    monkeypatch.setattr(ob, '_fetch_ok', no_options)
    assert _run('http_methods', 'domain', 'example.com')[2] == 'empty'


def test_tags_nuevos_generan_hallazgos():
    from core.correlacion import correlate
    s = Store()
    d = s.create('domain', 'example.com')
    d.tag('spoofable', 'cors-reflects-origin', 'phishing', 'threat-listed')
    s.create('email', 'a@mailinator.com').tag('disposable')
    s.create('ip', '1.2.3.4').tag('tor-exit')
    ids = {h.rule for h in correlate(s)}
    assert {'domain-spoofable', 'cors-reflects-origin', 'phishing-hosted', 'host-listed',
            'disposable-email', 'tor-exit'} <= ids, ids
