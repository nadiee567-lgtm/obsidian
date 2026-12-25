"""Transforms t11 (nube/CDN, abuse, SPF, commits GitHub, Bluesky, npm, WordPress): H4 y parsing, sin red."""
import ipaddress
import pytest

import obsidian_web as ob
from core.modelo import Store
from core.transforms import REGISTRO, run_with_status
from types import SimpleNamespace

t11 = SimpleNamespace(**REGISTRO.by_name('cloud_provider').fn.__globals__)   # _CACHE es el mismo dict


class _R:
    def __init__(self, status=200, text='', js=None):
        self.status_code, self.text, self._js = status, text, js

    def json(self):
        if self._js is None:
            raise ValueError('no json')
        return self._js


def _run(nombre, tipo, valor):
    s = Store()
    e = s.create(tipo, valor)
    ents, status, err = run_with_status(REGISTRO.by_name(nombre), e, s)
    return e, ents, status, err


@pytest.fixture(autouse=True)
def _sin_cache():
    t11._CACHE.clear()
    yield
    t11._CACHE.clear()


def _nube(monkeypatch, fuentes):
    monkeypatch.setitem(REGISTRO.by_name('cloud_provider').fn.__globals__, '_FUENTES_NUBE', fuentes)


def test_cloud_provider_gana_el_mas_especifico(monkeypatch):
    red = lambda n: ipaddress.ip_network(n)
    _nube(monkeypatch, (('aws', lambda: [(red('52.0.0.0/8'), 'AWS', 'AMAZON', 'us-east-1'),
                                         (red('52.94.0.0/16'), 'AWS', 'CLOUDFRONT', 'GLOBAL')]),
                        ('cf', lambda: [(red('104.16.0.0/13'), 'Cloudflare', 'CDN', None)])))
    e, _, st, err = _run('cloud_provider', 'ip', '52.94.1.1')
    assert err is None and e.properties['cloud_service'] == 'CLOUDFRONT' and {'cloud', 'cdn'} <= e.tags
    e, *_ = _run('cloud_provider', 'ip', '52.1.1.1')
    assert e.properties['cloud_service'] == 'AMAZON' and 'cdn' not in e.tags
    e, _, st, _ = _run('cloud_provider', 'ip', '8.8.8.8')
    assert st == 'empty' and not e.tags


def test_cloud_provider_fuente_caida_sin_match_es_error(monkeypatch):
    def boom():
        raise RuntimeError('x')
    _nube(monkeypatch, (('aws', boom), ('cf', lambda: [])))
    assert _run('cloud_provider', 'ip', '8.8.8.8')[2] == 'error'
    # si otra fuente SI lo identifica, la caida no importa
    t11._CACHE.clear()
    _nube(monkeypatch, (('aws', boom), ('cf', lambda: [(ipaddress.ip_network('8.8.8.0/24'), 'X', 'CDN', None)])))
    assert 'cdn' in _run('cloud_provider', 'ip', '8.8.8.8')[0].tags


def test_abuse_contact(monkeypatch):
    monkeypatch.setattr(ob, '_get_json', lambda *a, **k: {'data': {'abuse_contacts': ['abuse@x.net', 'nada']}})
    e, *_ = _run('abuse_contact', 'ip', '8.8.8.8')
    assert e.properties['abuse_contact'] == ['abuse@x.net']


def test_spf_includes_cadena_y_permerror(monkeypatch):
    zona = {
        'example.com': ['"v=spf1 include:_spf.google.com include:mail.zendesk.com a mx -all"'],
        '_spf.google.com': ['"v=spf1 include:_netblocks.google.com include:_netblocks2.google.com ~all"'],
        '_netblocks.google.com': ['"v=spf1 ip4:1.2.3.0/24 a mx ptr exists:x.y ~all"'],
    }

    def dig(n, t, **k):
        if n == 'mail.zendesk.com':
            raise RuntimeError('SERVFAIL')   # include roto: no tumba el resto
        return zona.get(n, [])
    monkeypatch.setattr(ob, '_dig', dig)
    e, ents, st, err = _run('spf_includes', 'domain', 'example.com')
    assert err is None
    assert {x.value for x in ents} == {'_spf.google.com', 'mail.zendesk.com'}   # solo proveedores directos
    # a mx (2) + 2 include + 2 include + a mx ptr exists (4) = 10 -> justo en el limite
    assert e.properties['spf_lookups'] == 10 and 'spf-lookups-exceeded' not in e.tags
    zona['_netblocks2.google.com'] = ['"v=spf1 a ~all"']
    e, *_ = _run('spf_includes', 'domain', 'example.com')
    assert e.properties['spf_lookups'] == 11 and 'spf-lookups-exceeded' in e.tags


def test_spf_raiz_sin_dns_es_error(monkeypatch):
    def dig(n, t, **k):
        raise RuntimeError('SERVFAIL')
    monkeypatch.setattr(ob, '_dig', dig)
    assert _run('spf_includes', 'domain', 'example.com')[2] == 'error'


def test_github_commit_emails(monkeypatch):
    def get(url, **k):
        if url.endswith('/repos'):
            return _R(js=[{'name': 'a', 'size': 5}, {'name': 'fork', 'fork': True, 'size': 9},
                          {'name': 'vacio', 'size': 1}])
        if '/vacio/' in url:
            return _R(409, js={})
        return _R(js=[{'commit': {'author': {'email': 'Dev@Example.com', 'name': 'Ana Lopez'}}},
                      {'commit': {'author': {'email': '1+x@users.noreply.github.com', 'name': 'x'}}}])
    monkeypatch.setattr(ob.SESSION, 'get', get)
    monkeypatch.setattr(ob, '_rotating_key', lambda *a: '')
    e, ents, st, err = _run('github_commit_emails', 'user', 'x')
    assert err is None and {(x.type, x.value) for x in ents} == {('email', 'dev@example.com'), ('person', 'Ana Lopez')}
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: _R(404))
    assert _run('github_commit_emails', 'user', 'x')[2] == 'empty'
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: _R(403, text='rate limit exceeded', js={}))
    assert _run('github_commit_emails', 'user', 'x')[2] == 'error'


def test_bluesky(monkeypatch):
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: _R(js={'displayName': 'Ana Lopez', 'followersCount': 3,
                                                                   'createdAt': '2023-02-05T00:00:00Z'}))
    e, ents, st, _ = _run('bluesky_user', 'user', 'ana')
    assert ('person', 'Ana Lopez') in {(x.type, x.value) for x in ents} and e.properties['bsky_desde'] == '2023-02-05'
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: _R(400, text='{"message":"Profile not found"}'))
    assert _run('bluesky_user', 'user', 'ana')[2] == 'empty'
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: _R(502))
    assert _run('bluesky_user', 'user', 'ana')[2] == 'error'
    assert _run('bluesky_user', 'user', 'con_guion_bajo')[2] == 'empty'   # handle imposible, sin red


def test_npm_user_solo_paquetes_propios(monkeypatch):
    monkeypatch.setattr(ob, '_get_json', lambda *a, **k: {'objects': [
        {'package': {'name': 'mio', 'maintainers': [{'username': 'Ana'}],
                     'publisher': {'username': 'ana', 'email': 'ana@example.com'}}},
        {'package': {'name': 'ajeno', 'maintainers': [{'username': 'otro'}]}}]})
    e, ents, *_ = _run('npm_user', 'user', 'ana')
    assert e.properties['npm_paquetes'] == 1
    assert {x.value for x in ents} == {'https://www.npmjs.com/package/mio', 'ana@example.com'}


def test_wp_users(monkeypatch):
    monkeypatch.setattr(ob, '_fetch_seguro', lambda url, **k: _R(js=[{'slug': 'admin', 'name': 'Site Admin'},
                                                                      {'slug': 'ana', 'name': 'ana'}]))
    e, ents, *_ = _run('wp_users', 'domain', 'example.com')
    assert 'wp-user-enum' in e.tags and {(x.type, x.value) for x in ents} == {
        ('user', 'admin'), ('person', 'Site Admin'), ('user', 'ana')}
    monkeypatch.setattr(ob, '_fetch_seguro', lambda url, **k: _R(401, js={}))
    assert _run('wp_users', 'domain', 'example.com')[2] == 'empty'
    monkeypatch.setattr(ob, '_fetch_seguro', lambda url, **k: _R(200, text='<html>'))
    assert _run('wp_users', 'domain', 'example.com')[2] == 'empty'

    def boom(url, **k):
        raise ConnectionError('x')
    monkeypatch.setattr(ob, '_fetch_seguro', boom)
    assert _run('wp_users', 'domain', 'example.com')[2] == 'error'


def test_wp_users_es_activo_y_el_perfil_pasivo_lo_salta():
    pasivos = {t.name for t in REGISTRO.para_recon('domain', 'example.com', False, True)}
    assert 'wp_users' not in pasivos and 'spf_includes' in pasivos
