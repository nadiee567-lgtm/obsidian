"""Busqueda libre, busqueda entre casos, contrasenas y exposicion a phishing."""
import hashlib
import io
import json

import pytest
import requests

import obsidian_cli as C
import obsidian_web as W
from core import buscador, clave
from core.modelo import Store
from core.phishing import exposicion
from core.workspaces import Manager


class R:
    def __init__(self, d=None, code=200, text=''):
        self.d, self.status_code, self.text = d, code, text
    def json(self):
        if self.d is None:
            raise ValueError
        return self.d


class S:
    def __init__(self, r):
        self.r, self.pedidos = r, []
    def get(self, url, **k):
        self.pedidos.append((url, k))
        if isinstance(self.r, Exception):
            raise self.r
        return self.r


SHODAN = {'total': 7, 'matches': [
    {'ip_str': '93.184.216.34', 'port': 22, 'org': 'ACME', 'hostnames': ['ssh.acme.com'], 'product': 'OpenSSH', 'vulns': {'CVE-2020-1': {}}},
    {'ip_str': 'no-ip', 'port': 1}]}


@pytest.fixture
def cl(tmp_path, monkeypatch):
    g = Manager(str(tmp_path / 'ws'))
    monkeypatch.setattr(W, '_gestor', g); monkeypatch.setattr(C, '_gestor', g)
    monkeypatch.setattr(W, '_store', Store()); monkeypatch.setattr(W, '_ws_activo', None)
    c = W.app.test_client()
    with c.session_transaction() as s:
        s['auth'] = True
    return c


def test_shodan_a_grafo_y_deshacer(cl, monkeypatch):
    monkeypatch.setenv('SHODAN_API_KEY', 'K'); monkeypatch.setattr(W._boveda, 'get', lambda s: None)
    ses = S(R(SHODAN)); monkeypatch.setattr(ses, 'proxies', {}, raising=False); monkeypatch.setattr(ses, 'headers', {}, raising=False)
    monkeypatch.setattr(W, 'SESSION', ses)
    r = cl.post('/api/v2/search/engine', json={'engine': 'shodan', 'query': 'org:"X" port:22'}).json
    assert r['total'] == 7 and r['added'] == 0 and len(W._store) == 0
    r = cl.post('/api/v2/search/engine', json={'engine': 'shodan', 'query': 'org:"X" port:22', 'add': True}).json
    d = {(e.type, e.value) for e in W._store.entities}
    assert d == {('ip', '93.184.216.34'), ('port', '93.184.216.34:22'), ('org', 'ACME'), ('tech', 'OpenSSH'),
                 ('subdomain', 'ssh.acme.com'), ('cve', 'CVE-2020-1')} and r['added'] == 6
    assert 'unverified' in W._store.find('cve', 'CVE-2020-1').tags
    assert ses.pedidos[0][1]['params']['query'] == 'org:"X" port:22'
    cl.post('/api/v2/undo'); assert len(W._store) == 0


@pytest.mark.parametrize('r', [R({'error': 'Access denied'}, 401), R(None), R([1]), R({'error': 'bad query'}),
                               requests.ConnectionError('https://api.shodan.io/?key=SECRETA')])
def test_motor_caido_es_error_y_no_filtra_la_key(r):
    with pytest.raises(RuntimeError) as e:
        buscador.shodan(S(r), 'SECRETA', 'x')
    assert 'SECRETA' not in str(e.value) and 'not run' in str(e.value)


def test_motor_sin_key_o_mal_pedido(cl, monkeypatch):
    monkeypatch.setattr(W._boveda, 'get', lambda s: None)
    for v in ('SHODAN_API_KEY', 'NETLAS_API_KEY', 'NETLAS_KEY'):
        monkeypatch.delenv(v, raising=False)
    p = lambda **d: cl.post('/api/v2/search/engine', json=d)
    assert 'API key' in p(engine='shodan', query='x').json['error']
    assert p(engine='google', query='x').status_code == p(engine='netlas', query=' ').status_code == 400
    assert p(engine='netlas', query='x', page='2').status_code == 400


def test_motor_respeta_el_kill_switch(cl, monkeypatch):
    monkeypatch.setenv('NETLAS_API_KEY', 'K')
    monkeypatch.setitem(W._OPSEC, 'killswitch', True); monkeypatch.setitem(W._OPSEC, 'anonimo', False)
    monkeypatch.setattr(buscador, 'buscar', lambda *a: (_ for _ in ()).throw(AssertionError('salio a la red')))
    assert cl.post('/api/v2/search/engine', json={'engine': 'netlas', 'query': 'x'}).status_code == 403


def test_netlas(cl):
    d = buscador.netlas(S(R({'items': [{'data': {'ip': '1.1.1.1', 'port': 443, 'isp': 'CF', 'host': 'one.one'}},
                                       {'data': {'ip': '1.1.1.2', 'port': 80, 'host': '1.1.1.2'}}]})), 'K', 'q', 2)
    assert d['hits'][0]['hosts'] == ['one.one'] and d['hits'][1]['hosts'] == []


def test_buscar_en_todos_los_casos(cl):
    for n, v in (('uno', 'mail.acme.com'), ('dos', 'otro.com')):
        s = W._gestor.create(n); e = s.create('domain', v)
        e.properties['nota'] = 'reunión 100%_ con acme' if n == 'dos' else ''
        W._gestor.save(n, s)
    q = lambda t: cl.get('/api/v2/search/cases', query_string={'q': t}).json
    r = q('ACME'); assert {c['case'] for c in r['cases']} == {'uno', 'dos'}
    assert next(c for c in r['cases'] if c['case'] == 'dos')['hits'][0]['in'] == 'properties/tags'
    assert [c['case'] for c in q('reunión')['cases']] == ['dos']      # acentos (JSON los escapa)
    assert [c['case'] for c in q('100%_')['cases']] == ['dos'] and q('%%')['cases'] == [] == q('a_m')['cases']
    with open(W._gestor._path('roto'), 'w') as f:
        f.write('no soy sqlite, soy un archivo cualquiera' * 50)
    r = q('acme'); assert len(r['cases']) == 2 and r['failed'][0]['case'] == 'roto'
    assert cl.get('/api/v2/search/cases?q=a').status_code == 400


@pytest.mark.parametrize('p', ['123456', 'password', 'P@ssw0rd', 'Password123!', 'aaaaaaaaaaaa', 'abcdefgh', 'Marzo2024!', 'qwertyuiop'])
def test_claves_debiles(p):
    d = clave.analizar(p)
    assert d['score'] < 45 and d['problems'], (p, d)


def test_clave_fuerte_y_hibp():
    p = 'vT9#kq!zR2mWxLp7'
    d = clave.analizar(p); assert d['score'] == 100 and not d['problems'] and 'years' in d['crack_time']
    h = hashlib.sha1(p.encode()).hexdigest().upper()
    ses = S(R(text=f'0000:0\r\n{h[5:]}:42\r\n'))
    d = clave.analizar_con_hibp(ses, p)
    assert d['pwned'] == 42 and d['score'] == 0
    assert ses.pedidos[0][0].endswith('/' + h[:5]) and h[5:] not in str(ses.pedidos) and p not in str(ses.pedidos)
    assert clave.analizar_con_hibp(S(R(text='AAAA:3')), p)['pwned'] == 0
    with pytest.raises(RuntimeError):
        clave.filtrada(S(R(code=503)), p)


def test_password_api_avisa_si_hibp_no_contesta(cl, monkeypatch):
    monkeypatch.setattr(clave, 'filtrada', lambda *a: (_ for _ in ()).throw(RuntimeError('HIBP HTTP 503')))
    r = cl.post('/api/v2/password', json={'password': 'hola1234', 'online': True}).json
    assert r['warning'] and r['pwned'] is None
    assert cl.post('/api/v2/password', json={'password': ''}).status_code == 400


def test_phishing_distingue_ok_de_no_comprobado():
    s = Store(); d = s.create('domain', 'acme.com')
    r = {p['key']: p['status'] for p in exposicion(s)['points']}
    assert set(r.values()) == {'not checked'}
    d.properties['explorado'] = ['dns_posture', 'dnstwister']
    s.create('domain', 'acrne.com', tags={'typosquat'}); s.create('email', 'a@acme.com', tags={'leaked'})
    x = exposicion(s); r = {p['key']: p['status'] for p in x['points']}
    assert r == {'spoofing': 'ok', 'lookalike': 'exposed', 'emails': 'exposed', 'breached': 'exposed', 'login': 'not checked'}
    assert x['score'] == 60


def test_cli(cl, monkeypatch, capsys):
    s = W._gestor.create('uno'); s.create('email', 'a@acme.com'); W._gestor.save('uno', s)
    assert C.main(['search', 'acme']) == 0 and 'a@acme.com' in capsys.readouterr().out
    assert C.main(['phishing', '-w', 'uno']) == 0 and 'not checked' in capsys.readouterr().out
    monkeypatch.setattr('sys.stdin', io.StringIO('123456\n'))
    assert C.main(['password']) == 0
    out = capsys.readouterr().out; assert 'most common' in out and '123456' not in out
    monkeypatch.setattr(C, '_preparar_red', lambda a: '')
    monkeypatch.setenv('SHODAN_API_KEY', 'K'); monkeypatch.setattr(W._boveda, 'get', lambda s: None)
    monkeypatch.setattr(W, 'SESSION', S(R(json.loads(json.dumps(SHODAN)))))
    assert C.main(['query', 'shodan', 'port:22', '-w', 'uno']) == 0
    assert W._gestor.load('uno').find('ip', '93.184.216.34')
    assert C.main(['transforms']) == 0 and 'domain' in capsys.readouterr().out
