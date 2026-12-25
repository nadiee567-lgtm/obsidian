"""core.dns_lote contra un servidor UDP local (nunca la red real)."""
import socket
import struct
import threading

import pytest

from core import dns_lote as D


@pytest.fixture
def servidor():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0)); s.settimeout(0.2)
    estado = {'manejar': None, 'vistas': 0, 'fin': False}
    def bucle():
        while not estado['fin']:
            try:
                q, de = s.recvfrom(2048)
            except OSError:
                continue
            estado['vistas'] += 1
            nombre, pos = D._nombre(q, 12)
            for r in estado['manejar'](q, nombre, q[12:pos + 4]):
                s.sendto(r, de)
    h = threading.Thread(target=bucle, daemon=True); h.start()
    yield ('127.0.0.1', s.getsockname()[1]), estado
    estado['fin'] = True; h.join(); s.close()


def resp(q, preg, rrs=(), rcode=0, flags=0x8180, qid=None):
    cab = (qid if qid is not None else struct.unpack('>H', q[:2])[0], flags | rcode, 1, len(rrs), 0, 0)
    return struct.pack('>HHHHHH', *cab) + preg + b''.join(
        b'\xc0\x0c' + struct.pack('>HHIH', t, 1, 60, len(d)) + d for t, d in rrs)


def test_lote_a_cname_nxdomain_servfail_y_truncada(servidor):
    srv, est = servidor
    def m(q, n, preg):
        if n.startswith('no'): return [resp(q, preg, rcode=3)]
        if n.startswith('mal'): return [resp(q, preg, rcode=2)]
        if n.startswith('tc'): return [resp(q, preg, flags=0x8380)]
        return [resp(q, preg, [(5, b'\x01x\xc0\x0c'), (1, bytes([1, 2, 3, 4]))])]   # CNAME + A
    est['manejar'] = m
    nombres = [f'si{i}.t.com' for i in range(300)] + ['no.t.com', 'mal.t.com', 'tc.t.com']
    r = D.resolver(nombres, 'A', [srv], espera=0.3, intentos=1)
    assert r['si7.t.com'] == ['1.2.3.4'] and r['no.t.com'] == []
    assert 'mal.t.com' not in r and 'tc.t.com' not in r and len(r) == 301


def test_ns_y_aaaa(servidor):
    srv, est = servidor
    est['manejar'] = lambda q, n, p: [resp(q, p, [(2, b'\x03ns1\xc0\x0c')] if p[-3] == 2 else [(28, bytes(15) + b'\x01')])]
    assert D.resolver(['a.com'], 'NS', [srv]) == {'a.com': ['ns1.a.com.']}
    assert D.resolver(['a.com'], 'AAAA', [srv]) == {'a.com': ['::1']}


def test_respuestas_hostiles_se_ignoran(servidor):
    srv, est = servidor
    def m(q, n, p):
        qid = struct.unpack('>H', q[:2])[0]
        malo = [(1, bytes([6, 6, 6, 6]))]
        otra = b'\x04evil\x03com\x00' + p[-4:]
        return [b'', b'\xff' * 7, resp(q, p, malo, qid=qid ^ 1), resp(q, otra, malo),
                struct.pack('>HHHHHH', qid, 0x8180, 1, 1, 0, 0) + b'\xc0\x0c' + p[-4:],   # puntero a si mismo
                resp(q, p, [(1, bytes([1, 1, 1, 1]))])]
    est['manejar'] = m
    assert D.resolver(['bien.com'], 'A', [srv], espera=0.5) == {'bien.com': ['1.1.1.1']}


def test_reintenta_lo_perdido_y_no_inventa(servidor):
    srv, est = servidor
    est['manejar'] = lambda q, n, p: [] if est['vistas'] < 2 else [resp(q, p, rcode=3)]
    assert D.resolver(['x.com'], 'A', [srv], espera=0.1) == {'x.com': []}
    est['manejar'] = lambda q, n, p: []
    assert D.resolver(['x.com'], 'A', [srv], espera=0.05) == {}
    assert D.resolver(['x.com'], 'A', []) == {}


def test_nombre_invalido_no_tumba_el_lote(servidor):
    srv, est = servidor
    est['manejar'] = lambda q, n, p: [resp(q, p, rcode=3)]
    assert D.resolver(['ok.com', 'a..b', 'x' * 70 + '.com', 'ñ.com'], 'A', [srv], espera=0.1) == {'ok.com': []}


def test_con_proxy_no_sale_udp(monkeypatch):
    import importlib
    import obsidian_web as W
    monkeypatch.setattr(D, 'resolver', lambda *a, **k: (_ for _ in ()).throw(AssertionError('fuga DNS')))
    monkeypatch.setattr(W.SESSION, 'proxies', {'https': 'socks5h://127.0.0.1:9050'})
    fuente = importlib.import_module('inspect').getsource(W)
    ns = dict(vars(W)); ini = fuente.index('def _dns_nativo('); exec(fuente[ini:fuente.index('def _dig_lote(')], ns)
    assert ns['_dns_nativo'](['a.com'], 'A') == {}   # la real: conftest la sustituye en los tests
