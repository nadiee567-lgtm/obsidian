"""Si el DNS de la red se calla (no contesta "no existe"), se pregunta por HTTPS."""
import pytest

import obsidian_web as ob


class _R:
    def __init__(self, d):
        self.d = d

    def json(self):
        return self.d


@pytest.fixture
def doh(monkeypatch):
    """_doh de verdad (conftest lo apaga) con la respuesta HTTP simulada."""
    pedidos = []

    def pon(d):
        monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: pedidos.append(k['params']['name']) or _R(d))
        monkeypatch.setattr(ob, '_doh', _REAL)
        return pedidos
    return pon


_REAL = ob._doh
OK = 'x\n;; ->>HEADER<<- opcode: QUERY, status: %s, id: 1\n'


def test_doh_solo_devuelve_el_tipo_pedido(doh):
    doh({'Status': 0, 'Answer': [{'type': 5, 'data': 'cdn.x.com.'}, {'type': 1, 'data': '1.2.3.4'}]})
    assert ob._doh('a.x.com', 'A') == ['1.2.3.4']
    doh({'Status': 3})
    assert ob._doh('no.x.com', 'A') == []
    doh({'Status': 2})
    assert ob._doh('a.x.com', 'A') is None   # SERVFAIL no es "no existe"


@pytest.mark.parametrize('salida', ['[Timeout 10s]', ';; communications error to 127.0.0.53#53: timed out\n'])
def test_dig_callado_pregunta_por_https(monkeypatch, doh, salida):
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: salida)
    doh({'Status': 3})
    assert ob._dig('no.x.com', 'A') == []
    doh({'Status': 2})
    with pytest.raises(RuntimeError):
        ob._dig('no.x.com', 'A')


def test_servfail_no_se_tapa_con_otro_resolvedor(monkeypatch, doh):
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: OK % 'SERVFAIL')
    pedidos = doh({'Status': 0, 'Answer': [{'type': 1, 'data': '1.2.3.4'}]})
    with pytest.raises(RuntimeError):
        ob._dig('a.x.com', 'A')
    assert not pedidos


def test_lote_pregunta_por_https_solo_lo_que_falta(monkeypatch, doh):
    monkeypatch.setattr(ob, '_dns_nativo', lambda n, t: {'a.x.com': ['1.1.1.1']})
    monkeypatch.setattr(ob, '_dig', lambda *a, **k: pytest.fail('no hacia falta dig'))
    pedidos = doh({'Status': 3})
    assert ob._dig_lote(['a.x.com', 'b.x.com'], 'A') == {'a.x.com': ['1.1.1.1'], 'b.x.com': []}
    assert pedidos == ['b.x.com']


def test_killswitch_sin_tor_no_sale_por_https(monkeypatch, doh):
    pedidos = doh({'Status': 0})
    monkeypatch.setitem(ob._OPSEC, 'killswitch', True)
    ob.SESSION.proxies = {}
    assert ob._doh('a.x.com', 'A') is None and not pedidos


def test_nombre_muerto_no_usa_el_resolver_del_sistema(monkeypatch):
    """getaddrinfo tardaba 30 s por nombre con un DNS que se calla, y ni asi lo marcaba."""
    monkeypatch.setattr(ob, '_which', lambda c: '/usr/bin/' + c)
    monkeypatch.setattr(ob.socket, 'getaddrinfo', lambda *a, **k: 1 / 0)
    monkeypatch.setattr(ob, '_dig', lambda n, t: [])
    assert ob._nxdomain('muerto.example.com') is True and ob._nxdomain('localhost') is False   # /etc/hosts
    monkeypatch.setattr(ob, '_dig', lambda n, t: ['::1'] if t == 'AAAA' else [])
    assert ob._nxdomain('solo6.example.com') is False
    def callado(n, t):
        raise RuntimeError('DNS did not answer')
    monkeypatch.setattr(ob, '_dig', callado)
    assert ob._nxdomain('quien-sabe.example.com') is False   # no poder preguntar no es "no existe"


def test_tras_un_dns_callado_se_espera_menos(monkeypatch):
    pedidos = []
    monkeypatch.setitem(ob._DNS_MUDO, 'hasta', 0.0)
    monkeypatch.setattr(ob, 'run_tool', lambda a, **k: pedidos.append(a) or ';; no servers could be reached')
    monkeypatch.setattr(ob, '_doh', lambda n, t: [])
    assert ob._dig('a.example.com', 'A') == [] and ob._dig('b.example.com', 'A') == []
    assert '+time=2' in pedidos[0] and '+time=1' in pedidos[1]


def test_un_dominio_que_no_existe_no_es_suplantable(monkeypatch):
    from core.modelo import Store
    from core.transforms import REGISTRO, run_with_status
    monkeypatch.setattr(ob, '_nxdomain', lambda h: True)
    monkeypatch.setattr(ob, '_dig', lambda n, t: [])
    monkeypatch.setattr(ob, '_dig_lote', lambda ns, t, **k: {n: [] for n in ns})
    for nombre, tipo, valor in (('dns_posture', 'domain', 'inventado.example'), ('email_spoofable', 'email', 'a@inventado.example')):
        s = Store()
        e = s.create(tipo, valor)
        assert run_with_status(REGISTRO.by_name(nombre), e, s)[1] == 'empty'
        assert 'spoofable' not in e.tags and 'no-dns' in e.tags
