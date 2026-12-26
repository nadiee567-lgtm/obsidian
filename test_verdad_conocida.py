"""Transforms que daban un "vacio" falso con datos de respuesta conocida (26-dic-2026)."""
import re
import pytest
import obsidian_web as ob
from core.modelo import Store
from core.multiidioma import latin_to_cyrillic
from core.transforms import REGISTRO, run_with_status


class _R:
    status_code, text, url = 200, '', 'https://ahmia.fi/'

    def __init__(self, d=None):
        self._d = d

    def json(self):
        return self._d


def _corre(nombre, tipo, valor):
    s = Store()
    e = s.create(tipo, valor)
    prod, status, err = run_with_status(REGISTRO.by_name(nombre), e, s)
    return [p.value for p in prod], status, err, e


def test_cirilico_no_mezcla_alfabetos():
    """'ловелаcе' llevaba una c latina: ningun buscador lo encuentra."""
    for nombre in ('Ada Lovelace', 'Joaquin Chavez', 'Hugo Wexler', 'José Núñez', 'Philip Quick'):
        assert not re.search('[a-z]', latin_to_cyrillic(nombre)), nombre
    assert latin_to_cyrillic('jose') == latin_to_cyrillic('José')
    assert latin_to_cyrillic('Андрей') == 'андрей'


def test_urlscan_dice_quien_pregunta(monkeypatch):
    """A un User-Agent de navegador urlscan le contesta 200 con cero resultados."""
    def get(url, headers=None, **k):
        honesto = 'OBSIDIAN' in (headers or {}).get('User-Agent', '')
        return _R({'results': [{'page': {'ip': '1.2.3.4', 'url': 'https://acme.example/'}}] if honesto else []})
    monkeypatch.setattr(ob.SESSION, 'get', get)
    assert '1.2.3.4' in _corre('urlscan', 'domain', 'acme.example')[0]


def test_wikidata_sin_la_forma_juridica(monkeypatch):
    f = REGISTRO.by_name('wikidata_org').fn.__globals__['_sin_forma']
    assert f('Google LLC') == f('Google') and f('Acme, Inc.') == f('ACME') and f('Bimbo S.A. de C.V.') == 'bimbo'
    assert f('Costco') == 'costco' and f('Company') == 'company' and f('Visa') == 'visa'
    resp = iter([{'search': [{'id': 'Q95', 'label': 'Google'}, {'id': 'Q1', 'label': 'Google Maps'}]},
                 {'entities': {'Q95': {'claims': {'P856': [{'mainsnak': {'datavalue': {'value': 'https://about.google/'}}}]}}}}])
    monkeypatch.setattr(ob, '_get_json', lambda *a, **k: next(resp))
    assert _corre('wikidata_org', 'org', 'Google LLC')[0] == ['https://about.google']


def test_ahmia_no_buscado_deja_el_enlace(monkeypatch):
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _R())
    _, status, err, e = _corre('darkweb', 'person', 'Acme Corp')
    assert status == 'error' and 'NOT searched' in err
    assert e.properties['darkweb_search'] == 'https://ahmia.fi/search/?q=Acme%20Corp'


def test_wayback_no_gasta_el_limite_en_la_portada(monkeypatch):
    """Las 300 primeras filas eran todas de la portada: casi nunca salia un subdominio."""
    pedidos = []
    def falso(fuente, url, params=None, **k):
        pedidos.append(params)
        return [['x'], ['20010101']] if params['fl'] == 'timestamp' else [['original']] + [[f'http://s{i}.acme.example/'] for i in range(300)]
    monkeypatch.setattr(ob, '_get_json', falso)
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _R({}))
    vals, status, _, e = _corre('wayback', 'domain', 'acme.example')
    regla = pedidos[-1]['filter']
    assert regla.startswith('!urlkey:') and re.fullmatch(regla[8:], 'example,acme)/pagina')
    assert not re.fullmatch(regla[8:], 'example,acme,vpn)/')
    assert status == 'ok' and len(vals) == 300 and 'wayback_partial' in e.properties


def test_sitio_que_solo_habla_http(monkeypatch):
    """Se daba por caido a quien no tiene https: justo los sitios viejos y descuidados."""
    import contextlib
    import requests
    pedidos = []

    class _Web:
        status_code, encoding = 200, 'utf-8'
        def __init__(self, url):
            self.url, self.headers = url, {'Server': 'nginx/1.18.0', 'Content-Type': 'text/plain'}
        def iter_content(self, n):
            yield b'DB_PASSWORD=x\nAPP_KEY=y\n' if self.url.endswith('/.env') else b'<title>Viejo</title>'
        def close(self):
            pass
    def get(url, **k):
        pedidos.append(url)
        if url.startswith('https'):
            raise requests.ConnectionError('sin tls')
        return requests_resp(url)
    def requests_resp(url):
        r = requests.Response()
        w = _Web(url)
        r.status_code, r.url, r._content, r.encoding = 200, url, b''.join(w.iter_content(1)), 'utf-8'
        r._content_consumed = True
        r.headers.update(w.headers)
        return r
    monkeypatch.setattr(ob, '_public_ip', lambda u: '93.184.216.34')
    monkeypatch.setattr(ob, 'pin_host', lambda *a: contextlib.nullcontext())
    monkeypatch.setattr(ob, '_muerto', lambda e: False)
    monkeypatch.setattr(ob, '_sin_dns', lambda *a: False)   # el nombre existe: sin esto preguntaba al DNS real (113 s)
    monkeypatch.setattr(ob.SESSION, 'get', get)
    _, _, err, e = _corre('http_probe', 'domain', 'viejo.example')
    assert not err and e.properties['http_title'] == 'Viejo'
    assert _corre('tech', 'domain', 'viejo.example')[0] == ['nginx 1.18.0']
    assert _corre('favicon_hash', 'domain', 'viejo.example')[1] != 'error'
    assert 'http://viejo.example/.env' in _corre('exposed_files', 'domain', 'viejo.example')[0]
    with pytest.raises(requests.ConnectionError):   # con https escrito a mano no se baja a http
        ob._fetch_seguro('https://viejo.example')
