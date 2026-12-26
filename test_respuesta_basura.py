"""La fuente "contesta", pero otra cosa: una pagina web con 200, un 429, un 500. Nada de eso es "limpio"."""
import pytest
import obsidian_web as ob
from core.modelo import Store
from core.transforms import REGISTRO, run_with_status

PAGINA = '<!DOCTYPE html><html><body>Accept the terms to browse</body></html>'
CASOS = [('ip_blocklist', 'ip', '8.8.8.8'), ('tor_exit', 'ip', '8.8.8.8'), ('reverse_ip', 'ip', '8.8.8.8'),
         ('openphish', 'domain', 'x.com'), ('rapiddns', 'domain', 'x.com'), ('subdomains_ht', 'domain', 'x.com'),
         ('disposable_email', 'email', 'a@x.com'), ('pgp_keys', 'email', 'a@x.com'), ('breaches', 'email', 'a@x.com'),
         ('buckets', 'org', 'ACME')]


@pytest.mark.parametrize('codigo', [200, 429, 500])
@pytest.mark.parametrize('nombre,tipo,valor', CASOS)
def test_una_pagina_web_no_es_una_lista_vacia(monkeypatch, nombre, tipo, valor, codigo):
    class R:
        status_code, text, content, headers, url = codigo, PAGINA, PAGINA.encode(), {'content-type': 'text/html'}, 'https://x'
        def json(self):
            raise ValueError('no es JSON')
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: R())
    monkeypatch.setattr(ob, '_dig_lote', lambda ns, t: {n: [] for n in ns})
    monkeypatch.setattr(ob, '_BLOCKLIST', {'nets': None, 'ts': 0})
    lista = REGISTRO.by_name('openphish').fn.__globals__   # cache del plugin
    monkeypatch.setitem(lista, '_CACHE', {})
    s = Store()
    prod, status, err = run_with_status(REGISTRO.by_name(nombre), s.create(tipo, valor), s)
    assert status == 'error' and err and not prod


def test_la_misma_filtracion_en_dos_fuentes_es_una(monkeypatch):
    class R:
        status_code = 200
        def __init__(self, d): self.d = d
        def json(self): return self.d
    monkeypatch.setattr(ob, '_rotating_key', lambda *a: '')
    monkeypatch.delenv('HIBP_KEY', raising=False)
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: R(
        {'breaches': [['500px', 'Adobe']]} if 'xposedornot' in url else
        {'success': True, 'sources': [{'name': '500px.com'}, {'name': 'Alfabank.ru'}]}))
    s = Store()
    prod, _, _ = run_with_status(REGISTRO.by_name('breaches'), s.create('email', 'a@x.com'), s)
    assert sorted(p.value for p in prod) == ['500px', 'Adobe', 'Alfabank.ru']


def test_un_recorte_se_dice_y_es_siempre_el_mismo(monkeypatch):
    class R:
        status_code = 200
        def json(self): return {'breaches': [[f'Fuga{i:03}' for i in range(45)]]} if self.xon else {'success': False, 'error': 'Not found'}
    def get(url, **k):
        r = R()
        r.xon = 'xposedornot' in url
        return r
    monkeypatch.setattr(ob, '_rotating_key', lambda *a: '')
    monkeypatch.setattr(ob.SESSION, 'get', get)
    s = Store()
    e = s.create('email', 'a@x.com')
    prod, _, _ = run_with_status(REGISTRO.by_name('breaches'), e, s)
    assert [p.value for p in prod] == [f'Fuga{i:03}' for i in range(30)]
    assert e.properties['breaches_shown'] == '30 of 45' and len(e.properties['breaches']) == 45


@pytest.mark.parametrize('cuerpo,falla', [
    ({'error': 'internal error', 'message': 'unavailable'}, True), ({'errors': ['quota'], 'success': False}, True),
    ({'error': 'Not found'}, False), ({'error': 'no results'}, False), ({'error': None, 'data': []}, False),
    ({'error': 'partial', 'data': [1]}, False), ({}, False), ([], False)])
def test_un_200_que_solo_trae_un_error_no_es_vacio(monkeypatch, cuerpo, falla):
    class R:
        status_code = 200
        def json(self): return cuerpo
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: R())
    if falla:
        with pytest.raises(RuntimeError, match='could not check'):
            ob._get_json('X', 'https://x')
    else:
        assert ob._get_json('X', 'https://x') == cuerpo


@pytest.mark.parametrize('cuerpo', [{}, {'error': 'x'}, {'FileName': 'otro.exe', 'MD5': 'F' * 32}])
def test_hashlookup_no_llama_legitimo_a_lo_que_no_reconoce(monkeypatch, cuerpo):
    class R:
        status_code = 200
        def json(self): return cuerpo
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: R())
    s = Store()
    e = s.create('hash', 'a' * 32)
    assert run_with_status(REGISTRO.by_name('hashlookup'), e, s)[1] == 'error' and 'known-file' not in e.tags
