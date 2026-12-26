"""El mapa: el grafo por lugar, que tan cierto es cada punto, triangulacion, sol y lo que pasa cerca."""
import datetime as dt
import json
import random

import pytest

import obsidian_web as ob
from core import mapa
from core.correlacion import Finding
from core.modelo import Entity, Store
from core.transforms import REGISTRO, run_with_status

ASHBURN, SANJOSE, KANSAS = (39.03, -77.5), (37.34, -121.89), (37.751, -97.822)


def _ip(s, v='8.8.8.8', **p):
    return s.create('ip', v, properties=p)


def _geo(la, lo, **p):
    return {'lat': la, 'lon': lo, 'city': 'Ashburn', 'country': 'United States', 'country_code': 'US', **p}


# ── que tan cierto es un lugar ──

def test_una_sola_base_no_es_certeza_y_el_centro_del_pais_no_se_pinta():
    s = Store()
    l = mapa.lugar(_ip(s, **_geo(*ASHBURN)))
    assert (l['estado'], l['km']) == ('single', 50)
    solo_pais = _ip(s, '9.9.9.9', lat_maxmind=KANSAS[0], lon_maxmind=KANSAS[1], ciudad_maxmind='', pais_maxmind='US')
    assert mapa.lugar(solo_pais) is None   # la granja de Kansas: ahi no hay ningun servidor


def test_bases_que_se_contradicen_el_circulo_las_abarca():
    s = Store()
    e = _ip(s, **_geo(*ASHBURN), lat_ipwhois=SANJOSE[0], lon_ipwhois=SANJOSE[1], ciudad_ipwhois='San Jose', pais_ipwhois='US')
    l = mapa.lugar(e)
    assert l['estado'] == 'disagree' and l['km'] == round(mapa.distancia(ASHBURN, SANJOSE)) > 3500
    e.properties.update(lat_maxmind=37.4, lon_maxmind=-122.0, ciudad_maxmind='Palo Alto', pais_maxmind='US')
    assert mapa.lugar(e)['lon'] == SANJOSE[1]   # dos contra uno
    from core.espejo import _Caso, _contradicciones
    assert [x['que'] for x in _contradicciones(_Caso(s))] == ['location']


def test_dos_bases_de_acuerdo_y_coordenadas_absurdas():
    s = Store()
    e = _ip(s, **_geo(*ASHBURN), lat_ipwhois=39.1, lon_ipwhois=-77.4, ciudad_ipwhois='Sterling')
    assert mapa.lugar(e)['estado'] == 'agree'
    for la, lo in ((0, 0), (91, 5), (float('nan'), 1), ('1', '2'), (True, True), (None, 3)):
        assert mapa.par(la, lo) is None
    assert mapa.leer_par('sin, numeros') is None and mapa.leer_par('+43.46, +11.88') == (43.46, 11.88)


# ── triangulacion ──

CIUDADES = [(50.1, 8.7, 'Frankfurt', 'DE'), (52.4, 4.9, 'Amsterdam', 'NL'), (40.7, -74.0, 'New York', 'US'), (1.35, 103.8, 'Singapore', 'SG'),
            (-23.5, -46.6, 'Sao Paulo', 'BR'), (35.7, 139.7, 'Tokyo', 'JP'), (-33.9, 151.2, 'Sydney', 'AU'), (48.9, 2.4, 'Paris', 'FR'),
            (37.3, -121.9, 'San Jose', 'US'), (-26.2, 28.0, 'Johannesburg', 'ZA'), (19.4, -99.1, 'Mexico City', 'MX')]


def _simular(server, azar, extra=1.4):
    """Pings fisicamente posibles: nunca mas rapidos que la fibra en linea recta."""
    return [[*c, round(mapa.distancia(c, server) / mapa.KM_POR_MS * azar.uniform(1, extra) + azar.uniform(.2, 4), 1)] for c in CIUDADES]


def test_triangular_siempre_contiene_al_servidor():
    azar = random.Random(7)
    for _ in range(60):
        real = (azar.uniform(-55, 65), azar.uniform(-179, 179))
        r = mapa.triangular(_simular(real, azar))
        assert r['estado'] == 'ok'
        assert mapa.distancia((r['lat'], r['lon']), real) <= r['km'] * 1.05, (real, r['lat'], r['lon'], r['km'])


def test_triangular_detecta_anycast_y_no_culpa_por_una_sonda_mal_ubicada():
    rapido = [[*c, 2.0] for c in CIUDADES]
    r = mapa.triangular(rapido)
    assert r['estado'] == 'anycast' and r['sitios'] >= 8
    normal = _simular((50.1, 8.7), random.Random(1))
    r = mapa.triangular(normal + [[-41.3, 174.8, 'Wellington', 'NZ', 1.0]])   # sonda que dice estar en Nueva Zelanda
    assert r['estado'] == 'ok' and 'Wellington' not in str(r['sondas'])
    with pytest.raises(ValueError):
        mapa.triangular([])


def test_medicion_desmiente_a_la_base():
    s = Store()
    med = mapa.triangular(_simular((50.1, 8.7), random.Random(3)))
    e = _ip(s, **_geo(*ASHBURN), triangulacion=med, medido='x')
    l = mapa.lugar(e)
    assert l['estado'] == 'measured' and mapa.distancia((l['lat'], l['lon']), (50.1, 8.7)) < l['km']
    assert 'cannot be more than' in l['opiniones'][0]['imposible']
    assert l['ciudad'].startswith('near ') and l['pais'] != 'United States'   # no se llama como la ciudad que se desmintio
    from core.espejo import _Caso, _contradicciones
    assert [x['que'] for x in _contradicciones(_Caso(s))] == ['measured location']
    # con otra base que si cabe, gana esa
    e.properties.update(lat_ipwhois=50.0, lon_ipwhois=8.6, ciudad_ipwhois='Frankfurt', pais_ipwhois='DE')
    assert mapa.lugar(e)['lat'] == 50.0


class _R:
    def __init__(self, d, code=200):
        self._d, self.status_code, self.headers = d, code, {}
    def json(self):
        return self._d


def _globalping(monkeypatch, respuestas):
    """respuestas: una lista de (sonda, ms|None) por medicion pedida."""
    pedidos = []
    monkeypatch.setattr('time.sleep', lambda s: None)
    monkeypatch.setattr(ob.SESSION, 'post', lambda u, json=None, **k: (pedidos.append(json), _R({'id': 'abc', 'probesCount': 3}, 202))[1])
    monkeypatch.setattr(ob, '_get_json', lambda f, u, **k: {'status': 'finished', 'results': [
        {'probe': {'latitude': c[0], 'longitude': c[1], 'city': c[2], 'country': c[3]},
         'result': {'status': 'finished', 'stats': {'min': ms, 'rcv': 0 if ms is None else 3}}} for *c, ms in respuestas[len(pedidos) - 1]]})
    return pedidos


def test_triangulate_con_red_simulada(monkeypatch):
    t = REGISTRO.by_name('triangulate')
    ronda = _simular((50.1, 8.7), random.Random(5))
    pedidos = _globalping(monkeypatch, [ronda, ronda[:2]])
    s = Store()
    e = _ip(s)
    _, st, err = run_with_status(t, e, s)
    assert err is None and e.properties['triangulacion']['estado'] == 'ok' and 'Frankfurt, DE' in e.properties['medido']
    assert pedidos[0]['type'] == 'ping' and pedidos[1]['locations'][0] == {'country': 'DE', 'limit': 6}
    assert sum(x['limit'] for p in pedidos for x in p['locations']) <= 32
    # callado al ICMP: prueba el 443; si tampoco, es "no se pudo medir", no un lugar
    mudo = [[*c, None] for c in CIUDADES]
    pedidos = _globalping(monkeypatch, [mudo, mudo])
    _, st, err = run_with_status(t, _ip(Store()), Store())
    assert st == 'error' and 'cannot be measured' in err and pedidos[1]['measurementOptions']['port'] == 443
    monkeypatch.setattr(ob.SESSION, 'post', lambda *a, **k: _R({}, 429))
    assert 'quota' in run_with_status(t, _ip(Store()), Store())[2]
    monkeypatch.setattr(ob.SESSION, 'post', lambda *a, **k: _R({'error': {'params': {'target': 'is a blacklisted address'}}}, 400))
    assert 'blacklisted' in run_with_status(t, _ip(Store()), Store())[2]
    assert run_with_status(t, _ip(Store(), '192.168.1.5'), Store())[1] == 'error'


def test_triangulate_respeta_el_alcance_y_nunca_va_solo_en_un_recon(monkeypatch):
    from core.alcance import crear
    monkeypatch.setattr(ob.SESSION, 'post', lambda *a, **k: pytest.fail('contacto fuera de alcance'))
    s = Store()
    s.alcance = crear(['1.1.1.1'])
    assert run_with_status(REGISTRO.by_name('triangulate'), _ip(s), s)[1] == 'blocked'
    assert 'triangulate' not in [t.name for t in REGISTRO.para_recon('ip', '8.8.8.8')]


# ── el grafo por lugar ──

def _caso():
    s = Store()
    ip = _ip(s, **_geo(*ASHBURN))
    otra = _ip(s, '1.1.1.1', **_geo(48.85, 2.35, city='Paris', country='France', country_code='FR'))
    dom, viejo = s.create('domain', 'acme.com', properties={'created': '20200102'}), s.create('domain', 'viejo.com')
    sub, puerto = s.create('subdomain', 'api.acme.com'), s.create('port', '8.8.8.8:443')
    cve, url = s.create('cve', 'CVE-2021-44228'), s.create('url', 'https://acme.com/login')
    ajena, org = s.create('url', 'https://otro.com/x'), s.create('org', 'Acme')
    s.relate(dom, ip, 'A'), s.relate(viejo, ip, 'passive DNS'), s.relate(sub, otra, 'A'), s.relate(dom, sub, 'subdomain')
    s.relate(ip, puerto, 'open'), s.relate(puerto, cve, 'vuln'), s.relate(dom, url, 'link'), s.relate(dom, ajena, 'link'), s.relate(dom, org, 'org')
    return s, dict(ip=ip, otra=otra, dom=dom, viejo=viejo, sub=sub, puerto=puerto, cve=cve, url=url, ajena=ajena, org=org)


def test_lo_que_no_tiene_coordenadas_hereda_las_de_su_ip():
    s, x = _caso()
    d = mapa.proyectar(s, None, [Finding('r', 'critical', 'm', [x['cve'].id])])
    ash = next(q for q in d['sites'] if q['city'] == 'Ashburn')
    assert {s.get(i).value for i in ash['ids']} == {'8.8.8.8', 'acme.com', '8.8.8.8:443', 'CVE-2021-44228', 'https://acme.com/login'}
    assert ash['risk'] == 'critical' and ash['dates'][0][:2] == ('2020-01-02', 'domain registered')
    assert x['viejo'].id not in {i for q in d['sites'] for i in q['ids']}   # ahi estuvo, no esta
    assert len(d['arcs']) == 1 and set(d['arcs'][0]['ids']) == {x['dom'].id, x['sub'].id}   # dominio -> subdominio en otro pais
    assert d['placed'] == 7 and d['total'] == 10


def test_sitio_marcado_junta_lo_que_el_analista_le_enlaza():
    s = Store()
    p, o = s.create('place', ' 48.8584 , 2.29450 '), s.create('org', 'Acme')
    assert p.value == '48.85840,2.29450' and p.well_formed()
    assert not Entity('place', '95,2').well_formed() and not Entity('place', 'mi casa').well_formed()
    assert Entity('place', '-0.0,1').value == '0.00000,1.00000'
    s.relate(o, p, 'office')
    assert set(mapa.proyectar(s)['sites'][0]['ids']) == {p.id, o.id}


def test_una_foto_no_esta_donde_esta_su_servidor():
    s, x = _caso()
    x['url'].properties['gps'] = '+43.4, +11.8'
    d = mapa.proyectar(s)
    assert [q['n'] for q in d['sites'] if x['url'].id in q['ids']] == [q['n'] for q in d['sites'] if q['lat'] == 43.4]
    assert any(x['url'].id in a['ids'] for a in d['arcs'])   # servida aqui, tomada alla: es una ruta


def test_lo_que_falta_ubicar_se_dice():
    s = Store()
    a, b = _ip(s), _ip(s, '9.9.9.9', explorado=['geo_ip'])
    _ip(s, '10.0.0.1')
    w = s.create('domain', 'x.com')
    d = mapa.proyectar(s)
    assert (d['missing'], d['unknown'], d['private'], d['unresolved']) == ([a.id], [b.id], 1, [w.id]) and d['sites'] == []


def test_alcance_en_el_mapa():
    from core.alcance import crear
    s, x = _caso()
    s.alcance = crear(['8.8.8.8', 'acme.com'])
    d = {q['city']: q['scope'] for q in mapa.proyectar(s)['sites']}
    assert d == {'Ashburn': 'in', 'Paris': 'unlisted'}


def test_resumen_concentracion_y_cdn_no_cuenta_pais():
    s = Store()
    for i in range(4):
        e = _ip(s, f'8.8.8.{i + 1}', **_geo(*ASHBURN))
        a = s.create('asn', 'AS15169' if i < 3 else 'AS13335')
        a.properties['titular'] = 'Google LLC' if i < 3 else 'Cloudflare'
        s.relate(e, a, 'asn')
    e.tag('cdn')
    r = mapa.resumen(s, mapa.proyectar(s))
    assert r['concentracion'] == {'quien': 'Google LLC', 'n': 3, 'de': 4, 'pct': 75}
    _ip(s, '9.9.9.9', lat_ipwhois=40.7, lon_ipwhois=-74.0, ciudad_ipwhois='New York', pais_ipwhois='US')   # solo codigo: mismo pais
    assert mapa.resumen(s, mapa.proyectar(s))['paises'] == [('United States', 4)]
    assert r['paises'] == [('United States', 3)] and r['compartidas'] == 1


# ── lo que pasa cerca ──

def test_cerca_distingue_seguro_de_posible_y_no_opina_de_lo_incierto():
    s, x = _caso()
    d = mapa.proyectar(s)
    ev = lambda la, lo, r: {'que': 'quake', 'lat': la, 'lon': lo, 'radio': r, 'label': 'M6'}
    r = mapa.cerca(d, [ev(*ASHBURN, 200), ev(48.85, 4.0, 90), ev(-40, 100, 500)])
    assert [(q['seguro'], q['km']) for q in r['near']] == [(True, 0), (False, 121)]
    x['ip'].properties.update(lat_ipwhois=SANJOSE[0], lon_ipwhois=SANJOSE[1], ciudad_ipwhois='San Jose')
    r = mapa.cerca(mapa.proyectar(s), [ev(*ASHBURN, 200)])
    assert r['near'] == [] and r['uncertain'] == 1
    assert mapa.radio_sismo(4.4) == 0 and mapa.radio_sismo(6) == 200 and mapa.radio_sismo(None) == 0


# ── sol y sombras ──

def test_sol_en_casos_conocidos():
    utc = dt.timezone.utc
    _, h = mapa.sol(0, 0, dt.datetime(2024, 3, 20, 12, 7, tzinfo=utc))   # equinoccio, mediodia en el ecuador
    assert h > 89
    az, h = mapa.sol(51.4779, 0, dt.datetime(2024, 6, 21, 12, 2, tzinfo=utc))   # Greenwich, solsticio: 90 - lat + 23.44
    assert abs(h - 61.96) < .1 and abs(az - 180) < 1
    assert mapa.sol(69.65, 18.96, dt.datetime(2024, 12, 21, 11, tzinfo=utc))[1] < 0   # noche polar en Tromso
    # valor de NREL SPA (pysolar): CDMX, 2024-06-21 15:00 UTC
    assert mapa.sol(19.43, -99.13, dt.datetime(2024, 6, 21, 15, tzinfo=utc)) == pytest.approx(NREL, abs=.05)


NREL = (75.151, 39.321)


def test_sombra_y_a_que_hora_encaja():
    t = mapa.momento('2024-06-21T09:00', -6)
    r = mapa.sombra(19.43, -99.13, t)
    assert r['luz'] == 'day' and abs(r['sombra'] - (r['azimut'] + 180) % 360) < .11 and r['sale'] < '07:00' < r['pone']
    r2 = mapa.sombra(19.43, -99.13, t, r['largo'])
    assert r2['encaja'] and len(r2['horas']) == 2 and r2['horas'][0]['de'] <= '09:00' <= r2['horas'][0]['a']   # manana y tarde
    noche = mapa.sombra(19.43, -99.13, mapa.momento('2024-06-21T23:00', -6))
    assert noche['luz'] == 'night' and noche['sombra'] is None and noche['largo'] is None


def test_hora_de_la_foto():
    h = mapa.hora_foto({'foto_fecha': '2008-10-22T16:28:39', 'foto_utc': '2008-10-22T14:27:07'}, 11.88)
    assert h['offset'] == 2 and not h['aviso']
    mala = mapa.hora_foto({'foto_fecha': '2008-10-22T04:28:39', 'foto_utc': '2008-10-22T14:27:07'}, 11.88)
    assert 'disagree' in mala['aviso']
    assert mapa.hora_foto({'foto_fecha': '2008-10-22T16:28:39', 'foto_offset': '-05:30'}, 0)['offset'] == -5.5
    assert mapa.hora_foto({'foto_fecha': '2008-10-22T16:28:39'}, -99)['como'].startswith('guessed')
    assert mapa.hora_foto({}, 0) is None and mapa.hora_foto({'foto_fecha': '0000-00-00T00:00:00'}, 0) is None


def test_metadata_guarda_la_hora_y_crea_el_sitio(monkeypatch):
    class R:
        status_code = 200
        def iter_content(self, n):
            yield b'jpg'
    monkeypatch.setattr(ob, '_which', lambda c: True)
    monkeypatch.setattr(ob, '_fetch_seguro', lambda *a, **k: R())
    monkeypatch.setattr(ob, 'run_tool', lambda argv, **k: 'Date/Time Original : 2008:10:22 02:28:39\nGPS Date/Time : 2008:10:22 00:27:07.24Z\n'
                                                         'GPS Position : +43.467448, +11.885127')
    s = Store()
    e = s.create('url', 'https://x.com/a.jpg')
    run_with_status(REGISTRO.by_name('metadata'), e, s)
    assert [x.value for x in s.of_type('place')] == ['43.46745,11.88513'] and e.properties['foto_utc'] == '2008-10-22T00:27:07'
    run_with_status(REGISTRO.by_name('chronolocation'), e, s)
    assert 'it was night there' in e.properties['sol']


# ── transforms de sitio, API e informe ──

def test_place_name_y_fotos(monkeypatch):
    s = Store()
    p = s.create('place', '48.8584,2.2945')
    monkeypatch.setattr(ob, '_get_json', lambda *a, **k: {'display_name': 'Tour Eiffel, Paris, France', 'name': 'Tour Eiffel', 'address': {'country': 'France', 'country_code': 'fr'}})
    assert run_with_status(REGISTRO.by_name('place_name'), p, s)[1] == 'ok' and p.properties['nombre'] == 'Tour Eiffel'
    monkeypatch.setattr(ob, '_get_json', lambda *a, **k: {'error': 'Unable to geocode'})
    assert run_with_status(REGISTRO.by_name('place_name'), s.create('place', '1,1'), s)[1] == 'empty'
    monkeypatch.setattr(ob, '_get_json', lambda *a, **k: {'batchcomplete': '', 'query': {'pages': {'1': {
        'coordinates': [{'lat': 48.8583, 'lon': 2.2945}], 'imageinfo': [{'descriptionurl': 'https://commons.wikimedia.org/wiki/File:A.jpg',
                         'extmetadata': {'DateTimeOriginal': {'value': '<time>2019-05-04</time>'}}}]}}}})
    fotos, st, _ = run_with_status(REGISTRO.by_name('place_photos'), p, s)
    assert st == 'ok' and fotos[0].properties['foto_dia'] == '2019-05-04' and 'search-link' in fotos[0].tags
    monkeypatch.setattr(ob, '_get_json', lambda *a, **k: {'warnings': 1})
    assert run_with_status(REGISTRO.by_name('place_photos'), p, s)[1] == 'error'


def _client():
    c = ob.app.test_client()
    with c.session_transaction() as s:
        s['auth'] = True
    return c


def test_api_cerca_sol_y_teselas(monkeypatch):
    ob._store, _ = _caso()
    monkeypatch.setattr(ob, '_LAYER_CACHE', {})
    monkeypatch.setitem(ob._MAP_LAYERS, 'quakes', lambda: {'points': [{'lat': 39, 'lon': -77, 'mag': 6.1, 'label': 'cerca'}, {'lat': 39, 'lon': -77, 'mag': None, 'label': 'x'}]})
    monkeypatch.setitem(ob._MAP_LAYERS, 'disasters', lambda: {'zones': [{'lat': 48, 'lon': 2, 'radius_km': 350, 'level': 'red', 'label': 'inundacion', 'kind': 'flood'}]})
    def caida():
        raise OSError('x')
    monkeypatch.setitem(ob._MAP_LAYERS, 'fires', caida)
    c = _client()
    d = c.get('/api/v2/map/near').get_json()
    assert {x['label'] for x in d['near']} == {'M6.1 cerca', 'inundacion'} and d['down'] == ['fires']
    assert c.get('/api/v2/map/sun?lat=19.4&lon=-99.1&t=2024-06-21T12:00&offset=-6').get_json()['luz'] == 'day'
    for malo in ('lat=19', 'lat=99&lon=0&t=2024-06-21T12:00', 'lat=1&lon=1&t=ayer', 'lat=1&lon=1&t=2024-06-21T12:00&offset=40', 'lat=nan&lon=1&t=2024-06-21T12:00', 'lat=1&lon=1&t=2024-06-21T12:00&ratio=0'):
        assert c.get('/api/v2/map/sun?' + malo).status_code == 400, malo
    pedidas = []
    r = _R(None)
    r.content, r.headers = b'jpg', {'Content-Type': 'image/jpeg'}
    monkeypatch.setattr(ob.SESSION, 'get', lambda u, **k: (pedidas.append(u), r)[1])
    ob._tiles_cache.clear()
    assert c.get('/api/v2/map/tile/sat/2/1/1').data == b'jpg' and c.get('/api/v2/map/tile/sat/2/1/1').status_code == 200 and len(pedidas) == 1
    assert c.get('/api/v2/map/tile/otra/2/1/1').status_code == 404 and c.get('/api/v2/map/tile/sat/2/9/1').status_code == 404
    monkeypatch.setitem(ob._OPSEC, 'killswitch', True)
    monkeypatch.setattr(ob, '_anon_engaged', lambda: False)
    assert c.get('/api/v2/map/tile/sat/2/1/0').status_code == 403 and len(pedidas) == 1
    ob._tiles_cache.clear()


def test_informe_con_mapa_y_sin_costas():
    from core.reporte import generate_report
    s, x = _caso()
    x['ip'].properties.update(lat_ipwhois=SANJOSE[0], lon_ipwhois=SANJOSE[1], ciudad_ipwhois='<b>San Jose', pais_ipwhois='US')
    tierra = {'features': [{'geometry': {'type': 'Polygon', 'coordinates': [[[0, 0], [10, 0], [10, 10], [0, 0]]]}}]}
    h = generate_report(s, tierra=tierra)
    assert 'Where it is' in h and '<svg' in h and 'Places not to trust' in h and '<b>San Jose' not in h
    assert 'M450.0 210.0L475.0 210.0' in h
    assert '<svg' in generate_report(s) and 'Where it is' not in generate_report(Store())


def test_cli_map(capsys, monkeypatch, tmp_path):
    import obsidian_cli as cli
    s, _ = _caso()
    monkeypatch.setattr(cli, '_store', lambda w: s)
    assert cli.main(['map', '-w', 'x']) == 0
    out = capsys.readouterr().out
    assert 'Ashburn, United States · 5' in out and 'only one source says it' in out
    assert cli.main(['map', '-w', 'x', '--json']) == 0
    assert json.loads(capsys.readouterr().out)['located'] == 2
