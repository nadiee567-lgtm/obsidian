"""OBSIDIAN transforms -- el mapa: donde esta de verdad un servidor y que hay en un sitio.

La cuenta vive en core/mapa.py (pura); aqui solo se pregunta.
Contrato H4: fuente caida -> LANZA; vacio solo si se comprobo y no hay nada."""
import ipaddress
import re
import sys
import time

from core import mapa
from core.transforms import transform

W = sys.modules.get('obsidian_web') or sys.modules['__main__']

_GP = 'https://api.globalping.io/v1/measurements'
_UA = {'User-Agent': 'OBSIDIAN-OSINT/2.3 (open-source OSINT framework)'}
# sondas en centros de datos: la fibra de una casa anade milisegundos que ensanchan el circulo
_MUNDO = [{'continent': c, 'tags': ['datacenter-network'], 'limit': n}
          for c, n in (('NA', 5), ('EU', 5), ('AS', 5), ('SA', 3), ('AF', 2), ('OC', 2))]


def _ping(ip, sondas, **opciones):
    """[lat, lon, ciudad, pais, ms] de cada sonda que obtuvo respuesta."""
    try:
        r = W.SESSION.post(_GP, headers=_UA, timeout=15, json={
            'type': 'ping', 'target': ip, 'locations': sondas, 'measurementOptions': {'packets': 3, **opciones}})
        if r.status_code == 429:
            raise RuntimeError('Globalping: the free quota of this hour is used up (250 pings, about 8 IPs) -- not measured')
        if r.status_code == 400:   # p.ej. 1.1.1.1: el servicio no deja medirla
            motivos = '; '.join(map(str, (((r.json().get('error') or {}).get('params')) or {}).values()))
            raise RuntimeError(f"Globalping does not accept this address: {motivos or 'HTTP 400'} -- not measured")
        if r.status_code != 202:
            raise RuntimeError(f'Globalping HTTP {r.status_code} -- not measured')
        id_, fin = r.json()['id'], time.time() + 40
        while True:
            time.sleep(1)   # su limite: 2 consultas por segundo
            d = W._get_json('Globalping', f'{_GP}/{id_}', headers=_UA, timeout=15)
            if d.get('status') != 'in-progress':
                break
            if time.time() > fin:
                raise RuntimeError('Globalping did not finish in 40 s -- not measured')
    except W.requests.RequestException as e:
        raise RuntimeError(f'Globalping: {type(e).__name__} -- not measured') from None
    out = []
    for x in d.get('results') or []:
        p, ms = x.get('probe') or {}, ((x.get('result') or {}).get('stats') or {}).get('min')
        if isinstance(ms, (int, float)) and mapa.par(p.get('latitude'), p.get('longitude')):
            out.append([p['latitude'], p['longitude'], p.get('city') or '?', p.get('country') or '?', round(ms, 1)])
    return out


@transform(input='ip', outputs=(), name='triangulate', activo=True, a_mano=True, tope=140,
           description='Where the server REALLY is: about 30 pings from public probes around the world (Globalping, keyless). '
                       'A fast answer cannot come from far away. The target sees the probes, not your IP')
def _t_triangulate(entity, ctx):
    if not ipaddress.ip_address(entity.value).is_global:
        raise RuntimeError('private address: it cannot be measured from the internet')
    opciones = {}
    sondas = _ping(entity.value, _MUNDO)
    if not sondas:   # muchos cortafuegos tiran el ICMP pero contestan en la web
        opciones = {'protocol': 'TCP', 'port': 443}
        sondas = _ping(entity.value, _MUNDO, **opciones)
    if not sondas:
        raise RuntimeError('the server answers neither ping nor port 443: it cannot be measured')
    r = mapa.triangular(sondas)
    if r['estado'] == 'ok':   # segunda vuelta alrededor de la que contesto antes: el circulo se cierra
        cerca = [s[3] for s in sorted(sondas, key=lambda s: s[4])[:3]]
        otras = [{'country': c, 'limit': n} for c, n in zip(dict.fromkeys(cerca), (6, 2, 2)) if re.fullmatch('[A-Z]{2}', c)]
        r = mapa.triangular(sondas + (_ping(entity.value, otras, **opciones) if otras else []))
    r['sondas'] = r['sondas'][:40]
    entity.properties['triangulacion'] = r
    s = min(r['sondas'], key=lambda s: s[4])
    if r['estado'] == 'anycast':
        entity.tag('anycast')
        entity.properties['medido'] = f"at least {r['sitios']} servers in different places share this IP (anycast)"
    else:
        entity.untag('anycast')
        entity.properties['medido'] = f"less than {mapa._tope(s[4])} km from {s[2]}, {s[3]} ({s[4]} ms)"


@transform(input='place', outputs=('country',), name='place_name',
           description='What is at these coordinates: street, city, country (OpenStreetMap, keyless)')
def _t_place_name(entity, ctx):
    la, lo = mapa.leer_par(entity.value)
    d = W._get_json('OpenStreetMap', 'https://nominatim.openstreetmap.org/reverse', headers=_UA, timeout=12,
                    params={'lat': la, 'lon': lo, 'format': 'jsonv2', 'zoom': 17, 'accept-language': 'en'})
    if not d.get('display_name'):   # en medio del mar: {"error": "Unable to geocode"}
        if 'geocode' in str(d.get('error', '')).lower():
            return
        raise RuntimeError('OpenStreetMap: unexpected answer -- could not check')
    a = d.get('address') or {}
    entity.properties['direccion'] = d['display_name']
    entity.properties['nombre'] = d.get('name') or a.get('road') or a.get('city') or a.get('town') or a.get('village') or d['display_name'][:60]
    if a.get('country'):
        entity.properties['country'], entity.properties['country_code'] = a['country'], str(a.get('country_code', '')).upper()
        ctx.emit('country', a['country'], label='location')


@transform(input='place', outputs=('url',), name='place_photos',
           description='Public photos taken within 500 m, with their date, to compare with yours (Wikimedia Commons, keyless)')
def _t_place_photos(entity, ctx):
    la, lo = mapa.leer_par(entity.value)
    d = W._get_json('Wikimedia Commons', 'https://commons.wikimedia.org/w/api.php', headers=_UA, timeout=15, params={
        'action': 'query', 'format': 'json', 'generator': 'geosearch', 'ggscoord': f'{la}|{lo}', 'ggsradius': 500,
        'ggslimit': 20, 'ggsnamespace': 6, 'prop': 'coordinates|imageinfo', 'iiprop': 'url|extmetadata',
        'iiextmetadatafilter': 'DateTimeOriginal'})
    if 'batchcomplete' not in d and 'query' not in d:
        raise RuntimeError('Wikimedia Commons: unexpected answer -- could not check')
    for x in ((d.get('query') or {}).get('pages') or {}).values():
        c, info = (x.get('coordinates') or [{}])[0], (x.get('imageinfo') or [{}])[0]
        if not info.get('descriptionurl') or not mapa.par(c.get('lat'), c.get('lon')):
            continue
        fecha = re.search(r'\d{4}-\d\d-\d\d', str(((info.get('extmetadata') or {}).get('DateTimeOriginal') or {}).get('value')))
        u = ctx.emit('url', info['descriptionurl'], label='public photo nearby', lat=c['lat'], lon=c['lon'],
                     **({'foto_dia': fecha[0]} if fecha else {}))
        if u:
            u.tag('search-link')   # material de comparacion, no un hallazgo del caso
