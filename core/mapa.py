"""El mapa: el grafo visto por lugar. Un punto no es un adorno, es lo que del caso vive ahi.

- lugar():      donde esta una entidad y CUANTO se sabe de eso. Una IP geolocalizada no es un punto: es lo
                que dice una base de datos. Si varias se contradicen, el circulo las abarca a todas.
- proyectar():  sitios del caso. Un dominio, un puerto o un CVE no tienen coordenadas: heredan las de la IP
                de la que cuelgan en el grafo.
- triangular(): donde puede estar un servidor segun lo que tarda en contestar desde varias ciudades. La luz
                en la fibra pone el limite; si dos sondas no pueden tener razon a la vez, son varios
                servidores con la misma IP (anycast).
- sol():        hacia donde caen las sombras en un lugar y una hora.
- cerca():      sismos, desastres e incendios que alcanzan a un activo del caso.

PURO: sin Flask ni red."""
from __future__ import annotations
import datetime
import html
import ipaddress
import math
import re
from collections import Counter, defaultdict
from urllib.parse import urlsplit

_R = 6371.0
CIUDAD_KM = 50        # lo mejor que da una base de IPs: la ciudad (o el centro de datos)
CERCA_KM = 100        # dos bases que caen a menos de esto dicen lo mismo
KM_POR_MS = 100       # luz en fibra: unos 200 km por ms; el ping va y vuelve
MARGEN_KM = 50        # la posicion de la propia sonda tambien es aproximada

# (fuente, lat, lon, ciudad, codigo de pais) que dejan los transforms en la IP
_BASES = (('ip-api.com', 'lat', 'lon', 'city', 'country_code'),
          ('ipwho.is', 'lat_ipwhois', 'lon_ipwhois', 'ciudad_ipwhois', 'pais_ipwhois'),
          ('MaxMind', 'lat_maxmind', 'lon_maxmind', 'ciudad_maxmind', 'pais_maxmind'))
_SEV = ('low', 'medium', 'high', 'critical')
_FECHAS = {'foto_fecha': 'photo taken', 'created': 'domain registered', 'cert_since': 'cert issued',
           'wayback_since': 'first snapshot', 'pdns_visto': 'last seen in passive DNS'}
# enlaces que dicen donde ESTABA un nombre, o quien vive al lado: no donde esta
_VIEJOS = re.compile(r'passive|histor|co-hosted|neighbor', re.I)


def distancia(a, b) -> float:
    """km entre dos (lat, lon)."""
    la1, lo1, la2, lo2 = map(math.radians, (*a[:2], *b[:2]))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 2 * _R * math.asin(min(1.0, math.sqrt(h)))


def destino(lat, lon, rumbo, km):
    """(lat, lon) a `km` de ahi en ese rumbo (grados desde el norte)."""
    la, lo, r, d = math.radians(lat), math.radians(lon), math.radians(rumbo), km / _R
    la2 = math.asin(max(-1.0, min(1.0, math.sin(la) * math.cos(d) + math.cos(la) * math.sin(d) * math.cos(r))))
    lo2 = lo + math.atan2(math.sin(r) * math.sin(d) * math.cos(la), math.cos(d) - math.sin(la) * math.sin(la2))
    return math.degrees(la2), (math.degrees(lo2) + 540) % 360 - 180


def par(la, lo):
    """(lat, lon) si son coordenadas posibles; si no, None. (0, 0) es el 'no se' de muchas bases."""
    ok = all(isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x) for x in (la, lo))
    return (float(la), float(lo)) if ok and abs(la) <= 90 and abs(lo) <= 180 and (la or lo) else None


def coordenadas(e):
    """(lat, lon) que trae la entidad: un sitio marcado, la geolocalizacion de una IP o el GPS de una foto."""
    p = e.properties or {}
    if e.type == 'place':
        return leer_par(e.value)
    for la, lo in (('lat', 'lon'), ('latitude', 'longitude')):
        if c := par(p.get(la), p.get(lo)):
            return c
    return leer_par(p.get('gps') or p.get('GPSPosition'))


def leer_par(texto):
    try:
        a, b = str(texto or '').split(',', 1)
        return par(float(a), float(b))
    except ValueError:
        return None


# ── que tan cierto es un lugar ───────────────────────────────────────────────

def opiniones(e) -> list:
    """Lo que cada base dice de una IP. `ciudad` vacia = solo sabe el pais, y su punto es el centro del mapa."""
    p, out = e.properties or {}, []
    for fuente, la, lo, ciudad, pais in _BASES:
        if c := par(p.get(la), p.get(lo)):
            # ip-api siempre da ciudad; los casos viejos solo guardaron lat/lon
            solo_pais = fuente != 'ip-api.com' and not p.get(ciudad)
            out.append({'fuente': fuente, 'lat': c[0], 'lon': c[1], 'ciudad': p.get(ciudad) or '',
                        'pais': p.get(pais) or '', 'solo_pais': solo_pais})
    return out


def lugar(e) -> dict | None:
    """{lat, lon, km, estado, ciudad, pais, opiniones, nota}: el punto y el radio de lo que NO se sabe.
    estado: exact | marked | measured | agree | single | disagree | shared. None = no hay donde ponerla."""
    p = e.properties or {}
    if e.type != 'ip':
        c = coordenadas(e)
        return c and {'lat': c[0], 'lon': c[1], 'km': 0.02, 'estado': 'marked' if e.type == 'place' else 'exact',
                      'ciudad': p.get('nombre') or '', 'pais': p.get('country') or '', 'opiniones': [], 'nota': ''}
    ops = opiniones(e)
    precisas = [o for o in ops if not o['solo_pais']]
    med = p.get('triangulacion') or {}
    nota = ''
    if med.get('estado') == 'ok':
        for o in ops:
            if s := imposible(o, med['sondas']):
                o['imposible'] = f'{s[2]}, {s[3]} answers in {s[4]} ms: it cannot be more than {_tope(s[4])} km away'
        precisas = [o for o in precisas if not o.get('imposible')]
        if not precisas:
            s = min(med['sondas'], key=lambda s: s[4])
            return {'lat': med['lat'], 'lon': med['lon'], 'km': med['km'], 'estado': 'measured', 'opiniones': ops,
                    'ciudad': f'near {s[2]}', 'pais': s[3], 'cc': s[3],
                    'nota': 'the databases are wrong: this is what the measurement allows' if ops else ''}
    if not precisas:
        return None
    votos = lambda o: sum(distancia((o['lat'], o['lon']), (x['lat'], x['lon'])) <= CERCA_KM for x in precisas)
    mejor = max(precisas, key=votos)   # empate: la primera de _BASES
    lejos = max(distancia((mejor['lat'], mejor['lon']), (o['lat'], o['lon'])) for o in precisas)
    estado = 'single' if len(precisas) == 1 else 'agree' if lejos <= CERCA_KM else 'disagree'
    km = max(CIUDAD_KM, round(lejos))
    if med.get('estado') == 'ok' and estado != 'agree':
        # lo mas lejos de ese punto que la medicion deja estar al servidor
        cabe = round(distancia((mejor['lat'], mejor['lon']), (med['lat'], med['lon'])) + med['km'])
        if cabe <= 300 or (estado == 'disagree' and cabe < km):
            estado, km = 'measured', max(CIUDAD_KM, cabe)
    if med.get('estado') == 'anycast' or e.tags & {'anycast', 'cdn'}:
        estado, nota = 'shared', 'many servers share this IP: the point is not where the target is'
    # ip-api da el nombre del pais; las otras, solo el codigo
    pais = p.get('country') if mejor['pais'] == p.get('country_code') else ''
    return {'lat': mejor['lat'], 'lon': mejor['lon'], 'km': km, 'estado': estado, 'ciudad': mejor['ciudad'],
            'pais': pais or mejor['pais'], 'cc': mejor['pais'] or p.get('country') or '', 'opiniones': ops, 'nota': nota}


# ── triangular por latencia ──────────────────────────────────────────────────

def _tope(ms) -> int:
    return round(ms * KM_POR_MS + MARGEN_KM)


def imposible(op, sondas):
    """La sonda que desmiente ese punto (contesto demasiado rapido para estar tan lejos), o None."""
    mal = [s for s in sondas if distancia((op['lat'], op['lon']), s) > _tope(s[4])]
    return min(mal, key=lambda s: s[4]) if mal else None


def triangular(sondas) -> dict:
    """sondas: [lat, lon, ciudad, pais, ms]. Cada ping dice 'como mucho a tantos km de aqui'.
    -> {'estado': 'ok', lat, lon, km, sondas} | {'estado': 'anycast', sitios, sondas}"""
    sondas = sorted((s for s in sondas if s[4] is not None and s[4] > 0), key=lambda s: s[4])
    if not sondas:
        raise ValueError('no probe got an answer')
    choca = lambda a, b: distancia(a, b) > _tope(a[4]) + _tope(b[4])
    pares = [(i, j) for i in range(len(sondas)) for j in range(i) if choca(sondas[i], sondas[j])]
    if pares:
        # si TODOS los choques son de la misma sonda, la mal ubicada es ella, no el servidor
        comunes = set.intersection(*(set(x) for x in pares))
        if len(pares) > 1 and len(comunes) == 1:
            sondas = [s for i, s in enumerate(sondas) if i not in comunes]
        else:
            sitios = []
            for s in sondas:   # voraz por latencia: circulos que no se tocan = servidores distintos
                if all(choca(s, x) for x in sitios):
                    sitios.append(s)
            return {'estado': 'anycast', 'sitios': len(sitios), 'sondas': [list(s) for s in sondas]}
    cerca_ = sondas[0]
    r = min(_tope(cerca_[4]), math.pi * _R)
    puntos = [(cerca_[0], cerca_[1])] + [destino(cerca_[0], cerca_[1], g, r * k / 40)
                                         for k in range(1, 41) for g in range(0, 360, 5)]
    dentro = [q for q in puntos if all(distancia(q, s) <= _tope(s[4]) for s in sondas)] or puntos
    x = [sum(c) for c in zip(*((math.cos(math.radians(a)) * math.cos(math.radians(b)),
                                math.cos(math.radians(a)) * math.sin(math.radians(b)),
                                math.sin(math.radians(a))) for a, b in dentro))]
    la, lo = math.degrees(math.atan2(x[2], math.hypot(x[0], x[1]))), math.degrees(math.atan2(x[1], x[0]))
    km = max(distancia((la, lo), q) for q in dentro) + r / 40
    return {'estado': 'ok', 'lat': round(la, 3), 'lon': round(lo, 3), 'km': round(km), 'sondas': [list(s) for s in sondas]}


# ── el grafo por lugar ───────────────────────────────────────────────────────

def _cuelgan(store, tipo, propios) -> dict:
    """id de lo ubicado -> ids que viven ahi. Solo enlaces que dicen 'esto esta en esto'.
    `propios`: los que ya traen su lugar (una foto con GPS no esta donde esta su servidor)."""
    hijos, padres = defaultdict(list), defaultdict(list)
    for r in store.relations:
        if r.source in tipo and r.target in tipo:
            hijos[r.source].append((r.target, r.label))
            padres[r.target].append((r.source, r.label))
    ents = {i: store.get(i) for i in tipo}
    host = lambda i: (urlsplit(ents[i].value).hostname or '') if tipo[i] == 'url' else ''

    def pasa(a, b):
        ta, tb = tipo[a], tipo[b]
        if tb == 'url':
            return host(b) == ents[a].value and 'search-link' not in ents[b].tags
        return (ta, tb) in {('ip', 'port'), ('ip', 'tech'), ('ip', 'cve'), ('port', 'tech'), ('port', 'cve'), ('tech', 'cve'),
                            ('domain', 'tech'), ('subdomain', 'tech'), ('domain', 'cve'), ('subdomain', 'cve'), ('url', 'tech')}

    def de(i):
        vistos = {i}
        if tipo[i] == 'place':   # lo que el analista enlazo a un sitio esta en ese sitio
            vistos.update(j for j, _ in hijos[i] + padres[i])
            return vistos
        pila = [i]
        if tipo[i] == 'ip':      # quien resuelve a esta IP (hoy: el DNS pasivo cuenta el pasado)
            pila += [j for j, l in padres[i] if tipo[j] in ('domain', 'subdomain') and not _VIEJOS.search(l)]
            vistos.update(pila)
        while pila:
            a = pila.pop()
            for b, l in hijos[a]:
                if b not in vistos and b not in propios and (pasa(a, b) or l == 'PTR') and not _VIEJOS.search(l):
                    vistos.add(b)
                    pila.append(b)
        return vistos
    return de


def _fechas(e) -> list:
    out = []
    for k, que in _FECHAS.items():
        v = str((e.properties or {}).get(k) or '')
        if re.fullmatch(r'\d{8}(\d{6})?', v):
            v = f'{v[:4]}-{v[4:6]}-{v[6:8]}'
        if re.match(r'\d{4}-\d\d-\d\d', v):
            out.append((v[:10], que))
    return out


def proyectar(store, espejo=None, hallazgos=()) -> dict:
    """El caso por lugar: sitios (con todo lo que cuelga de ellos), rutas entre sitios y lo que falta ubicar."""
    from core.alcance import decidir, objetivo
    from core.espejo import NIVELES
    ents = {e.id: e for e in store.entities}
    tipo = {i: e.type for i, e in ents.items()}
    puntos = []
    riesgo = {}
    for h in hallazgos:
        for i in h.entities:
            if h.severity in _SEV:
                riesgo[i] = max(h.severity, riesgo.get(i, 'low'), key=_SEV.index)
    for i, e in ents.items():
        if e.type == 'url' and re.match(r'https://www\.google\.com/maps/', e.value):   # el enlace al GPS, no un activo
            continue
        if not (l := lugar(e)):
            continue
        p = e.properties or {}
        puntos.append({'id': i, 'type': e.type, 'value': e.value, 'city': l.pop('ciudad'), 'country': l.pop('pais'), 'cc': l.pop('cc', ''), **l,
                       'medicion': p.get('triangulacion'), 'hora': hora_foto(p, l['lon']) if e.type == 'url' else None})
    de = _cuelgan(store, tipo, {x['id'] for x in puntos})
    grupos = defaultdict(list)
    for x in puntos:
        fino = 2 if x['type'] == 'ip' else 4   # las IPs caen todas en el centro de su ciudad; una foto no
        grupos[(round(x['lat'], fino), round(x['lon'], fino), x['type'] == 'ip')].append(x)
    niveles = (espejo or {}).get('entidades') or {}
    sitios, donde = [], defaultdict(set)
    for n, xs in enumerate(sorted(grupos.values(), key=lambda g: (-len(g), g[0]['value']))):
        ids = set().union(*(de(x['id']) for x in xs))
        for i in ids:
            donde[i].add(n)
        sevs = [riesgo[i] for i in ids if i in riesgo]
        nivel = [niveles[x['id']]['nivel'] for x in xs if x['id'] in niveles]
        alc = None
        if store.alcance:
            motivos = [decidir(store.alcance, objetivo(tipo[i], ents[i].value), dns=False)
                       for i in ids if tipo[i] in ('ip', 'domain', 'subdomain')]
            if motivos:
                alc = 'excluded' if any('excluded' in m for m in motivos) else 'unlisted' if any(motivos) else 'in'
        fechas = sorted(f + (i,) for i in ids for f in _fechas(ents[i]))
        peor = max(xs, key=lambda x: x['km'])
        con_nombre = next((x for x in xs if x['city']), xs[0])
        sitios.append({'n': n, 'lat': xs[0]['lat'], 'lon': xs[0]['lon'], 'km': peor['km'], 'estado': peor['estado'],
                       'city': con_nombre['city'], 'country': con_nombre['country'],
                       'points': [x['id'] for x in xs], 'ids': sorted(ids, key=lambda i: (tipo[i], ents[i].value)),
                       'risk': max(sevs, key=_SEV.index) if sevs else None, 'scope': alc,
                       'level': min(nivel, key=NIVELES.index) if nivel else None,
                       'found': min(ents[i].created for i in ids), 'dates': fechas})
    lejos = defaultdict(set)
    for r in store.relations:   # dos cosas enlazadas en el grafo que viven en sitios distintos
        for a in donde.get(r.source, ()):
            for b in donde.get(r.target, ()):
                if a != b and not (donde[r.source] & donde[r.target]):
                    lejos[(a, b) if a < b else (b, a)] |= {r.source, r.target}
    for i, ss in donde.items():   # el mismo nombre servido desde varios sitios
        if tipo[i] in ('domain', 'subdomain') and 1 < len(ss) <= 12:
            orden = sorted(ss)
            for a, b in zip(orden, orden[1:]):
                lejos[(a, b)].add(i)
    arcos = [{'a': a, 'b': b, 'n': len(ids), 'ids': sorted(ids),
              'from': {'lat': sitios[a]['lat'], 'lon': sitios[a]['lon']},
              'to': {'lat': sitios[b]['lat'], 'lon': sitios[b]['lon']}} for (a, b), ids in sorted(lejos.items())]
    publica = lambda v: ipaddress.ip_address(v).is_global
    sin = [e for e in ents.values() if e.type == 'ip' and e.id not in donde]
    return {'points': puntos, 'sites': sitios, 'arcs': arcos, 'located': len(puntos), 'placed': len(donde), 'total': len(ents),
            'missing': [e.id for e in sin if publica(e.value) and 'geo_ip' not in (e.properties.get('explorado') or ())],
            'unknown': [e.id for e in sin if publica(e.value) and 'geo_ip' in (e.properties.get('explorado') or ())],
            'private': sum(not publica(e.value) for e in sin),
            # con una sola base no hay forma de saber si miente
            'single': [x['id'] for x in puntos if x['type'] == 'ip' and x['estado'] == 'single'],
            'unresolved': [e.id for e in ents.values() if e.type in ('domain', 'subdomain') and e.id not in donde
                           and 'dns_a' not in (e.properties.get('explorado') or ())
                           and e.properties.get('resolves') is not False]}


def resumen(store, mapa) -> dict:
    """Paises y proveedores de las IPs del caso, y cuanto depende de uno solo."""
    ents = {e.id: e for e in store.entities}
    asn = {r.source: ents[r.target] for r in store.relations if r.target in ents and ents[r.target].type == 'asn'}
    nombres = {r.source: ents[r.target].value for r in store.relations if r.target in ents and ents[r.target].type == 'org'}
    ips = [e for e in ents.values() if e.type == 'ip' and ipaddress.ip_address(e.value).is_global]
    prov = Counter()
    for e in ips:
        a = asn.get(e.id)
        n = e.properties.get('cloud_provider') or (a and (a.properties.get('titular') or nombres.get(a.id) or a.value)) or nombres.get(e.id)
        if n:
            prov[str(n)] += 1
    en = [x for x in mapa['points'] if x['type'] == 'ip' and x['estado'] != 'shared' and x['cc']]
    nombre = {x['cc']: x['country'] for x in sorted(en, key=lambda x: len(x['country']))}   # 'DE' y 'Germany' son el mismo
    pais = Counter(nombre[x['cc']] for x in en)
    con = sum(prov.values())
    top = prov.most_common(1)
    return {'ips': len(ips), 'paises': pais.most_common(), 'proveedores': prov.most_common(),
            'concentracion': {'quien': top[0][0], 'n': top[0][1], 'de': con, 'pct': round(100 * top[0][1] / con)} if top else None,
            'compartidas': sum(x['estado'] == 'shared' for x in mapa['points']),
            'dudosas': [x for x in mapa['points'] if x['type'] == 'ip' and (x['estado'] == 'disagree' or any(o.get('imposible') for o in x['opiniones']))]}


# ── lo que pasa cerca ────────────────────────────────────────────────────────

def cerca(mapa, eventos) -> dict:
    """eventos: [{que, lat, lon, radio, label, when, level}]. Un activo cuyo lugar no se sabe no se cuenta ni como a
    salvo ni como afectado."""
    vale = [s for s in mapa['sites'] if s['estado'] != 'shared' and s['km'] <= 300]
    out = []
    for ev in eventos:
        for s in vale:
            d = distancia((s['lat'], s['lon']), (ev['lat'], ev['lon']))
            if d <= ev['radio'] + s['km']:
                out.append({**ev, 'site': s['n'], 'km': round(d), 'seguro': d + s['km'] <= ev['radio']})
    out.sort(key=lambda x: (not x['seguro'], x['km']))
    return {'near': out, 'checked': len(vale), 'uncertain': len(mapa['sites']) - len(vale), 'events': len(eventos)}


def radio_sismo(mag) -> float:
    """Regla a ojo, no sismologia: desde M4.5, cuanto alrededor conviene mirar."""
    return max(0.0, (mag - 4) * 100) if isinstance(mag, (int, float)) and mag >= 4.5 else 0.0


# ── sol y sombras ────────────────────────────────────────────────────────────

def sol(lat, lon, cuando: datetime.datetime) -> tuple:
    """(azimut, altura) del sol en grados; azimut desde el norte hacia el este. `cuando` con zona horaria.
    Formula de la NOAA: error de centesimas de grado, con refraccion."""
    t = cuando.astimezone(datetime.timezone.utc)
    dias = (t - datetime.datetime(2000, 1, 1, 12, tzinfo=datetime.timezone.utc)).total_seconds() / 86400
    T = dias / 36525
    L = (280.46646 + T * (36000.76983 + T * 0.0003032)) % 360
    M = math.radians(357.52911 + T * (35999.05029 - 0.0001537 * T))
    exc = 0.016708634 - T * (0.000042037 + 0.0000001267 * T)
    C = (math.sin(M) * (1.914602 - T * (0.004817 + 0.000014 * T)) + math.sin(2 * M) * (0.019993 - 0.000101 * T) + math.sin(3 * M) * 0.000289)
    om = math.radians(125.04 - 1934.136 * T)
    lam = math.radians(L + C - 0.00569 - 0.00478 * math.sin(om))
    ob = math.radians(23 + (26 + (21.448 - T * (46.815 + T * (0.00059 - T * 0.001813))) / 60) / 60 + 0.00256 * math.cos(om))
    dec = math.asin(math.sin(ob) * math.sin(lam))
    y, L0 = math.tan(ob / 2) ** 2, math.radians(L)
    ecu = 4 * math.degrees(y * math.sin(2 * L0) - 2 * exc * math.sin(M) + 4 * exc * y * math.sin(M) * math.cos(2 * L0)
                           - 0.5 * y * y * math.sin(4 * L0) - 1.25 * exc * exc * math.sin(2 * M))
    minutos = t.hour * 60 + t.minute + t.second / 60 + ecu + 4 * lon
    ha = math.radians(minutos / 4 - 180)
    la = math.radians(lat)
    alt = math.asin(max(-1.0, min(1.0, math.sin(la) * math.sin(dec) + math.cos(la) * math.cos(dec) * math.cos(ha))))
    az = math.degrees(math.atan2(math.sin(ha), math.cos(ha) * math.sin(la) - math.tan(dec) * math.cos(la))) + 180
    h = math.degrees(alt)
    if h > -0.575:   # la atmosfera levanta el sol cerca del horizonte
        h += (1.02 / math.tan(math.radians(h + 10.3 / (h + 5.11)))) / 60 if h < 85 else 0
    return az % 360, h


def sombra(lat, lon, cuando, largo=None) -> dict:
    """Sol y sombra en ese momento. `largo` = sombra / altura del objeto medidos en la foto: a que horas de ese dia encaja."""
    az, alt = sol(lat, lon, cuando)
    dia0 = cuando.replace(hour=0, minute=0, second=0, microsecond=0)
    dia = [(dia0 + datetime.timedelta(minutes=m), *sol(lat, lon, dia0 + datetime.timedelta(minutes=m))) for m in range(0, 1440, 5)]
    arriba = [t for t, _, h in dia if h > 0]
    out = {'azimut': round(az, 1), 'altura': round(alt, 1), 'sombra': round((az + 180) % 360, 1) if alt > 0 else None,
           'largo': round(1 / math.tan(math.radians(alt)), 2) if alt > 0.5 else None,
           'luz': 'day' if alt > 0 else 'twilight' if alt > -6 else 'night',
           'sale': arriba[0].strftime('%H:%M') if arriba and len(arriba) < len(dia) else None,
           'pone': arriba[-1].strftime('%H:%M') if arriba and len(arriba) < len(dia) else None}
    if largo:
        meta = math.degrees(math.atan(1 / largo))
        horas, dentro = [], None
        for t, a, h in dia:
            if h > 0 and abs(h - meta) <= 1.5:   # medir a ojo en una foto no da para mas
                dentro = dentro or [t, t, a]
                dentro[1] = t
            elif dentro:
                horas.append(dentro)
                dentro = None
        out['horas'] = [{'de': a.strftime('%H:%M'), 'a': b.strftime('%H:%M'), 'sombra': round((z + 180) % 360)} for a, b, z in horas + ([dentro] if dentro else [])]
        out['encaja'] = alt > 0 and abs(alt - meta) <= 1.5
    return out


def hora_foto(p, lon) -> dict | None:
    """Cuando se tomo la foto, segun su EXIF: hora local + desfase, y de donde salio el desfase."""
    iso = lambda k: datetime.datetime.fromisoformat(p[k]) if p.get(k) else None
    try:
        local, utc = iso('foto_fecha'), iso('foto_utc')
    except (ValueError, TypeError):
        return None
    if not local and not utc:
        return None
    solar = round(lon / 15 * 2) / 2
    aviso = ''
    if local and utc:
        d = round((local - utc).total_seconds() / 1800) / 2
        como = 'its own GPS clock'
        # la hora oficial se aparta del sol hasta unas 3.5 h (oeste de China); mas que eso no es un huso
        if abs((d - solar + 12) % 24 - 12) > 4.5 or abs(d) > 14:
            aviso = 'the camera clock and its GPS clock disagree more than any time zone allows: wrong clock or edited data'
            d, como = solar, 'guessed from the longitude'
    elif local and re.fullmatch(r'[+-]\d\d:\d\d', str(p.get('foto_offset') or '')):
        s = p['foto_offset']
        d, como = (1 if s[0] == '+' else -1) * (int(s[1:3]) + int(s[4:]) / 60), 'the offset the camera wrote'
    else:
        d, como = solar, 'guessed from the longitude'
        local = local or utc + datetime.timedelta(hours=d)
    return {'local': local.isoformat(timespec='seconds'), 'offset': d, 'como': como, 'aviso': aviso}


def momento(local: str, offset) -> datetime.datetime:
    """'2024-06-21T14:30' + horas de desfase -> datetime con zona."""
    d = float(offset)
    if not -14 <= d <= 14:
        raise ValueError('UTC offset out of range')
    return datetime.datetime.fromisoformat(local).replace(tzinfo=datetime.timezone(datetime.timedelta(hours=d)))


# ── dibujo para el informe ───────────────────────────────────────────────────

def svg(mapa, tierra=None, ancho=900) -> str:
    """Mapa del mundo en SVG (equirrectangular), sin nada externo. `tierra`: GeoJSON de costas."""
    k = ancho / 360
    arriba, abajo = 84, -58
    x, y = (lambda lo: round((lo + 180) * k, 1)), (lambda la: round((arriba - max(abajo, min(arriba, la))) * k, 1))
    alto = round((arriba - abajo) * k)
    trazos = []
    for f in (tierra or {}).get('features') or []:
        g = f.get('geometry') or {}
        for pol in ([g['coordinates']] if g.get('type') == 'Polygon' else g.get('coordinates') or []):
            for anillo in pol:
                trazos.append('M' + 'L'.join(f'{x(q[0])} {y(q[1])}' for q in anillo) + 'Z')
    s = [f'<svg viewBox="0 0 {ancho} {alto}" width="100%" role="img" aria-label="World map of the case" '
         f'style="background:#0f1216;border:1px solid #2c313a">',
         f'<path d="{"".join(trazos)}" fill="#262c35" stroke="#3a424e" stroke-width=".5"/>']
    for a in mapa['arcs'][:300]:
        s.append(f'<line x1="{x(a["from"]["lon"])}" y1="{y(a["from"]["lat"])}" x2="{x(a["to"]["lon"])}" y2="{y(a["to"]["lat"])}" '
                 'stroke="#6f8aa8" stroke-width=".7" opacity=".5"/>')
    for q in mapa['sites'][:500]:
        color = {'critical': '#d9564b', 'high': '#d98a4e', 'medium': '#c9b458', 'low': '#6f8aa8'}.get(q['risk'], '#6f9298')
        relleno = 'fill="none" stroke-dasharray="2 2"' if q['estado'] == 'shared' else f'fill="{color}" fill-opacity=".8"'
        s.append(f'<circle cx="{x(q["lon"])}" cy="{y(q["lat"])}" r="{min(3 + math.sqrt(len(q["ids"])), 11):.1f}" '
                 f'{relleno} stroke="{color}"><title>{html.escape(q["city"] or q["country"] or "?")}: {len(q["ids"])}</title></circle>')
    return ''.join(s) + '</svg>'
