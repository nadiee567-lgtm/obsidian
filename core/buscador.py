"""Busqueda por texto libre: en motores (Shodan, Netlas) y en todos los casos guardados.

PURO respecto a Flask: recibe la sesion HTTP ya configurada (Tor/proxy/higiene) y la key."""
import contextlib
import ipaddress
import sqlite3
from urllib.parse import quote

import requests

from core.modelo import Store, host_tipo

MOTORES = ('shodan', 'netlas')


def _get(session, servicio, url, **kw):
    try:
        r = session.get(url, timeout=20, **kw)
    except requests.RequestException as e:   # el texto del error trae la URL, y en Shodan la URL trae la key
        raise RuntimeError(f'{servicio}: {e.__class__.__name__} -- query not run') from None
    if r.status_code != 200:
        try:
            detalle = str((r.json() or {}).get('error') or '')[:160]
        except ValueError:
            detalle = ''
        raise RuntimeError(f'{servicio} HTTP {r.status_code}{": " + detalle if detalle else ""} -- query not run')
    try:
        d = r.json()
    except ValueError:
        d = None
    if not isinstance(d, dict):
        raise RuntimeError(f'{servicio}: unreadable answer -- query not run')
    if d.get('error'):
        raise RuntimeError(f"{servicio}: {str(d['error'])[:160]} -- query not run")
    return d


def _hit(ip, port, org='', hosts=(), product='', vulns=()):
    return {'ip': str(ip or ''), 'port': port if isinstance(port, int) else None, 'org': str(org or ''),
            'hosts': [str(h) for h in hosts if h][:20], 'product': str(product or ''),
            'vulns': sorted(str(v) for v in vulns)[:50]}


def shodan(session, key, query, page=1):
    """host/search: gasta 1 credito de consulta si lleva filtros o pasa de la pagina 1."""
    d = _get(session, 'Shodan', 'https://api.shodan.io/shodan/host/search',
             params={'key': key, 'query': query, 'page': page, 'minify': 'false'})
    return {'total': d.get('total', 0), 'hits': [
        _hit(m.get('ip_str'), m.get('port'), m.get('org'), m.get('hostnames') or (), m.get('product'),
             m.get('vulns') or ()) for m in d.get('matches') or []]}


def netlas(session, key, query, page=1):
    d = _get(session, 'Netlas', 'https://app.netlas.io/api/responses/',
             params={'q': query, 'start': (page - 1) * 20}, headers={'X-API-Key': key})
    hits = []
    for it in d.get('items') or []:
        x = it.get('data') or {}
        host = x.get('host') or ''
        hits.append(_hit(x.get('ip'), x.get('port'), x.get('isp'), [host] if host != x.get('ip') else ()))
    return {'total': d.get('count', len(hits)), 'hits': hits}


def buscar(motor, session, key, query, page=1):
    return {'shodan': shodan, 'netlas': netlas}[motor](session, key, query, page)


def agregar(store: Store, motor: str, hits) -> int:
    """Mete los resultados al caso (ip -> puerto, org, host, producto). Devuelve cuantas
    entidades son nuevas."""
    antes, fuente = len(store), f'{motor}_search'

    def nueva(tipo, valor, padre=None, label=''):
        try:
            e = store.create(tipo, valor)
        except ValueError:
            return None
        e.note_provenance(fuente, input_id=padre.id if padre else None)
        if padre:
            store.relate(padre, e, label)
        return e

    for h in hits:
        try:
            ipaddress.ip_address(h['ip'])
        except ValueError:
            continue
        ip = nueva('ip', h['ip'])
        if h['port']:
            nueva('port', f"{h['ip']}:{h['port']}", ip, motor)
        if h['org']:
            nueva('org', h['org'], ip, 'org')
        if h['product']:
            nueva('tech', h['product'], ip, motor)
        for host in h['hosts']:
            nueva(host_tipo(host), host, ip, 'hostname')
        for cve in h['vulns']:   # Shodan las deduce de la version del banner, no las prueba
            e = nueva('cve', cve, ip, 'version-based')
            if e:
                e.tag('unverified')
    return len(store) - antes


def en_casos(gestor, termino, por_caso=20) -> dict:
    """Busca en valor, propiedades (notas incluidas) y tags de TODOS los casos guardados.
    Lee los .db en solo lectura, sin cargarlos: no migra ni toca nada."""
    escapado = termino.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
    like = f'%{escapado}%'
    casos, fallidos = [], []
    donde = "value LIKE ?1 ESCAPE '\\' OR properties LIKE ?2 ESCAPE '\\' OR tags LIKE ?2 ESCAPE '\\'"
    # las propiedades se guardan como JSON ASCII: 'ñ' esta escrita \u00f1
    import json
    like_json = '%' + json.dumps(termino)[1:-1].replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
    for ws in gestor.list_ws():
        try:
            uri = f"file:{quote(gestor._path(ws))}?mode=ro"
            with contextlib.closing(sqlite3.connect(uri, uri=True)) as con:
                n = con.execute(f'SELECT count(*) FROM entities WHERE {donde}', (like, like_json)).fetchone()[0]
                filas = con.execute(
                    f"SELECT id,type,value,value LIKE ?1 ESCAPE '\\' FROM entities WHERE {donde} "
                    'ORDER BY 4 DESC, type, value LIMIT ?3', (like, like_json, por_caso)).fetchall() if n else []
        except (sqlite3.Error, TypeError) as e:   # caso danado o de un esquema viejo sin migrar
            fallidos.append({'case': ws, 'error': str(e)})
            continue
        if n:
            casos.append({'case': ws, 'total': n, 'hits': [
                {'id': i, 'type': t, 'value': v, 'in': 'value' if ev else 'properties/tags'} for i, t, v, ev in filas]})
    return {'cases': sorted(casos, key=lambda c: -c['total']), 'failed': fallidos}
