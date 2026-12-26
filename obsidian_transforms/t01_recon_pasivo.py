"""OBSIDIAN transforms — DNS, certificados (CT), subdominios, wayback, ASN, passive DNS, geo IP.

Partido del monolito obsidian_web.py (auditoria 2, H1). Se carga con
core.transforms.load_plugins desde obsidian_web, en orden de archivo (tNN_), asi
que el orden del REGISTRO es el de siempre.

`W` es el modulo obsidian_web EN VIVO: helpers y estado compartido (SESSION,
run_tool, _rotating_key, caches...) se leen en tiempo de llamada, igual que cuando
estos transforms vivian dentro del monolito (y los monkeypatch de los tests sobre
obsidian_web siguen aplicando)."""
import sys
import ipaddress
import os
import re
import tempfile
from core import mapa
from core.transforms import transform

W = sys.modules.get('obsidian_web') or sys.modules['__main__']


@transform(input='domain', outputs=('ip',), name='dns_a',
           description='A records of the domain (dig)')
def _t_dns_a(entity, ctx):
    for linea in W._dig(entity.value, 'A'):
        if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', linea):
            ctx.emit('ip', linea, label='A')


@transform(input='subdomain', outputs=('ip',), name='dns_resolve_sub',
           description='A/AAAA of the subdomain (dig via your resolver, never the target web server). '
                       'NXDOMAIN -> tag no-dns (stale name from CT logs/theHarvester); wildcard DNS -> tag wildcard')
def _t_dns_resolve_sub(entity, ctx):
    if W._muerto(entity):
        return   # ya marcado no-dns: el nombre no existe (respuesta valida)
    ips = [x for x in W._dig(entity.value, 'A') if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', x)]
    ips += [x for x in W._dig(entity.value, 'AAAA') if ':' in x]
    entity.properties['resolves'] = bool(ips)
    if not ips:
        entity.tag('no-dns')
        return
    comodin = W._ips_comodin(entity.value)
    if comodin and set(ips) <= comodin:
        entity.tag('wildcard')   # resuelve por el comodin del dominio, no porque exista
        entity.properties['wildcard_ips'] = sorted(comodin)
        return
    for ip in ips:
        ctx.emit('ip', ip, label='A' if '.' in ip else 'AAAA')


@transform(input='ip', outputs=('domain',), name='ptr', local=True,
           description='PTR / reverse DNS (dig -x)')
def _t_ptr(entity, ctx):
    for host in W._dig(ipaddress.ip_address(entity.value).reverse_pointer, 'PTR'):
        ctx.emit('domain', host.rstrip('.'), label='PTR')


@transform(input='url', outputs=('tech', 'person', 'url', 'place'), name='metadata', toca_objetivo=True,
           description='EXIF metadata as pivotable entities: GPS, device, software, author (F9)')
def _t_metadata(entity, ctx):
    if not W._which('exiftool'):
        raise RuntimeError('exiftool not installed -- NOT run, this is NOT "no results"')
    try:
        r = W._fetch_ok(entity.value, timeout=10, stream=True)
    except Exception as _e:
        raise RuntimeError(f'could not download ({_e}) -- this is NOT "no metadata"')
    with tempfile.NamedTemporaryFile(delete=False, suffix='.bin') as f:
        for chunk in r.iter_content(8192):
            f.write(chunk)
            if f.tell() > 15_000_000:
                break
        fname = f.name
    try:
        # -c %+.6f: GPS en decimal con signo ('+43.46, +11.88'); el mapa no entiende grados-minutos
        out = W.run_tool(['exiftool', '-c', '%+.6f', fname], timeout=20)
        W._check_tool(out)
        interesantes = {}
        for linea in out.splitlines():
            if ':' not in linea:
                continue
            k, v = (x.strip() for x in linea.split(':', 1))
            if any(t in k.lower() for t in ('gps', 'author', 'creator', 'software',
                                            'camera', 'make', 'model', 'artist',
                                            'date/time original', 'offset time original')):
                interesantes[k] = v[:100]
        if interesantes:
            entity.properties['metadata'] = interesantes
            from urllib.parse import quote as _q
            disp = (f"{interesantes.get('Make', '')} "
                    f"{interesantes.get('Camera Model Name') or interesantes.get('Model', '')}").strip()
            if disp:
                ctx.emit('tech', disp, label='device')
            if interesantes.get('Software'):
                ctx.emit('tech', interesantes['Software'], label='software')
            for kk in ('Author', 'Creator', 'Artist'):
                if interesantes.get(kk):
                    ctx.emit('person', interesantes[kk], label=kk.lower())
            for k, v in (('foto_fecha', interesantes.get('Date/Time Original')), ('foto_utc', interesantes.get('GPS Date/Time'))):
                if m := re.match(r'(\d{4}):(\d\d):(\d\d) (\d\d:\d\d:\d\d)', v or ''):
                    entity.properties[k] = f'{m[1]}-{m[2]}-{m[3]}T{m[4]}'
            if interesantes.get('Offset Time Original'):
                entity.properties['foto_offset'] = interesantes['Offset Time Original']
            gps = interesantes.get('GPS Position') or interesantes.get('GPS Latitude')
            if gps:
                entity.tag('has-gps')
                if ',' in gps:
                    entity.properties['gps'] = gps   # la foto misma aparece en el mapa
                    if mapa.leer_par(gps):   # y el sitio es un nodo: dos fotos del mismo lugar se encuentran
                        ctx.emit('place', gps, label='taken at')
                ctx.emit('url', f'https://www.google.com/maps/search/?api=1&query={_q(gps)}',
                           label='gps', gps=gps)
    finally:
        try:
            os.unlink(fname)
        except OSError:
            pass


@transform(input='domain', outputs=(), name='dorks',
           description='Generates useful Google dorks for the domain (files, panels, indexes, backups)')
def _t_dorks(entity, ctx):
    from urllib.parse import quote_plus
    d = entity.value
    plantillas = [
        ('Exposed files', f'site:{d} (filetype:pdf OR filetype:xls OR filetype:doc)'),
        ('Directory indexes', f'site:{d} intitle:"index of"'),
        ('Login/admin panels', f'site:{d} (inurl:login OR inurl:admin)'),
        ('Config/backups/secrets', f'site:{d} (ext:env OR ext:sql OR ext:bak OR ext:log)'),
        ('Subdomains', f'site:*.{d}'),
        ('Error messages', f'site:{d} ("stack trace" OR "sql syntax" OR "warning")'),
    ]
    entity.properties['dorks'] = [
        {'que': q, 'url': f'https://www.google.com/search?q={quote_plus(query)}'}
        for q, query in plantillas]


@transform(input='wallet', outputs=(), name='wallet_balance',
           description='Balance and activity of a BTC wallet (blockchain.info, keyless)')
def _t_wallet_balance(entity, ctx):
    if not W._ES_BTC.match(entity.value):
        return
    d = W._get_json('blockchain.info', f'https://blockchain.info/rawaddr/{entity.value}?limit=0', timeout=10)
    # sin default 0: un JSON de error no es "saldo 0"
    entity.properties['btc_balance'] = round(d['final_balance'] / 1e8, 8)
    entity.properties['btc_tx'] = d['n_tx']
    entity.properties['btc_recibido'] = round(d['total_received'] / 1e8, 8)
    if d['n_tx']:
        entity.tag('active-wallet')


@transform(input='domain', outputs=('hash',), name='favicon_hash', toca_objetivo=True,
           description='mmh3 hash of the favicon -- pivotable node for Shodan/FOFA (F8)')
def _t_favicon_hash(entity, ctx):
    try:
        import mmh3
        import codecs
    except ImportError:
        raise RuntimeError('mmh3 not installed -- NOT run, this is NOT "no favicon"') from None
    r = W._fetch_seguro(f'{entity.value}/favicon.ico', timeout=8, stream=False)
    if r.status_code == 404:
        return
    if r.status_code != 200:
        raise RuntimeError(f'favicon HTTP {r.status_code} -- could not check')
    # una SPA contesta 200 con su index.html a cualquier ruta: eso no es un favicon
    if not r.content or 'text/html' in r.headers.get('Content-Type', '').lower():
        return
    h = mmh3.hash(codecs.encode(r.content, 'base64'))
    entity.properties['favicon_hash'] = h
    ctx.emit('hash', str(h), label='favicon', hash_type='favicon')


@transform(input='hash', outputs=('ip',), name='favicon_pivot', requires_key=True,
           description='Enumerates IPs serving this favicon (FOFA/Shodan) -- without touching the target (F8)')
def _t_favicon_pivot(entity, ctx):
    if entity.properties.get('hash_type') != 'favicon':
        return
    ips = W._pivot_ips({'favicon': entity.value})
    if len(ips) > W._FAVICON_PIVOT_MAX:
        # too common to be a reliable pivot: flag it instead of flooding the graph
        entity.tag('common-favicon')
        entity.properties['pivot_skipped'] = (
            f'{len(ips)} hosts -- favicon too common (likely a default framework icon), '
            'not a reliable pivot')
        return
    for ip in ips:
        ctx.emit('ip', ip, label='same-favicon')


@transform(input='domain', outputs=('subdomain',), name='wayback', tope=100,
           description='Historical snapshot + old subdomains of the domain (Wayback Machine)')
def _t_wayback(entity, ctx):
    try:
        snap = ((W.SESSION.get(f'http://archive.org/wayback/available?url={entity.value}', timeout=8).json()
                 .get('archived_snapshots', {}) or {}).get('closest', {}))
        if snap.get('available'):
            entity.properties['wayback_url'] = snap.get('url')
            entity.tag('archived')
    except Exception as _e:
        W.log.debug("wayback available: %s", _e)
    # `available` da la captura mas RECIENTE: "archivado desde" sale de la primera fila del CDX
    primera = W._get_json('Wayback CDX', 'http://web.archive.org/cdx/search/cdx', timeout=15,
                          params={'url': entity.value, 'output': 'json', 'limit': 1, 'fl': 'timestamp'})
    if isinstance(primera, list) and len(primera) > 1:
        entity.properties['wayback_since'] = str(primera[1][0])[:8]
    # los subdominios salen SOLO del CDX: si falla no es "sin historial", haya snapshot o no
    rows = W._get_json('Wayback CDX', 'http://web.archive.org/cdx/search/cdx',
                       params={'url': f'*.{entity.value}', 'output': 'json', 'limit': 300,
                               'collapse': 'urlkey', 'fl': 'original',
                               # sin la portada: sus URLs van primero y llenaban solas las 300
                               'filter': '!urlkey:' + re.escape(','.join(entity.value.split('.')[::-1])) + r'\).*'},
                       timeout=50)
    if isinstance(rows, list) and len(rows) > 300:
        entity.properties['wayback_partial'] = 'only the first 300 archived URLs were read: there may be more subdomains'
    seen = set()
    for fila in (rows[1:] if isinstance(rows, list) else []):
        host = (W.urlparse(fila[0] if isinstance(fila, list) else fila).hostname or '').lstrip('*.')
        if host.endswith('.' + entity.value) and host not in seen:
            seen.add(host)
            ctx.emit('subdomain', host, label='historical (wayback)')
    W._validar_subdominios(entity, ctx.emitidas)


@transform(input='domain', outputs=('subdomain', 'ip'), name='subdomains_ht',
           description='Subdomains (+ their IP) via HackerTarget hostsearch (keyless)')
def _t_subdomains_ht(entity, ctx):
    # Fallo de red / HTTP malo -> propaga -> runner marca 'error'. La quota keyless
    # agotada ('API count exceeded') es un fallo de la fuente, NO 'objetivo limpio':
    # tambien se eleva para que la UI no lo pinte como 0 resultados autoritativos.
    r = W.SESSION.get(f'https://api.hackertarget.com/hostsearch/?q={entity.value}', timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'HackerTarget HTTP {r.status_code}')
    text = W._texto_plano('HackerTarget', r)
    if 'API count exceeded' in text:
        raise RuntimeError('HackerTarget: keyless quota used up (API count exceeded)')
    if text.lower().startswith('error '):   # "error invalid host"; no un host errors.x.com
        return   # host invalido / sin registros -> genuinamente vacio
    for linea in ctx.primeros(text.splitlines(), 150):
        if ',' not in linea:
            continue
        sub, ip = (x.strip() for x in linea.split(',', 1))
        if not sub.endswith('.' + entity.value):
            continue
        sub_ent = ctx.emit('subdomain', sub, label='subdomain')
        if sub_ent and re.fullmatch(r'\d+\.\d+\.\d+\.\d+', ip):
            ip_ent = ctx.store.create('ip', ip, sources={'subdomains_ht'})
            ip_ent.note_provenance('subdomains_ht', input_id=sub_ent.id)
            ctx.store.relate(sub_ent, ip_ent, 'A')
    W._validar_subdominios(entity, ctx.emitidas)


@transform(input='domain', outputs=('subdomain',), name='crtsh',
           description='Subdomains from crt.sh (Certificate Transparency)')
def _t_crtsh(entity, ctx):
    # NO atrapamos el fallo de la fuente: si crt.sh esta baneado/caido (429, 5xx,
    # pagina de error HTML), dejamos propagar la excepcion para que el runner lo
    # marque status='error' ("la fuente fallo") y no como 'empty' ("objetivo
    # limpio"). Un 200 con JSON vacio SI es objetivo limpio (0 emits -> 'empty').
    r = W.SESSION.get(f'https://crt.sh/?q=%.{entity.value}&output=json', timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'crt.sh HTTP {r.status_code} (rate-limited or down)')
    if 'json' not in r.headers.get('Content-Type', '').lower():
        raise RuntimeError('crt.sh did not return JSON (error/maintenance page)')
    seen = set()
    for cert in r.json():   # JSON invalido -> ValueError -> runner lo marca 'error'
        for s in cert.get('name_value', '').split('\n'):
            s = s.strip().lstrip('*.')
            if s.endswith('.' + entity.value) and s not in seen:
                seen.add(s)
                ctx.emit('subdomain', s, label='subdomain')
    W._validar_subdominios(entity, ctx.emitidas)


@transform(input='domain', outputs=('subdomain',), name='ct_certspotter',
           description='Subdomains from Certificate Transparency (certspotter, keyless)')
def _t_ct_certspotter(entity, ctx):
    data = W._get_json('certspotter', 'https://api.certspotter.com/v1/issuances',
                       params={'domain': entity.value, 'include_subdomains': 'true',
                               'expand': 'dns_names'}, timeout=12)
    seen = set()
    for cert in data:
        for name in cert.get('dns_names', []):
            name = name.lstrip('*.')
            if name.endswith('.' + entity.value) and name not in seen:
                seen.add(name)
                ctx.emit('subdomain', name, label='subdomain')


@transform(input='domain', outputs=('subdomain', 'ip'), name='rapiddns',
           description='Subdomains (+ their IP) from RapidDNS.io passive DNS (keyless)')
def _t_rapiddns(entity, ctx):
    # Fallo de red / HTTP malo propaga -> runner lo marca 'error' en vez de pintar
    # 0 subdominios como objetivo limpio. Un 200 sin filas SI es vacio.
    r = W.SESSION.get(f'https://rapiddns.io/subdomain/{entity.value}?full=1', timeout=15)
    if r.status_code != 200:
        raise RuntimeError(f'RapidDNS HTTP {r.status_code}')
    html_txt = r.text
    if '<table' not in html_txt:   # la pagina normal trae la tabla aunque no haya filas
        raise RuntimeError('RapidDNS answered with another page (challenge or notice) -- could not check')
    seen = set()
    for row in html_txt.split('<tr')[1:]:
        cells = re.findall(r'<td[^>]*>(.*?)</td>', row, re.S)
        if len(cells) < 2:
            continue
        sub = re.sub(r'<[^>]+>', '', cells[0]).strip().lower().lstrip('*.')
        ip = re.sub(r'<[^>]+>', '', cells[1]).strip()
        if not sub.endswith('.' + entity.value) or sub in seen:
            continue
        seen.add(sub)
        sub_ent = ctx.emit('subdomain', sub, label='subdomain (rapiddns)')
        if sub_ent and re.fullmatch(r'\d+\.\d+\.\d+\.\d+', ip):
            ip_ent = ctx.store.create('ip', ip, sources={'rapiddns'})
            ip_ent.note_provenance('rapiddns', input_id=sub_ent.id)
            ctx.store.relate(sub_ent, ip_ent, 'A')
        if len(seen) >= 200:
            entity.properties['rapiddns_shown'] = 'the first 200, there may be more'
            break
    W._validar_subdominios(entity, ctx.emitidas)


@transform(input='domain', outputs=('url',), name='wayback_urls',
           description='Historical URLs/endpoints of the domain (Wayback CDX) — old paths, panels, params')
def _t_wayback_urls(entity, ctx):
    rows = W._get_json('Wayback CDX', 'http://web.archive.org/cdx/search/cdx',
                       params={'url': f'{entity.value}/*', 'output': 'json', 'fl': 'original',
                               'collapse': 'urlkey', 'limit': 400}, timeout=20)
    seen = set()
    for fila in (rows[1:] if isinstance(rows, list) else []):
        u = (fila[0] if isinstance(fila, list) else fila) or ''
        # %22, %3C, %3E: trozos de HTML mal cerrado que el rastreador tomo por enlaces
        if not u or u in seen or re.search(r'["<>]|%(?:22|3C|3E)', u, re.I):
            continue
        seen.add(u)
    for u in ctx.primeros(seen, 300):   # la fuente da 400 como mucho
        ctx.emit('url', u, label='historical URL')


@transform(input='asn', outputs=('netblock',), name='asn_netblocks',
           description="All IP prefixes announced by an ASN (RIPEstat) — maps an org's whole netblock")
def _t_asn_netblocks(entity, ctx):
    m = re.search(r'(?:AS)?(\d{1,10})', entity.value)
    if not m:
        return
    data = W._get_json('RIPEstat', 'https://stat.ripe.net/data/announced-prefixes/data.json',
                       params={'resource': f'AS{m.group(1)}'}, timeout=15)
    prefixes = (((data or {}).get('data') or {}).get('prefixes') or [])
    seen = set()
    for p in prefixes:
        cidr = p.get('prefix') if isinstance(p, dict) else None
        if not cidr or cidr in seen:
            continue
        seen.add(cidr)
        ctx.emit('netblock', cidr, label='announced')
        if len(seen) >= 500:
            break


_MAX_COHOST = 50


@transform(input='ip', outputs=('domain',), name='reverse_ip',
           description='Other domains sharing this IP — co-hosted neighbors (reverse IP lookup, keyless)')
def _t_reverse_ip(entity, ctx):
    r = W.SESSION.get(f'https://api.hackertarget.com/reverseiplookup/?q={entity.value}', timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'HackerTarget HTTP {r.status_code}')
    text = W._texto_plano('HackerTarget', r)
    if 'API count exceeded' in text:
        raise RuntimeError('HackerTarget: keyless quota used up (API count exceeded)')
    if text.lower().startswith('error '):   # "error invalid host"; no un host errors.x.com
        return   # sin vecinos / entrada invalida -> genuinamente vacio
    hosts = []
    for line in text.splitlines():
        host = line.strip().lower().rstrip('.')
        if host and host not in hosts and re.fullmatch(r'[a-z0-9.-]+\.[a-z]{2,}', host):
            hosts.append(host)
    entity.properties['vecinos_ip'] = len(hosts)
    if len(hosts) > _MAX_COHOST:
        # CDN / hosting compartido: cientos de sitios ajenos, no "relacionados" (= maxcohost de SpiderFoot)
        entity.tag('shared-hosting')
        return
    for host in hosts:
        ctx.emit('domain', host, label='co-hosted (same IP)')


@transform(input='domain', outputs=('ip',), name='otx_passivedns', requires_key=True,
           description='Passive DNS: IPs this domain resolved to over time (AlienVault OTX, free key)')
def _t_otx_passivedns(entity, ctx):
    # OTX cerro el acceso anonimo (403 a todo): con la key gratis (vault 'otx') sigue
    key = W._rotating_key('otx') or os.environ.get('OTX_API_KEY', '')
    try:
        r = W.SESSION.get(
            f'https://otx.alienvault.com/api/v1/indicators/domain/{entity.value}/passive_dns',
            headers={'X-OTX-API-KEY': key} if key else None, timeout=15)
    except Exception as _e:
        raise RuntimeError(f'OTX: {type(_e).__name__} -- could not check') from None
    if r.status_code in (401, 403):
        raise RuntimeError(f'OTX HTTP {r.status_code}: ' + ('key rejected' if key else 'needs OTX_API_KEY (free)')
                           + ' -- could not check')
    if r.status_code != 200:
        raise RuntimeError(f'OTX HTTP {r.status_code} -- could not check')
    data = r.json()
    seen = set()
    for rec in ((data.get('passive_dns') or []) if isinstance(data, dict) else []):
        ip = str(rec.get('address') or '').strip()
        if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', ip) and ip not in seen:
            seen.add(ip)
            ctx.emit('ip', ip, label='passive DNS (historical A)')
            if len(seen) >= 200:
                break


@transform(input='ip', outputs=('country', 'org', 'asn'), name='geo_ip',
           description='Geolocation and network info of the IP, incl. lat/lon for the map (ip-api.com)')
def _t_geo_ip(entity, ctx):
    d = W._ipapi_get(entity.value)   # caché TTL; un fallo de fuente se propaga (trans #3)
    if d.get('status') != 'success':
        return  # la fuente respondió pero el IP no tiene geo (reservado/privado): vacío real
    # store real coordinates on the IP itself so the map can plot it precisely
    if isinstance(d.get('lat'), (int, float)) and isinstance(d.get('lon'), (int, float)):
        entity.properties['lat'] = d['lat']
        entity.properties['lon'] = d['lon']
    if d.get('city'):
        entity.properties['city'] = d['city']
    if d.get('country'):
        entity.properties['country'] = d['country']
        entity.properties['country_code'] = d.get('countryCode')
        ctx.emit('country', d['country'], label='location')
    org = d.get('org') or d.get('isp')
    if org:
        ctx.emit('org', org, label='org')
    if d.get('as'):
        # solo 'AS15169': con el nombre detras no se juntaba con el mismo ASN de otra fuente
        num, _, nombre = d['as'].partition(' ')
        ctx.emit('asn', num, label='asn', titular=nombre)
