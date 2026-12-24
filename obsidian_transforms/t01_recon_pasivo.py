"""OBSIDIAN transforms — DNS, certificados (CT), subdominios, wayback, ASN, passive DNS, geo IP.

Partido del monolito obsidian_web.py (auditoria 2, H1). Se carga con
core.transforms.load_plugins desde obsidian_web, en orden de archivo (tNN_), asi
que el orden del REGISTRO es el de siempre.

`W` es el modulo obsidian_web EN VIVO: helpers y estado compartido (SESSION,
run_tool, _rotating_key, caches...) se leen en tiempo de llamada, igual que cuando
estos transforms vivian dentro del monolito (y los monkeypatch de los tests sobre
obsidian_web siguen aplicando)."""
import sys
import os
import re
import tempfile
from core.transforms import transform

W = sys.modules.get('obsidian_web') or sys.modules['__main__']


@transform(input='domain', outputs=('ip',), name='dns_a',
           description='A records of the domain (dig)')
def _t_dns_a(entity, ctx):
    out = W.run_tool(['dig', entity.value, 'A', '+short'], timeout=10)
    for linea in out.splitlines():
        linea = linea.strip()
        if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', linea):
            ctx.emit('ip', linea, label='A')


@transform(input='ip', outputs=('domain',), name='ptr', local=True,
           description='PTR / reverse DNS (dig -x)')
def _t_ptr(entity, ctx):
    out = W.run_tool(['dig', '-x', entity.value, '+short'], timeout=10)
    for linea in out.splitlines():
        linea = linea.strip().rstrip('.')
        if linea and not linea.startswith(';'):
            ctx.emit('domain', linea, label='PTR')


@transform(input='url', outputs=('tech', 'person', 'url'), name='metadata',
           description='EXIF metadata as pivotable entities: GPS, device, software, author (F9)')
def _t_metadata(entity, ctx):
    if not W._which('exiftool'):
        raise RuntimeError('exiftool no instalado -- NO se corrio, no es "sin resultados"')
    try:
        r = W._fetch_seguro(entity.value, timeout=10, stream=True)
    except Exception as _e:
        raise RuntimeError(f'no se pudo descargar ({_e}) -- no es "sin metadatos"')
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
                                            'camera', 'make', 'model', 'artist')):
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
            gps = interesantes.get('GPS Position') or interesantes.get('GPS Latitude')
            if gps:
                entity.tag('has-gps')
                if ',' in gps:
                    entity.properties['gps'] = gps   # la foto misma aparece en el mapa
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
    if not re.fullmatch(r'[a-zA-Z0-9]{20,90}', entity.value):
        return
    try:
        d = W.SESSION.get(f'https://blockchain.info/rawaddr/{entity.value}?limit=0', timeout=10).json()
        entity.properties['btc_balance'] = round(d.get('final_balance', 0) / 1e8, 8)
        entity.properties['btc_tx'] = d.get('n_tx', 0)
        entity.properties['btc_recibido'] = round(d.get('total_received', 0) / 1e8, 8)
        if d.get('n_tx'):
            entity.tag('active-wallet')
    except Exception as _e:
        W.log.debug("wallet_balance unavailable: %s", _e)


@transform(input='domain', outputs=('hash',), name='favicon_hash',
           description='mmh3 hash of the favicon -- pivotable node for Shodan/FOFA (F8)')
def _t_favicon_hash(entity, ctx):
    try:
        import mmh3
        import codecs
    except ImportError:
        return
    try:
        r = W._fetch_seguro(f'https://{entity.value}/favicon.ico', timeout=8, stream=False)
        if r.status_code != 200 or not r.content:
            return
        h = mmh3.hash(codecs.encode(r.content, 'base64'))
        entity.properties['favicon_hash'] = h
        ctx.emit('hash', str(h), label='favicon', hash_type='favicon')
    except Exception as _e:
        W.log.debug("favicon_hash unavailable: %s", _e)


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


@transform(input='domain', outputs=('subdomain',), name='wayback',
           description='Historical snapshot + old subdomains of the domain (Wayback Machine)')
def _t_wayback(entity, ctx):
    try:
        snap = ((W.SESSION.get(f'http://archive.org/wayback/available?url={entity.value}', timeout=8).json()
                 .get('archived_snapshots', {}) or {}).get('closest', {}))
        if snap.get('available'):
            entity.properties['wayback_since'] = (snap.get('timestamp', '') or '')[:8]
            entity.properties['wayback_url'] = snap.get('url')
            entity.tag('archived')
    except Exception as _e:
        W.log.debug("wayback available: %s", _e)
        fallo_snap = _e
    else:
        fallo_snap = None
    try:
        rows = W.SESSION.get('http://web.archive.org/cdx/search/cdx',
                            params={'url': f'*.{entity.value}', 'output': 'json', 'limit': 300,
                                    'collapse': 'urlkey', 'fl': 'original'}, timeout=15).json()
        seen = set()
        for fila in (rows[1:] if isinstance(rows, list) else []):
            host = (W.urlparse(fila[0] if isinstance(fila, list) else fila).hostname or '').lstrip('*.')
            if host.endswith(entity.value) and host != entity.value and host not in seen:
                seen.add(host)
                ctx.emit('subdomain', host, label='historical (wayback)')
    except Exception as _e:
        W.log.debug("wayback cdx: %s", _e)
        if fallo_snap is not None:   # las dos fuentes fallaron: no es "sin historial"
            raise RuntimeError(f'Wayback no disponible: {_e} -- no pudimos comprobar') from _e


@transform(input='domain', outputs=('subdomain', 'ip'), name='subdomains_ht',
           description='Subdomains (+ their IP) via HackerTarget hostsearch (keyless)')
def _t_subdomains_ht(entity, ctx):
    # Fallo de red / HTTP malo -> propaga -> runner marca 'error'. La quota keyless
    # agotada ('API count exceeded') es un fallo de la fuente, NO 'objetivo limpio':
    # tambien se eleva para que la UI no lo pinte como 0 resultados autoritativos.
    r = W.SESSION.get(f'https://api.hackertarget.com/hostsearch/?q={entity.value}', timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'HackerTarget HTTP {r.status_code}')
    text = r.text
    if 'API count exceeded' in text:
        raise RuntimeError('HackerTarget: quota keyless agotada (API count exceeded)')
    if 'error' in text.lower():
        return   # host invalido / sin registros -> genuinamente vacio
    for linea in text.splitlines()[:150]:
        if ',' not in linea:
            continue
        sub, ip = (x.strip() for x in linea.split(',', 1))
        if not sub.endswith(entity.value) or sub == entity.value:
            continue
        sub_ent = ctx.emit('subdomain', sub, label='subdomain')
        if sub_ent and re.fullmatch(r'\d+\.\d+\.\d+\.\d+', ip):
            ip_ent = ctx.store.create('ip', ip, sources={'subdomains_ht'})
            ip_ent.note_provenance('subdomains_ht', input_id=sub_ent.id)
            ctx.store.relate(sub_ent, ip_ent, 'A')


@transform(input='domain', outputs=('subdomain',), name='crtsh',
           description='Subdomains from crt.sh (Certificate Transparency)')
def _t_crtsh(entity, ctx):
    # NO atrapamos el fallo de la fuente: si crt.sh esta baneado/caido (429, 5xx,
    # pagina de error HTML), dejamos propagar la excepcion para que el runner lo
    # marque status='error' ("la fuente fallo") y no como 'empty' ("objetivo
    # limpio"). Un 200 con JSON vacio SI es objetivo limpio (0 emits -> 'empty').
    r = W.SESSION.get(f'https://crt.sh/?q=%.{entity.value}&output=json', timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'crt.sh HTTP {r.status_code} (posible rate-limit/baneo)')
    if 'json' not in r.headers.get('Content-Type', '').lower():
        raise RuntimeError('crt.sh no respondio JSON (pagina de error/mantenimiento)')
    seen = set()
    for cert in r.json():   # JSON invalido -> ValueError -> runner lo marca 'error'
        for s in cert.get('name_value', '').split('\n'):
            s = s.strip().lstrip('*.')
            if s.endswith(entity.value) and s != entity.value and s not in seen:
                seen.add(s)
                ctx.emit('subdomain', s, label='subdomain')


@transform(input='domain', outputs=('subdomain',), name='ct_certspotter',
           description='Subdomains from Certificate Transparency (certspotter, keyless)')
def _t_ct_certspotter(entity, ctx):
    try:
        data = W.SESSION.get('https://api.certspotter.com/v1/issuances',
                           params={'domain': entity.value, 'include_subdomains': 'true',
                                   'expand': 'dns_names'}, timeout=12).json()
        if not isinstance(data, list):
            return
        seen = set()
        for cert in data:
            for name in cert.get('dns_names', []):
                name = name.lstrip('*.')
                if name.endswith(entity.value) and name != entity.value and name not in seen:
                    seen.add(name)
                    ctx.emit('subdomain', name, label='subdomain')
    except Exception as _e:
        W.log.debug("certspotter unavailable: %s", _e)


@transform(input='domain', outputs=('subdomain', 'ip'), name='rapiddns',
           description='Subdomains (+ their IP) from RapidDNS.io passive DNS (keyless)')
def _t_rapiddns(entity, ctx):
    # Fallo de red / HTTP malo propaga -> runner lo marca 'error' en vez de pintar
    # 0 subdominios como objetivo limpio. Un 200 sin filas SI es vacio.
    r = W.SESSION.get(f'https://rapiddns.io/subdomain/{entity.value}?full=1', timeout=15)
    if r.status_code != 200:
        raise RuntimeError(f'RapidDNS HTTP {r.status_code}')
    html_txt = r.text
    seen = set()
    for row in html_txt.split('<tr')[1:]:
        cells = re.findall(r'<td[^>]*>(.*?)</td>', row, re.S)
        if len(cells) < 2:
            continue
        sub = re.sub(r'<[^>]+>', '', cells[0]).strip().lower().lstrip('*.')
        ip = re.sub(r'<[^>]+>', '', cells[1]).strip()
        if not sub.endswith(entity.value) or sub == entity.value or sub in seen:
            continue
        seen.add(sub)
        sub_ent = ctx.emit('subdomain', sub, label='subdomain (rapiddns)')
        if sub_ent and re.fullmatch(r'\d+\.\d+\.\d+\.\d+', ip):
            ip_ent = ctx.store.create('ip', ip, sources={'rapiddns'})
            ip_ent.note_provenance('rapiddns', input_id=sub_ent.id)
            ctx.store.relate(sub_ent, ip_ent, 'A')
        if len(seen) >= 200:
            break


@transform(input='domain', outputs=('url',), name='wayback_urls',
           description='Historical URLs/endpoints of the domain (Wayback CDX) — old paths, panels, params')
def _t_wayback_urls(entity, ctx):
    try:
        rows = W.SESSION.get('http://web.archive.org/cdx/search/cdx',
                           params={'url': f'{entity.value}/*', 'output': 'json', 'fl': 'original',
                                   'collapse': 'urlkey', 'limit': 400}, timeout=20).json()
    except Exception as _e:
        raise RuntimeError(f'wayback_urls unavailable: {_e} -- no pudimos comprobar') from _e
    seen = set()
    for fila in (rows[1:] if isinstance(rows, list) else []):
        u = (fila[0] if isinstance(fila, list) else fila) or ''
        if not u or u in seen:
            continue
        seen.add(u)
        ctx.emit('url', u, label='historical URL')
        if len(seen) >= 300:
            break


@transform(input='asn', outputs=('netblock',), name='asn_netblocks',
           description="All IP prefixes announced by an ASN (RIPEstat) — maps an org's whole netblock")
def _t_asn_netblocks(entity, ctx):
    m = re.search(r'(?:AS)?(\d{1,10})', entity.value)
    if not m:
        return
    try:
        data = W.SESSION.get('https://stat.ripe.net/data/announced-prefixes/data.json',
                           params={'resource': f'AS{m.group(1)}'}, timeout=15).json()
    except Exception as _e:
        raise RuntimeError(f'asn_netblocks unavailable: {_e} -- no pudimos comprobar') from _e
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


@transform(input='ip', outputs=('domain',), name='reverse_ip',
           description='Other domains sharing this IP — co-hosted neighbors (reverse IP lookup, keyless)')
def _t_reverse_ip(entity, ctx):
    r = W.SESSION.get(f'https://api.hackertarget.com/reverseiplookup/?q={entity.value}', timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'HackerTarget HTTP {r.status_code}')
    text = r.text
    if 'API count exceeded' in text:
        raise RuntimeError('HackerTarget: quota keyless agotada (API count exceeded)')
    if 'error' in text.lower():
        return   # sin vecinos / entrada invalida -> genuinamente vacio
    seen = set()
    for line in text.splitlines():
        host = line.strip().lower().rstrip('.')
        if not host or host in seen or not re.fullmatch(r'[a-z0-9.-]+\.[a-z]{2,}', host):
            continue
        seen.add(host)
        ctx.emit('domain', host, label='co-hosted (same IP)')
        if len(seen) >= 200:
            break


@transform(input='domain', outputs=('ip',), name='otx_passivedns',
           description='Passive DNS: IPs this domain resolved to over time (AlienVault OTX, keyless)')
def _t_otx_passivedns(entity, ctx):
    try:
        r = W.SESSION.get(
            f'https://otx.alienvault.com/api/v1/indicators/domain/{entity.value}/passive_dns',
            timeout=15)
        if r.status_code in (401, 403):
            raise RuntimeError(f'OTX HTTP {r.status_code}: ahora pide API key -- no pudimos comprobar')
        data = r.json()
    except Exception as _e:
        raise RuntimeError(f'otx_passivedns unavailable: {_e} -- no pudimos comprobar') from _e
    seen = set()
    for rec in ((data.get('passive_dns') or []) if isinstance(data, dict) else []):
        ip = str(rec.get('address') or '').strip()
        if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', ip) and ip not in seen:
            seen.add(ip)
            ctx.emit('ip', ip, label='passive DNS (historical A)')
            if len(seen) >= 200:
                break


@transform(input='domain', outputs=('subdomain',), name='anubis_subdomains',
           description='Subdomains from the Anubis DB (jldc.me, keyless)')
def _t_anubis_subdomains(entity, ctx):
    try:
        data = W.SESSION.get(f'https://jldc.me/anubis/subdomains/{entity.value}', timeout=12).json()
    except Exception as _e:
        raise RuntimeError(f'anubis unavailable: {_e} -- no pudimos comprobar') from _e
    seen = set()
    for s in (data if isinstance(data, list) else []):
        s = str(s).strip().lower().lstrip('*.')
        if s.endswith(entity.value) and s != entity.value and s not in seen:
            seen.add(s)
            ctx.emit('subdomain', s, label='subdomain (anubis)')
            if len(seen) >= 300:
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
        ctx.emit('country', d['country'], label='location')
    org = d.get('org') or d.get('isp')
    if org:
        ctx.emit('org', org, label='org')
    if d.get('as'):
        ctx.emit('asn', d['as'], label='asn')
