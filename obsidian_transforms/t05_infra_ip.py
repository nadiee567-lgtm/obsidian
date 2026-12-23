"""OBSIDIAN transforms — RDAP/RIPE, typosquat dnstwister, http probe, reputacion IP, motores de exposicion.

Partido del monolito obsidian_web.py (auditoria 2, H1). Se carga con
core.transforms.load_plugins desde obsidian_web, en orden de archivo (tNN_), asi
que el orden del REGISTRO es el de siempre.

`W` es el modulo obsidian_web EN VIVO: helpers y estado compartido (SESSION,
run_tool, _rotating_key, caches...) se leen en tiempo de llamada, igual que cuando
estos transforms vivian dentro del monolito (y los monkeypatch de los tests sobre
obsidian_web siguen aplicando)."""
import sys
import base64
import os
import re
import threading
from core.transforms import transform

W = sys.modules.get('obsidian_web') or sys.modules['__main__']


@transform(input='ip', outputs=('org',), name='ip_rdap',
           description='Network owner + abuse contact of the IP (RDAP, keyless) (F16 step 182)')
def _t_ip_rdap(entity, ctx):
    try:
        r = W.SESSION.get(f'https://rdap.org/ip/{entity.value}', timeout=12,
                        headers={'Accept': 'application/rdap+json'})
        if r.status_code != 200:
            return
        d = r.json() or {}
    except Exception as _e:
        raise RuntimeError(f'ip_rdap unavailable: {_e} -- no pudimos comprobar') from _e
    if d.get('name'):
        entity.properties['net_name'] = d['name']
    if d.get('startAddress') and d.get('endAddress'):
        entity.properties['net_range'] = f"{d['startAddress']}-{d['endAddress']}"
    for ent in d.get('entities', []):
        roles = ent.get('roles') or []
        fn, vc = None, ent.get('vcardArray')
        if vc and len(vc) > 1:
            for campo in vc[1]:
                if campo and campo[0] == 'fn':
                    fn = campo[3]
        if fn and 'registrant' in roles:
            ctx.emit('org', fn, label='net owner')
        if fn and 'abuse' in roles:
            entity.properties['abuse_contact'] = fn


@transform(input='ip', outputs=('asn',), name='ripe_netinfo',
           description='Announcing ASN + prefix of the IP (RIPEstat, keyless) (F16 step 183)')
def _t_ripe_netinfo(entity, ctx):
    try:
        d = (W.SESSION.get('https://stat.ripe.net/data/network-info/data.json',
                         params={'resource': entity.value}, timeout=12).json() or {}).get('data', {})
    except Exception as _e:
        raise RuntimeError(f'ripestat unavailable: {_e} -- no pudimos comprobar') from _e
    if d.get('prefix'):
        entity.properties['prefix'] = d['prefix']
    for asn in (d.get('asns') or [])[:5]:
        ctx.emit('asn', f'AS{asn}', label='announces')


@transform(input='domain', outputs=('domain',), name='dnstwister',
           description='Registered typosquats via DNSTwister permutations (keyless) (F16 step 184)')
def _t_dnstwister(entity, ctx):
    hexdom = entity.value.encode().hex()
    try:
        d = W.SESSION.get(f'https://dnstwister.report/api/fuzz/{hexdom}', timeout=12).json() or {}
    except Exception as _e:
        raise RuntimeError(f'dnstwister unavailable: {_e} -- no pudimos comprobar') from _e
    perms = [f['domain'] for f in d.get('fuzzy_domains', [])
             if f.get('domain') and f['domain'] != entity.value][:40]
    registered, lock = {}, threading.Lock()
    def _chk(dom):
        out = W.run_tool(['dig', dom, 'A', '+short'], timeout=4)
        ip = next((l.strip() for l in out.splitlines()
                   if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', l.strip())), None)
        if ip:
            with lock:
                registered[dom] = ip
    ths = [threading.Thread(target=_chk, args=(p,)) for p in perms]
    for t in ths: t.start()
    for t in ths: t.join(timeout=8)
    for dom, ip in registered.items():
        e = ctx.emit('domain', dom, label='typosquat', resolves=ip)
        if e:
            e.tag('typosquat')


@transform(input='domain', outputs=(), name='http_probe',
           description='HTTP probe: status, title, server, redirect (httpx-style)')
def _t_http_probe_dom(entity, ctx):
    W._http_probe(entity)


@transform(input='subdomain', outputs=(), name='http_probe_sub',
           description='HTTP probe of the subdomain (httpx-style)')
def _t_http_probe_sub(entity, ctx):
    W._http_probe(entity)


@transform(input='domain', outputs=('domain',), name='reverse_whois', requires_key=True,
           description='Other domains of the same registrant (ViewDNS, free key in the vault). The only F5 one without a keyless option.')
def _t_reverse_whois(entity, ctx):
    key = W._rotating_key('viewdns') or os.environ.get('VIEWDNS_KEY', '')
    if not key:
        raise RuntimeError('falta la API key -- NO se corrio, no es "sin resultados"')
    try:
        d = W.SESSION.get('https://api.viewdns.info/reversewhois/',
                        params={'q': entity.value, 'apikey': key, 'output': 'json'}, timeout=12).json()
        for reg in (d.get('response', {}) or {}).get('matches', [])[:50]:
            dom = reg.get('domain')
            if dom and dom != entity.value:
                ctx.emit('domain', dom, label='same registrant')
    except Exception as _e:
        W.log.debug("reverse_whois unavailable: %s", _e)


@transform(input='domain', outputs=('domain', 'org'), name='rdap',
           description='Modern WHOIS (RDAP, no key): registrar, name servers, dates')
def _t_rdap(entity, ctx):
    try:
        r = W.SESSION.get(f'https://rdap.org/domain/{entity.value}', timeout=12,
                        headers={'Accept': 'application/rdap+json'})
        if r.status_code != 200:
            return
        d = r.json()
        for ent in d.get('entities', []):
            if 'registrar' in (ent.get('roles') or []):
                name, vc = None, ent.get('vcardArray')
                if vc and len(vc) > 1:
                    for campo in vc[1]:
                        if campo and campo[0] == 'fn':
                            name = campo[3]
                if name:
                    ctx.emit('org', name, label='registrar')
        for ns in d.get('nameservers', []):
            if ns.get('ldhName'):
                ctx.emit('domain', ns['ldhName'], label='NS')
        fechas = {e.get('eventAction'): (e.get('eventDate') or '')[:10] for e in d.get('events', [])}
        if fechas.get('registration'):
            entity.properties['created'] = fechas['registration']
        if fechas.get('expiration'):
            entity.properties['expira'] = fechas['expiration']
        if d.get('status'):
            entity.properties['status'] = d['status']
    except Exception as _e:
        W.log.debug("rdap unavailable: %s", _e)


@transform(input='ip', outputs=(), name='ip_reputation',
           description='IP reputation: proxy/VPN, hosting/datacenter, mobile (ip-api, keyless)')
def _t_ip_reputation(entity, ctx):
    d = W._ipapi_get(entity.value)   # comparte la misma llamada/caché que geo_ip (trans #3)
    if d.get('status') != 'success':
        return
    if d.get('proxy'):
        entity.tag('proxy-vpn')
    if d.get('hosting'):
        entity.tag('hosting')
    if d.get('mobile'):
        entity.tag('mobile')
    entity.properties['proxy'] = bool(d.get('proxy'))
    entity.properties['hosting'] = bool(d.get('hosting'))


@transform(input='ip', outputs=(), name='abuseipdb', requires_key=True,
           description='Abuse score of the IP (AbuseIPDB, free key in the vault)')
def _t_abuseipdb(entity, ctx):
    # H4: sin key o no-200 (401 key mala / 429 rate-limit) -> error, nunca
    # "IP sin reportes de abuso" silencioso.
    key = W._rotating_key('abuseipdb') or os.environ.get('ABUSEIPDB_KEY', '')
    if not key:
        raise RuntimeError('AbuseIPDB requiere ABUSEIPDB_KEY (free) -- la IP NO se comprobo')
    r = W.SESSION.get('https://api.abuseipdb.com/api/v2/check',
                    params={'ipAddress': entity.value, 'maxAgeInDays': 90},
                    headers={'Key': key, 'Accept': 'application/json'}, timeout=8)
    if r.status_code != 200:
        raise RuntimeError(f'AbuseIPDB HTTP {r.status_code} -- no pudimos comprobar')
    d = (r.json() or {}).get('data', {}) or {}
    score = d.get('abuseConfidenceScore')
    if score is not None:
        entity.properties['abuse_score'] = score
        if score >= 50:
            entity.tag('abusive')


@transform(input='ip', outputs=('port', 'org', 'tech'), name='shodan',
           requires_key=True,
           description='Ports/services/org of the IP (Shodan, key in the vault)')
def _t_shodan(entity, ctx):
    key = W._rotating_key('shodan') or os.environ.get('SHODAN_API_KEY', '')
    if not key:
        raise RuntimeError('Shodan requiere SHODAN_API_KEY -- la IP NO se comprobo')
    r = W.SESSION.get(f'https://api.shodan.io/shodan/host/{entity.value}',
                    params={'key': key}, timeout=12)
    if r.status_code == 404:
        return   # Shodan no tiene datos de esa IP -> empty legitimo
    if r.status_code != 200:
        raise RuntimeError(f'Shodan HTTP {r.status_code} -- no pudimos comprobar')
    d = r.json() or {}
    if d.get('org'):
        ctx.emit('org', d['org'], label='org')
    vistos_prod = set()
    for serv in d.get('data', []):
        port = serv.get('port')
        if port:
            ctx.emit('port', f'{entity.value}:{port}', label='shodan',
                       service=serv.get('_shodan', {}).get('module') or serv.get('product', ''))
        prod = serv.get('product')
        if prod and prod not in vistos_prod:
            vistos_prod.add(prod)
            ctx.emit('tech', prod, label='shodan')


@transform(input='ip', outputs=('port', 'org', 'tech', 'asn'), name='censys',
           requires_key=True,
           description='Services of the IP (Censys, key "id:secret" in the vault)')
def _t_censys(entity, ctx):
    cred = W._rotating_key('censys') or os.environ.get('CENSYS_API', '')
    if not cred or ':' not in cred:
        raise RuntimeError('Censys requiere CENSYS_API ("id:secret") -- la IP NO se comprobo')
    cid, secret = cred.split(':', 1)
    r = W.SESSION.get(f'https://search.censys.io/api/v2/hosts/{entity.value}',
                    auth=(cid, secret), timeout=12)
    if r.status_code == 404:
        return   # Censys no tiene datos de esa IP -> empty legitimo
    if r.status_code != 200:
        raise RuntimeError(f'Censys HTTP {r.status_code} -- no pudimos comprobar')
    res = (r.json() or {}).get('result', {}) or {}
    aut = res.get('autonomous_system', {}) or {}
    if aut.get('name'):
        ctx.emit('org', aut['name'], label='censys')
    if aut.get('asn'):
        ctx.emit('asn', f"AS{aut['asn']}", label='censys')
    seen = set()
    for s in res.get('services', []):
        p = s.get('port')
        if p:
            ctx.emit('port', f"{entity.value}:{p}", label='censys',
                       service=s.get('service_name', ''))
        prod = s.get('service_name')
        if prod and prod not in seen:
            seen.add(prod)
            ctx.emit('tech', prod, label='censys')


@transform(input='ip', outputs=('port', 'tech'), name='zoomeye',
           requires_key=True,
           description='Services of the IP in ZoomEye (CN engine, key in the vault)')
def _t_zoomeye(entity, ctx):
    key = W._rotating_key('zoomeye') or os.environ.get('ZOOMEYE_KEY', '')
    if not key:
        raise RuntimeError('ZoomEye requiere ZOOMEYE_KEY -- la IP NO se comprobo')
    r = W.SESSION.get('https://api.zoomeye.org/host/search',
                    params={'query': W._motor_query('zoomeye', {'ip': entity.value})},
                    headers={'API-KEY': key}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'ZoomEye HTTP {r.status_code} -- no pudimos comprobar')
    for m in (r.json() or {}).get('matches', []):
        pi = m.get('portinfo', {}) or {}
        p = pi.get('port') or m.get('port')
        if p:
            ctx.emit('port', f"{entity.value}:{p}", label='zoomeye',
                       service=pi.get('service', ''))
        app = pi.get('app')
        if app:
            ctx.emit('tech', app, label='zoomeye')


@transform(input='ip', outputs=('port', 'domain'), name='fofa',
           requires_key=True,
           description='Hosts/domains in FOFA (CN engine, key "email:key" in the vault)')
def _t_fofa(entity, ctx):
    cred = W._rotating_key('fofa') or os.environ.get('FOFA_KEY', '')
    if not cred or ':' not in cred:
        raise RuntimeError('FOFA requiere FOFA_KEY ("email:key") -- la IP NO se comprobo')
    email, key = cred.split(':', 1)
    q = W._motor_query('fofa', {'ip': entity.value})
    qb = base64.b64encode(q.encode()).decode()
    r = W.SESSION.get('https://fofa.info/api/v1/search/all',
                    params={'email': email, 'key': key, 'qbase64': qb,
                            'fields': 'ip,port,domain', 'size': 100}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'FOFA HTTP {r.status_code} -- no pudimos comprobar')
    d = r.json() or {}
    if d.get('error'):
        raise RuntimeError(f"FOFA error: {d.get('errmsg') or 'desconocido'} -- no pudimos comprobar")
    for row in d.get('results', []):
        port = row[1] if len(row) > 1 else None
        dom = row[2] if len(row) > 2 else None
        if port:
            ctx.emit('port', f"{entity.value}:{port}", label='fofa')
        if dom:
            ctx.emit('domain', dom, label='fofa')


@transform(input='ip', outputs=('port', 'tech'), name='quake',
           requires_key=True,
           description='Services of the IP in Quake/360 (CN engine, key in the vault)')
def _t_quake(entity, ctx):
    key = W._rotating_key('quake') or os.environ.get('QUAKE_KEY', '')
    if not key:
        raise RuntimeError('Quake requiere QUAKE_KEY -- la IP NO se comprobo')
    r = W.SESSION.post('https://quake.360.net/api/v3/search/quake_service',
                     headers={'X-QuakeToken': key, 'Content-Type': 'application/json'},
                     json={'query': W._motor_query('quake', {'ip': entity.value}), 'size': 50},
                     timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'Quake HTTP {r.status_code} -- no pudimos comprobar')
    for m in (r.json() or {}).get('data', []):
        p = m.get('port')
        name = (m.get('service', {}) or {}).get('name')
        if p:
            ctx.emit('port', f"{entity.value}:{p}", label='quake', service=name or '')
        if name:
            ctx.emit('tech', name, label='quake')


@transform(input='ip', outputs=('port', 'domain'), name='hunter',
           requires_key=True,
           description='Hosts/domains in Hunter.how (CN engine, key in the vault)')
def _t_hunter(entity, ctx):
    key = W._rotating_key('hunter') or os.environ.get('HUNTER_KEY', '')
    if not key:
        raise RuntimeError('Hunter.how requiere HUNTER_KEY -- la IP NO se comprobo')
    q = base64.urlsafe_b64encode(W._motor_query('hunter', {'ip': entity.value}).encode()).decode()
    r = W.SESSION.get('https://api.hunter.how/search',
                    params={'api-key': key, 'query': q, 'page': 1, 'page_size': 20}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'Hunter.how HTTP {r.status_code} -- no pudimos comprobar')
    for m in ((r.json() or {}).get('data', {}) or {}).get('list', []):
        p, dom = m.get('port'), m.get('domain')
        if p:
            ctx.emit('port', f"{entity.value}:{p}", label='hunter')
        if dom:
            ctx.emit('domain', dom, label='hunter')


@transform(input='ip', outputs=('port',), name='netlas',
           requires_key=True,
           description='Responses of the IP in Netlas (key in the vault)')
def _t_netlas(entity, ctx):
    key = W._rotating_key('netlas') or os.environ.get('NETLAS_KEY', '')
    if not key:
        raise RuntimeError('Netlas requiere NETLAS_KEY -- la IP NO se comprobo')
    r = W.SESSION.get('https://app.netlas.io/api/responses/',
                    params={'q': W._motor_query('netlas', {'ip': entity.value})},
                    headers={'X-API-Key': key}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'Netlas HTTP {r.status_code} -- no pudimos comprobar')
    for it in (r.json() or {}).get('items', []):
        p = (it.get('data', {}) or {}).get('port')
        if p:
            ctx.emit('port', f"{entity.value}:{p}", label='netlas')


@transform(input='ip', outputs=('port',), name='criminalip',
           requires_key=True,
           description='Ports/exposure of the IP (Criminal IP, key in the vault)')
def _t_criminalip(entity, ctx):
    key = W._rotating_key('criminalip') or os.environ.get('CRIMINALIP_KEY', '')
    if not key:
        raise RuntimeError('Criminal IP requiere CRIMINALIP_KEY -- la IP NO se comprobo')
    r = W.SESSION.get('https://api.criminalip.io/v1/asset/ip/report',
                    params={'ip': entity.value}, headers={'x-api-key': key}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'Criminal IP HTTP {r.status_code} -- no pudimos comprobar')
    for p in ((r.json() or {}).get('port', {}) or {}).get('data', []) or []:
        num = p.get('open_port_no') or p.get('port')
        if num:
            ctx.emit('port', f"{entity.value}:{num}", label='criminalip',
                       service=p.get('app_name', ''))


@transform(input='ip', outputs=('port',), name='binaryedge',
           requires_key=True,
           description='Exposed ports of the IP (BinaryEdge, key in the vault)')
def _t_binaryedge(entity, ctx):
    key = W._rotating_key('binaryedge') or os.environ.get('BINARYEDGE_KEY', '')
    if not key:
        raise RuntimeError('BinaryEdge requiere BINARYEDGE_KEY -- la IP NO se comprobo')
    r = W.SESSION.get(f'https://api.binaryedge.io/v2/query/ip/{entity.value}',
                    headers={'X-Key': key}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'BinaryEdge HTTP {r.status_code} -- no pudimos comprobar')
    for ev in (r.json() or {}).get('events', []):
        p = ev.get('port')
        if p:
            ctx.emit('port', f"{entity.value}:{p}", label='binaryedge')
