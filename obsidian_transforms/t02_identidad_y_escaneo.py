"""OBSIDIAN transforms — usuarios/cuentas (sherlock, maigret, github), puertos y escaneo, threat-intel basico, MX/NS.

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
from core.transforms import transform

W = sys.modules.get('obsidian_web') or sys.modules['__main__']


@transform(input='user', outputs=('platform',), name='sherlock',
           description='User accounts across 400+ platforms (Sherlock)')
def _t_sherlock(entity, ctx):
    if not W._which('sherlock'):
        raise RuntimeError('sherlock no instalado -- NO se corrio, no es "sin resultados"')
    out = W.run_tool(['sherlock', entity.value, '--timeout', '5', '--print-found', '--no-color'], timeout=150)
    W._check_tool(out)
    if 'Problem while attempting to access' in out:   # no bajo su lista de sitios
        raise RuntimeError('sherlock no pudo cargar su lista de sitios -- NO se comprobo')
    for linea in out.splitlines():
        m = re.match(r'\[\+\]\s*(.+?):\s*(https?://\S+)', linea.strip())
        if m:
            ctx.emit('platform', m.group(1).strip(), label='profile', url=m.group(2).strip())


@transform(input='user', outputs=('email', 'repo'), name='github_user',
           description='User email and public repos on GitHub')
def _t_github(entity, ctx):
    tok = W._rotating_key('github') or os.environ.get('GITHUB_TOKEN', '')
    hdr = {'Authorization': f'token {tok}'} if tok else {}
    r = W.SESSION.get(f'https://api.github.com/users/{entity.value}', headers=hdr, timeout=8)
    W._gh_raise_si_falla(r, f' (usuario {entity.value})')
    gh = r.json()
    if not gh.get('login'):
        return
    if gh.get('email') and gh['email'] != 'hidden':
        ctx.emit('email', gh['email'], label='github email')
    repos = W.SESSION.get(f'https://api.github.com/users/{entity.value}/repos'
                        '?per_page=10&sort=updated', headers=hdr, timeout=8)
    W._gh_raise_si_falla(repos, f' (repos de {entity.value})')
    if repos.status_code == 200:
        for repo in repos.json():
            if repo.get('name'):
                ctx.emit('repo', repo['name'], label='repo',
                           lenguaje=repo.get('language'), stars=repo.get('stargazers_count'))


def _nmap(ip, *flags, timeout):
    """nmap sobre UNA ip. Lanza si no llego a escanear: sin -6 rechaza IPv6 y un host
    que filtra el ping sale como 'seems down' con rc=0, igual que "sin puertos"."""
    if not W._which('nmap'):
        raise RuntimeError('nmap no instalado -- NO se corrio, no es "sin resultados"')
    # -Pn: sin el, un host que filtra ICMP (casi todo en internet) salia como 'caido' sin escanear
    out = W.run_tool(['nmap', '-Pn', *(['-6'] if ':' in ip else []), *flags, ip], timeout=timeout)
    W._check_tool(out)
    if re.search(r'Host seems down|\(0 hosts up\)|0 hosts scanned', out):
        raise RuntimeError('nmap: el host no responde al ping (caido o filtra ICMP) -- NO se escanearon puertos')
    return out


@transform(input='ip', outputs=('port',), name='ports', activo=True, local=True,
           description='Open ports and services (nmap top-20)')
def _t_ports(entity, ctx):
    out = _nmap(entity.value, '-T4', '--top-ports', '20', '-sV', '--open', timeout=60)
    for linea in out.splitlines():
        if '/tcp' not in linea and '/udp' not in linea:
            continue
        parts = linea.split()
        num = parts[0].split('/')[0] if parts else ''
        if not num.isdigit():
            continue
        service = parts[2] if len(parts) > 2 else '?'
        ctx.emit('port', f'{entity.value}:{num}', label='open', service=service)


@transform(input='ip', outputs=('port', 'tech'), name='deep_scan', activo=True, local=True,
           description='Deep nmap: top-1000 ports + service/version + default NSE scripts (-sV -sC). '
                       'Emits detected services as tech (pivots to CVEs). Aim ONLY at hosts you are authorized to scan')
def _t_deep_scan(entity, ctx):
    out = _nmap(entity.value, '-T4', '-sV', '-sC', '--top-ports', '1000', '--open', timeout=300)
    for line in out.splitlines():
        if '/tcp' not in line and '/udp' not in line:
            continue
        parts = line.split()
        num = parts[0].split('/')[0] if parts else ''
        if not num.isdigit():
            continue
        service = parts[2] if len(parts) > 2 else '?'
        version = ' '.join(parts[3:]).strip() if len(parts) > 3 else ''
        ctx.emit('port', f'{entity.value}:{num}', label='open', service=service, version=version)
        if len(parts) > 3 and re.match(r'^[A-Za-z]', parts[3]):
            ctx.emit('tech', parts[3], label='service')


@transform(input='ip', outputs=('port', 'cve', 'domain', 'subdomain', 'tech'), name='internetdb',
           description='Passive exposure from Shodan InternetDB: open ports, CVEs and hostnames -- no packets sent, keyless (mass-scan data for free)')
def _t_internetdb(entity, ctx):
    ip = entity.value
    # H4: 404 = sin datos para la IP (empty legitimo); 429/5xx = fallo -> error.
    r = W.SESSION.get(f'https://internetdb.shodan.io/{ip}', timeout=10)
    if r.status_code == 404:
        return
    if r.status_code != 200:
        raise RuntimeError(f'InternetDB HTTP {r.status_code} -- no pudimos comprobar')
    d = r.json() or {}
    if not isinstance(d, dict) or d.get('detail'):
        return
    for p in d.get('ports') or []:
        ctx.emit('port', f'{ip}:{p}', label='internetdb')
    for v in d.get('vulns') or []:
        ctx.emit('cve', str(v), label='internetdb')
    for h in d.get('hostnames') or []:
        ctx.emit('subdomain' if str(h).count('.') >= 2 else 'domain', str(h), label='ptr')
    for c in d.get('cpes') or []:
        seg = [x for x in str(c).replace('cpe:/', '').replace('cpe:2.3:', '').split(':') if x and len(x) > 1]
        if seg and seg[0] in ('a', 'o', 'h'):
            seg = seg[1:]
        name = ' '.join(dict.fromkeys(seg[:2])) if seg else ''
        if name:
            ctx.emit('tech', name, label='cpe')
    for t in d.get('tags') or []:
        entity.tags.add(str(t))


@transform(input='ip', outputs=('ip', 'port'), name='range_scan', activo=True, local=True, third_party=True,
           description='Active scan of the /24 the IP belongs to: live hosts + open ports (nmap top-20). Aim ONLY at ranges you are authorized to scan')
def _t_range_scan(entity, ctx):
    oct_ = entity.value.split('.')
    if len(oct_) != 4 or not all(o.isdigit() for o in oct_):
        raise RuntimeError('range_scan solo soporta IPv4 -- NO se escaneo')
    cidr = f'{oct_[0]}.{oct_[1]}.{oct_[2]}.0/24'
    out = _nmap(cidr, '-T4', '--top-ports', '20', '--open', '-oG', '-', timeout=300)
    for linea in out.splitlines():
        if not linea.startswith('Host:') or 'Ports:' not in linea:
            continue
        m = re.match(r'Host:\s+(\S+)', linea)
        if not m:
            continue
        host_ip = m.group(1)
        host = ctx.emit('ip', host_ip, label='subnet-host')
        if host is None:
            continue
        for chunk in linea.split('Ports:')[1].split(','):
            fld = chunk.strip().split('/')
            if len(fld) >= 2 and fld[1] == 'open' and fld[0].isdigit():
                svc = fld[4] if len(fld) > 4 and fld[4] else '?'
                p = ctx.store.create('port', f'{host_ip}:{fld[0]}', properties={'service': svc})
                ctx.store.relate(host, p, 'open-port')


@transform(input='email', outputs=('platform',), name='holehe',
           description='Sites where the email is registered -- ~120 services (holehe, keyless)')
def _t_holehe(entity, ctx):
    if not W._which('holehe'):
        raise RuntimeError('holehe no instalado -- NO se corrio, no es "sin resultados"')
    out = W.run_tool(['holehe', '--no-color', '--', entity.value], timeout=150)   # '--': un email '-x@..' no es flag
    W._check_tool(out)
    # tras el dominio puede venir " correo / telefono / FullName ..."
    marcas = re.findall(r'^\s*\[([+x-])\]\s+([a-zA-Z0-9.-]+\.[a-z]{2,})(?=\s|$)', out, re.M)
    sites = {s.lower() for k, s in marcas if k == '+'}
    bloqueados = sum(k == 'x' for k, _ in marcas)
    if not sites and bloqueados * 2 >= len(marcas):   # incluye 0 sitios revisados
        raise RuntimeError(f'holehe: {bloqueados} de {len(marcas)} sitios con rate limit -- no pudimos comprobar')
    for site in sorted(sites):
        ctx.emit('platform', site, label='registered')
    if sites:
        entity.tags.add('has-accounts')


@transform(input='user', outputs=('url',), name='maigret',
           description='Profiles across 500+ sites for a username -- deeper than sherlock (maigret, keyless)')
def _t_maigret(entity, ctx):
    if not W._which('maigret'):
        raise RuntimeError('maigret no instalado -- NO se corrio, no es "sin resultados"')
    out = W.run_tool(['maigret', entity.value, '--no-color', '--timeout', '10',
                    '--top-sites', '150', '-n', '30'], timeout=200)
    W._check_tool(out)
    seen = set()
    for line in out.splitlines():
        m = re.search(r'\[\+\]\s+[^:]+:\s+(https?://\S+)', line)
        if m and m.group(1) not in seen:
            seen.add(m.group(1))
            ctx.emit('url', m.group(1), label='maigret')
    if not seen and 'Too many errors of type' in out:   # sale con rc=0
        raise RuntimeError('maigret: demasiados errores de conexion -- NO se comprobo')


@transform(input='domain', outputs=('email', 'subdomain'), name='theharvester',
           description='Emails and subdomains from public sources (theHarvester, keyless)')
def _t_theharvester(entity, ctx):
    bin_ = next((b for b in ('theHarvester', 'theharvester') if W._which(b)), None)
    if not bin_:
        raise RuntimeError('theHarvester no instalado -- NO se corrio, no es "sin resultados"')
    dom = entity.value.lower()
    # solo fuentes que OBSIDIAN no consulta ya (crtsh/certspotter/hackertarget/rapiddns son
    # transforms propios): repetirlas costaba 16-38 s por recon sin datos nuevos
    out = W.run_tool([bin_, '-d', dom, '-b', 'subdomaincenter,thc,duckduckgo,arquivo', '-l', '500'], timeout=60)
    W._check_tool(out)
    if 'Invalid source' in out:
        raise RuntimeError('theHarvester rechazo las fuentes -- NO se corrio: ' + out.strip().splitlines()[-1])
    for em in set(re.findall(r'[\w.+-]+@[\w.-]+', out)):
        em = em.rstrip('.')
        if em.lower().endswith('@' + dom) or em.lower().endswith('.' + dom):
            ctx.emit('email', em.lower(), label='harvester')
    from core.modelo import normalize as _norm
    # bordes: 'mail.example.com.br' contenia 'mail.example.com' y salia como subdominio
    for h in set(re.findall(r'(?<![a-zA-Z0-9.-])[a-zA-Z0-9.-]+\.' + re.escape(dom) + r'(?![a-zA-Z0-9-]|\.[a-zA-Z0-9])', out)):
        hl = h.lower()
        if hl.endswith('.' + dom) and _norm('subdomain', hl) != dom:
            ctx.emit('subdomain', hl, label='harvester')
    W._validar_subdominios(entity, ctx.emitidas)
    if not ctx.emitidas and 'stopped early' in out:
        raise RuntimeError('theHarvester: una fuente se corto y no hubo resultados -- no pudimos comprobar')


@transform(input='hash', outputs=(), name='malwarebazaar', requires_key=True,
           description='Malware sample intel for a hash: family, type, tags (MalwareBazaar/abuse.ch, free key)')
def _t_malwarebazaar(entity, ctx):
    # H4: sin key o fallo de fuente -> error. query_status 'hash_not_found'/'no_results'
    # = el hash no esta catalogado (empty legitimo); otro estado != 'ok' = fallo.
    key = W._rotating_key('abusech') or os.environ.get('ABUSECH_KEY', '')
    if not key:
        raise RuntimeError('MalwareBazaar requiere ABUSECH_KEY (free) -- el hash NO se comprobo')
    r = W.SESSION.post('https://mb-api.abuse.ch/api/v1/',
                     data={'query': 'get_info', 'hash': entity.value},
                     headers={'Auth-Key': key}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'MalwareBazaar HTTP {r.status_code}')
    d = r.json() or {}
    qs = d.get('query_status')
    if qs in ('hash_not_found', 'no_results', 'no_result'):
        return   # no catalogado -> empty legitimo
    if qs != 'ok':
        raise RuntimeError(f'MalwareBazaar query_status={qs}')
    info = (d.get('data') or [{}])[0]
    if info.get('signature'):
        entity.properties['malware'] = info['signature']
        entity.tags.add('malware')
    if info.get('file_type'):
        entity.properties['file_type'] = info['file_type']
    for t in info.get('tags') or []:
        entity.tags.add(str(t))


@transform(input='ip', outputs=(), name='threatfox', requires_key=True,
           description='Malware IOC intel for an IP: linked malware/threats (ThreatFox/abuse.ch, free key)')
def _t_threatfox(entity, ctx):
    # H4: sin key o fallo de fuente -> error. query_status 'no_result' = IOC no
    # encontrado (empty legitimo); otro estado != 'ok' = fallo.
    key = W._rotating_key('abusech') or os.environ.get('ABUSECH_KEY', '')
    if not key:
        raise RuntimeError('ThreatFox requiere ABUSECH_KEY (free) -- la IP NO se comprobo')
    r = W.SESSION.post('https://threatfox-api.abuse.ch/api/v1/',
                     json={'query': 'search_ioc', 'search_term': entity.value},
                     headers={'Auth-Key': key}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'ThreatFox HTTP {r.status_code}')
    d = r.json() or {}
    qs = d.get('query_status')
    if qs != 'ok':
        if 'no_result' in (qs or ''):
            return   # IOC no encontrado -> empty legitimo
        raise RuntimeError(f'ThreatFox query_status={qs}')
    threats = []
    for ioc in d.get('data') or []:
        mw = ioc.get('malware_printable') or ioc.get('malware')
        if mw:
            threats.append(mw)
    if threats:
        entity.properties['threats'] = sorted(set(threats))
        entity.tags.add('malicious')


@transform(input='email', outputs=(), name='emailrep', requires_key=True,
           description='Email reputation and risk signals: breaches, malicious activity (EmailRep.io, free key)')
def _t_emailrep(entity, ctx):
    # H4: sin key o no-200 (401/429) -> error, no "reputacion desconocida" silenciosa.
    key = W._rotating_key('emailrep') or os.environ.get('EMAILREP_KEY', '')
    if not key:
        raise RuntimeError('EmailRep requiere EMAILREP_KEY (free) -- el email NO se comprobo')
    r = W.SESSION.get(f'https://emailrep.io/{entity.value}',
                    headers={'Key': key, 'User-Agent': 'obsidian'}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'EmailRep HTTP {r.status_code} -- no pudimos comprobar')
    d = r.json() or {}
    if 'reputation' not in d:
        raise RuntimeError('EmailRep: respuesta 200 sin campo reputation')
    entity.properties['reputation'] = d.get('reputation')
    if d.get('suspicious'):
        entity.tags.add('suspicious')
    det = d.get('details') or {}
    if det.get('credentials_leaked') or det.get('data_breach'):
        entity.tags.add('leaked')
    if det.get('malicious_activity'):
        entity.tags.add('malicious')


@transform(input='domain', outputs=('ip', 'url'), name='urlscan',
           description='Public scans of the domain: resolved IPs + scanned URLs (urlscan.io, keyless)')
def _t_urlscan(entity, ctx):
    # H4: no-200 (429 rate-limit) -> error, no "sin escaneos" silencioso. Un 200 con
    # results vacio SI es vacio legitimo (dominio sin escaneos publicos).
    r = W.SESSION.get('https://urlscan.io/api/v1/search/',
                    params={'q': f'page.domain:{entity.value}', 'size': 20}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'urlscan HTTP {r.status_code} -- no pudimos comprobar')
    d = r.json() or {}
    # page.domain: con domain: salen paginas ajenas que solo cargaron algo del objetivo
    for res in d.get('results') or []:
        page = res.get('page') or {}
        if page.get('ip'):
            ctx.emit('ip', page['ip'], label='urlscan')
        if page.get('url'):
            ctx.emit('url', page['url'], label='urlscan-scan')


@transform(input='domain', outputs=('domain',), name='dns_mx',
           description='Mail servers of the domain (MX)')
def _t_dns_mx(entity, ctx):
    for linea in W._dig(entity.value, 'MX'):
        host = linea.split()[-1].rstrip('.')
        if host:   # "0 ." (null MX, RFC 7505) = el dominio no recibe correo
            ctx.emit('domain', host, label='MX')


@transform(input='domain', outputs=('domain',), name='dns_ns',
           description='Name servers of the domain (NS)')
def _t_dns_ns(entity, ctx):
    for host in W._dig(entity.value, 'NS'):
        ctx.emit('domain', host.rstrip('.'), label='NS')
