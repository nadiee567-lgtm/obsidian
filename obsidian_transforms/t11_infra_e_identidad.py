"""OBSIDIAN transforms -- infraestructura (nube/CDN, abuse, SPF), identidad de
desarrollador (commits de GitHub, npm, Bluesky) y una prueba ACTIVA (usuarios de
WordPress) que el perfil pasivo salta.

Contrato H4: si la fuente no contesto, LANZA; [] solo cuando SI se comprobo y
no habia nada. `W` es obsidian_web en vivo (ver t01)."""
import ipaddress
import os
import re
import sys
import threading
import time

from core.transforms import transform

W = sys.modules.get('obsidian_web') or sys.modules['__main__']

_CACHE: dict = {}
_lock = threading.Lock()


def _cacheado(nombre, fn, ttl=6 * 3600):
    with _lock:
        c = _CACHE.get(nombre)
        if c and time.time() - c[0] < ttl:
            return c[1]
    v = fn()
    with _lock:
        _CACHE[nombre] = (time.time(), v)
    return v


# ═══ INFRA ════════════════════════════════════════════════════════════════════

def _redes_aws():
    d = W._get_json('AWS ip-ranges', 'https://ip-ranges.amazonaws.com/ip-ranges.json', timeout=20)
    out = [(p['ip_prefix'], p.get('service'), p.get('region')) for p in d.get('prefixes', [])]
    out += [(p['ipv6_prefix'], p.get('service'), p.get('region')) for p in d.get('ipv6_prefixes', [])]
    return [(ipaddress.ip_network(n), 'AWS', s, r) for n, s, r in out]


def _redes_gcp():
    d = W._get_json('Google Cloud ranges', 'https://www.gstatic.com/ipranges/cloud.json', timeout=20)
    return [(ipaddress.ip_network(p.get('ipv4Prefix') or p['ipv6Prefix']), 'Google Cloud',
             p.get('service'), p.get('scope')) for p in d.get('prefixes', [])]


def _redes_cloudflare():
    out = []
    for v in ('v4', 'v6'):
        r = W.SESSION.get(f'https://www.cloudflare.com/ips-{v}', timeout=20)
        if r.status_code != 200:
            raise RuntimeError(f'Cloudflare ips-{v} HTTP {r.status_code}')
        out += [(ipaddress.ip_network(x.strip()), 'Cloudflare', 'CDN', None)
                for x in r.text.split() if x.strip()]
    return out


def _redes_fastly():
    d = W._get_json('Fastly ranges', 'https://api.fastly.com/public-ip-list', timeout=20)
    return [(ipaddress.ip_network(n), 'Fastly', 'CDN', None)
            for n in d.get('addresses', []) + d.get('ipv6_addresses', [])]


_FUENTES_NUBE = (('aws', _redes_aws), ('gcp', _redes_gcp),
                 ('cloudflare', _redes_cloudflare), ('fastly', _redes_fastly))
_CDN = {'CDN', 'CLOUDFRONT'}


@transform(input='ip', outputs=(), name='cloud_provider',
           description='Defense/recon: is the IP in AWS, Google Cloud, Cloudflare or Fastly published ranges? '
                       'Tags cloud / cdn + provider, service, region (keyless, lists cached 6 h)')
def _t_cloud_provider(entity, ctx):
    ip = ipaddress.ip_address(entity.value)
    mejor, caidas = None, []
    for nombre, fn in _FUENTES_NUBE:
        try:
            redes = _cacheado('nube:' + nombre, fn)
        except Exception as e:
            caidas.append(f'{nombre} ({type(e).__name__})')
            continue
        for net, prov, serv, reg in redes:
            if net.version == ip.version and ip in net:
                # AWS lista el mismo bloque como AMAZON y como EC2/CLOUDFRONT: gana el mas especifico
                clave = (net.prefixlen, serv not in (None, 'AMAZON'))
                if mejor is None or clave > mejor[0]:
                    mejor = (clave, prov, serv, reg)
    if mejor is None:
        if caidas:
            raise RuntimeError('listas de nube no disponibles: ' + ', '.join(caidas) + ' -- no se comprobo')
        return
    _, prov, serv, reg = mejor
    entity.properties.update({k: v for k, v in
                              {'cloud_provider': prov, 'cloud_service': serv, 'cloud_region': reg}.items() if v})
    entity.tag('cloud')
    if (serv or '').upper() in _CDN:
        entity.tag('cdn')   # IP compartida: escanearla o pivotear por ella no habla del objetivo


@transform(input='ip', outputs=(), name='abuse_contact',
           description='Defense/IR: abuse contact of the IP network (RIPEstat, keyless) -- where to report')
def _t_abuse_contact(entity, ctx):
    d = (W._get_json('RIPEstat abuse', 'https://stat.ripe.net/data/abuse-contact-finder/data.json',
                     params={'resource': entity.value}, timeout=12) or {}).get('data') or {}
    emails = [e for e in d.get('abuse_contacts') or [] if '@' in e]
    if emails:
        entity.properties['abuse_contact'] = emails[:3]


_SPF_MAX = 10   # RFC 7208 4.6.4: mas de 10 lookups = permerror, el SPF deja de proteger


@transform(input='domain', outputs=('domain', 'subdomain'), name='spf_includes',
           description='Defense/recon: expands the SPF include/redirect chain -- reveals mail providers '
                       '(Google, M365, SendGrid...) and flags more than 10 DNS lookups (SPF permerror)')
def _t_spf_includes(entity, ctx):
    vistos, pendientes, lookups = set(), [(entity.value, 0)], 0
    while pendientes and len(vistos) < 30:
        dom, prof = pendientes.pop(0)
        if dom in vistos:
            continue
        vistos.add(dom)
        try:
            txt = W._dig(dom, 'TXT')
        except (RuntimeError, ValueError):
            if dom == entity.value:
                raise
            continue   # un include roto no invalida lo ya contado del resto
        spf = next((t for t in txt if t.lower().lstrip('"').startswith('v=spf1')), '')
        if not spf:
            continue
        lookups += len(re.findall(r'\b(?:a|mx|ptr|exists)(?=[:/\s"]|$)', spf, re.I))
        for m in re.finditer(r'\b(include:|redirect=)([A-Za-z0-9._-]+\.[A-Za-z]{2,})', spf, re.I):
            hijo = m.group(2).lower().rstrip('.')
            lookups += 1
            if prof < 3:
                pendientes.append((hijo, prof + 1))
            if prof == 0:   # solo los proveedores directos van al grafo
                ctx.emit('domain' if hijo.count('.') == 1 else 'subdomain', hijo, label='spf include')
    entity.properties['spf_lookups'] = lookups
    if lookups > _SPF_MAX:
        entity.tag('spf-lookups-exceeded')


# ═══ IDENTIDAD ════════════════════════════════════════════════════════════════

def _gh_hdr():
    tok = W._rotating_key('github') or os.environ.get('GITHUB_TOKEN', '')
    return {'Authorization': f'token {tok}'} if tok else {}


@transform(input='user', outputs=('email', 'person'), name='github_commit_emails',
           description='Grey: author emails and names from the commits of the user\'s own public repos '
                       '(the profile hides the email, git history does not). Keyless 60 req/h; token raises it')
def _t_github_commit_emails(entity, ctx):
    u, hdr = entity.value, _gh_hdr()
    r = W.SESSION.get(f'https://api.github.com/users/{u}/repos',
                      params={'type': 'owner', 'sort': 'pushed', 'per_page': 10}, headers=hdr, timeout=10)
    if r.status_code == 404:
        return
    W._gh_raise_si_falla(r, f' (repos de {u})')
    repos = [x['name'] for x in r.json() if not x.get('fork') and x.get('size')][:3]
    emails, nombres = set(), set()
    for repo in repos:
        c = W.SESSION.get(f'https://api.github.com/repos/{u}/{repo}/commits',
                          params={'author': u, 'per_page': 30}, headers=hdr, timeout=10)
        if c.status_code == 409:     # repo vacio
            continue
        W._gh_raise_si_falla(c, f' (commits de {u}/{repo})')
        for it in c.json():
            a = (it.get('commit') or {}).get('author') or {}
            mail = (a.get('email') or '').lower()
            if mail and '@' in mail and not mail.endswith('noreply.github.com'):
                emails.add(mail)
            if a.get('name'):
                nombres.add(a['name'].strip())
    for mail in sorted(emails)[:5]:
        ctx.emit('email', mail, label='git commit')
    for n in sorted(nombres)[:3]:
        if n.lower() != u.lower() and ' ' in n:
            ctx.emit('person', n[:80], label='git author')
    entity.properties['github_repos_revisados'] = len(repos)


@transform(input='user', outputs=('url', 'person'), name='bluesky_user',
           description='Bluesky account <user>.bsky.social (public AppView API, keyless): name, bio, followers, created')
def _t_bluesky_user(entity, ctx):
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{1,62}', entity.value.lower()):
        return   # no es un handle posible: comprobado sin preguntar
    handle = f'{entity.value.lower()}.bsky.social'
    r = W.SESSION.get('https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile',
                      params={'actor': handle}, timeout=10)
    if r.status_code == 400 and 'not found' in r.text.lower():
        return
    if r.status_code != 200:
        raise RuntimeError(f'Bluesky HTTP {r.status_code} -- no pudimos comprobar')
    d = r.json() or {}
    ctx.emit('url', f'https://bsky.app/profile/{handle}', label='profile')
    nombre = (d.get('displayName') or '').strip()
    if nombre and nombre.lower() != entity.value.lower():
        ctx.emit('person', nombre[:80], label='display name')
    entity.properties.update({k: v for k, v in {
        'bsky_seguidores': d.get('followersCount'), 'bsky_desde': (d.get('createdAt') or '')[:10],
        'bsky_bio': (d.get('description') or '')[:200]}.items() if v not in (None, '')})


@transform(input='user', outputs=('url', 'email'), name='npm_user',
           description='npm packages maintained by the user (registry search, keyless) + publisher email -- '
                       'supply-chain surface')
def _t_npm_user(entity, ctx):
    d = W._get_json('npm registry', 'https://registry.npmjs.org/-/v1/search',
                    params={'text': f'maintainer:{entity.value}', 'size': 20}, timeout=12) or {}
    u = entity.value.lower()
    propios = [o['package'] for o in d.get('objects') or []
               if any((m.get('username') or '').lower() == u for m in o['package'].get('maintainers') or [])
               or ((o['package'].get('publisher') or {}).get('username') or '').lower() == u]
    if not propios:
        return
    entity.properties['npm_paquetes'] = len(propios)
    for p in propios[:10]:
        ctx.emit('url', (p.get('links') or {}).get('npm') or f"https://www.npmjs.com/package/{p['name']}",
                 label='npm package')
    for p in propios:
        pub = p.get('publisher') or {}
        if (pub.get('username') or '').lower() == u and '@' in (pub.get('email') or ''):
            ctx.emit('email', pub['email'].lower(), label='npm publisher')
            break


# ═══ ATAQUE (activo) ══════════════════════════════════════════════════════════

@transform(input='domain', outputs=('user', 'person'), name='wp_users', activo=True,
           description='Offense: WordPress user enumeration via the REST API (/wp-json/wp/v2/users) -- '
                       'login names for password attacks. 1 GET. Authorized targets only')
def _t_wp_users(entity, ctx):
    ultimo = None
    for esquema in ('https', 'http'):
        try:
            r = W._fetch_seguro(f'{esquema}://{entity.value}/wp-json/wp/v2/users?per_page=50', timeout=10)
        except ValueError:
            raise
        except Exception as e:
            ultimo = e
            continue
        if r.status_code in (401, 403, 404, 410):
            return   # no es WordPress o la API de usuarios esta cerrada: comprobado
        if r.status_code != 200:
            raise RuntimeError(f'wp-json HTTP {r.status_code} -- no se comprobo')
        try:
            data = r.json()
        except ValueError:
            return   # 200 pero no JSON: no es la API de WordPress
        users = [x for x in data if isinstance(x, dict) and x.get('slug')] if isinstance(data, list) else []
        if not users:
            return
        entity.tag('wp-user-enum')
        entity.properties['wp_usuarios'] = len(users)
        for x in users[:20]:
            ctx.emit('user', x['slug'], label='wordpress author')
            if x.get('name') and x['name'].strip().lower() != x['slug'].lower():
                ctx.emit('person', x['name'].strip()[:80], label='wordpress name')
        return
    raise RuntimeError(f'{entity.value}: {type(ultimo).__name__}: {ultimo}')
