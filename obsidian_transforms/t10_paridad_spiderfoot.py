"""OBSIDIAN transforms -- paridad con SpiderFoot (modulos keyless que faltaban).

Defensa (postura de correo/DNS, cabeceras, security.txt, hashes conocidos),
recon pasivo (robots/sitemap, enlaces y analytics de la home, Common Crawl, SRV,
variantes de TLD), reputacion (DNSBL, salidas Tor, OpenPhish), identidad
(GitLab, Hacker News, Docker Hub, PGP, telefono offline) y dos pruebas
ACTIVAS no intrusivas (CORS, metodos HTTP) que el perfil pasivo salta.

Contrato H4: si la fuente no contesto, LANZA; [] solo cuando SI se comprobo y
no habia nada. `W` es obsidian_web en vivo (ver t01)."""
import os
import re
import sys
import threading
import time
import ipaddress
from urllib.parse import urlsplit, urljoin

from core.transforms import transform, FREEMAIL
from core.modelo import host_tipo, registrable

W = sys.modules.get('obsidian_web') or sys.modules['__main__']


# ── listas descargadas con cache (1 h): una por recon, no una por entidad ────
_CACHE: dict = {}
_cache_lock = threading.Lock()


def _lista(nombre, url, ttl=3600):
    """Lineas no vacias de una lista publica, cacheadas. Lanza si no baja."""
    with _cache_lock:
        c = _CACHE.get(nombre)
        if c and time.time() - c[0] < ttl:
            return c[1]
    try:
        r = W.SESSION.get(url, timeout=20)
    except Exception as e:
        raise RuntimeError(f'{nombre}: {type(e).__name__} -- lista no disponible') from None
    if r.status_code != 200:
        raise RuntimeError(f'{nombre} HTTP {r.status_code} -- lista no disponible')
    datos = frozenset(l.strip().lower() for l in W._texto_plano(nombre, r).splitlines() if l.strip() and not l.startswith('#'))
    with _cache_lock:
        _CACHE[nombre] = (time.time(), datos)
    return datos


def _web(host, path='/', **kw):
    """GET a la web del objetivo por el guard SSRF; prueba https y luego http."""
    ultimo = None
    for esquema in ('https', 'http'):
        try:
            return W._fetch_ok(f'{esquema}://{host}{path}', timeout=10, **kw)
        except ValueError:
            raise   # SSRF / respuesta enorme: no reintentar por http
        except Exception as e:
            ultimo = e
    raise RuntimeError(f'{host}{path}: {type(ultimo).__name__}: {ultimo}')


# ═══ DEFENSA ══════════════════════════════════════════════════════════════════

_CABECERAS = {
    'strict-transport-security': 'HSTS', 'content-security-policy': 'CSP',
    'x-frame-options': 'X-Frame-Options', 'x-content-type-options': 'X-Content-Type-Options',
    'referrer-policy': 'Referrer-Policy', 'permissions-policy': 'Permissions-Policy',
}


def _security_headers(entity):
    if W._muerto(entity):
        return
    r = _web(entity.value)
    h = {k.lower(): v for k, v in r.headers.items()}
    faltan = [n for k, n in _CABECERAS.items() if k not in h]
    if 'frame-ancestors' in h.get('content-security-policy', '') and 'X-Frame-Options' in faltan:
        faltan.remove('X-Frame-Options')   # CSP frame-ancestors lo sustituye
    entity.properties['headers_faltan'] = faltan
    entity.properties['headers_nota'] = f'{len(_CABECERAS) - len(faltan)}/{len(_CABECERAS)}'
    fuga = [f'{k}: {h[k]}' for k in ('server', 'x-powered-by', 'x-aspnet-version') if re.search(r'\d', h.get(k, ''))]
    if fuga:
        entity.properties['version_expuesta'] = fuga
        entity.tag('version-leak')
    if 'HSTS' in faltan or 'CSP' in faltan:
        entity.tag('weak-headers')


@transform(input='domain', outputs=(), name='security_headers', toca_objetivo=True,
           description='Defense: HTTP security headers audit (HSTS, CSP, XFO, nosniff, Referrer/Permissions-Policy) + version leaks in Server/X-Powered-By')
def _t_security_headers(entity, ctx):
    _security_headers(entity)


@transform(input='subdomain', outputs=(), name='security_headers_sub', toca_objetivo=True,
           description='Defense: HTTP security headers audit of the subdomain')
def _t_security_headers_sub(entity, ctx):
    _security_headers(entity)


@transform(input='domain', outputs=(), name='dns_posture',
           description='Defense: mail/DNS posture -- SPF, DMARC policy, MTA-STS, TLS-RPT, CAA, DNSSEC. Tags spoofable / no-caa / no-dnssec')
def _t_dns_posture(entity, ctx):
    d = entity.value
    res = W._dig_lote([d, f'_dmarc.{d}', f'_mta-sts.{d}', f'_smtp._tls.{d}'], 'TXT')
    if d not in res:   # sin el TXT del apex no sabemos si hay SPF: no inventar "spoofable"
        raise RuntimeError(f'DNS did not answer TXT for {d} -- not checked')
    caa = W._dig(d, 'CAA')
    dnskey = W._dig(d, 'DNSKEY')
    spf = next((t for t in res.get(d, []) if 'v=spf1' in t.lower()), '')
    dmarc = next((t for t in res.get(f'_dmarc.{d}', []) if 'v=dmarc1' in t.lower()), '')
    if not spf and not dmarc and W._nxdomain(d) and not W._dig(d, 'NS'):   # no existe: salia 'spoofable' un dominio inventado
        entity.properties['resolves'] = False
        entity.tag('no-dns')
        return
    pol = (re.search(r'\bp=(\w+)', dmarc, re.I) or [None, ''])[1].lower()
    entity.properties['postura'] = {
        'spf': spf[:200] or None, 'spf_all': (re.search(r'([~?+-])all\b', spf) or [None, None])[1],
        'dmarc': pol or None, 'mta_sts': bool(res.get(f'_mta-sts.{d}')),
        'tls_rpt': bool(res.get(f'_smtp._tls.{d}')), 'caa': caa[:5], 'dnssec': bool(dnskey)}
    # misma regla que email_security (_spoof_eval: DMARC del dominio organizacional, SPF
    # debil). Antes: si el DNS de _dmarc no contestaba, "sin DMARC" -> 'spoofable' falso
    if f'_dmarc.{d}' not in res:
        raise RuntimeError(f'DNS no contesto _dmarc.{d} -- spoofing not evaluated')
    motivos = W._spoof_eval(d)['reasons']
    entity.properties['postura']['spoof_reasons'] = motivos
    if motivos:
        entity.tag('spoofable')
    if not caa:
        entity.tag('no-caa')
    if not dnskey:
        entity.tag('no-dnssec')


@transform(input='domain', outputs=('email', 'url'), name='security_txt', toca_objetivo=True,
           description='Defense/recon: /.well-known/security.txt (RFC 9116) -- disclosure contacts and policy')
def _t_security_txt(entity, ctx):
    try:
        r = _web(entity.value, '/.well-known/security.txt')
    except RuntimeError as e:
        if 'HTTP 404' in str(e):
            entity.properties['security_txt'] = False
            return
        raise
    txt = r.text[:20000]
    if 'contact:' not in txt.lower():   # una SPA devuelve su HTML con 200
        entity.properties['security_txt'] = False
        return
    entity.properties['security_txt'] = True
    for m in re.finditer(r'^\s*(contact|policy|hiring|acknowledgments):\s*(\S+)', txt, re.I | re.M):
        campo, v = m.group(1).lower(), m.group(2)
        if v.lower().startswith('mailto:'):
            ctx.emit('email', v[7:].split('?')[0], label='security contact')
        elif v.startswith('https://'):
            ctx.emit('url', v, label=f'security.txt {campo}')


@transform(input='hash', outputs=(), name='hashlookup',
           description='Defense: CIRCL hashlookup -- is it a KNOWN file (NSRL etc.), or known malware? Cuts false positives in triage. Keyless')
def _t_hashlookup(entity, ctx):
    h = entity.value.lower()
    algo = {32: 'md5', 40: 'sha1', 64: 'sha256'}.get(len(h))
    if not algo or not re.fullmatch(r'[0-9a-f]+', h):
        raise ValueError('hashlookup: solo md5/sha1/sha256 en hex')
    r = W.SESSION.get(f'https://hashlookup.circl.lu/lookup/{algo}/{h}', timeout=10,
                      headers={'Accept': 'application/json'})
    if r.status_code == 404:
        return
    if r.status_code != 200:
        raise RuntimeError(f'hashlookup HTTP {r.status_code} -- could not check')
    d = r.json() or {}
    # la ficha trae el hash pedido; sin el, cualquier 200 marcaba el archivo como legitimo
    if h not in {str(v).lower() for v in d.values()}:
        raise RuntimeError('hashlookup: the answer is not about this hash -- could not check')
    # tambien cataloga malware: WannaCry esta ahi, y salia como 'known-file' (= legitimo)
    if d.get('KnownMalicious'):
        entity.properties['malware_segun'] = str(d['KnownMalicious'])
        entity.tag('malicious')
        return
    entity.properties['archivo_conocido'] = d.get('FileName') or True
    if d.get('ProductCode'):
        entity.properties['producto'] = (d['ProductCode'] or {}).get('ProductName')
    entity.tag('known-file')


# ═══ RECON PASIVO ═════════════════════════════════════════════════════════════

@transform(input='domain', outputs=('url',), name='robots_sitemap', toca_objetivo=True,
           description='robots.txt Disallow paths + sitemap URLs (what the site asks crawlers NOT to see)')
def _t_robots_sitemap(entity, ctx):
    try:
        r = _web(entity.value, '/robots.txt')
    except RuntimeError as e:
        if 'HTTP 404' in str(e):
            return
        raise
    base = r.url if hasattr(r, 'url') and r.url else f'https://{entity.value}/'
    n = 0
    for m in re.finditer(r'^\s*(disallow|sitemap):\s*(\S+)', r.text[:200000], re.I | re.M):
        campo, ruta = m.group(1).lower(), m.group(2)
        if ruta in ('/', '*') or n >= 40:
            continue
        url = ruta if ruta.startswith('http') else urljoin(base, ruta.replace('*', ''))
        h, raiz = (urlsplit(url).hostname or ''), registrable(entity.value)
        if h == raiz or h.endswith('.' + raiz):
            ctx.emit('url', url, label='robots ' + campo)
            n += 1


_SOCIAL = re.compile(r'https?://(?:www\.)?(?:twitter\.com|x\.com|facebook\.com|instagram\.com|linkedin\.com/(?:in|company)'
                     r'|github\.com|gitlab\.com|youtube\.com/(?:@|c/|channel/)|t\.me|tiktok\.com/@|mastodon\.social/@)'
                     r'[A-Za-z0-9_./@-]{2,80}', re.I)
_ANALYTICS = re.compile(r'\b(UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{8,12}|GTM-[A-Z0-9]{5,8}|AW-\d{8,12}|ca-pub-\d{10,20}'
                        r'|fbq\(\s*[\'"]init[\'"]\s*,\s*[\'"]\d{10,20})')


@transform(input='domain', outputs=('email', 'url', 'subdomain', 'phone'), name='web_links', toca_objetivo=True,
           description='Home page crawl (1 page): emails, phones, social profiles, own subdomains and analytics/ad IDs (UA-/G-/GTM-/AdSense/Meta pixel) -- the same ID on two sites = same owner')
def _t_web_links(entity, ctx):
    r = _web(entity.value)
    html = r.text[:2_000_000]
    raiz = registrable(entity.value)
    emails = {e.lower() for e in re.findall(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', html)}
    for e in sorted(emails)[:30]:
        if not e.endswith(('.png', '.jpg', '.svg', '.webp', '.gif')):
            ctx.emit('email', e, label='on home page')
    for tel in sorted(set(re.findall(r'href=["\']tel:([+\d][\d\s().-]{6,20})', html)))[:10]:
        ctx.emit('phone', re.sub(r'[^\d+]', '', tel), label='on home page')
    for u in sorted(set(m.group(0).rstrip('/.') for m in _SOCIAL.finditer(html)))[:30]:
        ctx.emit('url', u, label='social profile')
    for h in sorted(set(re.findall(r'https?://([a-z0-9.-]+\.' + re.escape(raiz) + r')\b', html, re.I)))[:50]:
        if h.lower() != entity.value:
            ctx.emit(host_tipo(h), h.lower(), label='linked')
    ids = sorted({re.sub(r'.*[\'"](\d+)$', r'fb:\1', m.group(1)) for m in _ANALYTICS.finditer(html)})
    if ids:
        entity.properties['analytics_ids'] = ids
        entity.tag('analytics')


@transform(input='domain', outputs=('url',), name='commoncrawl',
           description='URLs of the domain in the latest Common Crawl index (passive, keyless)')
def _t_commoncrawl(entity, ctx):
    idx = W._get_json('Common Crawl', 'https://index.commoncrawl.org/collinfo.json', timeout=15)
    if not idx:
        raise RuntimeError('Common Crawl: no indexes')
    api = idx[0]['cdx-api']
    r = W.SESSION.get(api, params={'url': f'*.{entity.value}', 'output': 'json', 'limit': 300,
                                   'fl': 'url,status'}, timeout=30)
    if r.status_code == 404:   # "No Captures found"
        return
    if r.status_code != 200:
        raise RuntimeError(f'Common Crawl HTTP {r.status_code} -- could not check')
    import json as _json
    vistos = set()
    for linea in r.text.splitlines():
        try:
            u = _json.loads(linea).get('url', '')
        except ValueError:
            continue
        base = u.split('?')[0].rstrip('/')
        if base and base not in vistos:
            vistos.add(base)
            ctx.emit('url', base, label='commoncrawl')
        if len(vistos) >= 100:
            break


_SRV = ('_sip._tls', '_sip._tcp', '_sipfederationtls._tcp', '_xmpp-server._tcp', '_xmpp-client._tcp',
        '_autodiscover._tcp', '_ldap._tcp', '_kerberos._tcp', '_kerberos._udp', '_caldav._tcp',
        '_carddav._tcp', '_imaps._tcp', '_submission._tcp', '_pop3s._tcp', '_minecraft._tcp',
        '_matrix._tcp', '_jabber._tcp', '_vlmcs._tcp', '_gc._tcp', '_h323cs._tcp')


@transform(input='domain', outputs=('subdomain', 'domain'), name='dns_srv',
           description='Common SRV records (SIP, XMPP, LDAP, Kerberos, Autodiscover, CalDAV...): internal services the DNS reveals')
def _t_dns_srv(entity, ctx):
    res = W._dig_lote([f'{s}.{entity.value}' for s in _SRV], 'SRV')
    for nombre, rr in res.items():
        for linea in rr:
            partes = linea.split()
            if len(partes) == 4 and partes[3] != '.':
                h = partes[3].rstrip('.').lower()
                ctx.emit(host_tipo(h), h, label=nombre.split('.')[0].lstrip('_') + ':' + partes[2])


_TLDS = ('com', 'net', 'org', 'io', 'co', 'info', 'biz', 'us', 'uk', 'de', 'fr', 'es', 'it', 'nl', 'ru',
         'cn', 'mx', 'br', 'ar', 'ca', 'eu', 'me', 'app', 'dev', 'xyz', 'online', 'site', 'shop', 'tech', 'ai')


@transform(input='domain', outputs=('domain',), name='tld_variants',
           description='Same name registered on other TLDs (resolving A record): brand squatting / sister sites')
def _t_tld_variants(entity, ctx):
    nombre = registrable(entity.value)
    base = nombre.split('.')[0]
    candidatos = [f'{base}.{t}' for t in _TLDS if f'{base}.{t}' != nombre]
    res = W._dig_lote(candidatos, 'A')
    for d, rr in sorted(res.items()):
        if rr:
            ctx.emit('domain', d, label='tld-variant')


@transform(input='domain', outputs=('url',), name='openphish',
           description='Reputation: is the domain hosting live phishing in the OpenPhish community feed? Keyless')
def _t_openphish(entity, ctx):
    feed = _lista('openphish', 'https://openphish.com/feed.txt')
    raiz = entity.value
    hits = [u for u in feed if (urlsplit(u).hostname or '') in (raiz,) or (urlsplit(u).hostname or '').endswith('.' + raiz)]
    for u in ctx.primeros(sorted(hits), 20):
        ctx.emit('url', u, label='phishing')
    if hits:
        entity.tag('phishing')


def _dnsbl(nombre_consulta, listas):
    """{lista: codigo} de las DNSBL que listan. 127.255.255.x = la lista rechazo el
    resolver (Spamhaus via DNS publico): NO es "limpio" -> esa lista cuenta como fallo."""
    res = W._dig_lote([f'{nombre_consulta}.{l}' for l in listas], 'A')
    listado, fallos = {}, []
    for l in listas:
        rr = res.get(f'{nombre_consulta}.{l}')
        if rr is None:
            fallos.append(l)
        elif any(a.startswith('127.255.255.') or a == '127.0.0.1' for a in rr):   # 127.0.0.1 = URIBL/SURBL rechazan el resolver
            fallos.append(l)
        elif any(a.startswith('127.') for a in rr):
            listado[l] = rr[0]
    if len(fallos) == len(listas):
        raise RuntimeError('DNSBL: no list answered (resolver blocked?) -- not checked')
    return listado, fallos


@transform(input='ip', outputs=(), name='dnsbl_ip', requires_key=True,
           description='Reputation: IPv4 on DNS blocklists (Spamhaus ZEN, SpamCop, Barracuda, DroneBL). Needs your OWN recursive resolver: the lists refuse public ones (8.8.8.8/1.1.1.1), so it is off in auto-recon')
def _t_dnsbl_ip(entity, ctx):
    ip = ipaddress.ip_address(entity.value)
    if ip.version != 4:
        raise ValueError('dnsbl_ip: IPv4 only (public DNSBLs do not cover IPv6) -- not checked')
    rev = '.'.join(reversed(entity.value.split('.')))
    listado, fallos = _dnsbl(rev, ('zen.spamhaus.org', 'bl.spamcop.net', 'b.barracudacentral.org', 'dnsbl.dronebl.org'))
    if fallos:
        entity.properties['dnsbl_sin_respuesta'] = fallos
    if listado:
        entity.properties['dnsbl'] = listado
        entity.properties['threat_source'] = 'DNSBL ' + ', '.join(sorted(listado))
        entity.tag('threat-listed')


@transform(input='domain', outputs=(), name='dnsbl_domain', requires_key=True,
           description='Reputation: domain on DNS blocklists (Spamhaus DBL, SURBL, URIBL). Needs your OWN recursive resolver (public ones are refused), so it is off in auto-recon')
def _t_dnsbl_domain(entity, ctx):
    listado, fallos = _dnsbl(entity.value, ('dbl.spamhaus.org', 'multi.surbl.org', 'multi.uribl.com'))
    if fallos:
        entity.properties['dnsbl_sin_respuesta'] = fallos
    if listado:
        entity.properties['dnsbl'] = listado
        entity.properties['threat_source'] = 'DNSBL ' + ', '.join(sorted(listado))
        entity.tag('threat-listed')


@transform(input='ip', outputs=(), name='tor_exit',
           description='Is the IP a current Tor exit node? (Tor Project bulk exit list, keyless)')
def _t_tor_exit(entity, ctx):
    if entity.value in _lista('tor_exits', 'https://check.torproject.org/torbulkexitlist'):
        entity.tag('tor-exit')
        entity.properties['tor_exit'] = True


# ═══ IDENTIDAD ════════════════════════════════════════════════════════════════

@transform(input='email', outputs=(), name='disposable_email',
           description='Is the email domain disposable / throwaway (community blocklist) or a mass freemail provider?')
def _t_disposable_email(entity, ctx):
    dom = entity.value.rpartition('@')[2].lower()
    if dom in FREEMAIL:
        entity.tag('freemail')
    lista = _lista('disposable', 'https://raw.githubusercontent.com/disposable-email-domains/'
                   'disposable-email-domains/main/disposable_email_blocklist.conf')
    if dom in lista:
        entity.tag('disposable')
        entity.properties['desechable'] = True


@transform(input='email', outputs=('person',), name='pgp_keys',
           description='Public PGP keys for the email (keyserver.ubuntu.com): names in the key UIDs + key creation date')
def _t_pgp_keys(entity, ctx):
    r = W.SESSION.get('https://keyserver.ubuntu.com/pks/lookup',
                      params={'op': 'index', 'options': 'mr', 'search': entity.value}, timeout=15)
    if r.status_code == 404:
        return
    if r.status_code != 200:
        raise RuntimeError(f'keyserver HTTP {r.status_code} -- could not check')
    from urllib.parse import unquote
    claves = []
    for linea in W._texto_plano('keyserver', r).splitlines():
        p = linea.split(':')
        if p[0] == 'pub' and len(p) > 4:
            claves.append({'id': p[1][-16:], 'creada': p[4]})
        elif p[0] == 'uid' and len(p) > 1:
            uid = unquote(p[1])
            nombre = uid.split('<')[0].strip().strip('"')
            if nombre and '@' not in nombre:
                ctx.emit('person', nombre[:80], label='pgp uid')
    if claves:
        entity.properties['pgp'] = claves[:10]
        entity.tag('pgp-key')


def _perfil(entity, ctx, url_perfil, nombre=None, extra=None):
    ctx.emit('url', url_perfil, label='profile')
    if nombre and nombre.strip() and nombre.strip().lower() != entity.value.lower():
        ctx.emit('person', nombre.strip()[:80], label='display name')
    if extra:
        entity.properties.update({k: v for k, v in extra.items() if v not in (None, '', [])})


@transform(input='user', outputs=('url', 'person'), name='gitlab_user',
           description='GitLab account (public API, keyless): display name and profile')
def _t_gitlab_user(entity, ctx):
    # /users/:id (bio, ubicacion) ya exige token; la busqueda por username sigue abierta
    d = W._get_json('GitLab', 'https://gitlab.com/api/v4/users', params={'username': entity.value}, timeout=10)
    u = next((x for x in d or () if (x.get('username') or '').lower() == entity.value.lower()), None)
    if not u:
        return
    _perfil(entity, ctx, u.get('web_url') or f'https://gitlab.com/{entity.value}', u.get('name'),
            {'gitlab_estado': u.get('state')})


@transform(input='user', outputs=('url', 'email'), name='hackernews_user',
           description='Hacker News account (official Firebase API, keyless): karma, created, links/emails in the bio')
def _t_hackernews_user(entity, ctx):
    d = W._get_json('Hacker News', f'https://hacker-news.firebaseio.com/v0/user/{entity.value}.json', timeout=10)
    if not d:
        return
    about = re.sub(r'<[^>]+>', ' ', d.get('about') or '').replace('&#x2F;', '/').replace('&#x40;', '@')
    _perfil(entity, ctx, f'https://news.ycombinator.com/user?id={entity.value}', None,
            {'hn_karma': d.get('karma'),
             'hn_desde': time.strftime('%Y-%m-%d', time.gmtime(d['created'])) if d.get('created') else None})
    for e in sorted(set(re.findall(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', about)))[:5]:
        ctx.emit('email', e.lower(), label='hn bio')
    for u in sorted(set(re.findall(r'https?://[^\s"<>]+', about)))[:10]:
        ctx.emit('url', u.rstrip('.,)'), label='hn bio')


@transform(input='user', outputs=('url', 'person'), name='dockerhub_user',
           description='Docker Hub account (keyless): full name, company, location -- images can leak secrets')
def _t_dockerhub_user(entity, ctx):
    r = W.SESSION.get(f'https://hub.docker.com/v2/users/{entity.value}/', timeout=10)
    if r.status_code == 404:
        return
    if r.status_code != 200:
        raise RuntimeError(f'Docker Hub HTTP {r.status_code} -- could not check')
    d = r.json() or {}
    _perfil(entity, ctx, f'https://hub.docker.com/u/{entity.value}', d.get('full_name'),
            {'docker_empresa': d.get('company'), 'docker_ubicacion': d.get('location'),
             'docker_desde': (d.get('date_joined') or '')[:10]})


@transform(input='phone', outputs=('country',), name='phone_info',
           description='Offline phone analysis (libphonenumber, no network): valid?, country, carrier at allocation, line type, time zone')
def _t_phone_info(entity, ctx):
    try:
        import phonenumbers
        from phonenumbers import carrier, geocoder, timezone, PhoneNumberType as T
    except ImportError:
        raise RuntimeError('phonenumbers not installed (pip install phonenumbers) -- NOT analyzed') from None
    v = entity.value.strip()
    if v.startswith('00'):
        v = '+' + v[2:]
    region = None
    if not v.startswith('+'):
        # sin '+' el codigo de pais es ambiguo: '5512345678' (CDMX) salia como Brasil (+55).
        # 11+ digitos casi siempre lo traen; si no, hace falta la region por defecto.
        region = os.environ.get('OBSIDIAN_PHONE_REGION') or None
        if region is None and len(re.sub(r'\D', '', v)) >= 11:
            v = '+' + v
        elif region is None:
            raise ValueError('number without country code (+52...): write it with + or set '
                             'OBSIDIAN_PHONE_REGION=MX -- the country is not guessed')
    try:
        n = phonenumbers.parse(v, region)
    except phonenumbers.NumberParseException as e:
        raise ValueError(f'numero no interpretable: {e}') from None
    tipos = {T.MOBILE: 'mobile', T.FIXED_LINE: 'fixed', T.FIXED_LINE_OR_MOBILE: 'fixed/mobile',
             T.VOIP: 'voip', T.TOLL_FREE: 'toll-free', T.PREMIUM_RATE: 'premium'}
    entity.properties.update({
        'valido': phonenumbers.is_valid_number(n),
        'linea': tipos.get(phonenumbers.number_type(n), 'unknown'),
        'operador': carrier.name_for_number(n, 'en') or None,
        'zona': geocoder.description_for_number(n, 'es') or None,
        'husos': list(timezone.time_zones_for_number(n))[:3]})
    if entity.properties['linea'] == 'voip':
        entity.tag('voip')
    pais = geocoder.country_name_for_number(n, 'en')
    if pais:
        ctx.emit('country', pais, label='phone region')


# ═══ ACTIVO (no intrusivo, el perfil pasivo lo salta) ═════════════════════════

_ORIGEN_FALSO = 'https://obsidian-cors-check.invalid'


@transform(input='domain', outputs=(), name='cors_check', activo=True,
           description='Offense: CORS misconfiguration -- does the site reflect an arbitrary Origin (with credentials)? 1 GET. Authorized targets only')
def _t_cors_check(entity, ctx):
    r = _web(entity.value, headers={'Origin': _ORIGEN_FALSO})
    acao = r.headers.get('Access-Control-Allow-Origin', '')
    cred = r.headers.get('Access-Control-Allow-Credentials', '').lower() == 'true'
    entity.properties['cors'] = {'allow_origin': acao or None, 'credentials': cred}
    if acao == _ORIGEN_FALSO or acao == 'null':
        entity.tag('cors-reflects-origin')
        if cred:
            entity.tag('cors-credentials')   # lectura cross-site con la sesion de la victima


@transform(input='domain', outputs=(), name='http_methods', activo=True,
           description='Offense: allowed HTTP methods (OPTIONS) and whether TRACE echoes (XST). Authorized targets only')
def _t_http_methods(entity, ctx):
    try:
        r = _web(entity.value, method='OPTIONS')
    except RuntimeError as e:
        if re.search(r'HTTP (405|501)', str(e)):   # OPTIONS no soportado: respuesta valida
            entity.properties['metodos'] = None
            return
        raise
    allow = [m.strip().upper() for m in (r.headers.get('Allow') or r.headers.get('Public') or '').split(',') if m.strip()]
    entity.properties['metodos'] = allow or None
    peligrosos = sorted(set(allow) & {'PUT', 'DELETE', 'TRACE', 'CONNECT', 'PROPFIND', 'MOVE', 'COPY'})
    if peligrosos:
        entity.properties['metodos_riesgo'] = peligrosos
        entity.tag('risky-methods')
    try:
        t = _web(entity.value, method='TRACE', headers={'X-Obsidian-Trace': 'eco'})
        if 'x-obsidian-trace' in t.text.lower():
            entity.tag('trace-enabled')
    except Exception:
        pass   # TRACE rechazado = lo esperado; el OPTIONS ya contesto
