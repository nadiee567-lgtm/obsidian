"""OBSIDIAN transforms -- fuentes INDEPENDIENTES de las que ya habia (todas keyless).

El Espejo (core/espejo.py) solo da un dato por corroborado si lo dicen dos origenes
distintos: aqui estan las segundas opiniones (otra geolocalizacion, otro DNS pasivo, otra
fuente de subdominios...) y modulos para tipos que casi no tenian (netblock, asn, repo).

Contrato H4: fuente caida -> LANZA; vacio solo si se comprobo y no hay nada."""
import re
import sys

from core import mapa
from core.transforms import transform
from core.modelo import host_tipo

W = sys.modules.get('obsidian_web') or sys.modules['__main__']

_RIPE = 'https://stat.ripe.net/data/'
_HANDLE = re.compile(r'[A-Za-z0-9_.-]{1,64}')
# crates.io, Chess.com y Wikidata piden un User-Agent que identifique al programa
_UA = {'User-Agent': 'OBSIDIAN-OSINT/2.0 (open-source OSINT framework)'}


def _json_o_404(fuente, url, vacios=(404,), **kw):
    """JSON, o None si la fuente dice 'no existe'. Cualquier otro fallo lanza."""
    try:
        r = W.SESSION.get(url, timeout=12, **kw)
    except W.requests.RequestException as e:
        raise RuntimeError(f'{fuente}: {type(e).__name__} -- could not check') from None
    if r.status_code in vacios:
        return None
    if r.status_code != 200:
        raise RuntimeError(f'{fuente} HTTP {r.status_code} -- could not check')
    return r.json()


def _ripe(recurso, **params):
    d = W._get_json('RIPEstat', f'{_RIPE}{recurso}/data.json', params=params, timeout=12) or {}
    if d.get('status') != 'ok':
        raise RuntimeError(f'RIPEstat {recurso}: {d.get("status")} -- could not check')
    return d.get('data') or {}


def _url(ctx, url, label):
    if isinstance(url, str) and url.startswith(('https://', 'http://')):
        ctx.emit('url', url, label=label)


def _guardar(entity, **props):
    entity.properties.update({k: v for k, v in props.items() if v not in (None, '', [])})


# ── dominios e IPs: segunda opinion ──────────────────────────────────────────

@transform(input='domain', outputs=('subdomain',), name='subdomain_center',
           description='Subdomains from Subdomain Center (keyless): its own crawler, not Certificate Transparency')
def _t_subdomain_center(entity, ctx):
    d = W._get_json('Subdomain Center', 'https://api.subdomain.center/', params={'domain': entity.value}, timeout=15)
    if not isinstance(d, list):
        raise RuntimeError('Subdomain Center: unexpected answer -- could not check')
    # los cortos primero: los larguisimos suelen ser nombres al azar que probo algun robot
    hosts = sorted({h.lower() for h in d if isinstance(h, str) and h.lower().endswith('.' + entity.value)},
                   key=lambda h: (len(h), h))
    if len(hosts) > 300:
        entity.properties['subdomain_center_total'] = len(hosts)   # el recorte se dice, no se calla
    for h in hosts[:300]:
        ctx.emit('subdomain', h, label='subdomain (subdomain.center)')
    W._validar_subdominios(entity, ctx.emitidas)


def _mnemonic(valor):
    d = _json_o_404('mnemonic', f'https://api.mnemonic.no/pdns/v3/{valor}', params={'limit': 100})
    if d is None:
        return []
    if d.get('responseCode') != 200:
        raise RuntimeError(f"mnemonic: {d.get('responseCode')} -- could not check")
    return d.get('data') or []


def _fecha_ms(ms):
    return W.datetime.datetime.fromtimestamp(ms / 1000, W.datetime.timezone.utc).strftime('%Y-%m-%d') if ms else None


@transform(input='domain', outputs=('ip',), name='mnemonic_pdns',
           description='Passive DNS from mnemonic (keyless): IPs the domain has pointed to, with first / last seen')
def _t_mnemonic_pdns(entity, ctx):
    for x in _mnemonic(entity.value):
        if x.get('rrtype') in ('a', 'aaaa') and x.get('query') == entity.value:
            ctx.emit('ip', x.get('answer') or '', label='passive DNS',
                     pdns_visto=_fecha_ms(x.get('lastSeenTimestamp')))


@transform(input='ip', outputs=('domain', 'subdomain'), name='mnemonic_ip',
           description='Passive DNS from mnemonic (keyless): names that have pointed to this IP')
def _t_mnemonic_ip(entity, ctx):
    for x in _mnemonic(entity.value):
        # '_o.universalspf.org.y': restos de macros SPF, no son hosts
        if x.get('rrtype') in ('a', 'aaaa') and x.get('answer') == entity.value and x.get('query') \
                and not re.search(r'(^|\.)_|\.\d*[a-z]?$', x['query']):
            ctx.emit(host_tipo(x['query']), x['query'], label='passive DNS',
                     pdns_visto=_fecha_ms(x.get('lastSeenTimestamp')))


_DOH = {'cloudflare': 'https://cloudflare-dns.com/dns-query', 'google': 'https://dns.google/resolve',
        'filtrado': 'https://security.cloudflare-dns.com/dns-query'}


@transform(input='domain', outputs=('ip',), name='dns_consensus',
           description='Asks 3 public resolvers over HTTPS (keyless): what each one answers, and whether the '
                       'malware-filtering one blocks the domain')
def _t_dns_consensus(entity, ctx):
    resp = {}
    for nombre, url in _DOH.items():
        d = W._get_json(f'DNS {nombre}', url, params={'name': entity.value, 'type': 'A'},
                        headers={'Accept': 'application/dns-json'}, timeout=8)
        if d.get('Status') not in (0, 3):   # 3 = NXDOMAIN: es respuesta; SERVFAIL no
            raise RuntimeError(f"DNS {nombre}: status {d.get('Status')} -- could not check")
        resp[nombre] = sorted(a['data'] for a in d.get('Answer') or [] if a.get('type') == 1)
    entity.properties['dns_resolvers'] = resp
    # Cloudflare contesta 0.0.0.0 cuando filtra; que solo falte la respuesta no lo prueba
    if resp['filtrado'] == ['0.0.0.0'] and resp['cloudflare'] not in ([], ['0.0.0.0']):
        entity.tag('blocked-malware-dns')
    for ip in sorted(set(resp['cloudflare'] + resp['google']) - {'0.0.0.0'}):
        ctx.emit('ip', ip, label='A (DoH)')


@transform(input='ip', outputs=('country', 'org', 'asn'), name='geo_ipwhois',
           description='Second opinion on IP location, owner and ASN (ipwho.is, keyless)')
def _t_geo_ipwhois(entity, ctx):
    d = W._get_json('ipwho.is', f'https://ipwho.is/{entity.value}', timeout=10)
    if not d.get('success'):
        if 'reserved' in str(d.get('message', '')).lower():
            return
        raise RuntimeError(f"ipwho.is: {d.get('message')} -- could not check")
    con = d.get('connection') or {}
    _guardar(entity, pais_ipwhois=d.get('country_code'), ciudad_ipwhois=d.get('city'))
    if mapa.par(d.get('latitude'), d.get('longitude')):
        entity.properties.update(lat_ipwhois=d['latitude'], lon_ipwhois=d['longitude'])
    if d.get('country'):
        ctx.emit('country', d['country'], label='location')
    if con.get('org'):
        ctx.emit('org', con['org'], label='org')
    if con.get('asn'):
        ctx.emit('asn', f"AS{con['asn']}", label='asn')


@transform(input='ip', outputs=(), name='geo_maxmind',
           description='Third opinion on IP location (MaxMind GeoLite through RIPEstat, keyless)')
def _t_geo_maxmind(entity, ctx):
    locs = [l for r in _ripe('maxmind-geo-lite', resource=entity.value).get('located_resources') or []
            for l in r.get('locations') or []]
    if len(locs) == 1 and mapa.par(locs[0].get('latitude'), locs[0].get('longitude')):
        # sin ciudad, el punto es el centro del pais: core.mapa no lo pinta
        entity.properties.update(lat_maxmind=locs[0]['latitude'], lon_maxmind=locs[0]['longitude'], ciudad_maxmind=locs[0].get('city') or '')
    paises = sorted({l['country'] for l in locs if re.fullmatch(r'[A-Z]{2}', l.get('country') or '')})
    if len(paises) == 1:
        entity.properties['pais_maxmind'] = paises[0]


# ── red: ASN y bloques ───────────────────────────────────────────────────────

def _asn(valor):
    m = re.match(r'(?:AS)?(\d{1,10})\b', valor, re.I)   # geo_ip guarda 'AS15169 Google LLC'
    return m[1] if m else None


@transform(input='asn', outputs=('org',), name='asn_info',
           description='Who holds the ASN and whether it is announced right now (RIPEstat, keyless)')
def _t_asn_info(entity, ctx):
    n = _asn(entity.value)
    if not n:
        return
    d = _ripe('as-overview', resource=f'AS{n}')
    entity.properties['anunciado'] = bool(d.get('announced'))
    if d.get('holder'):
        ctx.emit('org', d['holder'], label='AS holder')


@transform(input='asn', outputs=('org', 'url'), name='peeringdb_asn',
           description='Network profile the operator publishes in PeeringDB (keyless): name, website, type, scope')
def _t_peeringdb_asn(entity, ctx):
    n = _asn(entity.value)
    d = _json_o_404('PeeringDB', 'https://www.peeringdb.com/api/net', params={'asn': n}) if n else None
    for red in (d or {}).get('data') or []:
        _guardar(entity, tipo_red=red.get('info_type'), alcance=red.get('info_scope'))
        if red.get('name'):
            ctx.emit('org', red['name'], label='PeeringDB')
        _url(ctx, red.get('website'), 'website')


@transform(input='netblock', outputs=('asn', 'org'), name='netblock_info',
           description='Who announces the block and whether RPKI allows it (RIPEstat, keyless): an invalid origin '
                       'can be a route hijack or a misconfiguration')
def _t_netblock_info(entity, ctx):
    d = _ripe('prefix-overview', resource=entity.value)
    entity.properties['anunciado'] = bool(d.get('announced'))
    estados = {}
    for a in (d.get('asns') or [])[:5]:
        n = a.get('asn')
        ctx.emit('asn', f'AS{n}', label='announced by')
        if a.get('holder'):
            ctx.emit('org', a['holder'], label='AS holder')
        estados[f'AS{n}'] = _ripe('rpki-validation', resource=f'AS{n}', prefix=entity.value).get('status')
    if estados:
        entity.properties['rpki'] = estados
    if any(str(v).startswith('invalid') for v in estados.values()):
        entity.tag('rpki-invalid')


# ── organizaciones y personas ────────────────────────────────────────────────

@transform(input='org', outputs=('country', 'org'), name='gleif_org',
           description='Official legal-entity register (GLEIF, keyless): legal name, country, LEI and status')
def _t_gleif_org(entity, ctx):
    d = W._get_json('GLEIF', 'https://api.gleif.org/api/v1/lei-records', timeout=12,
                    params={'filter[entity.names]': entity.value, 'page[size]': 5}) or {}
    for x in d.get('data') or []:
        a = x.get('attributes') or {}
        ent = a.get('entity') or {}
        nombre = (ent.get('legalName') or {}).get('name')
        if nombre:
            ctx.emit('org', nombre, label='legal entity (GLEIF)', lei=a.get('lei'), estado=ent.get('status'),
                     pais=(ent.get('legalAddress') or {}).get('country'))


def _sin_forma(nombre):
    """'Google LLC' -> 'google': Wikidata names the company without its legal form."""
    n = (nombre or '').casefold().strip()
    return re.sub(r'[\s,]+(?:llc|inc|ltd|limited|corp|corporation|co|company|plc|gmbh|ag|b\.?v|n\.?v|'
                  r's\.? ?a\.?|s\.? ?r\.? ?l|s\.? ?a\.? de c\.? ?v|s\.?a\.?s)\.?$', '', n) or n


@transform(input='org', outputs=('url',), name='wikidata_org',
           description='Official website of an organization according to Wikidata (keyless); only exact name matches')
def _t_wikidata_org(entity, ctx):
    api = 'https://www.wikidata.org/w/api.php'
    d = W._get_json('Wikidata', api, timeout=12, headers=_UA, params={
        'action': 'wbsearchentities', 'search': entity.value, 'language': 'en', 'format': 'json', 'limit': 5}) or {}
    ids = [x['id'] for x in d.get('search') or [] if _sin_forma(x.get('label')) == _sin_forma(entity.value)]
    if not ids:
        return
    d = W._get_json('Wikidata', api, timeout=12, headers=_UA, params={
        'action': 'wbgetentities', 'ids': '|'.join(ids), 'props': 'claims', 'format': 'json'}) or {}
    for q, x in (d.get('entities') or {}).items():
        for c in ((x.get('claims') or {}).get('P856') or [])[:2]:
            _url(ctx, ((c.get('mainsnak') or {}).get('datavalue') or {}).get('value'), f'official website ({q})')


@transform(input='person', outputs=('url', 'org'), name='orcid_person',
           description='Researchers with this exact name in ORCID (keyless). Namesakes are common: check each one')
def _t_orcid_person(entity, ctx):
    partes = re.sub(r'[^\w\s.\'-]', ' ', entity.value).split()
    if len(partes) < 2:
        return
    q = f'given-names:"{" ".join(partes[:-1])}" AND family-name:"{partes[-1]}"'
    d = W._get_json('ORCID', 'https://pub.orcid.org/v3.0/expanded-search/', timeout=12,
                    params={'q': q, 'rows': 5}, headers={'Accept': 'application/json'}) or {}
    entity.properties['orcid_homonimos'] = d.get('num-found') or 0
    for x in d.get('expanded-result') or []:
        if x.get('orcid-id'):
            ctx.emit('url', f"https://orcid.org/{x['orcid-id']}", label='ORCID (same name)')
        for inst in (x.get('institution-name') or [])[:2]:
            ctx.emit('org', inst, label='ORCID affiliation (same name)')


# ── cuentas por usuario: APIs oficiales, sin adivinar por codigo HTTP ─────────

def _cuenta(entity, ctx, fuente, url, perfil, vacios=(404,), **kw):
    """Consulta una API de perfiles. Emite el perfil y devuelve el JSON, o None si no hay cuenta."""
    if not _HANDLE.fullmatch(entity.value):
        return None
    d = _json_o_404(fuente, url.format(u=entity.value), vacios, **kw)
    if d is not None:
        _url(ctx, perfil.format(u=entity.value), f'{fuente} profile')
    return d


def _nombre(ctx, nombre, fuente, usuario):
    nombre = (nombre or '').strip()[:80]
    if nombre and nombre.casefold() != usuario.casefold():
        ctx.emit('person', nombre, label=f'{fuente} name')


@transform(input='user', outputs=('url', 'person'), name='crates_user',
           description='crates.io account (Rust packages, official API, keyless): name and linked GitHub')
def _t_crates_user(entity, ctx):
    d = _cuenta(entity, ctx, 'crates.io', 'https://crates.io/api/v1/users/{u}', 'https://crates.io/users/{u}', headers=_UA)
    if d:
        u = d.get('user') or {}
        _nombre(ctx, u.get('name'), 'crates.io', entity.value)
        _url(ctx, u.get('url'), 'crates.io -> GitHub')


@transform(input='user', outputs=('url', 'person'), name='codeberg_user',
           description='Codeberg account (official API, keyless): name, website, location, creation date')
def _t_codeberg_user(entity, ctx):
    d = _cuenta(entity, ctx, 'Codeberg', 'https://codeberg.org/api/v1/users/{u}', 'https://codeberg.org/{u}')
    if d:
        _nombre(ctx, d.get('full_name'), 'Codeberg', entity.value)
        _url(ctx, d.get('website'), 'website (Codeberg)')
        _guardar(entity, codeberg_desde=(d.get('created') or '')[:10], codeberg_ubicacion=d.get('location'))


@transform(input='user', outputs=('url', 'person', 'user'), name='devto_user',
           description='dev.to account (official API, keyless): name, website and the GitHub / Twitter it links')
def _t_devto_user(entity, ctx):
    d = _cuenta(entity, ctx, 'dev.to', 'https://dev.to/api/users/by_username?url={u}', 'https://dev.to/{u}')
    if d:
        _nombre(ctx, d.get('name'), 'dev.to', entity.value)
        _url(ctx, d.get('website_url'), 'website (dev.to)')
        _guardar(entity, devto_desde=d.get('joined_at'), devto_ubicacion=d.get('location'))
        for red in ('github', 'twitter'):
            otro = d.get(f'{red}_username') or ''
            if _HANDLE.fullmatch(otro) and otro.casefold() != entity.value:
                ctx.emit('user', otro, label=f'dev.to links {red}')


@transform(input='user', outputs=('url', 'person'), name='chesscom_user',
           description='Chess.com account (official API, keyless): name, country, join date')
def _t_chesscom_user(entity, ctx):
    d = _cuenta(entity, ctx, 'Chess.com', 'https://api.chess.com/pub/player/{u}', 'https://www.chess.com/member/{u}',
                headers=_UA)
    if d:
        _nombre(ctx, d.get('name'), 'Chess.com', entity.value)
        _guardar(entity, chesscom_pais=(d.get('country') or '').rsplit('/', 1)[-1], chesscom_ubicacion=d.get('location'),
                 chesscom_desde=_fecha_ms((d.get('joined') or 0) * 1000))


@transform(input='user', outputs=('url', 'person', 'org'), name='codeforces_user',
           description='Codeforces account (official API, keyless): name, country, organization')
def _t_codeforces_user(entity, ctx):
    if not _HANDLE.fullmatch(entity.value):
        return
    r = W.SESSION.get('https://codeforces.com/api/user.info', params={'handles': entity.value}, timeout=12)
    try:
        d = r.json()
    except ValueError:
        d = {}
    if r.status_code == 400 and 'not found' in str(d.get('comment')):
        return   # 400 tambien es "peticion mala": solo cuenta como vacio si dice que no existe
    if r.status_code != 200 or d.get('status') != 'OK':
        raise RuntimeError(f'Codeforces HTTP {r.status_code} -- could not check')
    u = d['result'][0]
    _url(ctx, f'https://codeforces.com/profile/{entity.value}', 'Codeforces profile')
    _nombre(ctx, f"{u.get('firstName') or ''} {u.get('lastName') or ''}", 'Codeforces', entity.value)
    _guardar(entity, codeforces_pais=u.get('country'), codeforces_ciudad=u.get('city'))
    if (u.get('organization') or '').strip():
        ctx.emit('org', u['organization'].strip(), label='Codeforces organization')


@transform(input='user', outputs=('url', 'person', 'org'), name='huggingface_user',
           description='Hugging Face account (official API, keyless): name, organizations, models published')
def _t_huggingface_user(entity, ctx):
    d = _cuenta(entity, ctx, 'Hugging Face', 'https://huggingface.co/api/users/{u}/overview', 'https://huggingface.co/{u}')
    if d:
        _nombre(ctx, d.get('fullname'), 'Hugging Face', entity.value)
        _guardar(entity, hf_modelos=d.get('numModels'), hf_datasets=d.get('numDatasets'))
        for o in (d.get('orgs') or [])[:10]:
            if o.get('fullname') or o.get('name'):
                ctx.emit('org', o.get('fullname') or o['name'], label='Hugging Face organization')


@transform(input='user', outputs=('url',), name='minecraft_user',
           description='Minecraft Java account (Mojang API, keyless): exists or not, and its permanent id')
def _t_minecraft_user(entity, ctx):
    if not re.fullmatch(r'\w{3,16}', entity.value, re.A):
        return
    d = _json_o_404('Mojang', f'https://api.mojang.com/users/profiles/minecraft/{entity.value}', (404, 204))
    if d and d.get('id'):
        entity.properties['minecraft_uuid'] = d['id']   # el nombre se puede cambiar, el uuid no
        _url(ctx, f"https://namemc.com/profile/{d['id']}", 'Minecraft profile')


# ── repos, CVE y wallets ─────────────────────────────────────────────────────

@transform(input='repo', outputs=('user', 'url', 'tech'), name='repo_info',
           description='GitHub repository (keyless): owner, website, language, whether it is a fork or archived')
def _t_repo_info(entity, ctx):
    if not re.fullmatch(r'[\w.-]+/[\w.-]+', entity.value, re.A):
        raise ValueError('repo needs the form owner/name')
    tok = W._rotating_key('github') or W.os.environ.get('GITHUB_TOKEN', '')
    d = _json_o_404('GitHub', f'https://api.github.com/repos/{entity.value}',
                    headers={'Authorization': f'token {tok}'} if tok else {})
    if d is None:
        return
    if (d.get('owner') or {}).get('login'):
        ctx.emit('user', d['owner']['login'], label='repo owner')
    _url(ctx, d.get('html_url'), 'repository')
    _url(ctx, d.get('homepage'), 'project website')
    if d.get('language'):
        ctx.emit('tech', d['language'], label='language')
    _guardar(entity, creado=(d.get('created_at') or '')[:10], ultimo_push=(d.get('pushed_at') or '')[:10],
             stars=d.get('stargazers_count'), licencia=(d.get('license') or {}).get('spdx_id'),
             copia_de=(d.get('parent') or {}).get('full_name'))
    for t in ('fork', 'archived'):
        if d.get(t):
            entity.tag(t)


@transform(input='cve', outputs=('tech',), name='cve_record',
           description='Official CVE record (CIRCL, keyless): affected products, weakness (CWE) and publication date')
def _t_cve_record(entity, ctx):
    d = _json_o_404('CIRCL', f'https://cve.circl.lu/api/cve/{entity.value.upper()}')
    if not d:
        return
    meta, cna = d.get('cveMetadata') or {}, (d.get('containers') or {}).get('cna') or {}
    if meta.get('state') == 'REJECTED':
        entity.tag('cve-rejected')
    cwes = {x.get('cweId') for p in cna.get('problemTypes') or [] for x in p.get('descriptions') or []}
    _guardar(entity, titulo=cna.get('title'), publicado=(meta.get('datePublished') or '')[:10],
             cwe=sorted(c for c in cwes if c))
    for a in (cna.get('affected') or [])[:10]:
        prod = ' '.join(x for x in (a.get('vendor'), a.get('product')) if x and x != 'n/a')
        if prod:
            ctx.emit('tech', prod, label='affected product')


@transform(input='wallet', outputs=(), name='mempool_balance',
           description='Second opinion on a Bitcoin balance (mempool.space, keyless), including unconfirmed funds')
def _t_mempool_balance(entity, ctx):
    if not re.fullmatch(r'(bc1[a-z0-9]{20,80}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})', entity.value):
        return
    d = W._get_json('mempool.space', f'https://mempool.space/api/address/{entity.value}', timeout=12)
    c, m = d['chain_stats'], d['mempool_stats']
    entity.properties['btc_saldo_mempool'] = round((c['funded_txo_sum'] - c['spent_txo_sum']) / 1e8, 8)
    entity.properties['btc_sin_confirmar'] = round((m['funded_txo_sum'] - m['spent_txo_sum']) / 1e8, 8)
