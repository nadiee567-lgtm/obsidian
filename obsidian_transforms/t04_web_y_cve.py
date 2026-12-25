"""OBSIDIAN transforms — screenshots, nuclei, tecnologias, CVE/KEV/EoL, comb, gravatar.

Partido del monolito obsidian_web.py (auditoria 2, H1). Se carga con
core.transforms.load_plugins desde obsidian_web, en orden de archivo (tNN_), asi
que el orden del REGISTRO es el de siempre.

`W` es el modulo obsidian_web EN VIVO: helpers y estado compartido (SESSION,
run_tool, _rotating_key, caches...) se leen en tiempo de llamada, igual que cuando
estos transforms vivian dentro del monolito (y los monkeypatch de los tests sobre
obsidian_web siguen aplicando)."""
import sys
import datetime
import hashlib
import re
from core.transforms import transform

W = sys.modules.get('obsidian_web') or sys.modules['__main__']


@transform(input='domain', outputs=(), name='screenshot', toca_objetivo=True,
           description='Screenshot of the site (headless browser)')
def _t_screenshot_dom(entity, ctx):
    W._screenshot(entity)


@transform(input='subdomain', outputs=(), name='screenshot_sub', toca_objetivo=True,
           description='Screenshot of the subdomain (headless)')
def _t_screenshot_sub(entity, ctx):
    W._screenshot(entity)


@transform(input='domain', outputs=(), name='nuclei', activo=True,
           description='Template-based vulnerability scan (nuclei)')
def _t_nuclei_dom(entity, ctx):
    W._nuclei(entity)


@transform(input='subdomain', outputs=(), name='nuclei_sub', activo=True,
           description='Subdomain vulnerability scan (nuclei)')
def _t_nuclei_sub(entity, ctx):
    W._nuclei(entity)


@transform(input='domain', outputs=('tech',), name='tech', toca_objetivo=True,
           description='Technologies the site uses (HTTP fingerprint)')
def _t_tech_dom(entity, ctx):
    for t in W._tech_detect(entity):
        ctx.emit('tech', t, label='uses')


@transform(input='subdomain', outputs=('tech',), name='tech_sub', toca_objetivo=True,
           description='Subdomain technologies (HTTP fingerprint)')
def _t_tech_sub(entity, ctx):
    for t in W._tech_detect(entity):
        ctx.emit('tech', t, label='uses')


@transform(input='tech', outputs=('cve',), name='cve_lookup',
           description='High/Critical CVEs associated with the technology (NVD). NO version -> verify applicability')
def _t_cve_lookup(entity, ctx):
    kw = entity.value
    # Una sola request SIN filtro de severidad y filtramos HIGH+CRITICAL del lado
    # cliente (antes solo CRITICAL -> se perdian los HIGH), con cache TTL para no
    # agotar el limite keyless (5/30s) entre varias techs o al re-correr.
    for v in W._nvd_cves(kw):
        if len(ctx.emitidas) >= 30:
            break
        cve = v.get('cve', {}) or {}
        cid = cve.get('id')
        if not cid:
            continue
        sev = W._cvss_severity(cve)
        if sev not in ('HIGH', 'CRITICAL'):
            continue
        if W._cpe_matches(cve.get('configurations', []), kw):
            e = ctx.emit('cve', cid, label=f'{sev.lower()} CVE', severity=sev)
            if e:
                e.tag('version-unverified')


@transform(input='cve', outputs=(), name='cve_intel',
           description='CVE threat intel: EPSS exploit-probability + CISA Known-Exploited '
                       '(is it actively exploited in the wild?). Keyless')
def _t_cve_intel(entity, ctx):
    cid = entity.value.upper()
    # EPSS (probabilidad) es secundario -> best-effort. CISA KEV (explotado activamente)
    # es la senal critica: _cisa_kev_set() lanza si el feed cae (H4), no marcamos
    # "no explotado" en falso.
    try:
        rows = (W.SESSION.get('https://api.first.org/data/v1/epss', params={'cve': cid}, timeout=12)
                .json().get('data') or [])
        if rows and rows[0].get('epss') is not None:
            entity.properties['epss'] = rows[0]['epss']
            entity.properties['epss_percentile'] = rows[0].get('percentile')
            try:
                if float(rows[0]['epss']) >= 0.5:
                    entity.tag('high-exploit-probability')
            except (TypeError, ValueError):
                pass
    except Exception as _e:
        W.log.debug("epss unavailable: %s", _e)
    if cid in W._cisa_kev_set():
        entity.properties['cisa_kev'] = True
        entity.tag('actively-exploited')


@transform(input='tech', outputs=(), name='eol',
           description='End-of-life status of the technology (endoflife.date, keyless) (F16 step 179)')
def _t_eol(entity, ctx):
    """Is this software past its support window? EOL = no security patches = risk.
    Flags 'eol' only when a known version falls in an EOL cycle, or when even the
    newest release is already EOL -- honest, no false positives."""
    slug = re.sub(r'[^a-z0-9.+-]', '', (entity.value or '').lower().split(' ')[0])
    if not slug:
        return
    # H4: 404 = software no rastreado por endoflife.date (empty legitimo); otro
    # no-200 = fallo de fuente -> error, no "no esta EOL" en falso.
    r = W.SESSION.get(f'https://endoflife.date/api/{slug}.json', timeout=10)
    if r.status_code == 404:
        return
    if r.status_code != 200:
        raise RuntimeError(f'endoflife.date HTTP {r.status_code} -- no pudimos comprobar EOL')
    cycles = r.json()
    if not isinstance(cycles, list) or not cycles:
        return
    entity.properties['eol_tracked'] = True
    today = datetime.date.today().isoformat()
    def _es_eol(c):
        e = c.get('eol')
        return e is True or (isinstance(e, str) and e < today)
    ver = str(entity.properties.get('version', '')).strip()
    if ver:
        for c in cycles:
            if ver.startswith(str(c.get('cycle', '\0'))):
                if _es_eol(c):
                    entity.tag('eol')
                    entity.properties['eol_since'] = c.get('eol')
                return
    if _es_eol(cycles[0]):
        entity.tag('eol')
        entity.properties['eol_since'] = cycles[0].get('eol')


@transform(input='email', outputs=(), name='comb',
           description='Email in the COMB compilation -- breach count (ProxyNova, keyless) (F16 step 180)')
def _t_comb(entity, ctx):
    """Does the email appear in the COMB (Compilation of Many Breaches)? Stores only
    the COUNT and tags 'leaked' -- deliberately NOT the plaintext passwords."""
    # H4: breach detector -> un no-200 no puede quedar como "no filtrado" en falso.
    r = W.SESSION.get('https://api.proxynova.com/comb',
                    params={'query': entity.value, 'limit': 25}, timeout=10)
    if r.status_code != 200:
        raise RuntimeError(f'COMB/ProxyNova HTTP {r.status_code} -- no pudimos comprobar')
    d = r.json() or {}
    lines = d.get('lines') or []
    hits = [l for l in lines if str(l).lower().startswith(entity.value.lower() + ':')]
    if hits:
        entity.tag('leaked')
        entity.properties['comb_count'] = d.get('count', len(hits))


@transform(input='email', outputs=('person', 'url'), name='gravatar',
           description='Public Gravatar profile of the email: name + linked accounts (keyless) (F16 step 181)')
def _t_gravatar(entity, ctx):
    """If the email has a public Gravatar profile, pull the name and linked social
    accounts -- a strong identity pivot. 404 = no profile = clean no-op."""
    h = hashlib.md5(entity.value.strip().lower().encode()).hexdigest()
    try:
        r = W.SESSION.get(f'https://gravatar.com/{h}.json', timeout=8, headers={'User-Agent': 'OBSIDIAN'})
        if r.status_code == 404:
            return
        if r.status_code != 200:
            raise RuntimeError(f'HTTP {r.status_code}')
        prof = ((r.json() or {}).get('entry') or [{}])[0]
    except Exception as _e:
        raise RuntimeError(f'gravatar unavailable: {_e} -- no pudimos comprobar') from _e
    name = (prof.get('displayName') or (prof.get('name') or {}).get('formatted') or '').strip()
    if name:
        ctx.emit('person', name, label='gravatar')
        entity.tag('has-gravatar')
    for acc in prof.get('accounts', [])[:15]:
        if acc.get('url'):
            ctx.emit('url', acc['url'], label='account:' + (acc.get('shortname') or acc.get('domain') or '?'))
    for u in prof.get('urls', [])[:10]:
        if u.get('value'):
            ctx.emit('url', u['value'], label='link')
