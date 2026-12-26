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


@transform(input='domain', outputs=(), name='nuclei', tope=160, activo=True,
           description='Template-based vulnerability scan (nuclei)')
def _t_nuclei_dom(entity, ctx):
    W._nuclei(entity)


@transform(input='subdomain', outputs=(), name='nuclei_sub', tope=160, activo=True,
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


# como se anuncia el programa -> como lo llama NVD
_NOMBRE_NVD = {'apache': 'apache http_server', 'httpd': 'apache http_server', 'apache httpd': 'apache http_server',
               'microsoft-iis': 'internet_information_services', 'iis': 'internet_information_services'}


@transform(input='tech', outputs=('cve',), name='cve_lookup', tope=120,
           description='High/Critical CVEs of the technology (NVD). With a version, only the ones whose range covers it; without one, verify applicability')
def _t_cve_lookup(entity, ctx):
    kw, ver = W._tec_version(entity.value)
    ver = ver or str(entity.properties.get('version') or '').strip()
    if ver:   # con version hay que acertar el PRODUCTO, y estos se anuncian con otro nombre
        kw = _NOMBRE_NVD.get(kw.lower(), kw)
    # Una sola request SIN filtro de severidad y filtramos HIGH+CRITICAL del lado
    # cliente (antes solo CRITICAL -> se perdian los HIGH), con cache TTL para no
    # agotar el limite keyless (5/30s) entre varias techs o al re-correr.
    def _conocido(n, vs):
        return any(W._cpe_matches((v.get('cve') or {}).get('configurations', []), n) for v in vs)
    vulns = W._nvd_cves(kw)
    corto = kw.split(' ')[0]
    if ver and corto != kw and not _conocido(kw, vulns):   # nmap dice 'Samba smbd', NVD solo 'samba'
        otros = W._nvd_cves(corto)
        if _conocido(corto, otros):
            kw, vulns = corto, otros
    total = W._NVD_TOTAL.get(kw, 0)
    parcial = total > len(vulns)
    if ver and parcial:
        vistos = {(v.get('cve') or {}).get('id') for v in vulns}
        vulns = vulns + [v for v in W._nvd_de_version(kw, ver, vulns)
                         if (v.get('cve') or {}).get('id') not in vistos]
    tocan = {}
    for v in vulns:
        cve = v.get('cve', {}) or {}
        sev = W._cvss_severity(cve)
        if cve.get('id') and sev in ('HIGH', 'CRITICAL') and W._cpe_matches(cve.get('configurations', []), kw, ver):
            tocan[cve['id']] = sev
    elegidos = list(tocan)
    if len(elegidos) > 30:   # no caben: primero los que ya se explotan (KEV), luego los criticos
        try:
            kev = W._cisa_kev_set()
        except Exception:
            kev = ()
        elegidos.sort(key=lambda c: (c not in kev, tocan[c] != 'CRITICAL'))
    for cid in elegidos[:30]:
        e = ctx.emit('cve', cid, label=f'{tocan[cid].lower()} CVE', severity=tocan[cid])
        if e and not ver:
            e.tag('version-unverified')
    # "vacio" sin decir que se miro se lee como "limpio": decirlo, o fallar si no se pudo
    n, quien = len(tocan), f'{kw} {ver}'.strip()
    if n:
        entity.properties['cve_status'] = (
            f'{n} high/critical CVEs for {quien}' + (' (30 shown: exploited and critical first)' if n > 30 else '')
            + (f' -- {len(vulns)} of the {total} that mention it were checked' if parcial else '')
            + ('. Distros backport fixes without changing the version: confirm' if ver else ''))
    elif parcial:
        raise RuntimeError(f'NVD: {len(vulns)} of the {total} CVEs mentioning {kw} were checked and none '
                           f'covers {quien} -- the rest were NOT checked')
    elif not _conocido(kw, vulns):
        entity.properties['cve_status'] = f'NVD lists no product called "{kw}": not checked, NOT the same as clean'
    else:
        entity.properties['cve_status'] = f'no high/critical CVE covers {quien} in NVD'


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
    nombre, ver = W._tec_version(entity.value)
    ver = ver or str(entity.properties.get('version') or '').strip()
    palabras = [p for p in (re.sub(r'[^a-z0-9.+-]', '', x.replace('_', '-')) for x in nombre.lower().split()) if p]
    if not palabras:
        return
    # H4: 404 = software no rastreado por endoflife.date (empty legitimo); otro
    # no-200 = fallo de fuente -> error, no "no esta EOL" en falso.
    # 'f5 nginx' (de un CPE) esta como 'nginx', y 'Apache Tomcat' como 'tomcat'
    for slug in dict.fromkeys(('-'.join(palabras), palabras[-1], palabras[0])):
        r = W.SESSION.get(f'https://endoflife.date/api/{slug}.json', timeout=10)
        if r.status_code != 404:
            break
    else:
        entity.properties['eol_status'] = 'not tracked by endoflife.date: support unknown'
        return
    if r.status_code != 200:
        raise RuntimeError(f'endoflife.date HTTP {r.status_code} -- could not check EOL')
    cycles = r.json()
    if not isinstance(cycles, list) or not cycles:
        return
    entity.properties['eol_tracked'] = True
    today = datetime.date.today().isoformat()
    def _es_eol(c):
        e = c.get('eol')
        return e is True or (isinstance(e, str) and e < today)
    def _marca(c, que):
        fin = c.get('eol')
        if _es_eol(c):
            entity.tag('eol')
            entity.properties['eol_since'] = fin
            entity.properties['eol_status'] = f'{que}: end of life' + (f' since {fin}' if isinstance(fin, str) else '')
        else:
            entity.properties['eol_status'] = f'{que}: supported' + (f' until {fin}' if isinstance(fin, str) else '')
    if ver:
        for c in cycles:   # por partes enteras: 1.31 no es del ciclo 1.3
            if f'{ver}.'.startswith(f"{c.get('cycle')}."):
                return _marca(c, f"{slug} {c.get('cycle')}")
    if _es_eol(cycles[0]):
        return _marca(cycles[0], f'{slug}, every version')
    entity.properties['eol_status'] = (f'{slug} {ver}: version not in the list' if ver
                                       else f'{slug}: no version known, support unknown')


@transform(input='email', outputs=(), name='comb',
           description='Email in the COMB compilation -- breach count (ProxyNova, keyless) (F16 step 180)')
def _t_comb(entity, ctx):
    """Does the email appear in the COMB (Compilation of Many Breaches)? Stores only
    the COUNT and tags 'leaked' -- deliberately NOT the plaintext passwords."""
    # H4: breach detector -> un no-200 no puede quedar como "no filtrado" en falso.
    r = W.SESSION.get('https://api.proxynova.com/comb',
                    params={'query': entity.value, 'limit': 25}, timeout=10)
    if r.status_code != 200:
        raise RuntimeError(f'COMB/ProxyNova HTTP {r.status_code} -- could not check')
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
        raise RuntimeError(f'gravatar unavailable: {_e} -- could not check') from _e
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
