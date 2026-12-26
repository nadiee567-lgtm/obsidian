"""OBSIDIAN transforms — imagen inversa, telefono, typosquatting, buckets, takeover, passive DNS, github_sec, persona, darkweb, render, archivos expuestos, secretos, yara.

Partido del monolito obsidian_web.py (auditoria 2, H1). Se carga con
core.transforms.load_plugins desde obsidian_web, en orden de archivo (tNN_), asi
que el orden del REGISTRO es el de siempre.

`W` es el modulo obsidian_web EN VIVO: helpers y estado compartido (SESSION,
run_tool, _rotating_key, caches...) se leen en tiempo de llamada, igual que cuando
estos transforms vivian dentro del monolito (y los monkeypatch de los tests sobre
obsidian_web siguen aplicando)."""
import sys
import contextvars
import datetime
import html
import os
import re
import threading
import time
from urllib.parse import parse_qs
from core.transforms import transform
from core.imagen import reverse_links, facial_links

W = sys.modules.get('obsidian_web') or sys.modules['__main__']


@transform(input='url', outputs=('url',), name='reverse_image',
           description='Reverse image search in Yandex/Google/TinEye/Bing (F9, keyless)')
def _t_reverse_image(entity, ctx):
    for motor, enlace in reverse_links(entity.value).items():
        u = ctx.emit('url', enlace, label=f'reverse:{motor}', engine=motor)
        if u:
            u.tag('search-link')


@transform(input='url', outputs=('url',), name='facial_search',
           description='Facial recognition: Yandex (by URL) + FaceCheck/PimEyes (manual upload) (F9)')
def _t_busqueda_facial(entity, ctx):
    for motor, info in facial_links(entity.value).items():
        u = ctx.emit('url', info['url'], label=f'facial:{motor}', engine=motor, mode=info['modo'])
        if u:
            u.tag('search-link')


@transform(input='phone', outputs=('country',), name='phone_dorks',
           description='Phone search dorks (Truecaller/messaging) + carrier if key (F2 step 33)')
def _t_phone_dorks(entity, ctx):
    from urllib.parse import quote as _q
    num = entity.value
    limpio = re.sub(r'[^\d+]', '', num)
    dorks = {
        'truecaller': f'{num} site:truecaller.com',
        'whitepages': f'{num} site:whitepages.com',
        'messaging': f'{num} whatsapp OR telegram',
        'general': limpio,
    }
    entity.properties['searches'] = {name: f'https://www.google.com/search?q={_q(q)}'
                                     for name, q in dorks.items()}
    key = W._rotating_key('numverify') or os.environ.get('NUMVERIFY_KEY', '')
    if key:   # si falla lanza: los dorks ya quedaron guardados
        d = W._get_json('numverify', 'http://apilayer.net/api/validate',
                        params={'access_key': key, 'number': limpio}, timeout=8) or {}
        if 'valid' not in d:
            raise RuntimeError('numverify rejected the query -- carrier not checked')
        if d['valid']:
            entity.properties['carrier'] = d.get('carrier', '')
            entity.properties['line_type'] = d.get('line_type', '')
            if d.get('country_name'):
                ctx.emit('country', d['country_name'], label='country')


@transform(input='domain', outputs=('domain',), name='typosquatting',
           description='Typosquat variants of the domain that ARE registered (F2 step 34)')
def _t_typosquatting(entity, ctx):
    dom = entity.value
    name, ext = dom.rsplit('.', 1) if '.' in dom else (dom, 'com')
    variants = set()
    subs = {'a': '4', 'e': '3', 'i': '1', 'o': '0', 's': '5', 'l': '1'}
    for i, c in enumerate(name):
        if c in subs:
            variants.add(f'{name[:i] + subs[c] + name[i+1:]}.{ext}')
    teclado = {'q': 'w', 'w': 'e', 'e': 'r', 'r': 't', 't': 'y', 'a': 's', 's': 'd',
               'd': 'f', 'f': 'g', 'g': 'h', 'z': 'x', 'x': 'c', 'c': 'v', 'v': 'b'}
    for i, c in enumerate(name.lower()):
        if c in teclado:
            variants.add(f'{name[:i] + teclado[c] + name[i+1:]}.{ext}')
    for i in range(len(name)):
        variants.add(f'{name[:i] + name[i+1:]}.{ext}')
        variants.add(f'{name[:i] + name[i]*2 + name[i:]}.{ext}')
    variants.discard(dom)
    variants = sorted(v for v in variants if W._validate(v, 'domain'))
    contestadas = W._dig_lote(variants[:W._DNS_LOTE_MAX], 'A')
    entity.properties['typosquat_checked'] = f'{len(contestadas)} of {len(variants)}'
    vivas = {v: ips for v, ips in contestadas.items() if ips}
    propias = W._variantes_mismo_dueno(dom, vivas)   # mismo NS = registro defensivo, no ataque
    for v, ips in vivas.items():
        propia = v in propias
        d = ctx.emit('domain', v, label='defensive-registration' if propia else 'typosquat', resolves=ips[0])
        if d:
            d.tag('same-owner' if propia else 'typosquat')


@transform(input='org', outputs=('bucket',), name='buckets',
           description='Public S3/GCS/Azure buckets by organization name (F2 step 34)')
def _t_buckets(entity, ctx):
    base = re.sub(r'[^a-z0-9-]', '', entity.value.lower().replace(' ', '-').replace('_', '-'))
    if not base:
        return
    variants = [base, f'{base}-backup', f'{base}-dev', f'{base}-prod', f'{base}-staging',
                 f'{base}-assets', f'{base}-media', f'backup-{base}', f'dev-{base}', f'assets-{base}']
    # una cuenta de Azure que no existe no tiene DNS: preguntarlo en lote evita esperar cada nombre
    try:
        sin_azure = {n.split('.')[0] for n, rr in W._dig_lote([f'{b}.blob.core.windows.net' for b in variants], 'A').items() if not rr}
    except Exception:   # con Tor/proxy no hay dig: se prueba cada una por HTTP
        sin_azure = set()
    found, lock = {}, threading.Lock()
    probes = {'ok': 0}   # H4: cuantas sondas obtuvieron respuesta (no excepcion)
    def _chk(bucket):
        # Azure: la raiz de la cuenta da 400 siempre; se lista el contenedor del mismo nombre
        for url in (f'https://{bucket}.s3.amazonaws.com',
                    f'https://storage.googleapis.com/{bucket}',
                    f'https://{bucket}.blob.core.windows.net/{bucket}?restype=container&comp=list'):
            if 'windows.net' in url and bucket in sin_azure:
                continue
            try:
                r = W.SESSION.get(url, timeout=5)
            except Exception:
                continue
            # el almacen contesta en XML (o 400/404); 429, 5xx o una pagina web no dicen si existe
            xml = '<?xml' in (r.text or '')[:200]
            if not (xml or r.status_code in (400, 404)) or r.status_code == 429 or r.status_code >= 500:
                continue
            with lock:
                probes['ok'] += 1
            # 200 = open/listable (public); 403 = exists but access denied
            # (private). A non-existent name returns 404 -> NOT recorded, so the
            # bucket graph isn't inflated with names that simply don't exist.
            azure_existe = 'windows.net' in url and r.status_code == 404 and 'ContainerNotFound' in (r.text or '')
            if (xml and r.status_code in (200, 403)) or azure_existe:
                with lock:
                    found[bucket] = {'url': url, 'public': r.status_code == 200,
                                     'access': 'public' if r.status_code == 200 else 'private'}
                return
    ths = [threading.Thread(target=_chk, args=(b,)) for b in variants]
    for t in ths:
        t.start()
    limite = time.monotonic() + 30   # uno solo para todos: antes eran 15 s por nombre
    for t in ths:
        t.join(timeout=max(0, limite - time.monotonic()))
    if probes['ok'] == 0:
        raise RuntimeError('no cloud provider answered -- buckets not checked')
    entity.properties['buckets_checked'] = f'{sum(not t.is_alive() for t in ths)} of {len(ths)} names'
    with lock:
        listos = dict(found)
    for bucket, info in listos.items():
        # el nombre solo COINCIDE: cualquiera pudo crear 'acme-backup'; no es prueba de dueno
        b = ctx.emit('bucket', bucket, label=f"bucket ({info['access']})",
                     url=info['url'], publico=info['public'], access=info['access'],
                     attribution='name match only (unverified owner)')
        if b:
            b.tag('public' if info['public'] else 'private')
            b.tag('unverified-owner')


@transform(input='domain', outputs=('subdomain',), name='takeover', toca_objetivo=True,
           description='Orphaned subdomains vulnerable to takeover (CNAME to abandoned service) (F2 step 34)')
def _t_takeover(entity, ctx):
    dom = entity.value
    # H4: si crt.sh falla no podemos enumerar subdominios -> error, NUNCA "sin
    # takeover" (crt.sh rate-limitea seguido). Un 200 con 0 subdominios SI es vacio.
    r = W.SESSION.get(f'https://crt.sh/?q=%.{dom}&output=json', timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'crt.sh HTTP {r.status_code} -- subdomains not enumerated, NOT "no takeover"')
    try:
        certs = r.json()
    except Exception:
        raise RuntimeError('crt.sh returned a non-JSON body (rate limit?) -- NOT "no takeover"')
    subs = {s.strip().lstrip('*.') for cert in certs
            for s in cert.get('name_value', '').split('\n')
            if s.strip().lstrip('*.').endswith('.' + dom)}
    cnames = W._dig_lote(sorted(subs)[:W._DNS_LOTE_MAX], 'CNAME')
    if subs:
        entity.properties['takeover_checked'] = f'{len(cnames)} of {len(subs)}'
    vulnerables, lock = {}, threading.Lock()
    def _chk(sub, cname):
        for service, fp in W._TAKEOVER_FP.items():
            if service in cname:
                # registrar ANTES del fetch: si el fetch se cuelga (DNS lento) el hallazgo no se pierde
                with lock:
                    vulnerables[sub] = {'cname': cname, 'service': service, 'estado': 'POSSIBLE'}
                try:
                    # CNAME colgando (el destino ya no existe en DNS) = evidencia fuerte
                    if W._nxdomain(cname.rstrip('.')):
                        with lock:
                            vulnerables[sub].update(estado='VULNERABLE', evidencia='dangling CNAME (NXDOMAIN)')
                        return
                    if fp.lower() in W._fetch_seguro(f'http://{sub}', timeout=5).text.lower():
                        with lock:
                            vulnerables[sub].update(estado='VULNERABLE', evidencia=f'fingerprint: {fp}')
                except Exception:
                    pass
                return
    # copy_context: un hilo nuevo no hereda el alcance que rige esta corrida
    ths = [threading.Thread(target=contextvars.copy_context().run, args=(_chk, s, rr[0])) for s, rr in cnames.items() if rr]
    for t in ths:
        t.start()
    for t in ths:
        t.join(timeout=20)
    for sub, info in [(k, dict(v)) for k, v in list(vulnerables.items())]:  # hilos colgados pueden seguir escribiendo
        s = ctx.emit('subdomain', sub, label='takeover',
                       service=info['service'], cname=info['cname'], estado=info['estado'],
                       evidencia=info.get('evidencia', 'CNAME to the service only (unconfirmed)'))
        if s:
            # solo con evidencia es hallazgo; un CNAME a github.io por si solo no es vulnerable
            s.tag('takeover' if info['estado'] == 'VULNERABLE' else 'takeover-candidate')


@transform(input='domain', outputs=('ip',), name='passivedns', requires_key=True,
           description='IP history of the domain (Passive DNS via VirusTotal, key in the vault) (F2 step 34)')
def _t_passivedns(entity, ctx):
    key = W._rotating_key('virustotal') or os.environ.get('VT_API_KEY', '')
    if not key:
        raise RuntimeError('API key missing -- NOT run, this is NOT "no results"')
    d = W._get_json('VirusTotal', f'https://www.virustotal.com/api/v3/domains/{entity.value}/resolutions',
                    headers={'x-apikey': key}, params={'limit': 20}, timeout=12) or {}
    for item in d.get('data', []):
        attr = item.get('attributes', {}) or {}
        ip = attr.get('ip_address')
        if ip:
            date = attr.get('date')
            visto = (datetime.datetime.fromtimestamp(date, datetime.timezone.utc)
                     .strftime('%Y-%m-%d')) if date else ''
            ctx.emit('ip', ip, label='pdns-historical', seen=visto)


@transform(input='user', outputs=('credential', 'repo'), name='github_sec',
           description='Hardcoded secrets in commits of the user public repos (F4 step 60)')
def _t_github_sec(entity, ctx):
    # NB: sin try/except que trague -- un fallo de fuente sube al runner como 'error'
    # (regla: nunca exito silencioso). Lo ya emitido antes del fallo se conserva.
    user = entity.value
    tok = W._rotating_key('github') or os.environ.get('GITHUB_TOKEN', '')
    hdr = {'Authorization': f'token {tok}'} if tok else {}
    rr = W.SESSION.get(f'https://api.github.com/users/{user}/repos?per_page=20', headers=hdr, timeout=8)
    if rr.status_code == 404:   # no es usuario; prueba org antes de rendirse
        rr = W.SESSION.get(f'https://api.github.com/orgs/{user}/repos?per_page=20', headers=hdr, timeout=8)
    W._gh_raise_si_falla(rr, f' (repos of {user})')
    if rr.status_code == 404:
        return   # ni usuario ni org en GitHub: nada que escanear -> vacio legitimo
    repos = rr.json()
    if not isinstance(repos, list):
        return
    # H5 (auditoria 2): antes eran ~30 GET secuenciales de hasta 8s -> el transform
    # agotaba el presupuesto de run_batch y moria como 'timeout' sin reportar nada.
    # Ahora las peticiones de cada nivel van en paralelo (pool chico, cortes de 6 para
    # no disparar el abuse-limit de GitHub) y el PROCESADO sigue en orden en este hilo
    # (ctx.emit no se llama desde workers). Un fallo de fuente se re-lanza en su turno:
    # lo emitido antes se conserva y el transform queda 'error', nunca "limpio".
    from concurrent.futures import ThreadPoolExecutor
    fulls = [r.get('full_name', '') for r in repos[:10] if r.get('full_name')]
    for full in fulls:
        ctx.emit('repo', full, label='repo')
    if fulls:   # sin esto "vacio" se leia "no hay secretos en su GitHub"
        entity.properties['github_sec_scope'] = (f'only the last 3 commits (5 files each) of {len(fulls)} repos; '
                                                 'for the whole history use gitleaks or trufflehog')

    def _get(url):
        return W.SESSION.get(url, headers=hdr, timeout=8)

    with ThreadPoolExecutor(max_workers=6) as pool:
        listados = list(pool.map(
            lambda f: _get(f'https://api.github.com/repos/{f}/commits?per_page=5'), fulls))
        pares = []   # (repo, sha) en orden estable
        for full, cr in zip(fulls, listados):
            if cr.status_code == 409:   # repo vacio (sin commits): no es fallo de fuente
                continue
            W._gh_raise_si_falla(cr, f' (commits of {full})')
            if cr.status_code != 200:
                continue
            for commit in (cr.json() or [])[:3]:
                sha = commit.get('sha', '')
                if sha:
                    pares.append((full, sha))
        futs = [pool.submit(_get, f'https://api.github.com/repos/{full}/commits/{sha}')
                for full, sha in pares]
        for (full, sha), fut in zip(pares, futs):
            dr = fut.result()
            W._gh_raise_si_falla(dr, f' (commit {sha[:8]})')
            if dr.status_code != 200:
                continue
            for f in (dr.json().get('files', []) or [])[:5]:
                patch = f.get('patch', '') or ''
                filename = f.get('filename', '?')
                for linea in patch.split('\n'):
                    if not linea.startswith('+'):   # solo lineas AGREGADAS en el commit
                        continue
                    for nombre_pat, patron in W._SECRET_PATTERNS:
                        for m in re.findall(patron, linea, re.IGNORECASE):
                            val = (m if isinstance(m, str) else ':'.join(x for x in m if x)) or nombre_pat
                            if not W._secreto_creible(nombre_pat, val, linea, filename):
                                continue   # ejemplo/test/baja entropia -> no es fuga
                            # el secreto NO se guarda en claro (caso, exports, reporte): huella
                            # + enlace al commit, donde el analista puede verlo si hace falta
                            huella = W.hashlib.sha256(val.encode()).hexdigest()[:12]
                            oculto = f'{val[:4]}…{val[-4:]} (sha256:{huella})' if len(val) > 12 else f'*** (sha256:{huella})'
                            c = ctx.emit('credential', oculto, label='secret',
                                           secret_type=nombre_pat, repo=full,
                                           commit=sha[:8], archivo=filename,
                                           commit_url=f'https://github.com/{full}/commit/{sha}')
                            if c:
                                c.tag('github-secret')


@transform(input='person', outputs=(), name='person',
           description='OSINT on a person: summary (DuckDuckGo) + dorks (LinkedIn/X/GitHub...) (keyless)')
def _t_person(entity, ctx):
    from urllib.parse import quote as _q
    name = entity.value
    dorks = {'linkedin': f'"{name}" site:linkedin.com',
             'x': f'"{name}" site:twitter.com OR site:x.com',
             'contact': f'"{name}" email OR phone OR address',
             'pdf': f'"{name}" filetype:pdf',
             'github': f'"{name}" site:github.com',
             'facebook': f'"{name}" site:facebook.com'}
    entity.properties['searches'] = {k: f'https://www.google.com/search?q={_q(q)}'
                                     for k, q in dorks.items()}
    # al final: si DuckDuckGo falla lanza, pero los dorks ya quedaron guardados
    r = W.SESSION.get(f'https://api.duckduckgo.com/?q={_q(name)}&format=json&no_html=1', timeout=8)
    if r.status_code >= 400:
        raise RuntimeError(f'DuckDuckGo HTTP {r.status_code} -- no summary, could not check')
    d = r.json()
    if d.get('AbstractText'):
        entity.properties['summary'] = d['AbstractText'][:400]


@transform(input='person', outputs=('url',), name='darkweb',
           description='Dark web search (Ahmia, clearnet .onion index, no Tor) (keyless)')
def _t_darkweb(entity, ctx):
    from urllib.parse import quote as _q
    r = W.SESSION.get(f'https://ahmia.fi/search/?q={_q(entity.value)}', timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'Ahmia HTTP {r.status_code} -- could not check')
    if '/search' not in W.urlparse(r.url).path:   # rechaza la busqueda mandando a su portada
        # Ahmia no quiere programas en /search (robots.txt + token): no se le da la vuelta
        entity.properties['darkweb_search'] = f'https://ahmia.fi/search/?q={_q(entity.value)}'
        raise RuntimeError('Ahmia only lets people search -- NOT searched. Type it yourself at https://ahmia.fi')
    n = 0
    for m in re.finditer(r'<h4[^>]*><a href="([^"]+)"[^>]*>([^<]+)</a>', r.text, re.DOTALL):
        href = html.unescape(m.group(1))
        destino = parse_qs(W.urlparse(href).query).get('redirect_url')   # /search/redirect?...&redirect_url=
        ctx.emit('url', destino[0] if destino else href, label='onion', titulo=m.group(2).strip()[:80])
        n += 1
        if n >= 15:
            break


@transform(input='url', outputs=(), name='url_check', requires_key=True,
           description='URL reputation in URLhaus (abuse.ch, CC0, free key)')
def _t_url_check(entity, ctx):
    # H4: URLhaus ya exige Auth-Key (401 sin ella). 'no_results' = no catalogada (empty legitimo)
    key = W._rotating_key('abusech') or os.environ.get('ABUSECH_KEY', '')
    if not key:
        raise RuntimeError('URLhaus needs ABUSECH_KEY (free) -- the URL was NOT checked')
    r = W.SESSION.post('https://urlhaus-api.abuse.ch/v1/url/',
                     data={'url': entity.value}, headers={'Auth-Key': key}, timeout=8)
    if r.status_code != 200:
        raise RuntimeError(f'URLhaus HTTP {r.status_code} -- could not check')
    d = r.json() or {}
    qs = d.get('query_status')
    if qs == 'no_results':
        return
    if qs != 'ok':
        raise RuntimeError(f'URLhaus query_status={qs}')
    entity.properties['urlhaus'] = d.get('threat', 'listed')
    entity.tag('malicious-url')


@transform(input='url', outputs=('email',), name='render_js', toca_objetivo=True,
           description='Renders the page with a headless browser (playwright): emails from the final DOM')
def _t_render_js(entity, ctx):
    url = entity.value
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    if not W._host_publico(url):
        return
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise RuntimeError('playwright not installed -- NOT rendered') from None
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, proxy=W._playwright_proxy())
        page = browser.new_page(viewport={'width': 1280, 'height': 900})
        W._playwright_guard(page)
        page.goto(url, timeout=20000, wait_until='networkidle')
        entity.properties['render_title'] = page.title()
        html_render = page.content()
        browser.close()
    for em in list(set(re.findall(
            r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', html_render)))[:15]:
        ctx.emit('email', em, label='in-render')


@transform(input='domain', outputs=('url',), name='exposed_files', activo=True,
           description='Probes for publicly exposed sensitive files (.env, .git, backups, keys, configs). '
                       'Plain HTTP GET on public URLs — no auth, no exploitation. Run ONLY against sites '
                       'you are authorized to test')
def _t_exposed_files(entity, ctx):
    base = f'https://{entity.value}'
    try:
        W._fetch_seguro(base, timeout=8)
    except W.requests.ConnectionError:   # sin https: los sitios viejos solo tienen http
        base = f'http://{entity.value}'
    except Exception as _e:
        W.log.debug('exposed_files %s: %s', base, _e)
    ok = 0   # H4: si NINGUNA ruta obtuvo respuesta (o un WAF contesta 403/429 a todo),
             # no se reviso nada -> error. Una ruta suelta que falla solo se salta.
    for path in W._EXPOSED_PATHS:
        try:
            r = W._fetch_seguro(base + path, timeout=8)
        except Exception:
            continue
        if r.status_code in (200, 404, 410):
            ok += 1
        if r.status_code != 200:
            continue
        body = (r.text or '')[:4000]
        sig = W._EXPOSED_SIG.get(path)
        if sig:
            if not sig(body):
                continue
        elif 'text/html' in (r.headers.get('Content-Type', '') or '').lower():
            continue   # generic path returning an HTML page -> almost certainly a soft-404
        u = ctx.emit('url', base + path, label='EXPOSED file')
        if u:
            u.tag('exposed-file')
    if ok == 0:
        raise RuntimeError(f'{entity.value} did not answer on any path -- host down or WAF blocking, NOT "no exposed files"')


@transform(input='url', outputs=('credential',), name='secret_scan', toca_objetivo=True,
           description='Fetches a page and its JavaScript and flags hardcoded secrets (API keys, tokens, '
                       'private keys). Public files only — no auth, no exploitation. Values are redacted in the graph')
def _t_secret_scan(entity, ctx):
    # H4: si la pagina principal no baja -> error, no "sin secretos" (no se escaneo).
    # Los .js sueltos que fallen se saltan (best-effort, ya tenemos el HTML).
    try:
        corpus = (W._fetch_ok(entity.value, timeout=10).text or '')[:500000]
    except Exception as _e:
        raise RuntimeError(f'could not download {entity.value} -- not scanned, NOT "no secrets": {_e}')
    fuera = 0
    for src in ctx.primeros(re.findall(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', corpus), 8):
        try:
            corpus += '\n' + (W._fetch_seguro(W.urljoin(entity.value, src), timeout=8).text or '')[:300000]
        except W._alcance.FueraDeAlcance:
            fuera += 1
        except Exception:
            continue
    entity.properties.pop('secret_scan_unchecked', None)
    if fuera:
        entity.properties['secret_scan_unchecked'] = f'{fuera} script(s) on hosts out of the scope'
    seen = set()
    for label, rx in W._SECRET_RE:
        for val in rx.findall(corpus):
            val = val if isinstance(val, str) else val[0]
            if (label, val) in seen:
                continue
            seen.add((label, val))
            red = (val[:6] + '…' + val[-4:]) if len(val) > 14 else val
            c = ctx.emit('credential', f'{label}: {red}', label='exposed secret')
            if c:
                c.tag('exposed-secret')
            if len(seen) >= 30:
                return


@transform(input='file', outputs=(), name='yara_bulk', tope=610, local=True,
           description='Scans a file or folder with YARA rules from ~/.obsidian/yara/*.yar (local only, one multithreaded pass)')
def _t_yara_bulk(entity, ctx):
    import glob
    folder = os.path.abspath(entity.value)   # abs: una carpeta "-x" no se lee como flag
    if not os.path.exists(folder):
        raise RuntimeError(f'{folder} does not exist -- NOT scanned, this is NOT "no malware"')
    if not W._which('yara'):
        raise RuntimeError('yara not installed -- NOT scanned, this is NOT "no malware"')
    reglas = sorted(glob.glob(os.path.join(W.HOME, '.obsidian', 'yara', '*.yar')) + glob.glob('/etc/yara/*.yar'))
    if not reglas:
        raise RuntimeError('no YARA rules in ~/.obsidian/yara/*.yar -- NOT scanned, this is NOT "no malware"')
    # una sola pasada: yara compila las reglas UNA vez y recorre la carpeta en C con 4 hilos
    # (antes: un proceso por archivo recompilando todo, tope 200 archivos)
    out = W.run_tool(['yara', '-r', '-w', '-p', '4', *reglas, folder], timeout=600)
    W._check_tool(out)
    findings, saltados = [], 0
    for linea in out.splitlines():
        if linea.startswith('error scanning'):   # un archivo ilegible: los demas SI se escanearon
            saltados += 1
            continue
        if linea.startswith('error'):
            raise RuntimeError('yara did not compile the rules: ' + linea[:200])
        regla, _, archivo = linea.partition(' ')
        if archivo.startswith(folder):
            findings.append({'file': archivo, 'result': regla})
    if saltados:
        entity.properties['yara_no_leidos'] = saltados
        if os.path.isfile(folder):
            raise RuntimeError(f'yara no pudo leer {folder} -- NOT scanned, this is NOT "no malware"')
    if findings:
        entity.properties['yara_hallazgos'] = findings[:50]
        entity.properties['yara_total'] = len(findings)
        entity.tag('yara-match')
