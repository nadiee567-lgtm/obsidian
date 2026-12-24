"""OBSIDIAN transforms — imagen inversa, telefono, typosquatting, buckets, takeover, passive DNS, github_sec, persona, darkweb, render, archivos expuestos, secretos, yara.

Partido del monolito obsidian_web.py (auditoria 2, H1). Se carga con
core.transforms.load_plugins desde obsidian_web, en orden de archivo (tNN_), asi
que el orden del REGISTRO es el de siempre.

`W` es el modulo obsidian_web EN VIVO: helpers y estado compartido (SESSION,
run_tool, _rotating_key, caches...) se leen en tiempo de llamada, igual que cuando
estos transforms vivian dentro del monolito (y los monkeypatch de los tests sobre
obsidian_web siguen aplicando)."""
import sys
import datetime
import os
import re
import subprocess
import threading
from core.transforms import transform
from core.imagen import reverse_links, facial_links

W = sys.modules.get('obsidian_web') or sys.modules['__main__']


@transform(input='url', outputs=('url',), name='reverse_image',
           description='Reverse image search in Yandex/Google/TinEye/Bing (F9, keyless)')
def _t_reverse_image(entity, ctx):
    for motor, enlace in reverse_links(entity.value).items():
        ctx.emit('url', enlace, label=f'reverse:{motor}', engine=motor)


@transform(input='url', outputs=('url',), name='facial_search',
           description='Facial recognition: Yandex (by URL) + FaceCheck/PimEyes (manual upload) (F9)')
def _t_busqueda_facial(entity, ctx):
    for motor, info in facial_links(entity.value).items():
        ctx.emit('url', info['url'], label=f'facial:{motor}', engine=motor, mode=info['modo'])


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
    if key:
        try:
            r = W.SESSION.get('http://apilayer.net/api/validate',
                            params={'access_key': key, 'number': limpio}, timeout=8)
            d = r.json() or {}
            if d.get('valid'):
                entity.properties['carrier'] = d.get('carrier', '')
                entity.properties['line_type'] = d.get('line_type', '')
                if d.get('country_name'):
                    ctx.emit('country', d['country_name'], label='country')
        except Exception as _e:
            W.log.debug("numverify unavailable: %s", _e)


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
    registered, lock = {}, threading.Lock()
    def _chk(v):
        out = W.run_tool(['dig', v, 'A', '+short'], timeout=4)
        ip = next((l.strip() for l in out.splitlines()
                   if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', l.strip())), None)
        if ip:
            with lock:
                registered[v] = ip
    ths = [threading.Thread(target=_chk, args=(v,)) for v in list(variants)[:25]]
    for t in ths:
        t.start()
    for t in ths:
        t.join(timeout=12)
    for v, ip in registered.items():
        d = ctx.emit('domain', v, label='typosquat', resuelve=ip)
        if d:
            d.tag('typosquat')


@transform(input='org', outputs=('bucket',), name='buckets',
           description='Public S3/GCS/Azure buckets by organization name (F2 step 34)')
def _t_buckets(entity, ctx):
    base = re.sub(r'[^a-z0-9-]', '', entity.value.lower().replace(' ', '-').replace('_', '-'))
    if not base:
        return
    variants = [base, f'{base}-backup', f'{base}-dev', f'{base}-prod', f'{base}-staging',
                 f'{base}-assets', f'{base}-media', f'backup-{base}', f'dev-{base}', f'assets-{base}']
    found, lock = {}, threading.Lock()
    probes = {'ok': 0}   # H4: cuantas sondas obtuvieron respuesta (no excepcion)
    def _chk(bucket):
        for url in (f'https://{bucket}.s3.amazonaws.com',
                    f'https://storage.googleapis.com/{bucket}',
                    f'https://{bucket}.blob.core.windows.net'):
            try:
                r = W.SESSION.get(url, timeout=5)
            except Exception:
                continue
            with lock:
                probes['ok'] += 1
            # 200 = open/listable (public); 403 = exists but access denied
            # (private). A non-existent name returns 404 -> NOT recorded, so the
            # bucket graph isn't inflated with names that simply don't exist.
            if r.status_code in (200, 403):
                with lock:
                    found[bucket] = {'url': url, 'public': r.status_code == 200,
                                     'access': 'public' if r.status_code == 200 else 'private'}
                return
    ths = [threading.Thread(target=_chk, args=(b,)) for b in variants]
    for t in ths:
        t.start()
    for t in ths:
        t.join(timeout=15)
    if probes['ok'] == 0:
        raise RuntimeError('ningun proveedor de nube respondio -- no se pudo comprobar buckets')
    for bucket, info in found.items():
        b = ctx.emit('bucket', bucket, label=f"bucket ({info['access']})",
                     url=info['url'], publico=info['public'], access=info['access'])
        if b:
            b.tag('public' if info['public'] else 'private')


@transform(input='domain', outputs=('subdomain',), name='takeover',
           description='Orphaned subdomains vulnerable to takeover (CNAME to abandoned service) (F2 step 34)')
def _t_takeover(entity, ctx):
    dom = entity.value
    # H4: si crt.sh falla no podemos enumerar subdominios -> error, NUNCA "sin
    # takeover" (crt.sh rate-limitea seguido). Un 200 con 0 subdominios SI es vacio.
    r = W.SESSION.get(f'https://crt.sh/?q=%.{dom}&output=json', timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'crt.sh HTTP {r.status_code} -- no se enumeraron subdominios, no "sin takeover"')
    try:
        certs = r.json()
    except Exception:
        raise RuntimeError('crt.sh devolvio cuerpo no-JSON (posible rate-limit) -- no "sin takeover"')
    subs = {s.strip().lstrip('*.') for cert in certs
            for s in cert.get('name_value', '').split('\n')
            if s.strip().lstrip('*.').endswith(dom) and s.strip().lstrip('*.') != dom}
    vulnerables, lock = {}, threading.Lock()
    def _chk(sub):
        cname = W.run_tool(['dig', sub, 'CNAME', '+short'], timeout=4).strip()
        if not cname:
            return
        for service, fp in W._TAKEOVER_FP.items():
            if service in cname:
                # registrar ANTES del fetch: si el fetch se cuelga (DNS lento) el hallazgo no se pierde
                with lock:
                    vulnerables[sub] = {'cname': cname, 'service': service, 'estado': 'POSSIBLE'}
                try:
                    if fp.lower() in W._fetch_seguro(f'http://{sub}', timeout=5).text.lower():
                        with lock:
                            vulnerables[sub]['estado'] = 'VULNERABLE'
                except Exception:
                    pass
                return
    ths = [threading.Thread(target=_chk, args=(s,)) for s in list(subs)[:20]]
    for t in ths:
        t.start()
    for t in ths:
        t.join(timeout=20)
    for sub, info in [(k, dict(v)) for k, v in list(vulnerables.items())]:  # hilos colgados pueden seguir escribiendo
        s = ctx.emit('subdomain', sub, label='takeover',
                       service=info['service'], cname=info['cname'], estado=info['estado'])
        if s:
            s.tag('takeover')


@transform(input='domain', outputs=('ip',), name='passivedns', requires_key=True,
           description='IP history of the domain (Passive DNS via VirusTotal, key in the vault) (F2 step 34)')
def _t_passivedns(entity, ctx):
    key = W._rotating_key('virustotal') or os.environ.get('VT_API_KEY', '')
    if not key:
        raise RuntimeError('falta la API key -- NO se corrio, no es "sin resultados"')
    try:
        r = W.SESSION.get(f'https://www.virustotal.com/api/v3/domains/{entity.value}/resolutions',
                        headers={'x-apikey': key}, params={'limit': 20}, timeout=12)
        for item in (r.json() or {}).get('data', []):
            attr = item.get('attributes', {}) or {}
            ip = attr.get('ip_address')
            if ip:
                date = attr.get('date')
                visto = (datetime.datetime.fromtimestamp(date, datetime.timezone.utc)
                         .strftime('%Y-%m-%d')) if date else ''
                ctx.emit('ip', ip, label='pdns-historical', seen=visto)
    except Exception as _e:
        W.log.debug("passivedns unavailable: %s", _e)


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
    W._gh_raise_si_falla(rr, f' (repos de {user})')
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

    def _get(url):
        return W.SESSION.get(url, headers=hdr, timeout=8)

    with ThreadPoolExecutor(max_workers=6) as pool:
        listados = list(pool.map(
            lambda f: _get(f'https://api.github.com/repos/{f}/commits?per_page=5'), fulls))
        pares = []   # (repo, sha) en orden estable
        for full, cr in zip(fulls, listados):
            W._gh_raise_si_falla(cr, f' (commits de {full})')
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
                            c = ctx.emit('credential', val[:60], label='secret',
                                           secret_type=nombre_pat, repo=full,
                                           commit=sha[:8], archivo=filename)
                            if c:
                                c.tag('github-secret')


@transform(input='person', outputs=(), name='person',
           description='OSINT on a person: summary (DuckDuckGo) + dorks (LinkedIn/X/GitHub...) (keyless)')
def _t_person(entity, ctx):
    from urllib.parse import quote as _q
    name = entity.value
    try:
        d = W.SESSION.get(f'https://api.duckduckgo.com/?q={_q(name)}&format=json&no_html=1', timeout=8).json()
        if d.get('AbstractText'):
            entity.properties['summary'] = d['AbstractText'][:400]
    except Exception as _e:
        W.log.debug("person ddg: %s", _e)
    dorks = {'linkedin': f'"{name}" site:linkedin.com',
             'x': f'"{name}" site:twitter.com OR site:x.com',
             'contact': f'"{name}" email OR phone OR address',
             'pdf': f'"{name}" filetype:pdf',
             'github': f'"{name}" site:github.com',
             'facebook': f'"{name}" site:facebook.com'}
    entity.properties['searches'] = {k: f'https://www.google.com/search?q={_q(q)}'
                                     for k, q in dorks.items()}


@transform(input='person', outputs=('url',), name='darkweb',
           description='Dark web search (Ahmia, clearnet .onion index, no Tor) (keyless)')
def _t_darkweb(entity, ctx):
    from urllib.parse import quote as _q
    try:
        r = W.SESSION.get(f'https://ahmia.fi/search/?q={_q(entity.value)}', timeout=12)
        n = 0
        for m in re.finditer(r'<h4[^>]*><a href="([^"]+)"[^>]*>([^<]+)</a>', r.text, re.DOTALL):
            ctx.emit('url', m.group(1), label='onion', titulo=m.group(2).strip()[:80])
            n += 1
            if n >= 15:
                break
    except Exception as _e:
        W.log.debug("darkweb ahmia: %s", _e)


@transform(input='url', outputs=(), name='url_check',
           description='URL reputation in URLhaus (abuse.ch, CC0, keyless)')
def _t_url_check(entity, ctx):
    try:
        d = W.SESSION.post('https://urlhaus-api.abuse.ch/v1/url/',
                         data={'url': entity.value}, timeout=8).json() or {}
        if d.get('query_status') == 'ok':
            entity.properties['urlhaus'] = d.get('threat', 'listed')
            entity.tag('malicious-url')
    except Exception as _e:
        W.log.debug("url_check urlhaus: %s", _e)


@transform(input='url', outputs=('email',), name='render_js',
           description='Renders the page with a headless browser (playwright): emails from the final DOM')
def _t_render_js(entity, ctx):
    url = entity.value
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    if not W._public_url(url):
        return
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page(viewport={'width': 1280, 'height': 900})
            page.goto(url, timeout=20000, wait_until='networkidle')
            entity.properties['render_title'] = page.title()
            html_render = page.content()
            browser.close()
        for em in list(set(re.findall(
                r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', html_render)))[:15]:
            ctx.emit('email', em, label='in-render')
    except Exception as _e:
        W.log.debug("render_js: %s", _e)


@transform(input='domain', outputs=('url',), name='exposed_files',
           description='Probes for publicly exposed sensitive files (.env, .git, backups, keys, configs). '
                       'Plain HTTP GET on public URLs — no auth, no exploitation. Run ONLY against sites '
                       'you are authorized to test')
def _t_exposed_files(entity, ctx):
    base = f'https://{entity.value}'
    ok = 0   # H4: si NINGUNA ruta obtuvo respuesta, el host esta caido -> error,
             # no "sin archivos expuestos". Una ruta suelta que falla solo se salta.
    for path in W._EXPOSED_PATHS:
        try:
            r = W._fetch_seguro(base + path, timeout=8)
        except Exception:
            continue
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
        raise RuntimeError(f'{entity.value} no respondio en ninguna ruta -- host caido, no "sin archivos expuestos"')


@transform(input='url', outputs=('credential',), name='secret_scan',
           description='Fetches a page and its JavaScript and flags hardcoded secrets (API keys, tokens, '
                       'private keys). Public files only — no auth, no exploitation. Values are redacted in the graph')
def _t_secret_scan(entity, ctx):
    # H4: si la pagina principal no baja -> error, no "sin secretos" (no se escaneo).
    # Los .js sueltos que fallen se saltan (best-effort, ya tenemos el HTML).
    try:
        corpus = (W._fetch_seguro(entity.value, timeout=10).text or '')[:500000]
    except Exception as _e:
        raise RuntimeError(f'no se pudo bajar {entity.value} -- no se escaneo, no "sin secretos": {_e}')
    for src in re.findall(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', corpus)[:8]:
        try:
            corpus += '\n' + (W._fetch_seguro(W.urljoin(entity.value, src), timeout=8).text or '')[:300000]
        except Exception:
            continue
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


@transform(input='file', outputs=(), name='yara_bulk', local=True,
           description='Scans a folder with YARA rules from ~/.obsidian/yara/*.yar (local only, one multithreaded pass)')
def _t_yara_bulk(entity, ctx):
    import glob
    folder = os.path.abspath(entity.value)   # abs: una carpeta "-x" no se lee como flag
    if not os.path.isdir(folder):
        return   # no es una carpeta escaneable (vacio legitimo)
    if not W._which('yara'):
        raise RuntimeError('yara no instalado -- NO se escaneo, no es "sin malware"')
    reglas = sorted(glob.glob(os.path.join(W.HOME, '.obsidian', 'yara', '*.yar')) + glob.glob('/etc/yara/*.yar'))
    if not reglas:
        raise RuntimeError('sin reglas YARA en ~/.obsidian/yara/*.yar -- NO se escaneo, no es "sin malware"')
    # una sola pasada: yara compila las reglas UNA vez y recorre la carpeta en C con 4 hilos
    # (antes: un proceso por archivo recompilando todo, tope 200 archivos)
    out = W.run_tool(['yara', '-r', '-w', '-p', '4', *reglas, folder], timeout=600)
    W._check_tool(out)
    if out.startswith('error'):
        raise RuntimeError('yara no compilo las reglas: ' + out.splitlines()[0][:200])
    findings = []
    for linea in out.splitlines():
        regla, _, archivo = linea.partition(' ')
        if archivo.startswith(folder):
            findings.append({'file': archivo, 'result': regla})
    if findings:
        entity.properties['yara_hallazgos'] = findings[:50]
        entity.properties['yara_total'] = len(findings)
        entity.tag('yara-match')
