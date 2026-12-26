"""OBSIDIAN transforms — breaches, stealers, pastes, intelx, spoofing de email.

Partido del monolito obsidian_web.py (auditoria 2, H1). Se carga con
core.transforms.load_plugins desde obsidian_web, en orden de archivo (tNN_), asi
que el orden del REGISTRO es el de siempre.

`W` es el modulo obsidian_web EN VIVO: helpers y estado compartido (SESSION,
run_tool, _rotating_key, caches...) se leen en tiempo de llamada, igual que cuando
estos transforms vivian dentro del monolito (y los monkeypatch de los tests sobre
obsidian_web siguen aplicando)."""
import re
import sys
import os
import requests
from core.transforms import transform

W = sys.modules.get('obsidian_web') or sys.modules['__main__']


@transform(input='email', outputs=('org',), name='email_breaches', requires_key=True,
           description='Breaches the email appeared in (HIBP; requires a real HIBP_API_KEY)')
def _t_email_breaches(entity, ctx):
    # Sin try/except que trague: un fallo de fuente sube como 'error' (H4). En HIBP
    # un 404 = email NO comprometido (limpio legitimo); 401/429/5xx = no pudimos
    # comprobar -> jamas se pinta como "sin filtraciones".
    hibp_key = W._rotating_key('hibp') or os.environ.get('HIBP_API_KEY', '')
    if not hibp_key:
        raise RuntimeError('HIBP needs an API key (set HIBP_API_KEY) -- without it this was NOT checked')
    r = W.SESSION.get(
        f'https://haveibeenpwned.com/api/v3/breachedaccount/{requests.utils.quote(entity.value)}',
        timeout=8,
        headers={'hibp-api-key': hibp_key, 'User-Agent': 'OBSIDIAN-OSINT'})
    if r.status_code == 404:
        return   # no aparece en ninguna filtracion -> vacio legitimo
    if r.status_code != 200:
        raise RuntimeError(f'HIBP HTTP {r.status_code} -- could not check, NOT "no breaches"')
    for b in r.json():
        name = b.get('Name')
        if name:
            ctx.emit('org', name, label='leaked in')
    entity.tag('leaked')


@transform(input='domain', outputs=(), name='pastes_github', requires_key=True,
           description='Domain mentions + secrets on GitHub (free token in the vault)')
def _t_pastes_github_dom(entity, ctx):
    W._pastes_github(entity)


@transform(input='email', outputs=(), name='pastes_github_email', requires_key=True,
           description='Email mentions in public GitHub code (free token in the vault)')
def _t_pastes_github_email(entity, ctx):
    W._pastes_github(entity)


@transform(input='email', outputs=('org',), name='breaches_xon',
           description='Breaches the email appeared in (XposedOrNot, keyless)')
def _t_breaches_xon(entity, ctx):
    # H4: 404 = email no encontrado en filtraciones (limpio legitimo); otro no-200
    # = fallo de fuente -> 'error', nunca "sin filtraciones" silencioso.
    r = W.SESSION.get(f'https://api.xposedornot.com/v1/check-email/{requests.utils.quote(entity.value)}',
                    timeout=10)
    if r.status_code == 404:
        return
    if r.status_code != 200:
        raise RuntimeError(f'XposedOrNot HTTP {r.status_code} -- could not check')
    breaches = r.json().get('breaches') or []
    lista = breaches[0] if breaches and isinstance(breaches[0], list) else breaches
    for name in ctx.primeros(lista or [], 30):
        if name:
            ctx.emit('org', str(name), label='leaked in')
    if lista:
        entity.tag('leaked')


@transform(input='email', outputs=(), name='stealer_hudsonrock',
           description='Did the email come from an infostealer-infected machine? (HudsonRock, keyless)')
def _t_stealer(entity, ctx):
    # H4: HudsonRock responde 200 con la lista `stealers`. El `message` no sirve: el del
    # email limpio tambien dice "infected by an info-stealer" ("is not associated..."). Un no-200
    # es fallo de fuente -> 'error', no "no infectado" silencioso (falso negativo).
    r = W.SESSION.get('https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email',
                    params={'email': entity.value}, timeout=10)
    if r.status_code != 200:
        raise RuntimeError(f'HudsonRock HTTP {r.status_code} -- could not check')
    d = r.json() or {}
    if 'stealers' not in d:
        raise RuntimeError('HudsonRock: 200 answer without field stealers')
    if d['stealers']:
        entity.tag('stealer-infected')
        entity.properties['stealer'] = 'yes (HudsonRock)'


@transform(input='email', outputs=('org',), name='breaches',
           description='Breach aggregator: XposedOrNot + LeakCheck (keyless) + HIBP (if key), unified (F10 step 135)')
def _t_breaches(entity, ctx):
    # Agregador multi-fuente: toleramos que UNA fuente caiga (seguimos con las demas),
    # pero si NINGUNA respondio no se puede afirmar "sin filtraciones" -> 'error' (H4).
    # ok cuenta fuentes que respondieron de verdad (incluye "no encontrado" legitimo).
    from urllib.parse import quote
    email = entity.value
    fuentes = set()
    ok = 0
    caidas = []   # fuentes que NO contestaron: "limpio" solo vale para las que si
    try:   # XposedOrNot (keyless): 404 = sin filtraciones, 200 = con datos
        r = W.SESSION.get(f'https://api.xposedornot.com/v1/check-email/{quote(email, safe="@")}', timeout=10)
        if r.status_code not in (200, 404):
            caidas.append('XposedOrNot')
        if r.status_code in (200, 404):
            if r.status_code == 200:
                br = (r.json() or {}).get('breaches')
                if isinstance(br, list) and br and isinstance(br[0], list):
                    fuentes.update(b for b in br[0] if b)
            ok += 1   # despues de leerlo: un 200 que no es JSON no es "sin filtraciones"
    except Exception as _e:
        caidas.append('XposedOrNot')
        W.log.debug("breaches xon: %s", _e)
    try:   # LeakCheck public (keyless)
        r = W.SESSION.get('https://leakcheck.io/api/public', params={'check': email}, timeout=10)
        if r.status_code == 200:
            d = r.json() or {}
            # "no encontrado" llega como 200 {success:false, error:'Not found'}: es respuesta valida
            no_hallado = str(d.get('error', '')).lower() == 'not found'
            if 'success' in d and ('error' not in d or no_hallado):
                ok += 1
            else:
                caidas.append('LeakCheck')
            if d.get('success'):
                for s in d.get('sources', []):
                    name = s.get('name') if isinstance(s, dict) else s
                    if name:
                        fuentes.add(name)
        else:
            caidas.append('LeakCheck')
    except Exception as _e:
        caidas.append('LeakCheck')
        W.log.debug("breaches leakcheck: %s", _e)
    hibp = W._rotating_key('hibp') or os.environ.get('HIBP_API_KEY', '')
    if hibp:
        try:   # HIBP (con key): 404 = limpio, 200 = con datos
            r = W.SESSION.get(f'https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email, safe="@")}',
                            headers={'hibp-api-key': hibp, 'User-Agent': 'OBSIDIAN'}, timeout=10)
            if r.status_code in (200, 404):
                if r.status_code == 200:
                    fuentes.update(b['Name'] for b in (r.json() or []) if b.get('Name'))
                ok += 1
            else:
                caidas.append('HIBP')
        except Exception as _e:
            caidas.append('HIBP')
            W.log.debug("breaches hibp: %s", _e)
    if ok == 0:
        raise RuntimeError('no breach source answered (XON/LeakCheck/HIBP) -- '
                           'could not check, NOT "no breaches"')
    if caidas:
        entity.properties['breach_sources_failed'] = sorted(set(caidas))
    # '500px' (XposedOrNot) y '500px.com' (LeakCheck) son la misma filtracion
    unicas = {}
    for f in sorted(fuentes, key=lambda f: (len(f), f)):
        unicas.setdefault(re.sub(r'\.[a-z]{2,4}$', '', f.lower()), f)
    fuentes = set(unicas.values())
    if fuentes:
        entity.tag('leaked')
        entity.properties['breaches'] = sorted(fuentes)
        for f in ctx.primeros(fuentes, 30):
            ctx.emit('org', f, label='breach')


@transform(input='email', outputs=('url',), name='intelx', requires_key=True,
           description='Historical leak search by selector (Intelligence X, key in vault) (F10 step 134)')
def _t_intelx(entity, ctx):
    key = W._rotating_key('intelx') or os.environ.get('INTELX_KEY', '')
    if not key:
        raise RuntimeError('Intelligence X needs INTELX_KEY -- the selector was NOT checked')
    rs = W.SESSION.post('https://2.intelx.io/intelligent/search',
                      headers={'x-key': key, 'Content-Type': 'application/json'},
                      json={'term': entity.value, 'maxresults': 20, 'media': 0,
                            'sort': 2, 'terminate': []}, timeout=12)
    if rs.status_code != 200:
        raise RuntimeError(f'Intelligence X HTTP {rs.status_code} (search) -- could not check')
    sid = (rs.json() or {}).get('id')
    if not sid:
        raise RuntimeError('Intelligence X returned no search id -- could not check')
    # status: 0 = resultados, 1 = terminado, 2 = id no existe, 3 = aun buscando. Antes se
    # leia una sola vez: con 3 (lo normal al principio) salia "sin filtraciones" falso
    import time as _t
    records = []
    for intento in range(6):
        rr = W.SESSION.get('https://2.intelx.io/intelligent/search/result',
                         headers={'x-key': key}, params={'id': sid}, timeout=12)
        if rr.status_code != 200:
            raise RuntimeError(f'Intelligence X HTTP {rr.status_code} (result) -- could not check')
        d = rr.json() or {}
        records += d.get('records') or []
        st = d.get('status')
        if st == 2:
            raise RuntimeError('Intelligence X: the search expired (status 2) -- could not check')
        if st in (0, 1) and (st == 1 or len(records) >= 20):
            break
        if st == 3 and intento < 5:
            _t.sleep(1.5)
            continue
        if st == 3:
            raise RuntimeError('Intelligence X is still searching (status 3) -- incomplete result, NOT "clean"')
    for rec in ctx.primeros(records, 20):
        sysid = rec.get('systemid')
        if sysid:
            ctx.emit('url', f'https://intelx.io/?did={sysid}', label='intelx',
                       name=(rec.get('name') or '')[:120], bucket=rec.get('bucket', ''))


@transform(input='email', outputs=(), name='pastes',
           description='Paste search dorks: Pastebin/Ghostbin/Rentry/JustPaste (keyless) (F10 step 133)')
def _t_pastes(entity, ctx):
    from urllib.parse import quote as _q
    q = entity.value
    entity.properties['paste_searches'] = [
        f'https://www.google.com/search?q={_q(f"{q} site:{sitio}")}'
        for sitio in ('pastebin.com', 'ghostbin.com', 'rentry.co', 'justpaste.it')]


@transform(input='email', outputs=(), name='email_spoofable',
           description='Spoofing risk of the email domain: SPF policy + DMARC enforcement')
def _t_email_spoofable(entity, ctx):
    """Spoofable = un tercero puede mandar correo con From: @dominio y llegar.
    SPF solo valida el remitente de sobre; lo que protege el From: visible es DMARC
    con p=quarantine|reject. Asi que: SPF ausente/debil (+all, ?all) O DMARC
    ausente/p=none -> 'spoofable'. Si dig falla -> el runner marca error (no se
    comprobo; antes eso SOBRE-reportaba 'spoofable')."""
    domain = entity.value.split('@')[-1]
    if not domain:
        return
    r = W._spoof_eval(domain)
    # sin SPF ni DMARC puede ser que el dominio ni exista: no hay politica que evaluar
    if (r['spf'], r['dmarc']) == ('NOT CONFIGURED',) * 2 and W._nxdomain(domain) and not W._dig(domain, 'MX'):
        entity.properties['email_domain'] = 'does not exist in DNS: the address cannot receive mail'
        entity.tag('no-dns')
        return
    entity.properties['spf'] = r['spf']
    entity.properties['dmarc'] = r['dmarc']
    entity.properties['dmarc_policy'] = r['dmarc_policy']
    if r['reasons']:
        entity.properties['spoofable_reasons'] = r['reasons']
        entity.tag('spoofable')
