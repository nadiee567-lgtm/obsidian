"""OBSIDIAN transforms — breaches, stealers, pastes, intelx, spoofing de email.

Partido del monolito obsidian_web.py (auditoria 2, H1). Se carga con
core.transforms.load_plugins desde obsidian_web, en orden de archivo (tNN_), asi
que el orden del REGISTRO es el de siempre.

`W` es el modulo obsidian_web EN VIVO: helpers y estado compartido (SESSION,
run_tool, _rotating_key, caches...) se leen en tiempo de llamada, igual que cuando
estos transforms vivian dentro del monolito (y los monkeypatch de los tests sobre
obsidian_web siguen aplicando)."""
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
        raise RuntimeError('HIBP requiere API key (configura HIBP_API_KEY) -- sin ella NO se comprobo')
    r = W.SESSION.get(
        f'https://haveibeenpwned.com/api/v3/breachedaccount/{requests.utils.quote(entity.value)}',
        timeout=8,
        headers={'hibp-api-key': hibp_key, 'User-Agent': 'OBSIDIAN-OSINT'})
    if r.status_code == 404:
        return   # no aparece en ninguna filtracion -> vacio legitimo
    if r.status_code != 200:
        raise RuntimeError(f'HIBP HTTP {r.status_code} -- no pudimos comprobar, NO "sin filtraciones"')
    for b in r.json():
        name = b.get('Name')
        if name:
            ctx.emit('org', name, label='leaked in')
    entity.tag('leaked')


@transform(input='domain', outputs=(), name='pastes_github',
           description='Domain mentions + secrets on GitHub (free token in the vault)')
def _t_pastes_github_dom(entity, ctx):
    W._pastes_github(entity)


@transform(input='email', outputs=(), name='pastes_github_email',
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
        raise RuntimeError(f'XposedOrNot HTTP {r.status_code} -- no pudimos comprobar')
    breaches = r.json().get('breaches') or []
    lista = breaches[0] if breaches and isinstance(breaches[0], list) else breaches
    for name in (lista or [])[:30]:
        if name:
            ctx.emit('org', str(name), label='leaked in')
    if lista:
        entity.tag('leaked')


@transform(input='email', outputs=(), name='stealer_hudsonrock',
           description='Did the email come from an infostealer-infected machine? (HudsonRock, keyless)')
def _t_stealer(entity, ctx):
    # H4: HudsonRock responde 200 con un mensaje "infected"/"not infected". Un no-200
    # es fallo de fuente -> 'error', no "no infectado" silencioso (falso negativo).
    r = W.SESSION.get('https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email',
                    params={'email': entity.value}, timeout=10)
    if r.status_code != 200:
        raise RuntimeError(f'HudsonRock HTTP {r.status_code} -- no pudimos comprobar')
    msg = (r.json() or {}).get('message', '')
    if 'infected by an info-stealer' in msg:
        entity.tag('stealer-infected')
        entity.properties['stealer'] = 'yes (HudsonRock)'


@transform(input='email', outputs=('org',), name='breaches',
           description='Breach aggregator: XposedOrNot + LeakCheck (keyless) + HIBP (if key), unified (F10 step 135)')
def _t_breaches(entity, ctx):
    # Agregador multi-fuente: toleramos que UNA fuente caiga (seguimos con las demas),
    # pero si NINGUNA respondio no se puede afirmar "sin filtraciones" -> 'error' (H4).
    # ok cuenta fuentes que respondieron de verdad (incluye "no encontrado" legitimo).
    email = entity.value
    fuentes = set()
    ok = 0
    try:   # XposedOrNot (keyless): 404 = sin filtraciones, 200 = con datos
        r = W.SESSION.get(f'https://api.xposedornot.com/v1/check-email/{email}', timeout=10)
        if r.status_code in (200, 404):
            ok += 1
            if r.status_code == 200:
                br = (r.json() or {}).get('breaches')
                if isinstance(br, list) and br and isinstance(br[0], list):
                    fuentes.update(b for b in br[0] if b)
    except Exception as _e:
        W.log.debug("breaches xon: %s", _e)
    try:   # LeakCheck public (keyless)
        r = W.SESSION.get('https://leakcheck.io/api/public', params={'check': email}, timeout=10)
        if r.status_code == 200:
            d = r.json() or {}
            if 'success' in d and 'error' not in d:   # respuesta valida (no error/rate-limit)
                ok += 1
                if d.get('success'):
                    for s in d.get('sources', []):
                        name = s.get('name') if isinstance(s, dict) else s
                        if name:
                            fuentes.add(name)
    except Exception as _e:
        W.log.debug("breaches leakcheck: %s", _e)
    hibp = W._rotating_key('hibp') or os.environ.get('HIBP_API_KEY', '')
    if hibp:
        try:   # HIBP (con key): 404 = limpio, 200 = con datos
            r = W.SESSION.get(f'https://haveibeenpwned.com/api/v3/breachedaccount/{email}',
                            headers={'hibp-api-key': hibp, 'User-Agent': 'OBSIDIAN'}, timeout=10)
            if r.status_code in (200, 404):
                ok += 1
                if r.status_code == 200:
                    fuentes.update(b['Name'] for b in (r.json() or []) if b.get('Name'))
        except Exception as _e:
            W.log.debug("breaches hibp: %s", _e)
    if ok == 0:
        raise RuntimeError('ninguna fuente de breaches respondio (XON/LeakCheck/HIBP) -- '
                           'no pudimos comprobar, NO "sin filtraciones"')
    if fuentes:
        entity.tag('leaked')
        entity.properties['breaches'] = sorted(fuentes)
        for f in sorted(fuentes)[:30]:
            ctx.emit('org', f, label='breach')


@transform(input='email', outputs=('url',), name='intelx', requires_key=True,
           description='Historical leak search by selector (Intelligence X, key in vault) (F10 step 134)')
def _t_intelx(entity, ctx):
    key = W._rotating_key('intelx') or os.environ.get('INTELX_KEY', '')
    if not key:
        raise RuntimeError('Intelligence X requiere INTELX_KEY -- el selector NO se comprobo')
    rs = W.SESSION.post('https://2.intelx.io/intelligent/search',
                      headers={'x-key': key, 'Content-Type': 'application/json'},
                      json={'term': entity.value, 'maxresults': 20, 'media': 0,
                            'sort': 2, 'terminate': []}, timeout=12)
    if rs.status_code != 200:
        raise RuntimeError(f'Intelligence X HTTP {rs.status_code} (search) -- no pudimos comprobar')
    sid = (rs.json() or {}).get('id')
    if not sid:
        return   # sin id de busqueda -> nada que recuperar (empty legitimo)
    rr = W.SESSION.get('https://2.intelx.io/intelligent/search/result',
                     headers={'x-key': key}, params={'id': sid}, timeout=12)
    if rr.status_code != 200:
        raise RuntimeError(f'Intelligence X HTTP {rr.status_code} (result) -- no pudimos comprobar')
    for rec in ((rr.json() or {}).get('records', []))[:20]:
        sysid = rec.get('systemid')
        if sysid:
            ctx.emit('url', f'https://intelx.io/?did={sysid}', label='intelx',
                       name=(rec.get('name') or '')[:120], bucket=rec.get('bucket', ''))


@transform(input='email', outputs=('url',), name='pastes',
           description='Paste monitoring: psbdmp + dorks to Pastebin/Ghostbin/etc (keyless) (F10 step 133)')
def _t_pastes(entity, ctx):
    from urllib.parse import quote as _q
    q = entity.value
    try:
        d = W.SESSION.get(f'https://psbdmp.ws/api/v3/search/{_q(q)}', timeout=8).json() or {}
        for p in (d.get('data') or [])[:10]:
            pid = p.get('id')
            if pid:
                ctx.emit('url', f'https://pastebin.com/{pid}', label='paste', source='psbdmp')
    except Exception as _e:
        W.log.debug("psbdmp unavailable: %s", _e)
    entity.properties['paste_searches'] = [
        f'https://www.google.com/search?q={_q(f"{q} site:{sitio}")}'
        for sitio in ('pastebin.com', 'ghostbin.com', 'rentry.co', 'justpaste.it')]


@transform(input='domain', outputs=(), name='stealer_domain',
           description='Domain exposure in stealer logs (infected employees/users, HudsonRock keyless) (F10 step 132)')
def _t_stealer_domain(entity, ctx):
    # H4: un no-200 de HudsonRock es fallo de fuente -> 'error', no "0 infectados".
    r = W.SESSION.get('https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain',
                    params={'domain': entity.value}, timeout=10)
    if r.status_code != 200:
        raise RuntimeError(f'HudsonRock HTTP {r.status_code} -- no pudimos comprobar')
    d = r.json() or {}
    data = d.get('data', d) or {}
    emp = data.get('employees') or data.get('total_employees') or 0
    usr = data.get('users') or data.get('total_users') or 0
    if isinstance(emp, dict):
        emp = emp.get('total', 0)
    if isinstance(usr, dict):
        usr = usr.get('total', 0)
    if emp or usr:
        entity.properties['stealer_employees'] = emp
        entity.properties['stealer_users'] = usr
        entity.tag('stealer-exposed')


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
    entity.properties['spf'] = r['spf']
    entity.properties['dmarc'] = r['dmarc']
    entity.properties['dmarc_policy'] = r['dmarc_policy']
    if r['reasons']:
        entity.properties['spoofable_reasons'] = r['reasons']
        entity.tag('spoofable')
