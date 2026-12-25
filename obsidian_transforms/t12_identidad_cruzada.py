"""OBSIDIAN transforms -- identidad cruzada (keyless): Keybase (pruebas criptograficas
de que la misma persona controla otras cuentas y dominios), Wikipedia y Lichess.

Las cuentas probadas se emiten como `user` enlazadas al original: la resolucion de
identidad (core/identidad.py) las agrupa por el enlace del grafo.
Contrato H4: fuente caida -> LANZA; vacio solo si se comprobo."""
import re
import sys
import datetime

from core.transforms import transform

W = sys.modules.get('obsidian_web') or sys.modules['__main__']

_HANDLE = re.compile(r'[A-Za-z0-9_.-]{1,64}')


def _perfil_url(ctx, url, label='profile'):
    if url and url.startswith(('https://', 'http://')):
        ctx.emit('url', url, label=label)


@transform(input='user', outputs=('user', 'domain', 'person', 'url'), name='keybase_user',
           description='Keybase account (keyless): VERIFIED proofs that the same person owns Twitter / GitHub / '
                       'Reddit / HN accounts and domains, plus full name and location')
def _t_keybase_user(entity, ctx):
    if not _HANDLE.fullmatch(entity.value):
        return
    d = W._get_json('Keybase', 'https://keybase.io/_/api/1.0/user/lookup.json',
                    params={'usernames': entity.value, 'fields': 'basics,profile,proofs_summary'}, timeout=12) or {}
    if (d.get('status') or {}).get('code') not in (0, None):
        raise RuntimeError(f"Keybase status {d['status']} -- no pudimos comprobar")
    u = (d.get('them') or [None])[0]
    if not u:
        return
    perfil = u.get('profile') or {}
    _perfil_url(ctx, f'https://keybase.io/{entity.value}')
    if (perfil.get('full_name') or '').strip():
        ctx.emit('person', perfil['full_name'].strip()[:80], label='keybase name')
    entity.properties.update({k: v for k, v in {
        'keybase_ubicacion': perfil.get('location'), 'keybase_bio': (perfil.get('bio') or '')[:200] or None,
        'keybase_desde': datetime.datetime.fromtimestamp(u['basics']['ctime'], datetime.timezone.utc).strftime('%Y-%m-%d')
        if (u.get('basics') or {}).get('ctime') else None}.items() if v})
    pruebas = 0
    for p in ((u.get('proofs_summary') or {}).get('all') or []):
        if p.get('state') != 1:            # solo pruebas vigentes (verificadas)
            continue
        tipo, nombre = p.get('proof_type'), (p.get('nametag') or '').strip()
        if not nombre:
            continue
        pruebas += 1
        if tipo in ('dns', 'generic_web_site'):
            dom = re.sub(r'^https?://', '', nombre).split('/')[0].lower()
            ctx.emit('domain' if dom.count('.') == 1 else 'subdomain', dom, label='keybase proof')
        elif _HANDLE.fullmatch(nombre) and nombre.lower() != entity.value.lower():
            ctx.emit('user', nombre, label=f'keybase proof: {tipo}')
        _perfil_url(ctx, p.get('service_url'), label=f'keybase proof: {tipo}')
    entity.properties['keybase_pruebas'] = pruebas


@transform(input='user', outputs=('url',), name='wikipedia_user',
           description='English Wikipedia account (MediaWiki API, keyless): edit count, registration, blocks. '
                       'Wikipedia names are case-sensitive: check wikipedia_nombre is the account you mean')
def _t_wikipedia_user(entity, ctx):
    if not re.fullmatch(r'[^#<>\[\]|{}/@:]{1,85}', entity.value):
        return
    d = W._get_json('Wikipedia', 'https://en.wikipedia.org/w/api.php', params={
        'action': 'query', 'list': 'users', 'ususers': entity.value,
        'usprop': 'editcount|registration|blockinfo', 'format': 'json'}, timeout=12,
        # la politica de Wikimedia exige un UA descriptivo: con UA de navegador generico da 429
        headers={'User-Agent': 'OBSIDIAN-OSINT/2.0 (open-source OSINT framework)'}) or {}
    users = ((d.get('query') or {}).get('users')) or []
    if not users:
        raise RuntimeError('Wikipedia: respuesta sin usuarios -- no pudimos comprobar')
    u = users[0]
    if 'missing' in u or 'invalid' in u:
        return
    nombre = u.get('name') or entity.value
    _perfil_url(ctx, 'https://en.wikipedia.org/wiki/Special:Contributions/' + nombre.replace(' ', '_'),
                label='wikipedia contributions')
    entity.properties.update({k: v for k, v in {
        # OBSIDIAN guarda los user en minusculas y MediaWiki distingue mayusculas salvo la 1a
        # letra: el nombre exacto deja ver si es la cuenta que buscabas o un homonimo
        'wikipedia_nombre': nombre,
        'wikipedia_ediciones': u.get('editcount'), 'wikipedia_desde': (u.get('registration') or '')[:10] or None,
        'wikipedia_bloqueado': bool(u.get('blockid')) or None}.items() if v is not None})


@transform(input='user', outputs=('url', 'person'), name='lichess_user',
           description='Lichess account (public API, keyless): real name, bio links, created')
def _t_lichess_user(entity, ctx):
    if not re.fullmatch(r'[A-Za-z0-9_-]{2,30}', entity.value):
        return
    r = W.SESSION.get(f'https://lichess.org/api/user/{entity.value}', timeout=10)
    if r.status_code == 404:
        return
    if r.status_code != 200:
        raise RuntimeError(f'Lichess HTTP {r.status_code} -- no pudimos comprobar')
    d = r.json() or {}
    if d.get('disabled') or d.get('closed'):
        entity.properties['lichess_cerrada'] = True
        return
    perfil = d.get('profile') or {}
    _perfil_url(ctx, d.get('url') or f'https://lichess.org/@/{entity.value}')
    real = (perfil.get('realName') or ' '.join(x for x in (perfil.get('firstName'), perfil.get('lastName')) if x)).strip()
    if real and real.lower() != entity.value.lower():
        ctx.emit('person', real[:80], label='lichess real name')
    for link in (perfil.get('links') or '').split()[:10]:
        link = link if link.startswith(('http://', 'https://')) else 'https://' + link
        if re.fullmatch(r'https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(/\S*)?', link):
            ctx.emit('url', link, label='lichess bio link')
    if d.get('createdAt'):
        entity.properties['lichess_desde'] = datetime.datetime.fromtimestamp(d['createdAt'] / 1000, datetime.timezone.utc).strftime('%Y-%m-%d')
    if d.get('tosViolation'):
        entity.properties['lichess_tos_violation'] = True
