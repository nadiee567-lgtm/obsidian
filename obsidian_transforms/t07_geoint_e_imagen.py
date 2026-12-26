"""OBSIDIAN transforms — wordlists, geolocalizacion, OCR, onion, telegram, haystak, ELA, pHash.

Partido del monolito obsidian_web.py (auditoria 2, H1). Se carga con
core.transforms.load_plugins desde obsidian_web, en orden de archivo (tNN_), asi
que el orden del REGISTRO es el de siempre.

`W` es el modulo obsidian_web EN VIVO: helpers y estado compartido (SESSION,
run_tool, _rotating_key, caches...) se leen en tiempo de llamada, igual que cuando
estos transforms vivian dentro del monolito (y los monkeypatch de los tests sobre
obsidian_web siguen aplicando)."""
import sys
import hashlib
import html
import json
import os
import re
import tempfile
from core import mapa
from core.transforms import transform
from core.imagen import (parse_gps, chronolocation_links, satellite_links,
                         landmark_links, phash as _phash, ela as _ela)

W = sys.modules.get('obsidian_web') or sys.modules['__main__']


@transform(input='person', outputs=(), name='wordlist',
           description='Likely password wordlist from the case via AI (Ollama)')
def _t_wordlist(entity, ctx):
    if not W.ia.available():
        raise RuntimeError('Ollama does not answer -- wordlist NOT generated')
    contexto = json.dumps(ctx.store.to_dict(), default=str)[:3000]
    prompt = (f'From the OSINT of the target "{entity.value}", generate a wordlist of '
              f'likely passwords: names, dates, organization, combinations (name+year, '
              f'name+123), leet speak. 30-50 entries, one per line, passwords only.\n\n'
              f'Data:\n{contexto}')
    try:
        resp = W.ia.ask(prompt, max_tokens=600, temp=0.6) or ''
    except Exception as _e:
        raise RuntimeError(f'wordlist ia: {_e} -- could not check') from _e
    words = [w.strip() for w in resp.split('\n') if len(w.strip()) >= 6][:50]
    if not words:
        raise RuntimeError('the AI returned no words (model not installed?) -- wordlist NOT generated')
    entity.properties['wordlist'] = words
    entity.properties['wordlist_total'] = len(words)
    try:
        slug = W._case_slug(entity.value.lower()) or 'target'
        ruta = os.path.join(W.CASES_DIR, f'wordlist_{slug}.txt')
        with open(ruta, 'w', encoding='utf-8') as f:
            f.write('\n'.join(words))
        entity.properties['wordlist_file'] = ruta
    except Exception as _e:
        W.log.debug("wordlist save: %s", _e)


def _coords(entity):
    # metadata guarda el GPS en decimal ('+43.46, +11.88'); parse_gps solo lee grados/min/seg
    return W._coords_of(entity) or parse_gps(entity.properties.get('gps', ''))


@transform(input='url', outputs=('url',), name='chronolocation',
           description='Chronolocation: where the sun and the shadows were at the time and place of the photo, and links to SunCalc/ShadowMap')
def _t_chronolocation(entity, ctx):
    coords = _coords(entity)
    enlaces = chronolocation_links(*(coords if coords else (None, None)))
    for herr, url in enlaces.items():
        ctx.emit('url', url, label=f'sun:{herr}', tool=herr)
    hora = coords and mapa.hora_foto(entity.properties, coords[1])
    if hora:   # la foto trae hora: se comprueba aqui, sin salir a ningun lado
        s = mapa.sombra(*coords, mapa.momento(hora['local'], hora['offset']))
        entity.properties['sol'] = (
            f"{hora['local']} (UTC{hora['offset']:+g}, {hora['como']}): " +
            (f"sun {s['altura']} deg high, shadows point to {s['sombra']:.0f} deg" + (f", {s['largo']} m per metre of height" if s['largo'] else '')
             if s['luz'] == 'day' else f"it was {s['luz']} there: if the photo shows daylight, its time or its place is false"))
        if hora['aviso']:
            entity.properties['sol_checked'] = hora['aviso']


@transform(input='url', outputs=('url',), name='satellite',
           description='Satellite cross-check of the location (Google Earth/Sentinel/Bing) -- requires GPS (F9 step 122)')
def _t_satellite(entity, ctx):
    coords = _coords(entity)
    if not coords:
        return
    for herr, url in satellite_links(*coords).items():
        u = ctx.emit('url', url, label=f'satellite:{herr}', tool=herr)
        if u:
            u.tag('search-link')


@transform(input='url', outputs=('url',), name='landmarks',
           description='Landmark matching by image (Google Lens/Mapillary/Wikimapia) (F9 step 123)')
def _t_landmarks(entity, ctx):
    for herr, url in landmark_links(entity.value).items():
        u = ctx.emit('url', url, label=f'landmark:{herr}', tool=herr)
        if u:
            u.tag('search-link')


@transform(input='url', outputs=(), name='ocr', toca_objetivo=True,
           description='Cyrillic/Chinese/Latin OCR of the image (tesseract, langs rus+chi_sim+eng) (F9 step 125)')
def _t_ocr(entity, ctx):
    if not W._which('tesseract'):
        raise RuntimeError('tesseract not installed -- NOT run, this is NOT "no results"')
    try:
        r = W._fetch_ok(entity.value, timeout=10, stream=True)
    except Exception as _e:
        raise RuntimeError(f'could not download ({_e}) -- this is NOT "no text"')
    with tempfile.NamedTemporaryFile(delete=False, suffix='.img') as f:
        for chunk in r.iter_content(8192):
            f.write(chunk)
            if f.tell() > 15_000_000:
                break
        fn = f.name
    try:
        # 2a pasada con el idioma por defecto: por si faltan los paquetes rus/chi_sim
        for extra in (['-l', 'rus+chi_sim+eng'], []):
            text = W._check_tool(W.run_tool(['tesseract', fn, 'stdout', *extra], timeout=25,
                                            discard_stderr=True)).strip()
            if text and text != '(no output)':
                break
        else:   # nada en stdout: stderr dice si no habia texto o si no pudo leer la imagen
            text = ''
            diag = W._check_tool(W.run_tool(['tesseract', fn, 'stdout'], timeout=25))
            if re.search(r'\berror\b', diag, re.I):
                raise RuntimeError(f'tesseract could not read the image -- this is NOT "no text": {diag[:200]}')
        if text:
            entity.properties['ocr'] = text[:1000]
            entity.tag('has-text')
    finally:
        try:
            os.unlink(fn)
        except OSError:
            pass


@transform(input='url', outputs=('email', 'url'), name='onion_fetch',
           description='Opens a .onion site via Tor and extracts title, emails and .onion links (F10 step 128)')
def _t_onion_fetch(entity, ctx):
    url = entity.value
    if '.onion' not in url:
        return
    if not url.startswith('http'):
        url = 'http://' + url
    if not W._tor_disponible():
        raise RuntimeError('Tor unavailable (start the tor service)')
    try:   # Tor esta activo: un fallo aqui es "no se pudo abrir el onion", no "vacio"
        r = W._fetch_tor(url)
    except Exception as _e:
        raise RuntimeError(f'could not open the onion through Tor: {_e}')
    m = re.search(r'<title[^>]*>(.*?)</title>', r.text[:8000], re.I | re.S)
    if m:
        entity.properties['onion_title'] = re.sub(r'\s+', ' ', html.unescape(m.group(1))).strip()[:120]
    for em in sorted(set(re.findall(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', r.text)))[:15]:
        ctx.emit('email', em, label='in-onion')
    for on in sorted(set(re.findall(r'[a-z2-7]{16,56}\.onion', r.text)))[:15]:
        ctx.emit('url', 'http://' + on, label='onion-link')
    entity.tag('onion-live')


@transform(input='user', outputs=('email', 'url'), name='telegram',
           requires_key=True,
           description='Mentions/links of the user or channel in Telegram (Telethon) (F10 step 130)')
def _t_telegram(entity, ctx):
    ok, res = W._tg_mensajes(entity.value)
    if not ok:
        raise RuntimeError(res)
    tid, textos = res
    entity.properties['telegram_id'] = tid
    text = '\n'.join(textos)
    for em in sorted(set(re.findall(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', text)))[:15]:
        ctx.emit('email', em, label='in-telegram')
    for u in sorted(set(re.findall(r'https?://[^\s"\'<>]+', text)))[:15]:
        ctx.emit('url', u[:200], label='in-telegram')


@transform(input='user', outputs=('domain', 'email'), name='channel_leaks',
           requires_key=True,
           description='Watches a Telegram channel for mentions of leaks/breaches/ransomware (F10 step 131)')
def _t_channel_leaks(entity, ctx):
    ok, res = W._tg_mensajes(entity.value, limite=100)
    if not ok:
        raise RuntimeError(res)
    _tid, textos = res
    hits = W.leak_matches(textos)
    if not hits:
        return
    entity.tag('leaks-channel')
    entity.properties['leaks_mentions'] = len(hits)
    entity.properties['leaks_sample'] = [h['text'] for h in hits[:5]]
    joined = '\n'.join(h['text'] for h in hits)
    for dom in sorted(set(re.findall(r'\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b', joined.lower())))[:15]:
        ctx.emit('domain', dom, label='mentioned-in-leaks')
    for em in sorted(set(re.findall(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', joined)))[:15]:
        ctx.emit('email', em, label='mentioned-in-leaks')


@transform(input='person', outputs=('url',), name='haystak',
           description='Dark web search in Haystak (via Tor) -- .onion links (F10 step 129)')
def _t_haystak(entity, ctx):
    if not W._tor_disponible():
        raise RuntimeError('requires Tor (start the tor service)')
    from urllib.parse import quote as _q
    try:   # Tor activo: un fallo es "no se pudo buscar", no "sin resultados"
        r = W._fetch_tor(f'{W._HAYSTAK_ONION}/?q={_q(entity.value)}', timeout=30)
    except Exception as _e:
        raise RuntimeError(f'could not search Haystak through Tor: {_e}')
    for on in sorted(set(re.findall(r'[a-z2-7]{16,56}\.onion', r.text)))[:15]:
        ctx.emit('url', 'http://' + on, label='haystak')


@transform(input='url', outputs=(), name='ela', toca_objetivo=True, requires_key=False,
           description='Edit detection via Error Level Analysis (generates ELA image) (F9 step 126)')
def _t_ela(entity, ctx):
    fn = W._download_image(entity.value)
    try:
        salida_dir = os.path.join(W.STATIC_DIR, 'ela')
        os.makedirs(salida_dir, exist_ok=True)
        nombre_img = f'{hashlib.md5(entity.value.encode()).hexdigest()[:10]}.png'
        max_diff = _ela(fn, os.path.join(salida_dir, nombre_img))
        if max_diff is None:
            raise RuntimeError('not a readable image (or Pillow is missing) -- NOT analyzed')
        entity.properties['ela_img'] = f'/static/ela/{nombre_img}'
        entity.properties['ela_max_diff'] = max_diff
        entity.tag('ela-generated')
        if max_diff >= 50:
            entity.tag('review-edit')
    finally:
        try:
            os.unlink(fn)
        except OSError:
            pass


@transform(input='url', outputs=('hash',), name='phash', toca_objetivo=True,
           description='Perceptual hash (dHash): groups the same image reused across profiles (F9 step 127)')
def _t_phash(entity, ctx):
    fn = W._download_image(entity.value)
    try:
        h = _phash(fn)
        if not h:
            raise RuntimeError('not a readable image (or Pillow is missing) -- NOT analyzed')
        entity.properties['phash'] = h
        ctx.emit('hash', h, label='phash', hash_type='phash')
    finally:
        try:
            os.unlink(fn)
        except OSError:
            pass
