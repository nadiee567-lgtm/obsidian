"""OBSIDIAN transforms — multi-idioma/regional, blocklists, greynoise, TXT, TLS, cert pivot.

Partido del monolito obsidian_web.py (auditoria 2, H1). Se carga con
core.transforms.load_plugins desde obsidian_web, en orden de archivo (tNN_), asi
que el orden del REGISTRO es el de siempre.

`W` es el modulo obsidian_web EN VIVO: helpers y estado compartido (SESSION,
run_tool, _rotating_key, caches...) se leen en tiempo de llamada, igual que cuando
estos transforms vivian dentro del monolito (y los monkeypatch de los tests sobre
obsidian_web siguen aplicando)."""
import sys
import ipaddress
import socket
import ssl
from core.transforms import transform

W = sys.modules.get('obsidian_web') or sys.modules['__main__']


@transform(input='person', outputs=(), name='language_dorks',
           description='Dorks adapted to the name language (Cyrillic/Chinese/Latin) (F15 step 176)')
def _t_language_dorks(entity, ctx):
    from urllib.parse import quote as _q
    idioma = W._ml.detect_language(entity.value)
    entity.properties['language_searches'] = [
        f'https://www.google.com/search?q={_q(d)}'
        for d in W._ml.dorks_by_language(entity.value, idioma)]


@transform(input='person', outputs=('url',), name='local_engines',
           description='Search in local engines: Yandex, Baidu, Sogou (they index another internet) (F15 step 174)')
def _t_local_engines(entity, ctx):
    for motor, url in W._ml.local_engines(entity.value).items():
        ctx.emit('url', url, label=f'motor:{motor}', engine=motor)


@transform(input='org', outputs=('url',), name='regional_registries',
           description='Company registries by region: QCC (China), RusProfile (Russia), OpenCorporates (F15 step 173)')
def _t_regional_registries(entity, ctx):
    for reg, url in W._ml.regional_registries(entity.value).items():
        ctx.emit('url', url, label=f'registro:{reg}', registry=reg)


@transform(input='person', outputs=('person',), name='transliterate',
           description='Name variants in Cyrillic/Latin to search in each alphabet (F15 step 172)')
def _t_transliterate(entity, ctx):
    for alfabeto, variante in W._ml.transliterate(entity.value).items():
        if variante and variante.lower() != entity.value.lower():
            ctx.emit('person', variante, label=f'translit:{alfabeto}')


@transform(input='user', outputs=('url',), name='regional_platforms',
           description='Profiles on regional platforms: VK, Weibo, Douyin, OK, Telegram (F15 step 171)')
def _t_plataformas_regionales(entity, ctx):
    for plat, url in W._ml.regional_profiles(entity.value).items():
        # NO comprobado: es el enlace donde estaria el perfil, no prueba de que exista
        u = ctx.emit('url', url, label=f'unverified:{plat}', platform=plat, verified=False)
        if u:
            u.tag('search-link')


@transform(input='ip', outputs=(), name='ip_blocklist',
           description='Is the IP in public threat feeds? Feodo C2, Spamhaus DROP, ET compromised -> threat-listed; '
                       'CINS Army, blocklist.de (attacking honeypots) -> abusive (keyless, cached 6 h)')
def _t_ip_blocklist(entity, ctx):
    try:
        ip = ipaddress.ip_address(entity.value)
    except ValueError:
        return
    bl = W._load_blocklist()
    hits = list(bl['hosts'].get(str(ip), [])) + [(src, tag) for red, src, tag in bl['nets'] if ip in red]
    if not hits:
        if bl['caidos']:   # limpio solo en los feeds que SI cargaron: que se vea cuales no
            entity.properties['blocklist_feeds_caidos'] = bl['caidos']
            if len(bl['caidos']) * 2 >= len(W._THREAT_FEEDS):   # mitad o mas caidos: no es "limpio"
                raise RuntimeError(f"{len(bl['caidos'])} de {len(W._THREAT_FEEDS)} feeds caidos "
                                   f"({', '.join(bl['caidos'])}) -- no se puede decir que este limpia")
        return
    for tag in sorted({t for _, t in hits}):
        entity.tag(tag)
    fuentes = sorted({s for s, _ in hits})
    entity.properties['threat_source'] = ', '.join(fuentes)
    entity.properties['blocklists'] = fuentes


@transform(input='ip', outputs=('org',), name='greynoise',
           description='Threat intel of the IP (GreyNoise Community, keyless but 25/day; 404=not observed)')
def _t_greynoise(entity, ctx):
    # H4: 404 = IP no observada (limpio legitimo, lo dice el docstring); 429 (cap
    # 25/dia) u otro no-200 = fallo de fuente -> error, no "sin amenazas".
    r = W.SESSION.get(f'https://api.greynoise.io/v3/community/{entity.value}', timeout=8)
    if r.status_code == 404:
        return
    if r.status_code != 200:
        raise RuntimeError(f'GreyNoise HTTP {r.status_code} (posible cap 25/dia)')
    d = r.json()
    if d.get('noise'):
        entity.tag('internet-scanning')
    if d.get('riot'):
        entity.tag('known-service')
        if d.get('name'):
            ctx.emit('org', d['name'], label='greynoise')
    clasif = d.get('classification')
    if clasif:
        entity.properties['greynoise'] = clasif
        if clasif == 'malicious':
            entity.tag('malicious')


@transform(input='domain', outputs=(), name='dns_txt',
           description='TXT records of the domain (SPF, verifications, etc.)')
def _t_dns_txt(entity, ctx):
    txt = W._dig_txt(entity.value)   # fallo de dig -> error, ya no se guarda "[Error...]" como TXT
    if txt:
        entity.properties['txt'] = txt[:10]


@transform(input='domain', outputs=('org',), name='ssl', toca_objetivo=True,
           description='TLS certificate of the domain: issuer and validity')
def _t_ssl(entity, ctx):
    if W._bloqueo_directo('tls-socket'):
        raise RuntimeError(W._bloqueo_directo('tls-socket'))
    if not W._host_publico('https://' + entity.value):
        return   # host interno: guard SSRF (el socket TLS no pasaba por _fetch_seguro)
    try:
        contexto = ssl.create_default_context()
        with socket.create_connection((entity.value, 443), timeout=8) as sock:
            with contexto.wrap_socket(sock, server_hostname=entity.value) as segura:
                cert = segura.getpeercert()
        issuer = dict(x[0] for x in cert.get('issuer', []))
        org = issuer.get('organizationName')
        if org:
            ctx.emit('org', org, label='cert issuer')
        cn = dict(x[0] for x in cert.get('subject', [])).get('commonName')
        if cn:
            entity.properties['cert_cn'] = cn
        entity.properties['cert_since'] = cert.get('notBefore')
        entity.properties['cert_expires'] = cert.get('notAfter')
    except ssl.SSLCertVerificationError as _e:
        # caducado, autofirmado o de otro host: eso SI es un resultado
        entity.tag('invalid-cert')
        entity.properties['cert_error'] = _e.verify_message
    except Exception as _e:
        # sin handshake no se reviso nada: error, no "sin certificado" (H4)
        raise RuntimeError(f'TLS no disponible en {entity.value}:443 -- {_e}') from _e


@transform(input='domain', outputs=('ip',), name='cert_pivot', toca_objetivo=True, requires_key=True,
           description='IPs with the same TLS cert (CN) across FOFA/Shodan -- same infra (F8)')
def _t_cert_pivot(entity, ctx):
    cn = entity.properties.get('cert_cn')
    if not cn and not W._bloqueo_directo('tls-socket') and W._host_publico('https://' + entity.value):
        try:
            contexto = ssl.create_default_context()
            with socket.create_connection((entity.value, 443), timeout=8) as sock:
                with contexto.wrap_socket(sock, server_hostname=entity.value) as segura:
                    cert = segura.getpeercert()
            cn = dict(x[0] for x in cert.get('subject', [])).get('commonName')
        except Exception:
            cn = None
    if not cn:
        raise RuntimeError('sin CN del certificado (TLS fallo o kill-switch) -- no se pivoto')
    ips = W._pivot_ips({'cert': cn})
    if len(ips) > 50:   # CN de CDN/hosting compartido: 800 IPs ajenas no son "misma infra"
        entity.properties['cert_pivot_shared'] = len(ips)
        return
    for ip in sorted(ips):
        ctx.emit('ip', ip, label='same-cert')
