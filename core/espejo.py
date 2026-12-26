"""El Espejo: el caso se mira a si mismo. No dice que encontraste, dice que tan cierto es.

Las demas herramientas cuentan cuantas fuentes repiten un dato. Cinco sitios que copian los
mismos registros de certificados son UNA voz, no cinco. Aqui cada transform tiene un ORIGEN
(de donde sale de verdad el dato) y se responde a:

- firmeza: cada entidad es una corazonada, un solo testigo, vista directamente o corroborada
  por origenes independientes. Y ninguna es mas firme que el camino que llevo a ella.
- fractura: si este dato (o esta fuente) fuera falso, que otra cosa del caso se cae.
- claves: los datos que mas sostienen; los que hay que comprobar primero.
- ecos: varios transforms, un solo origen.
- contradicciones: dos fuentes que no pueden tener razon a la vez.
- pruebas: el transform de OTRO origen que confirmaria lo flojo.
- huella: a quien le contaste, al preguntar, a quien investigas.

Metodo: grafo de procedencia (entrada -> salida, por transform) con los datos del analista
como raices. "Se cae" = deja de alcanzarse desde alguna raiz (truth maintenance clasico);
lo que cae con cada nodo es su subarbol de dominadores. Determinista, sin IA.
PURO: recibe un Store, sin Flask ni red."""
from __future__ import annotations
import heapq
from collections import Counter, defaultdict

from core import mapa
from core.modelo import registrable

ANALISTA = 'analyst'
_DESCARTADO = {'discarded', 'false-positive'}

# origen -> transforms que beben de el. Un agregador aparece en varios.
_ORIGENES = {
    'live DNS': 'dns_a dns_resolve_sub ptr dns_mx dns_ns dns_txt dns_srv spf_includes dns_posture email_spoofable '
                'dns_consensus typosquatting tld_variants dnsbl_ip dnsbl_domain takeover',
    'Certificate Transparency': 'crtsh ct_certspotter takeover',
    'the target itself': 'metadata favicon_hash ssl screenshot screenshot_sub tech tech_sub http_probe http_probe_sub '
                         'render_js exposed_files secret_scan ocr ela phash extract_wallets security_headers '
                         'security_headers_sub security_txt robots_sitemap web_links cors_check http_methods wp_users '
                         'nuclei nuclei_sub ports deep_scan range_scan onion_fetch',
    'Internet Archive': 'wayback wayback_urls',
    'HackerTarget': 'subdomains_ht reverse_ip',
    'RapidDNS': 'rapiddns',
    'Subdomain Center': 'subdomain_center',
    'search engines': 'theharvester person local_engines',
    'mnemonic passive DNS': 'mnemonic_pdns mnemonic_ip',
    'AlienVault OTX': 'otx_passivedns',
    'VirusTotal': 'passivedns',
    'urlscan.io': 'urlscan',
    'Common Crawl': 'commoncrawl',
    'OpenPhish': 'openphish',
    'dnstwister': 'dnstwister',
    'RDAP registry': 'rdap ip_rdap',
    'ViewDNS': 'reverse_whois',
    'ip-api.com': 'geo_ip ip_reputation',
    'ipwho.is': 'geo_ipwhois',
    'MaxMind': 'geo_maxmind',
    'RIPE routing data': 'asn_netblocks ripe_netinfo abuse_contact asn_info netblock_info',
    'PeeringDB': 'peeringdb_asn',
    'Shodan': 'internetdb shodan favicon_pivot shodan_search',
    'Censys': 'censys cert_pivot',
    'ZoomEye': 'zoomeye',
    'FOFA': 'fofa',
    'Quake': 'quake',
    'Hunter': 'hunter',
    'Netlas': 'netlas netlas_search',
    'Criminal IP': 'criminalip',
    'BinaryEdge': 'binaryedge',
    'IP blocklists': 'ip_blocklist cloud_provider tor_exit',
    'AbuseIPDB': 'abuseipdb',
    'GreyNoise': 'greynoise',
    'abuse.ch': 'malwarebazaar threatfox url_check',
    'CIRCL': 'hashlookup cve_record',
    'NVD / CISA / FIRST': 'cve_lookup cve_intel',
    'endoflife.date': 'eol',
    'EmailRep': 'emailrep',
    'Have I Been Pwned': 'email_breaches breaches',
    'XposedOrNot': 'breaches_xon breaches',
    'LeakCheck': 'breaches',
    'Hudson Rock': 'stealer_hudsonrock',
    'ProxyNova COMB': 'comb',
    'Intelligence X': 'intelx',
    'Gravatar': 'gravatar',
    'PGP keyserver': 'pgp_keys',
    'username probing': 'sherlock maigret holehe regional_platforms',
    'GitHub': 'github_user github_sec github_commit_emails pastes_github pastes_github_email repo_info',
    'GitLab': 'gitlab_user',
    'Hacker News': 'hackernews_user',
    'Docker Hub': 'dockerhub_user',
    'npm': 'npm_user',
    'Bluesky': 'bluesky_user',
    'Keybase': 'keybase_user',
    'Wikipedia': 'wikipedia_user',
    'Lichess': 'lichess_user',
    'crates.io': 'crates_user',
    'Codeberg': 'codeberg_user',
    'dev.to': 'devto_user',
    'Chess.com': 'chesscom_user',
    'Codeforces': 'codeforces_user',
    'Hugging Face': 'huggingface_user',
    'Mojang': 'minecraft_user',
    'Telegram': 'telegram channel_leaks',
    'GLEIF': 'gleif_org',
    'Wikidata': 'wikidata_org',
    'ORCID': 'orcid_person',
    'dark-web search': 'darkweb haystak',
    'cloud storage': 'buckets',
    'blockchain.info': 'wallet_balance tx_graph cluster_wallets',
    'mempool.space': 'mempool_balance',
    'Ethereum node': 'eth_balance',
    'Globalping': 'triangulate',
    'OpenStreetMap': 'place_name',
    'Wikimedia Commons': 'place_photos',
}
# no preguntan a nadie: calculan o arman enlaces en tu PC
LOCALES = frozenset('dorks phone_dorks phone_info pastes wordlist transliterate language_dorks local_engines '
                    'regional_registries regional_platforms chronolocation satellite landmarks reverse_image '
                    'facial_search exchange_attrib yara_bulk disposable_email wallet_risk'.split())
# prueban nombres o parecidos: que exista no significa que sea de tu objetivo
_ADIVINAN = frozenset('sherlock maigret typosquatting tld_variants dnstwister transliterate local_engines buckets '
                      'regional_registries regional_platforms haystak darkweb reverse_image facial_search '
                      'exchange_attrib cluster_wallets orcid_person person'.split())
# miran la fuente primaria en el momento; el resto repite lo que un tercero guardo
_DIRECTOS = frozenset(('live DNS', 'the target itself', 'RDAP registry', 'GitHub', 'GitLab', 'Hacker News', 'Docker Hub',
                       'npm', 'Bluesky', 'Keybase', 'Wikipedia', 'Lichess', 'crates.io', 'Codeberg', 'dev.to', 'Chess.com',
                       'Codeforces', 'Hugging Face', 'Mojang', 'GLEIF', 'blockchain.info', 'mempool.space',
                       'Ethereum node', 'CIRCL', 'PGP keyserver', 'Gravatar'))
# correrlos SOBRE la entidad y que contesten ya prueba que existe
_VERIFICAN = {'domain': ('dns_a', 'dns_ns', 'dns_mx', 'rdap'), 'subdomain': ('dns_resolve_sub',),
              'email': ('gravatar', 'pgp_keys')}
# plataforma que dice Sherlock -> la API oficial que lo confirma o lo desmiente
_API_OFICIAL = {'gitlab': 'gitlab_user', 'docker hub': 'dockerhub_user', 'keybase': 'keybase_user',
                'lichess': 'lichess_user', 'bluesky': 'bluesky_user',
                'codeberg': 'codeberg_user', 'dev community': 'devto_user', 'chess': 'chesscom_user',
                'codeforces': 'codeforces_user', 'hugging face': 'huggingface_user'}

_POR_TRANSFORM = defaultdict(set)
for _o, _ts in _ORIGENES.items():
    for _t in _ts.split():
        _POR_TRANSFORM[_t].add(_o)

# de mas flojo a mas firme; el numero es el orden
CAIDO, CORAZONADA, UN_TESTIGO, ECO, DIRECTO, CORROBORADO, TUYO = range(7)
NIVELES = ('unsupported', 'guess', 'single source', 'echo', 'seen directly', 'corroborated', 'yours')


def origenes(transform: str) -> frozenset:
    """De donde sale de verdad lo que dice un transform. Un plugin es su propio origen."""
    if transform in _POR_TRANSFORM:
        return frozenset(_POR_TRANSFORM[transform])
    return frozenset(('your computer',)) if transform in LOCALES else frozenset((f'plugin {transform}',))


def _independientes(conjuntos) -> int:
    """Cuantas voces distintas hay. Dos transforms que comparten algun origen cuentan una vez:
    ante la duda se cuenta de menos."""
    usados, n = set(), 0
    for c in sorted(set(conjuntos), key=lambda c: (len(c), sorted(c))):
        if not c & usados:
            usados |= c
            n += 1
    return n


def _mini(e):
    return {'id': e.id, 'type': e.type, 'value': e.value}


class _Caso:
    """Grafo de procedencia de un Store, ya limpio."""

    def __init__(self, store):
        # un enlace de busqueda generado no es un hallazgo: ni suma ni resta firmeza
        self.ents = {e.id: e for e in store.entities if 'search-link' not in e.tags}
        self.soportes = {}               # id -> [(transform, id de entrada | None)]
        self.hijos = defaultdict(list)   # id de entrada -> [(id, transform)]
        self.raices = set()
        self.huerfanos = []              # [(id, transform)] su entrada se borro o nunca la hubo
        for i, e in self.ents.items():
            sop = []
            for p in e.provenance:
                t = p.get('transform') if isinstance(p, dict) else None
                if t == ANALISTA:
                    self.raices.add(i)
                elif t and p.get('input') != i:
                    ent = p.get('input') if p.get('input') in self.ents else None
                    sop.append((t, ent))
                    if ent:
                        self.hijos[ent].append((i, t))
                    else:
                        self.huerfanos.append((i, t))
            self.soportes[i] = sop
            if not sop:
                self.raices.add(i)
        self.descartados = {i for i, e in self.ents.items() if e.tags & _DESCARTADO}
        # casos de antes de marcar las semillas: si nada sostiene un grupo, su dato mas viejo es la semilla
        sueltos = sorted(set(self.ents) - self.alcanza(ignora_descartes=True), key=lambda i: self.ents[i].created)
        while sueltos:
            self.raices.add(sueltos[0])
            vivos = self.alcanza(ignora_descartes=True)
            sueltos = [i for i in sueltos if i not in vivos]

    def alcanza(self, sin_id=None, sin_fuente=None, ignora_descartes=False) -> set:
        """Lo que sigue en pie desde las raices si falla ese dato o esa fuente."""
        def vale(t):
            return sin_fuente is None or not origenes(t) <= {sin_fuente}

        fuera = set() if ignora_descartes else set(self.descartados)
        fuera.add(sin_id)
        pila = [i for i in self.raices if i not in fuera]
        pila += [i for i, t in self.huerfanos if i not in fuera and vale(t)]
        vistos = set(pila)
        while pila:
            for h, t in self.hijos.get(pila.pop(), ()):
                if h not in vistos and h not in fuera and vale(t):
                    vistos.add(h)
                    pila.append(h)
        return vistos

    def propio(self, i) -> tuple:
        """(nivel, voces independientes) de una entidad por si sola."""
        if i in self.raices:
            return TUYO, 0
        sop = [(t, ent) for t, ent in self.soportes[i] if ent not in self.descartados]
        # DNS comodin: contesta a cualquier nombre inventado, y las bases de DNS pasivo guardan los
        # que alguien consulto. Solo un certificado pedido para ese nombre prueba que existio
        comodin = 'wildcard' in self.ents[i].tags
        def adivina(t):
            return t in _ADIVINAN or (comodin and 'Certificate Transparency' not in origenes(t))
        # mismo alias no es misma persona: "torvalds" en otra plataforma puede ser cualquiera. Que
        # dos plataformas digan lo mismo (el nombre, el correo) si es un indicio
        alias = {t for t, ent in sop if not adivina(t) and ent and self.ents[ent].type == 'user'}
        firmes = {t for t, ent in sop if not adivina(t) and not (ent and self.ents[ent].type == 'user')}
        if not firmes:   # que un nombre adivinado exista no lo vuelve de tu objetivo
            voces = _independientes(origenes(t) for t in alias)
            return (CORROBORADO, voces) if voces >= 2 else (CORAZONADA if sop else CAIDO, 0)
        verifica = {t for _, t in self.hijos.get(i, ()) if t in _VERIFICAN.get(self.ents[i].type, ())}
        if comodin:
            verifica = set()
        if self.ents[i].properties.get('resolves') is True:   # _validar_subdominios ya lo resolvio
            verifica.add('dns_resolve_sub')
        voces = _independientes(origenes(t) for t in firmes | verifica | alias)
        if voces >= 2:
            return CORROBORADO, voces
        if any(origenes(t) & _DIRECTOS for t in firmes | verifica):
            return DIRECTO, voces
        return (ECO if len(firmes) > 1 else UN_TESTIGO), voces

    def firmeza(self) -> dict:
        """id -> (nivel heredado, nivel propio, voces). Heredado = el eslabon mas flojo del MEJOR
        camino desde una raiz: una IP que resuelve de verdad cuelga igual de una corazonada."""
        propio = {i: self.propio(i) for i in self.ents}
        mejor, cola = {}, []

        def poner(i, nivel):
            if i not in self.descartados and nivel > mejor.get(i, -1):
                mejor[i] = nivel
                heapq.heappush(cola, (-nivel, i))

        for i in self.raices:
            poner(i, TUYO)
        for i, _ in self.huerfanos:
            poner(i, propio[i][0])
        while cola:
            nivel, i = heapq.heappop(cola)
            if -nivel < mejor[i]:
                continue
            for h, _ in self.hijos.get(i, ()):
                poner(h, min(mejor[i], propio[h][0]))
        return {i: (mejor.get(i, CAIDO), *propio[i]) for i in self.ents}

    def dominadores(self) -> dict:
        """id -> cuantas entidades se caen si esa es falsa (Cooper-Harvey-Kennedy, casi lineal)."""
        vivos = self.alcanza()
        arranque = sorted((self.raices | {i for i, _ in self.huerfanos}) & vivos)
        orden, vistos, pila = [], set(), [('', iter(arranque))]
        while pila:                      # postorden iterativo: un caso largo agotaria la recursion
            n, it = pila[-1]
            for h in it:
                if h not in vistos and h in vivos:
                    vistos.add(h)
                    pila.append((h, iter([x for x, _ in self.hijos.get(h, ())])))
                    break
            else:
                orden.append(n)
                pila.pop()
        num = {n: k for k, n in enumerate(orden)}
        padres = defaultdict(set)
        for i in arranque:
            padres[i].add('')
        for i in vivos:
            for h, _ in self.hijos.get(i, ()):
                if h in vivos:
                    padres[h].add(i)
        dom, cambio = {'': ''}, True
        while cambio:
            cambio = False
            for n in reversed(orden[:-1]):
                nuevo = None
                for p in padres[n]:
                    if p not in dom:
                        continue
                    a, b = p, nuevo if nuevo is not None else p
                    while a != b:
                        if num[a] < num[b]:
                            a = dom[a]
                        else:
                            b = dom[b]
                    nuevo = a
                if dom.get(n) != nuevo:
                    dom[n], cambio = nuevo, True
        caen = Counter()
        for n in orden[:-1]:             # postorden: los dominados van antes que su dominador
            caen[dom[n]] += caen[n] + 1
        return {i: caen[i] for i in vivos}


def fractura(store, id_=None, fuente=None) -> dict:
    """Que se cae si `id_` (un dato) o `fuente` (un origen) fuera falso."""
    caso = _Caso(store)
    antes = caso.alcanza()
    despues = caso.alcanza(sin_id=id_, sin_fuente=fuente)
    caen = antes - despues - {id_}
    return {'caen': sorted(caen), 'quedan': len(despues),
            'por_tipo': dict(Counter(caso.ents[i].type for i in caen).most_common())}


def _contradicciones(caso) -> list:
    out = []

    def anota(e, que, dichos):
        out.append({**_mini(e), 'que': que, 'dicen': dichos})

    for e in caso.ents.values():
        p = e.properties
        if e.type == 'ip':
            paises = {n: p[k] for k, n in (('country_code', 'ip-api.com'), ('pais_ipwhois', 'ipwho.is'),
                                           ('pais_maxmind', 'MaxMind')) if p.get(k)}
            if len(set(paises.values())) > 1:
                anota(e, 'location', paises)
            ops = mapa.opiniones(e)
            precisas = [o for o in ops if not o['solo_pais']]
            if len(set(paises.values())) <= 1 and any(mapa.distancia((a['lat'], a['lon']), (b['lat'], b['lon'])) > 500
                                                      for a in precisas for b in precisas):
                anota(e, 'location', {o['fuente']: f"{o['ciudad'] or '?'}, {o['pais'] or '?'}" for o in precisas})
            med = p.get('triangulacion') or {}
            falsas = {o['fuente']: f"{o['ciudad'] or '?'}, {o['pais'] or '?'}" for o in precisas
                      if med.get('estado') == 'ok' and mapa.imposible(o, med['sondas'])}
            if falsas:   # no es una opinion mas: es el tiempo que tarda la luz
                anota(e, 'measured location', {**falsas, 'Globalping': p.get('medido', '')})
            asns = defaultdict(set)
            for h, t in caso.hijos.get(e.id, ()):
                if caso.ents[h].type == 'asn':
                    for o in origenes(t):
                        asns[o].add(caso.ents[h].value.split()[0].upper())
            # un bloque puede anunciarse desde varios ASN: solo choca si no coinciden en ninguno
            if len(asns) > 1 and not set.intersection(*asns.values()):
                anota(e, 'ASN', {o: ', '.join(sorted(v)) for o, v in asns.items()})
        elif e.type == 'domain':
            alta = ''.join(c for c in str(p.get('created') or '')[:10] if c.isdigit())
            visto = str(p.get('wayback_since') or '')
            if len(alta) == 8 and len(visto) == 8 and visto < alta:
                anota(e, 'age', {'RDAP registry': f'registered {alta[:4]}-{alta[4:6]}-{alta[6:]}',
                                 'Internet Archive': f'already online {visto[:4]}-{visto[4:6]}-{visto[6:]} '
                                                     '(it expired and somebody registered it again)'})
        elif e.type == 'user':
            hechos = set(p.get('explorado') or ()) - set(p.get('fallaron') or ())
            con_datos = {t for _, t in caso.hijos.get(e.id, ())}
            for h, t in caso.hijos.get(e.id, ()):
                api = _API_OFICIAL.get(caso.ents[h].value.lower()) if t == 'sherlock' else None
                if api and api in hechos and api not in con_datos:
                    anota(e, f'account on {caso.ents[h].value}', {'Sherlock': 'exists', f'official API ({api})': 'no such account'})
    return out


def _pruebas(caso, firme, caen, registro, n=10) -> list:
    """Para lo flojo que mas sostiene: que correr, de un origen que aun no hablo."""
    def sirve(t, e):
        return not (t.requires_key or t.third_party or t.activo or t.name in _ADIVINAN or t.name in LOCALES
                    or t.name in (e.properties.get('explorado') or ()) or t.name in (e.properties.get('fallaron') or ()))

    out, vistos, por_tipo = [], set(), Counter()
    flojos = [i for i, (_, propio, _) in firme.items() if CORAZONADA <= propio <= ECO and i not in caso.descartados]
    for i in sorted(flojos, key=lambda i: (-caen.get(i, 0), firme[i][1], caso.ents[i].value)):
        e = caso.ents[i]
        ya = set().union(*(origenes(t) for t, _ in caso.soportes[i]))
        opciones = []
        if firme[i][1] > CORAZONADA and 'resolves' not in e.properties:   # si no resolvio, repetirlo no ayuda
            opciones = [(t, e) for t in map(registro.by_name, _VERIFICAN.get(e.type, ())) if t and sirve(t, e)]
        for _, ent in caso.soportes[i]:
            if ent and e.type != 'url':   # volver a listar URLs no confirma una URL concreta
                x = caso.ents[ent]
                opciones += [(t, x) for t in registro.applicable(x.type) if e.type in t.outputs and sirve(t, x)]
        # visitar un nombre que ya no resuelve no lo confirma: solo otra fuente historica
        opciones = [(t, x) for t, x in opciones if not origenes(t.name) & ya
                    and not (t.toca_objetivo and e.properties.get('resolves') is False)]
        # lo que no toca al objetivo va primero
        opciones.sort(key=lambda o: o[0].toca_objetivo or o[0].local)
        if not opciones or por_tipo[e.type] >= 4:   # 300 subdominios flojos no deben tapar al resto
            continue
        t, x = opciones[0]
        if (t.name, x.id) in vistos:
            continue
        vistos.add((t.name, x.id))
        por_tipo[e.type] += 1
        out.append({**_mini(e), 'nivel': NIVELES[firme[i][1]], 'caen': caen.get(i, 0), 'transform': t.name,
                    'origen': ' + '.join(sorted(origenes(t.name))), 'sobre': _mini(x), 'toca': t.toca_objetivo or t.local})
        if len(out) >= n:
            break
    return out


def _huella(caso, registro) -> dict:
    """A quien le dijiste, preguntando, a quien investigas. Cuenta consultas del caso; no sabe si
    salieron por Tor."""
    terceros, objetivo = defaultdict(lambda: [0, set()]), Counter()
    for e in caso.ents.values():
        for t in set(e.properties.get('explorado') or ()) | set(e.properties.get('fallaron') or ()):
            tr = registro.by_name(t)
            if tr and (tr.toca_objetivo or tr.activo or tr.local) and t != 'ptr' and t not in LOCALES:
                objetivo[registrable(e.value) if e.type in ('domain', 'subdomain') else e.value] += 1
            if t in LOCALES:
                continue
            for o in origenes(t) - {'the target itself'}:
                terceros[o][0] += 1
                terceros[o][1].add(e.id)
    return {'objetivo': [{'quien': k, 'veces': v} for k, v in objetivo.most_common(20)],
            'terceros': [{'quien': k, 'veces': n, 'datos': len(ids)}
                         for k, (n, ids) in sorted(terceros.items(), key=lambda x: (-len(x[1][1]), x[0]))]}


def espejo(store, registro, hallazgos=()) -> dict:
    """Todo lo que el caso puede decir de si mismo. `registro`: core.transforms.REGISTRO."""
    caso = _Caso(store)
    firme, caen = caso.firmeza(), caso.dominadores()
    # se califica lo que averiguaste, no lo que tecleaste ni lo que ya descartaste
    cuentan = [f for i, f in firme.items() if i not in caso.raices and i not in caso.descartados]
    niveles = Counter(f[0] for f in cuentan)
    vivos = caso.alcanza()

    fuentes = Counter(o for i in vivos for o in {o for t, _ in caso.soportes[i] for o in origenes(t)})
    sosten = [{'fuente': o, 'datos': n, 'caen': len(vivos - caso.alcanza(sin_fuente=o))} for o, n in fuentes.items()]
    ecos = [{**_mini(caso.ents[i]), 'transforms': sorted({t for t, _ in caso.soportes[i]}),
             'origen': ' + '.join(sorted(set().union(*(origenes(t) for t, _ in caso.soportes[i]))))}
            for i, f in firme.items() if f[1] == ECO]
    claves = sorted((i for i, n in caen.items() if n and i not in caso.raices), key=lambda i: (-caen[i], firme[i][0]))
    graves = []
    for h in hallazgos:
        ns = [firme[i][0] for i in h.entities if i in firme]
        if ns:
            graves.append({'rule': h.rule, 'severity': h.severity, 'message': h.message, 'entities': list(h.entities),
                           'nivel': NIVELES[min(ns)], 'flojo': min(ns) <= ECO})
    return {
        'firmeza': round(100 * sum(f[0] >= DIRECTO for f in cuentan) / len(cuentan)) if cuentan else None,
        'total': len(cuentan),
        'niveles': {NIVELES[k]: niveles[k] for k in range(TUYO)},
        'entidades': {i: {'nivel': NIVELES[f[0]], 'propio': NIVELES[f[1]], 'voces': f[2], 'caen': caen.get(i, 0)}
                      for i, f in firme.items()},
        'claves': [{**_mini(caso.ents[i]), 'caen': caen[i], 'nivel': NIVELES[firme[i][0]]} for i in claves[:8]],
        'fuentes': sorted(sosten, key=lambda x: (-x['caen'], -x['datos'], x['fuente'])),
        'ecos': ecos[:20], 'total_ecos': len(ecos),
        'contradicciones': _contradicciones(caso),
        'pruebas': _pruebas(caso, firme, caen, registro),
        'sin_sosten': [_mini(caso.ents[i]) for i in firme if firme[i][0] == CAIDO and i not in caso.descartados][:50],
        'fallaron': [{**_mini(e), 'transforms': sorted(e.properties['fallaron'])}
                     for e in caso.ents.values() if e.properties.get('fallaron')],
        'huella': _huella(caso, registro),
        'hallazgos': graves,
    }
