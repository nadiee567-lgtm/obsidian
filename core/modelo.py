"""OBSIDIAN typed data model — F1, the heart of the framework.

Every collected datum is a typed Entity with a deterministic id: the same IP
found by two different sources collapses into ONE node (dedup by id). Typed
Relations connect entities. The Store indexes everything and deduplicates.

Roadmap steps: 13 (type catalog), 14 (Entity), 15 (Relation), 16 (store),
17 (dedup/merge), 21 (serialization), 22 (normalizers).

PURE module: does not depend on Flask, on `case`, or on the network. Testable alone.
"""
from __future__ import annotations
import hashlib
import ipaddress
import datetime
import re
import threading
import unicodedata
from dataclasses import dataclass, field, asdict

from core.validacion import _validate

_TYPE_VALIDATION = {
    'ip': 'ip', 'domain': 'domain', 'subdomain': 'domain',
    'email': 'email', 'user': 'user',
}


TYPES = {
    'target':   {'label': 'Target',       'color': '#d99a4e'},
    'domain':    {'label': 'Domain',       'color': '#5b9bd5'},
    'subdomain': {'label': 'Subdomain',    'color': '#7fb8d9'},
    'ip':         {'label': 'IP',           'color': '#d9564b'},
    'email':      {'label': 'Email',        'color': '#6fae7c'},
    'user':    {'label': 'Username',     'color': '#cc9a3c'},
    'phone':   {'label': 'Phone',        'color': '#c99a6b'},
    'person':    {'label': 'Person',       'color': '#e0af68'},
    'org':        {'label': 'Organization', 'color': '#b07a9e'},
    'url':        {'label': 'URL',          'color': '#5fa8a0'},
    'port':     {'label': 'Port',         'color': '#8b8b98'},
    'hash':       {'label': 'Hash',         'color': '#9a7ecc'},
    'file':    {'label': 'File',         'color': '#7a85b0'},
    'cve':        {'label': 'CVE',          'color': '#d9564b'},
    'bucket':     {'label': 'Bucket',       'color': '#d9564b'},
    'credential': {'label': 'Credential',   'color': '#f7768e'},
    'asn':        {'label': 'ASN',          'color': '#7a85b0'},
    'netblock':   {'label': 'Netblock',     'color': '#8791b8'},
    'country':       {'label': 'Country',      'color': '#7a85b0'},
    'place':      {'label': 'Place',        'color': '#c2c6cc'},   # 'lat,lon'
    'tech':       {'label': 'Technology',   'color': '#5fa8a0'},
    'image':     {'label': 'Image',        'color': '#73daca'},
    'wallet':     {'label': 'Wallet',       'color': '#e0af68'},
    'platform': {'label': 'Platform',     'color': '#c17a52'},
    'repo':       {'label': 'Repository',   'color': '#d99a4e'},
}


def valid_type(type: str) -> bool:
    return isinstance(type, str) and type in TYPES


def _strip_www(h: str) -> str:
    """Quita 'www.' repetidos, salvo que lo que quede no sea un host registrable:
    'www.com' y 'www.gov.uk' son dominios reales, no 'com' ni 'gov.uk'."""
    while h.startswith('www.'):
        rest = h[4:].lstrip()
        if '.' not in rest or rest in _MULTI_SUFFIX:
            break
        h = rest
    return h


def _norm_host(h: str) -> str:
    """Canonical form of a hostname so the SAME host from any source collapses to
    one id: NFC + casefold + strip trailing dots, then IDNA/punycode so a Unicode
    domain and its xn-- form are the same node. IDNA is best-effort: on junk input
    (empty/oversized labels, the underscore in DNS-SD names) it keeps the folded
    form instead of raising -- a stable value beats a crash on hostile OSINT data."""
    h = unicodedata.normalize('NFC', h or '').strip().rstrip('.').casefold()
    if not h:
        return ''
    try:
        h = h.encode('idna').decode('ascii')
    except (UnicodeError, ValueError):
        pass
    return h


def normalize(type: str, value: str) -> str:
    """Canonical form of a value, so two writes of the same datum yield the same
    id. E.g.: 'WWW.Example.COM.' and 'example.com' -> 'example.com'; '@Bob' and
    'bob' -> 'bob'; '+1 (555) 123' and '1555123' -> '1555123'.

    person/org/etc. are left as-is on purpose: their value is also the displayed
    label, so casefolding would lower-case names, and free-text dedup is unreliable
    anyway -- only types with a well-defined canonical form are folded.

    IDEMPOTENT: quitar un '@', '/' o punto puede dejar expuesto otro caracter a
    quitar ('@ bob' -> ' bob'), asi que se repite hasta que no cambia. Si no, el id
    cambiaria al recargar el caso y sus relaciones quedarian colgando."""
    v = value or ''
    # surrogates sueltos (llegan de JSON '\ud800'): no se pueden codificar en UTF-8 y
    # tronaban el hash del id. Ningun valor con ellos pudo guardarse, asi que no cambia ids.
    if any(0xD800 <= ord(c) <= 0xDFFF for c in v):
        v = ''.join(c for c in v if not 0xD800 <= ord(c) <= 0xDFFF)
    for _ in range(50):   # un valor ya canonico cuesta una sola pasada
        n = _normalize_once(type, v)
        if n == v:
            break
        v = n
    return v


def _normalize_once(type: str, value: str) -> str:
    v = value.strip()
    if type in ('domain', 'subdomain'):
        v = _strip_www(_norm_host(v))
    elif type == 'ip':
        try:
            ip = ipaddress.ip_address(v)
            v = str(getattr(ip, 'ipv4_mapped', None) or ip)   # ::ffff:1.2.3.4 = 1.2.3.4
        except ValueError:
            pass
    elif type == 'email':
        local, sep, host = v.rpartition('@')
        v = (local.casefold() + '@' + _norm_host(host)) if sep else v.casefold()
    elif type == 'user':
        v = v.lstrip('@').casefold()
    elif type == 'phone':
        v = re.sub(r'\D', '', v)
    elif type == 'hash':
        v = v.casefold()
    elif type == 'url':
        v = _norm_url(v)
    elif type == 'place':   # 5 decimales = 1 metro: el mismo sitio dicho dos veces es un nodo
        m = re.fullmatch(r'([+-]?\d+(?:\.\d+)?)\s*,\s*([+-]?\d+(?:\.\d+)?)', v)
        if m:
            v = ','.join(f'{round(float(x), 5) + 0.0:.5f}' for x in m.groups())
    return v


_DEFAULT_PORT = {'http': '80', 'https': '443', 'ftp': '21', 'ws': '80', 'wss': '443'}


def _norm_url(v: str) -> str:
    """URL canonica (RFC 3986 §6.2.2-6.2.3): esquema y host son case-insensitive
    -> minusculas (host via _norm_host: IDN/punto final); el puerto por defecto
    del esquema se quita; se quita la '/' final. El PATH/query/fragmento NO se
    tocan: ahi mayusculas si cambian el recurso. DECISION: http:// y https:// son
    nodos DISTINTOS a proposito -- en OSINT/EASM que un host sirva por http plano
    es un hallazgo en si, no ruido a deduplicar. Input sin esquema o raro: solo
    se quita la '/' final (el comportamiento de siempre, nunca lanza)."""
    m = re.match(r'^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)(.*)$', v, re.S)
    if not m:
        return v.rstrip('/')
    scheme, auth, rest = m.group(1).lower(), m.group(2), m.group(3)
    userinfo, at, hostport = auth.rpartition('@')
    host, port = hostport, ''
    if hostport.startswith('['):                       # IPv6 literal [::1]:8080
        close = hostport.find(']')
        if close != -1:
            host, port = hostport[:close + 1].lower(), hostport[close + 1:].lstrip(':')
    elif ':' in hostport:
        host, _, port = hostport.rpartition(':')
    if not host.startswith('['):
        host = _norm_host(host)
    if port and port == _DEFAULT_PORT.get(scheme):
        port = ''
    auth = (userinfo + at if at else '') + host + (':' + port if port else '')
    return (scheme + '://' + auth + rest).rstrip('/')


# A curated subset of the Public Suffix List (publicsuffix.org): the common
# multi-label suffixes under which names are registered, so example.co.uk is a
# registrable domain and not a subdomain. NOT the full ~9000-entry list -- a
# documented common subset. host_tipo() applies it UNIFORMLY, so even a host whose
# suffix is not listed always classifies the same way (consistent dedup), which is
# the property the graph needs; the only cost of a missing suffix is that an apex
# under it reads as a subdomain. Extend this set as needed.
_MULTI_SUFFIX = frozenset("""
co.uk org.uk me.uk ltd.uk plc.uk net.uk sch.uk ac.uk gov.uk nhs.uk police.uk mod.uk
com.au net.au org.au edu.au gov.au asn.au id.au
co.nz net.nz org.nz govt.nz ac.nz geek.nz school.nz
co.za org.za net.za gov.za ac.za web.za
co.jp or.jp ne.jp ac.jp go.jp ad.jp ed.jp gr.jp lg.jp
co.kr or.kr ne.kr re.kr go.kr ac.kr pe.kr
com.cn net.cn org.cn gov.cn edu.cn ac.cn
co.in net.in org.in gen.in firm.in ind.in gov.in ac.in edu.in res.in
com.br net.br org.br gov.br edu.br art.br blog.br
com.mx net.mx org.mx gob.mx edu.mx
com.ar net.ar org.ar gob.ar edu.ar
co.il org.il net.il ac.il gov.il muni.il
co.id or.id web.id ac.id go.id my.id biz.id
com.sg net.sg org.sg edu.sg gov.sg
com.hk org.hk net.hk edu.hk gov.hk idv.hk
com.tw org.tw net.tw edu.tw gov.tw
com.tr net.tr org.tr gov.tr edu.tr bel.tr
com.pl net.pl org.pl gov.pl edu.pl waw.pl
com.ua net.ua org.ua kiev.ua
com.co net.co org.co edu.co gov.co
co.th in.th ac.th go.th or.th
com.vn net.vn org.vn gov.vn edu.vn
com.my net.my org.my gov.my edu.my
com.ph net.ph org.ph gov.ph edu.ph
com.sa net.sa org.sa gov.sa edu.sa
com.ng org.ng net.ng gov.ng edu.ng
co.ke or.ke ne.ke go.ke ac.ke
com.pk net.pk org.pk gov.pk edu.pk
com.es nom.es org.es gob.es edu.es
com.pt edu.pt gov.pt org.pt nome.pt
com.ru net.ru org.ru
com.ro
""".split())

# Sufijos PRIVADOS de la Public Suffix List donde cada cliente tiene su propio nombre:
# sin esto registrable('victima.github.io') daba 'github.io' y el recon en cadena se
# metia en CUALQUIER *.github.io (alcance desbordado a terceros).
_PRIVADOS = frozenset("""
github.io gitlab.io herokuapp.com herokudns.com blogspot.com wordpress.com wixsite.com
weebly.com tumblr.com netlify.app netlify.com vercel.app now.sh pages.dev workers.dev
firebaseapp.com web.app appspot.com cloudfront.net azurewebsites.net azureedge.net
cloudapp.net trafficmanager.net blob.core.windows.net s3.amazonaws.com elasticbeanstalk.com
amplifyapp.com myshopify.com surge.sh fly.dev onrender.com glitch.me ngrok.io ngrok-free.app
repl.co readthedocs.io duckdns.org ddns.net no-ip.org hopto.org zapto.org translate.goog
""".split())


def _n_sufijo(labels) -> int:
    """Labels del sufijo publico mas largo que termina el host (1 = TLD simple)."""
    for n in range(min(4, len(labels) - 1), 1, -1):
        sfx = '.'.join(labels[-n:])
        if sfx in _PRIVADOS or (n == 2 and sfx in _MULTI_SUFFIX):
            return n
    return 1


def host_tipo(value: str) -> str:
    """'domain' if the host is a registrable name (eTLD+1), else 'subdomain'.

    Uses _MULTI_SUFFIX so example.co.uk is a domain (not a subdomain) and the same
    host never enters the graph as BOTH a domain and a subdomain from two sources
    (the dedup bug of typing by raw dot-count). Classification is on the normalized
    host, so www./case/IDN never change the verdict."""
    h = normalize('domain', value)
    labels = h.split('.')
    if len(labels) <= 2:
        return 'domain'
    return 'domain' if len(labels) <= _n_sufijo(labels) + 1 else 'subdomain'


def registrable(value: str) -> str:
    """eTLD+1 del host ('a.b.example.co.uk' -> 'example.co.uk'), misma tabla que host_tipo."""
    labels = normalize('domain', value).split('.')
    return '.'.join(labels[-(_n_sufijo(labels) + 1):])


def _now() -> str:
    return datetime.datetime.now().isoformat(timespec='seconds')


def _min_created(a: str, b: str) -> str:
    """Oldest of two ISO timestamps. Parses to datetime so differing formats (tz vs
    naive, varying precision) don't misorder lexicographically; falls back to string
    min if a value isn't ISO or the two can't be compared (naive vs aware)."""
    try:
        return a if datetime.datetime.fromisoformat(a) <= datetime.datetime.fromisoformat(b) else b
    except (ValueError, TypeError):
        return min(a, b)


def entity_id(type: str, value: str) -> str:
    """Canonical entity id: SHA1 of 'type:value' (value ALREADY normalized),
    truncated to 16 hex. THE single place the entity id is computed -- Entity and
    Store.find() both route through it, so changing the scheme can never desync
    them (before: find() re-implemented this inline and would silently stop
    finding entities after an id-scheme change)."""
    return hashlib.sha1(f"{type}:{value}".encode('utf-8')).hexdigest()[:16]


@dataclass
class Entity:
    """Atomic unit of data. The id derives from (type, normalized value), so two
    entities of the same datum are the SAME entity even if another source creates
    it. `sources` accumulates which transforms produced it (traceability)."""
    type: str
    value: str
    properties: dict = field(default_factory=dict)
    sources: set = field(default_factory=set)
    provenance: list = field(default_factory=list)
    tags: set = field(default_factory=set)
    confidence: float = 1.0
    created: str = field(default_factory=_now)
    id: str = field(default='', init=False)

    def __post_init__(self):
        if not valid_type(self.type):
            raise ValueError(f"unknown entity type: {self.type!r}")
        self.value = normalize(self.type, self.value)
        if not self.value:
            raise ValueError("empty entity value")
        if isinstance(self.sources, (list, tuple)):
            self.sources = set(self.sources)
        if isinstance(self.tags, (list, tuple)):
            self.tags = set(self.tags)
        self.id = self._compute_id()

    # indice de `provenance` para no recorrer la lista en cada alta (era O(n^2) en
    # hubs con miles de origenes). Sin anotar = no es campo: no sale en to_dict.
    _prov_vistas = None
    _prov_n = -1

    def _add_provenance(self, item) -> None:
        if self._prov_n != len(self.provenance):   # lista cargada o tocada por fuera
            self._prov_vistas = {repr(p) for p in self.provenance}
        if repr(item) not in self._prov_vistas:
            self._prov_vistas.add(repr(item))
            self.provenance.append(item)
        self._prov_n = len(self.provenance)

    def tag(self, *tags) -> None:
        self.tags.update(tags)

    def untag(self, tag) -> None:
        self.tags.discard(tag)

    def note_provenance(self, transform, input_id=None) -> None:
        """Records which transform (and on which input entity) created it."""
        self.sources.add(transform)
        self._add_provenance({'transform': transform, 'input': input_id})

    def _compute_id(self) -> str:
        return entity_id(self.type, self.value)   # value normalized in __post_init__

    def well_formed(self) -> bool:
        """True if the value is well-formed for its type, using the SAME security
        validators (step 25). Types without a strict shape (person, org, hash...)
        return True. Not enforced at construction: it's an optional check so
        transforms can filter junk before adding."""
        if self.type == 'place':
            m = re.fullmatch(r'(-?\d+\.\d{5}),(-?\d+\.\d{5})', self.value)
            return bool(m) and abs(float(m[1])) <= 90 and abs(float(m[2])) <= 180
        if self.type == 'cve':
            return bool(re.fullmatch(r'CVE-\d{4}-\d{4,}', self.value, re.I))
        tv = _TYPE_VALIDATION.get(self.type)
        return True if tv is None else _validate(self.value, tv)

    def merge(self, other: 'Entity') -> None:
        """Absorbs another entity of the same id (step 17): merges origins and
        properties, raises confidence, keeps the oldest date.

        Property merge is confidence-aware (core #11): a value fills an empty/missing
        slot, but when BOTH sides have a (different) non-empty value for a key, the
        higher-confidence source wins -- a lower-quality source can no longer silently
        clobber a good value. At equal confidence the NEWER value (other) wins: a
        re-recon must refresh a renewed cert or a changed http_status, and the monitor
        must see it. 'nota' is the analyst's text: a merge never overwrites it."""
        if other.id != self.id:
            raise ValueError("cannot merge entities of different id")
        self.sources |= other.sources
        self.tags |= other.tags
        for p in other.provenance:
            self._add_provenance(p)
        other_wins = other.confidence >= self.confidence
        a_set = lambda x: {x} if isinstance(x, str) else set(x or ())   # set('whois') daba letras
        # fuentes que no contestaron: salen de la lista cuando `other` las corrio con exito
        fallaron = (a_set(self.properties.get('fallaron')) - a_set(other.properties.get('explorado'))) \
            | a_set(other.properties.get('fallaron'))
        for k, v in other.properties.items():
            if v in (None, '', [], {}) or k == 'fallaron':
                continue
            if k == 'explorado':   # transforms ya corridos: union, no "gana uno"
                self.properties[k] = sorted(a_set(self.properties.get(k)) | a_set(v))
                continue
            cur = self.properties.get(k)
            if cur in (None, '', [], {}) or (other_wins and k != 'nota'):
                self.properties[k] = v
        if fallaron:
            self.properties['fallaron'] = sorted(fallaron)
        else:
            self.properties.pop('fallaron', None)
        self.confidence = max(self.confidence, other.confidence)
        self.created = _min_created(self.created, other.created)

    def to_dict(self) -> dict:
        d = asdict(self)
        d['sources'] = sorted(self.sources)
        d['tags'] = sorted(self.tags)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> 'Entity':
        e = cls(type=d['type'], value=d['value'],
                properties=dict(d.get('properties', {})),
                sources=set(d.get('sources', [])),
                provenance=list(d.get('provenance', [])),
                tags=set(d.get('tags', [])),
                confidence=d.get('confidence', 1.0))
        e.created = d.get('created', e.created)
        return e


@dataclass
class Relation:
    """Typed, directed edge between two entities (by id). Deterministic id from
    (source, target, label) -> the same relation is never duplicated."""
    source: str
    target: str
    label: str = ''
    id: str = field(default='', init=False)

    def __post_init__(self):
        base = f"{self.source}>{self.target}:{self.label}".encode('utf-8')
        self.id = hashlib.sha1(base).hexdigest()[:16]

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> 'Relation':
        return cls(source=d['source'], target=d['target'], label=d.get('label', ''))


class Store:
    """Holds a case's entities and relations. Deduplicates by id on add. If given
    a Bus, publishes events on create/merge/relate (step 19).

    THREAD-SAFE: run_batch merges results from parallel transforms while the
    Monitor (or the UI) reads the store in another thread. Mutations and the
    reads that iterate the internal dicts take an RLock, so a concurrent read
    never sees a half-applied merge nor crashes with 'dictionary changed size
    during iteration'. RLock (not Lock) because create()/from_dict() reenter add()."""

    def __init__(self, bus=None):
        self._entities: dict[str, Entity] = {}
        self._relations: dict[str, Relation] = {}
        self._by_type: dict[str, set] = {}
        self._bus = bus
        self._lock = threading.RLock()
        # borrados a mano pendientes de persistir: save_store es upsert y si no los
        # borra explicitamente vuelven al reabrir el caso
        self._borradas: set = set()
        self._rels_borradas: set = set()
        # los mismos, pero solo los que aun no se borraron del disco: save_store los
        # vacia. _borradas NO se vacia (lo usa _correr_aislado para no resucitar nada);
        # antes el save repetia TODOS los DELETE de la sesion -> 17.8 s con 3000 borrados
        self._pend_db: set = set()
        self._pend_rels_db: set = set()
        # que hay ya en disco y en que archivo (core.persistencia): guardar solo cambios
        self._disco: dict | None = None
        self.pasos: list = []      # core.deshacer: en memoria, no se guardan en el caso
        self.rehechos: list = []
        # core.alcance: que se autorizo tocar, y que se toco (por guardar en la bitacora)
        self.alcance: dict | None = None
        self.contactos: dict = {}
        self.bloqueados: list = []
        self.saltar_alcance = ''   # motivo del analista para saltarse el alcance en esta corrida

    def aislado(self) -> 'Store':
        """Store vacio para la parte de red: mismas reglas de alcance y MISMA bitacora que este."""
        s = Store()
        s.alcance, s.contactos, s.saltar_alcance = self.alcance, self.contactos, self.saltar_alcance
        return s

    def _publish(self, event, *args):
        if self._bus is not None:
            self._bus.publish(event, *args)

    def add(self, entity: Entity) -> Entity:
        """Adds or merges. Returns the live entity in the store (step 17)."""
        with self._lock:
            existing = self._entities.get(entity.id)
            if existing:
                existing.merge(entity)
                self._publish('entity_updated', existing)
                return existing
            self._entities[entity.id] = entity
            self._by_type.setdefault(entity.type, set()).add(entity.id)
            self._publish('entity_new', entity)
            return entity

    def create(self, type, value, **kw) -> Entity:
        """Shortcut: builds an Entity and adds it (deduplicating)."""
        return self.add(Entity(type=type, value=value, **kw))

    def sembrar(self, type, value) -> Entity:
        """Entidad que puso el analista. Queda dicho en su procedencia: si luego un transform
        tambien la encuentra, sigue siendo un punto de partida (core.espejo)."""
        with self._lock:
            e = self.create(type, value)
            e._add_provenance({'transform': 'analyst', 'input': None})
            return e

    def get(self, id_: str) -> Entity | None:
        return self._entities.get(id_) if isinstance(id_, str) else None

    def find(self, type, value) -> Entity | None:
        """Looks up by (type, value) without adding -- respects normalization.
        Routes through entity_id() so it stays in sync with Entity's own id."""
        return self._entities.get(entity_id(type, normalize(type, value)))

    def of_type(self, type) -> list:
        with self._lock:
            return [self._entities[i] for i in list(self._by_type.get(type, ()))]

    def relate(self, source, target, label='') -> Relation:
        """Connects two entities (by id or Entity object). Deduplicates."""
        oid = source.id if isinstance(source, Entity) else source
        did = target.id if isinstance(target, Entity) else target
        rel = Relation(source=oid, target=did, label=label)
        with self._lock:
            if rel.id not in self._relations:
                self._relations[rel.id] = rel
                self._publish('relation_new', rel)
            return self._relations[rel.id]

    def remove(self, id_: str) -> bool:
        """Deletes an entity and every relation touching it (manual graph editing)."""
        return bool(self.remove_many([id_]))

    def remove_many(self, ids) -> int:
        """Borra varias de una pasada: recorrer todas las relaciones por cada nodo hacia
        cuadratico el borrado de una seleccion grande. Devuelve cuantas existian."""
        with self._lock:
            fuera = {i: self._entities.pop(i) for i in set(ids) if i in self._entities}
            if not fuera:
                return 0
            for i, e in fuera.items():
                self._by_type.get(e.type, set()).discard(i)
            for rid in [r.id for r in self._relations.values() if r.source in fuera or r.target in fuera]:
                self._relations.pop(rid)
                self._rels_borradas.add(rid)
                self._pend_rels_db.add(rid)
            self._borradas |= fuera.keys()
            self._pend_db |= fuera.keys()
        for e in fuera.values():
            self._publish('entity_removed', e)
        return len(fuera)

    def reponer(self, entity: Entity) -> None:
        """Deja la entidad EXACTAMENTE asi (deshacer): sustituye en vez de fusionar, y ya no
        cuenta como borrada por el analista."""
        with self._lock:
            viva = self._entities.get(entity.id)
            if viva is None:
                self._borradas.discard(entity.id)
                self.add(entity)
            else:   # mismo objeto: un transform en curso puede tener la referencia
                viva.properties, viva.sources = entity.properties, entity.sources
                viva.tags, viva.provenance = entity.tags, entity.provenance
                viva.confidence, viva.created = entity.confidence, entity.created
                viva._prov_n = -1

    def reponer_relacion(self, rel: 'Relation') -> None:
        with self._lock:
            self._rels_borradas.discard(rel.id)
            self._relations.setdefault(rel.id, rel)

    def unrelate(self, rel_id: str) -> bool:
        with self._lock:
            if self._relations.pop(rel_id, None) is None:
                return False
            self._rels_borradas.add(rel_id)
            self._pend_rels_db.add(rel_id)
            return True

    @property
    def entities(self) -> list:
        with self._lock:
            return list(self._entities.values())

    @property
    def relations(self) -> list:
        with self._lock:
            return list(self._relations.values())

    def __len__(self) -> int:
        return len(self._entities)

    def to_dict(self) -> dict:
        with self._lock:
            return {
                'entities': [e.to_dict() for e in self._entities.values()],
                'relations': [r.to_dict() for r in self._relations.values()],
            }

    @classmethod
    def from_dict(cls, d: dict) -> 'Store':
        store = cls()
        for ed in d.get('entities', []):
            store.add(Entity.from_dict(ed))
        for rd in d.get('relations', []):
            r = Relation.from_dict(rd)
            store._relations[r.id] = r
        return store
