"""Importa casos de Maltego (.mtgx / GraphML) y SpiderFoot (CSV / JSON) a un Store.

Modulo PURO: bytes -> Store + estadisticas. La ruta web hace el merge al caso.
Defensas: XML con DOCTYPE se rechaza (XXE / billion laughs sin depender de
defusedxml); el .mtgx se lee con tope de tamano descomprimido (zip bomb)."""
from __future__ import annotations
import csv
import io
import json
import re
import zipfile
import xml.etree.ElementTree as ET
from collections import Counter

from core.modelo import Store, Entity, host_tipo, valid_type

MAX_DESCOMPRIMIDO = 100 * 1024 * 1024

# ── Maltego ───────────────────────────────────────────────────────────────────
_MTG_TIPO = {
    'maltego.domain': 'host', 'maltego.dnsname': 'host', 'maltego.mxrecord': 'host',
    'maltego.nsrecord': 'host', 'maltego.website': 'host',
    'maltego.ipv4address': 'ip', 'maltego.ipv6address': 'ip',
    'maltego.emailaddress': 'email', 'maltego.person': 'person',
    'maltego.phonenumber': 'phone', 'maltego.alias': 'user',
    'maltego.url': 'url', 'maltego.document': 'url', 'maltego.image': 'url',
    'maltego.as': 'asn', 'maltego.netblock': 'netblock',
    'maltego.organization': 'org', 'maltego.company': 'org', 'maltego.hash': 'hash',
    'maltego.country': 'country', 'maltego.service': 'tech',
    'maltego.btcaddress': 'wallet', 'maltego.cryptocurrencyaddress': 'wallet',
}
# propiedad principal por orden de preferencia; si ninguna, la primera del nodo
_MTG_PRINCIPAL = ('fqdn', 'ipv4-address', 'ipv6-address', 'email', 'person.fullname',
                  'phonenumber', 'alias', 'affiliation.uid', 'url', 'as.number',
                  'ipv4-range', 'title', 'properties.hash', 'country', 'btc.address',
                  'cryptocurrency.address')


_TAG = re.compile(r'[a-z0-9][a-z0-9:_-]{0,39}')


def _tags_validos(tags) -> set:
    """Un archivo importado es dato NO confiable: los tags disparan reglas y llegan al
    reporte, asi que solo forma de tag real (corto, sin espacios/comas) y maximo 20."""
    return set(sorted(t for t in (str(x).strip().lower() for x in tags) if _TAG.fullmatch(t))[:20])


def _local(tag):
    return tag.rsplit('}', 1)[-1]


def _xml(data: bytes):
    # se busca tambien en UTF-16/32: '<!DOCTYPE' en UTF-16 no contiene esos bytes ASCII
    # y el filtro se evadia (10000 entidades expandidas; hoy solo lo frenaba expat)
    vistas = [data]
    for enc in ('utf-16', 'utf-32'):
        if data[:4] in (b'\xff\xfe\x00\x00', b'\x00\x00\xfe\xff') or data[:2] in (b'\xff\xfe', b'\xfe\xff') \
                or (len(data) > 1 and (data[0] == 0 or data[1] == 0)):
            try:
                vistas.append(data.decode(enc, errors='ignore').encode('utf-8'))
            except Exception:
                pass
    for v in vistas:
        if b'<!DOCTYPE' in v.upper() or b'<!ENTITY' in v.upper():
            raise ValueError('XML with DOCTYPE/ENTITY rejected (XXE)')
    return ET.fromstring(data)


def _tipo_valor(kind: str, value: str):
    """Tipo OBSIDIAN final para un valor importado, o None si no encaja."""
    value = (value or '').strip()
    if not value:
        return None
    if kind == 'host':
        value = value.rstrip('.')
        kind = host_tipo(value)
    elif kind == 'asn':
        value = value.upper() if value.upper().startswith('AS') else 'AS' + value
    elif kind == 'cve':
        m = re.search(r'CVE-\d{4}-\d{4,}', value, re.I)
        if not m:
            return None
        value = m.group(0).upper()
    try:
        e = Entity(kind, value)
    except ValueError:
        return None
    return e if _importable(e) else None


# nombres que OBSIDIAN mismo produce pero que el validador de argumentos de
# herramientas rechaza: _dmarc.dominio, *.dominio (CT logs), usuarios unicode/largos.
# Antes el round trip de un export propio perdia la mitad. Se vuelven a validar antes
# de pasarlos a cualquier herramienta (_run_transform_internal exige well_formed).
_LAXOS = {'domain', 'subdomain', 'user'}


def _importable(e) -> bool:
    v = e.value
    if not v or len(v) > 512 or v.startswith('-') or any(ord(c) < 0x20 or ord(c) == 0x7f for c in v):
        return False
    if e.well_formed():
        return True
    if e.type in ('domain', 'subdomain'):
        return bool(re.fullmatch(r'(\*\.)?[\w.-]+\.[\w-]+', v))
    return e.type in _LAXOS


def _adivina(value: str):
    """Tipo para entidades de tipo desconocido: solo formas inequivocas."""
    v = value.strip()
    if re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', v):
        return 'email'
    if v.startswith(('http://', 'https://')):
        return 'url'
    if re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', v):
        return 'ip'
    if re.fullmatch(r'CVE-\d{4}-\d{4,}', v, re.I):
        return 'cve'
    return None


def _nodo_graphml(nodo, claves):
    d = {claves.get(x.get('key'), x.get('key')): (x.text or '') for x in nodo if _local(x.tag) == 'data'}
    extra = {}
    try:
        extra = json.loads(d.get('obsidian') or '{}')
    except ValueError:
        pass
    ed = dict(extra if isinstance(extra, dict) else {}, type=d.get('type'), value=d.get('value'),
              tags=[t for t in (d.get('tags') or '').split(',') if t])
    e = _entidad_json(ed)
    return e if e is not None and _importable(e) else None


def _maltego_graphml(data: bytes, store: Store, st: Counter):
    root = _xml(data)
    por_id = {}
    claves = {k.get('id'): k.get('attr.name') for k in root.iter() if _local(k.tag) == 'key'}
    for nodo in root.iter():
        if _local(nodo.tag) != 'node':
            continue
        ent = next((x for x in nodo.iter() if _local(x.tag) == 'MaltegoEntity'), None)
        if ent is None:   # GraphML generico (export propio, Gephi): <data key=...>
            e = _nodo_graphml(nodo, claves)
            if e is None:
                st['saltadas'] += 1
                continue
            por_id[nodo.get('id')] = store.add(e)
            st['entidades'] += 1
            continue
        mtype = (ent.get('type') or '').lower()
        props = {}
        for p in ent.iter():
            if _local(p.tag) == 'Property':
                v = next((x.text for x in p if _local(x.tag) == 'Value'), None)
                if v and v.strip():
                    props.setdefault(p.get('name', ''), v.strip())
        propio = props.pop('obsidian.type', None)      # export de OBSIDIAN: tipo exacto
        tags = _tags_validos(props.pop('obsidian.tags', '').split(','))
        try:
            extra = json.loads(props.pop('obsidian.json', '') or '{}')
        except ValueError:
            extra = {}
        valor = next((props[k] for k in _MTG_PRINCIPAL if k in props), None) \
            or next(iter(props.values()), '')
        kind = (propio if valid_type(propio or '') else None) or _MTG_TIPO.get(mtype) \
            or ('user' if mtype.startswith('maltego.affiliation') else None) \
            or ('cve' if 'cve' in mtype else None) or _adivina(valor)
        e = _tipo_valor(kind, valor) if kind else None
        if e is None:
            st['saltadas'] += 1
            st['tipo:' + (mtype or '?')] += 1
            continue
        if isinstance(extra, dict) and extra:   # export propio: properties/procedencia intactas
            e = _entidad_json(dict(extra, type=e.type, value=e.value, tags=sorted(tags))) or e
        else:
            e.properties['maltego_tipo'] = mtype
        e.tag(*tags)
        viva = store.add(e)
        viva.note_provenance('import:maltego')
        por_id[nodo.get('id')] = viva
        st['entidades'] += 1
    for arista in root.iter():
        if _local(arista.tag) != 'edge':
            continue
        a, b = por_id.get(arista.get('source')), por_id.get(arista.get('target'))
        if a and b:
            label = next((x.text for x in arista.iter() if _local(x.tag) == 'Value' and x.text), '') or 'maltego'
            store.relate(a, b, label[:60])
            st['relaciones'] += 1


def _mtgx(data: bytes, store: Store, st: Counter):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        grafos = [i for i in z.infolist() if i.filename.lower().endswith('.graphml')]
        if not grafos:
            raise ValueError('.mtgx without Graphs/*.graphml')
        if sum(i.file_size for i in grafos) > MAX_DESCOMPRIMIDO:
            raise ValueError('.mtgx demasiado grande al descomprimir')
        for i in grafos:
            _maltego_graphml(z.read(i), store, st)


# ── SpiderFoot ────────────────────────────────────────────────────────────────
_SF_TIPO = {
    'INTERNET_NAME': 'host', 'AFFILIATE_INTERNET_NAME': 'host', 'CO_HOSTED_SITE': 'host',
    'DOMAIN_NAME': 'host', 'AFFILIATE_DOMAIN_NAME': 'host', 'SIMILARDOMAIN': 'host',
    'DOMAIN_NAME_PARENT': 'host', 'PROVIDER_DNS': 'host', 'PROVIDER_MAIL': 'host',
    'IP_ADDRESS': 'ip', 'IPV6_ADDRESS': 'ip', 'AFFILIATE_IPADDR': 'ip', 'AFFILIATE_IPV6_ADDRESS': 'ip',
    'EMAILADDR': 'email', 'EMAIL_ADDRESS': 'email', 'AFFILIATE_EMAILADDR': 'email',
    'EMAILADDR_GENERIC': 'email', 'EMAILADDR_COMPROMISED': 'email',
    'TCP_PORT_OPEN': 'port', 'UDP_PORT_OPEN': 'port', 'OPEN_TCP_PORT': 'port',
    'USERNAME': 'user', 'HUMAN_NAME': 'person', 'PHONE_NUMBER': 'phone',
    'BGP_AS_MEMBER': 'asn', 'BGP_AS_OWNER': 'org', 'COMPANY_NAME': 'org', 'AFFILIATE_COMPANY_NAME': 'org',
    'NETBLOCK_OWNER': 'netblock', 'NETBLOCK_MEMBER': 'netblock',
    'NETBLOCKV6_OWNER': 'netblock', 'NETBLOCKV6_MEMBER': 'netblock',
    'LINKED_URL_INTERNAL': 'url', 'LINKED_URL_EXTERNAL': 'url', 'URL_FORM': 'url',
    'URL_JAVASCRIPT': 'url', 'URL_UPLOAD': 'url', 'URL_PASSWORD': 'url', 'URL_STATIC': 'url',
    'ACCOUNT_EXTERNAL_OWNED': 'url', 'SOCIAL_MEDIA': 'url', 'PUBLIC_CODE_REPO': 'url',
    'DARKNET_MENTION_URL': 'url',
    'WEBSERVER_TECHNOLOGY': 'tech', 'SOFTWARE_USED': 'tech', 'OPERATING_SYSTEM': 'tech',
    'COUNTRY_NAME': 'country', 'BITCOIN_ADDRESS': 'wallet', 'ETHEREUM_ADDRESS': 'wallet',
    'HASH': 'hash', 'CLOUD_STORAGE_BUCKET': 'bucket',
}
# eventos que no son entidad sino veredicto sobre la entidad origen
# mismos tags que los transforms propios, para que las reglas de correlacion disparen
_SF_ETIQUETA = (('MALICIOUS_', 'threat-listed'), ('BLACKLISTED_', 'threat-listed'),
                ('VULNERABILITY_', None), ('DEFACED_', 'defaced'))


def _sf_valor(kind, data):
    data = (data or '').strip()
    m = re.search(r'<SFURL>(.*?)</SFURL>', data, re.S)
    if kind == 'url' and m:
        return m.group(1).strip()
    data = re.sub(r'</?SFURL>', '', data)
    if kind == 'email':
        return data.split()[0] if data else data   # "a@b.com [Fuente]"
    if kind == 'hash':
        h = re.search(r'\b[0-9a-fA-F]{32,128}\b', data)
        return h.group(0) if h else ''
    if kind == 'wallet':
        return data.split()[0] if data else data
    return data.splitlines()[0] if data else data


def _spiderfoot_filas(filas, store: Store, st: Counter):
    por_valor = {}
    pendientes = []   # (entidad, source_data) para relacionar al final
    for f in filas:
        if not isinstance(f, dict):
            st['saltadas'] += 1
            continue
        tipo = str(f.get('type') or f.get('event_type') or '').strip().upper().replace(' ', '_')
        data = str(f.get('data') or '')
        fuente = str(f.get('source') or f.get('source_data') or '').strip()
        fp = str(f.get('f/p', f.get('false_positive', '0'))).strip()
        if tipo in ('', 'ROOT') or fp in ('1', 'True', 'true'):
            st['saltadas'] += tipo != 'ROOT'
            continue
        pre = next((p for p, _ in _SF_ETIQUETA if tipo.startswith(p)), None)
        etiqueta = dict(_SF_ETIQUETA).get(pre)
        if pre:
            if tipo.startswith('VULNERABILITY_CVE'):
                e = _tipo_valor('cve', data)
                if e:
                    pendientes.append((store.add(e), fuente, 'cve'))
                    st['entidades'] += 1
            if etiqueta:
                pendientes.append((etiqueta, fuente, tipo))
            continue
        kind = _SF_TIPO.get(tipo)
        valor = _sf_valor(kind, data) if kind else ''
        e = _tipo_valor(kind, valor) if kind else None
        if e is None:
            st['saltadas'] += 1
            st['tipo:' + tipo] += 1
            continue
        e.properties['spiderfoot_tipo'] = tipo
        if f.get('module'):
            e.properties['spiderfoot_modulo'] = f['module']
        viva = store.add(e)
        viva.note_provenance('import:spiderfoot')
        por_valor.setdefault(data.strip(), viva)
        por_valor.setdefault(viva.value, viva)
        pendientes.append((viva, fuente, tipo.lower()))
        st['entidades'] += 1
    for x, fuente, label in pendientes:
        padre = por_valor.get(fuente)
        if padre is None:
            continue
        if isinstance(x, str):
            padre.tag(x)
            if x == 'threat-listed':
                padre.properties['threat_source'] = f'SpiderFoot {label}'
        elif padre.id != x.id:
            store.relate(padre, x, label)
            st['relaciones'] += 1


def _spiderfoot_csv(texto: str, store: Store, st: Counter):
    lector = csv.DictReader(io.StringIO(texto))
    lector.fieldnames = [c.strip().lower() for c in (lector.fieldnames or [])]
    if not {'type', 'data'} <= set(lector.fieldnames):
        raise ValueError('CSV without SpiderFoot Type/Data columns')
    _spiderfoot_filas(lector, store, st)


# ── entrada unica ─────────────────────────────────────────────────────────────
def detectar(nombre: str, data: bytes) -> str:
    n = (nombre or '').lower()
    if data[:2] == b'PK':
        return 'mtgx'
    cabeza = data[:4096].lstrip()
    if cabeza.startswith(b'<'):
        return 'graphml'
    if cabeza.startswith((b'[', b'{')):
        return 'json'
    if n.endswith('.csv') or b',' in cabeza.split(b'\n', 1)[0]:
        return 'csv'
    raise ValueError('formato no reconocido (esperado .mtgx, .graphml, .csv o .json)')


def _entidad_json(ed):
    """Entity desde un dict NO confiable, o None. Cada campo con su tipo: un archivo
    importado con confidence:null o provenance:["x"] rompia merges e insights."""
    import math
    if not isinstance(ed, dict) or not valid_type(ed.get('type')) or not isinstance(ed.get('value'), str):
        return None
    props = ed.get('properties')
    props = {str(k)[:64]: v for k, v in props.items()
             if isinstance(v, (str, int, float, bool, list, dict)) or v is None} if isinstance(props, dict) else {}
    conf = ed.get('confidence', 1.0)
    if isinstance(conf, bool) or not isinstance(conf, (int, float)) or not math.isfinite(conf):
        conf = 1.0
    try:
        e = Entity(type=ed['type'], value=ed['value'], properties=props,
                   sources={str(x)[:64] for x in ed.get('sources') or [] if isinstance(x, (str, int))},
                   provenance=[p for p in ed.get('provenance') or [] if isinstance(p, dict)][:50],
                   tags=_tags_validos(ed.get('tags') or [] if isinstance(ed.get('tags'), list) else []),
                   confidence=min(1.0, max(0.0, float(conf))))
    except (TypeError, ValueError):
        return None
    if isinstance(ed.get('created'), str):
        e.created = ed['created'][:32]
    return e


def importar(nombre: str, data: bytes) -> tuple[Store, dict]:
    """bytes de un export de Maltego/SpiderFoot -> (Store, estadisticas)."""
    store, st = Store(), Counter()
    fmt = detectar(nombre, data)
    if fmt == 'mtgx':
        _mtgx(data, store, st)
        origen = 'maltego'
    elif fmt == 'graphml':
        _maltego_graphml(data, store, st)
        origen = 'maltego'
    elif fmt == 'csv':
        _spiderfoot_csv(data.decode('utf-8', 'replace'), store, st)
        origen = 'spiderfoot'
    else:
        d = json.loads(data.decode('utf-8', 'replace'))
        if isinstance(d, dict) and 'entities' in d:   # export JSON del propio OBSIDIAN
            # campo a campo y por entidad: confidence null o un tipo invalido tumbaban
            # TODO el import (o el siguiente merge, a mitad de un recon)
            for ed in d.get('entities') or []:
                e = _entidad_json(ed)
                if e is not None and _importable(e):
                    store.add(e)
                else:
                    st['saltadas'] += 1
            for rd in d.get('relations') or []:
                if isinstance(rd, dict) and isinstance(rd.get('source'), str) and isinstance(rd.get('target'), str) \
                        and store.get(rd['source']) and store.get(rd['target']):
                    store.relate(rd['source'], rd['target'], str(rd.get('label') or '')[:80])
            st['entidades'], st['relaciones'] = len(store), len(store.relations)
            origen = 'obsidian'
        else:
            _spiderfoot_filas([{str(k).lower(): v for k, v in r.items()} if isinstance(r, dict) else r
                               for r in (d if isinstance(d, list) else [d])], store, st)
            origen = 'spiderfoot'
    desconocidos = {k[5:]: v for k, v in st.items() if k.startswith('tipo:')}
    return store, {'origen': origen, 'formato': fmt, 'entidades': st['entidades'],
                   'relaciones': st['relaciones'], 'saltadas': st['saltadas'],
                   'tipos_no_mapeados': dict(sorted(desconocidos.items(), key=lambda x: -x[1])[:15])}
