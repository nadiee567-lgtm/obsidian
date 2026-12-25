"""OBSIDIAN data exporters -- F7 step 94.

Leaves the case in structured formats to import into other tools:
  - JSON: the full case (entities + relations + findings + meta), machine-readable.
  - CSV:  one row per entity, for spreadsheets / other tools.

PURE module: does not touch Flask or the network.

Security: the CSV neutralizes FORMULA INJECTION (CSV injection). A raw OSINT value
starting with = + - @ (or tab/CR) is interpreted as a formula when the file is
opened in Excel/Sheets -> an apostrophe is prepended. It is the analogue of the
report's anti-XSS escaping: the target's data is untrusted."""
from __future__ import annotations
import csv
import io
import json
import re
import datetime

_PELIGRO = ('=', '+', '-', '@')


def _cell(v) -> str:
    """Neutralizes formula injection in a CSV cell. Excel/Sheets strip leading
    whitespace before parsing, so ' =cmd' is still a formula -- we test the first
    NON-whitespace char, not just s[0] (which let leading-space payloads through)."""
    s = '' if v is None else str(v)
    stripped = s.lstrip()
    if stripped and stripped[0] in _PELIGRO:
        s = "'" + s
    return s


def export_json(store, findings=None, score=0, meta=None) -> str:
    """Full case in JSON, re-importable with Store.from_dict()."""
    meta = dict(meta or {})
    meta.setdefault('generado', datetime.datetime.now().isoformat(timespec='seconds'))
    d = store.to_dict()
    d['meta'] = meta
    d['score'] = int(score)
    d['findings'] = [h.to_dict() for h in (findings or [])]
    return json.dumps(d, ensure_ascii=False, indent=2)


def export_csv(store) -> str:
    """One row per entity. Cells sanitized against formula injection."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(['type', 'value', 'tags', 'sources', 'confidence', 'properties'])
    for e in sorted(store.entities, key=lambda x: (x.type, x.value)):
        props = '; '.join(f'{k}={v}' for k, v in (e.properties or {}).items())
        w.writerow([_cell(e.type), _cell(e.value), _cell(' '.join(sorted(e.tags))),
                    _cell(' '.join(sorted(e.sources))),
                    _cell(getattr(e, 'confidence', 1.0)), _cell(props)])
    return buf.getvalue()


# ── Obsidian (notes app) vault export ────────────────────────────────────────
# Turns a case into a folder of Markdown notes: one note per entity, relations as
# [[wikilinks]], plus an index note with the risk findings. Opened in the Obsidian
# notes app, the local graph reconstructs the whole investigation.

_UNSAFE = re.compile(r'[\\/:*?"<>|#^\[\]]')  # filesystem + wikilink hostile chars


def _slug(value: str, maxlen: int = 80) -> str:
    """Filesystem- and wikilink-safe note basename. Neutralizes path traversal:
    slashes become '_', so a hostile value like '../../etc/passwd' collapses to a
    single harmless filename."""
    s = _UNSAFE.sub('_', str(value or ''))
    s = re.sub(r'\s+', ' ', s.replace('\n', ' ').replace('\r', ' ')).strip()
    s = s.strip('.').strip()          # no leading/trailing dots (Windows-hostile)
    return (s or 'entity')[:maxlen]


_MD_ESPECIALES = re.compile(r'([\\`*_\[\]()#!<>|{}~=$^])')


def _md(x) -> str:
    """Texto del OBJETIVO dentro de Markdown: se escapa todo lo que forma sintaxis. Un
    TXT/EXIF con backtick cerraba el `code` e inyectaba ![](http://atacante/x.png): al
    abrir la nota, Obsidian pedia la imagen y revelaba la IP del analista."""
    t = str(x).replace('\r', ' ').replace('\n', ' ')
    return _MD_ESPECIALES.sub(r'\\\1', t)


def _frontmatter(d: dict) -> str:
    """YAML frontmatter block. Uses PyYAML (already a dependency) with a safe
    manual fallback; either way strings are quoted so hostile values can't break
    the block."""
    try:
        import yaml
        body = yaml.safe_dump(d, allow_unicode=True, sort_keys=False,
                              default_flow_style=False).strip()
    except Exception:
        lines = []
        for k, v in d.items():
            if isinstance(v, (list, tuple)):
                lines.append(f'{k}:')
                lines += [f'  - {json.dumps(str(i), ensure_ascii=False)}' for i in v]
            else:
                lines.append(f'{k}: {json.dumps(str(v), ensure_ascii=False)}')
        body = '\n'.join(lines)
    return f'---\n{body}\n---\n'


def export_obsidian_vault(store, findings=None, score=0, meta=None) -> dict:
    """Render a case as an Obsidian (notes app) vault.

    Returns {relative_path: markdown_content}; the caller writes the files. PURE:
    no filesystem, no network -- so it is fully testable.
    """
    meta = dict(meta or {})
    case = str(meta.get('workspace') or meta.get('case') or 'case')
    case_slug = _slug(case, 60)
    now = datetime.datetime.now().isoformat(timespec='seconds')
    findings = list(findings or [])
    ents = sorted(store.entities, key=lambda e: (e.type, e.value))

    # unique note name per entity id (so [[links]] resolve unambiguously)
    name_by_id, used = {}, set()
    for e in ents:
        base = _slug(e.value)
        name = base if base.lower() not in used else f'{base}-{e.id[:6]}'
        used.add(name.lower())
        name_by_id[e.id] = name

    rels_out, rels_in = {}, {}
    for r in store.relations:
        rels_out.setdefault(r.source, []).append((r.target, r.label))
        rels_in.setdefault(r.target, []).append((r.source, r.label))

    find_by_ent = {}
    for h in findings:
        for eid in (getattr(h, 'entities', None) or []):
            find_by_ent.setdefault(eid, []).append(h)

    files, folder = {}, case_slug
    index_name = f'{case_slug} — index'

    for e in ents:
        fm = {
            'type': e.type,
            'value': e.value,
            'id': e.id,
            'confidence': getattr(e, 'confidence', 1.0),
            'created': getattr(e, 'created', now),
            'sources': sorted(e.sources) if e.sources else [],
            'tags': (sorted(e.tags) if e.tags else []) + [f'osint/{e.type}'],
        }
        p = [_frontmatter(fm), f'# {_md(e.value)}\n', f'`{e.type}`\n']
        if e.properties:
            p.append('## Properties\n')
            p += [f'- **{_md(k)}:** {_md(v)}' for k, v in e.properties.items()]
            p.append('')
        links = [f'- [[{name_by_id[t]}]]' + (f' — {_md(lbl)}' if lbl else '')
                 for t, lbl in rels_out.get(e.id, []) if t in name_by_id]
        links += [f'- [[{name_by_id[s]}]]' + (f' — {_md(lbl)}' if lbl else '') + ' _(incoming)_'
                  for s, lbl in rels_in.get(e.id, []) if s in name_by_id]
        if links:
            p.append('## Relations\n'); p += links; p.append('')
        fs = find_by_ent.get(e.id)
        if fs:
            p.append('## Findings\n')
            p += [f'- **{h.severity.upper()}** ({_md(h.rule)}): {_md(h.message)}' for h in fs]
            p.append('')
        p.append(f'[[{index_name}|← back to case]]')
        files[f'{folder}/{name_by_id[e.id]}.md'] = '\n'.join(p).rstrip() + '\n'

    # index note
    order = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
    idx = [_frontmatter({'case': case, 'generated': now, 'risk_score': int(score),
                         'entities': len(ents), 'tags': ['osint', 'obsidian-case']})]
    idx.append(f'# {_md(case)} — OBSIDIAN case\n')
    idx.append(f'**Risk score:** {int(score)}/100  ·  **Entities:** {len(ents)}  ·  '
               f'Generated {now}\n')
    if findings:
        idx.append('## Findings\n')
        idx.append('| Severity | Rule | Detail |')
        idx.append('|---|---|---|')
        for h in sorted(findings, key=lambda x: -order.get(x.severity, 0)):
            idx.append(f'| {h.severity.upper()} | {_md(h.rule)} | {_md(h.message)} |')
        idx.append('')
    idx.append('## Entities\n')
    by_type = {}
    for e in ents:
        by_type.setdefault(e.type, []).append(e)
    for t in sorted(by_type):
        idx.append(f'### {t} ({len(by_type[t])})')
        idx += [f'- [[{name_by_id[e.id]}]]' for e in by_type[t]]
        idx.append('')
    files[f'{folder}/{index_name}.md'] = '\n'.join(idx).rstrip() + '\n'
    return files


# ── Interoperability exporters (STIX 2.1 / MISP / GraphML) ────────────────────
import uuid as _uuid

_STIX_SCO = {  # entity type -> (STIX SCO type, value property)
    'domain': ('domain-name', 'value'), 'subdomain': ('domain-name', 'value'),
    'ip': ('ipv4-addr', 'value'), 'url': ('url', 'value'),
    'email': ('email-addr', 'value'), 'file': ('file', 'name'),
    'netblock': ('ipv4-addr', 'value'),
}


def _attack_pattern(tid, objects, vistos, now_iso) -> str:
    """SDO attack-pattern de una tecnica ATT&CK (una sola vez por bundle, id determinista)
    con la referencia externa estandar 'mitre-attack' que los TIPs usan para enlazar."""
    if tid in vistos:
        return vistos[tid]
    from core.ataque import TECNICAS
    nombre, tactica = TECNICAS.get(tid, (tid, None))
    oid = f'attack-pattern--{_uuid.uuid5(_uuid.NAMESPACE_URL, "mitre-attack:" + tid)}'
    ap = {'type': 'attack-pattern', 'spec_version': '2.1', 'id': oid, 'created': now_iso, 'modified': now_iso,
          'name': nombre, 'external_references': [{
              'source_name': 'mitre-attack', 'external_id': tid,
              'url': 'https://attack.mitre.org/techniques/' + tid.replace('.', '/') + '/'}]}
    if tactica:
        ap['kill_chain_phases'] = [{'kill_chain_name': 'mitre-attack', 'phase_name': tactica}]
    objects.append(ap)
    vistos[tid] = oid
    return oid


def _identity_caso(objects, now_iso) -> str:
    oid = f'identity--{_uuid.uuid5(_uuid.NAMESPACE_URL, "obsidian:case-identity")}'
    if not any(o.get('id') == oid for o in objects):
        objects.append({'type': 'identity', 'spec_version': '2.1', 'id': oid, 'created': now_iso,
                        'modified': now_iso, 'name': 'OBSIDIAN case', 'identity_class': 'system'})
    return oid


def export_stix(store, findings=None, meta=None) -> str:
    """A STIX 2.1 bundle of observables (SCOs) for the mappable entities, plus the
    risk findings as `note` objects. Importable into TIPs that speak STIX."""
    objects = []
    oid_por_entidad = {}   # id de entidad -> id del SCO, para enlazar los notes
    for e in store.entities:
        m = _STIX_SCO.get(e.type)
        if not m:
            continue
        stype, prop = m
        if stype == 'ipv4-addr' and ':' in e.value:   # IPv6 salia como ipv4-addr (STIX invalido)
            stype = 'ipv6-addr'
        oid = f'{stype}--{_uuid.uuid5(_uuid.NAMESPACE_URL, f"{stype}:{e.value}")}'
        oid_por_entidad[e.id] = oid
        objects.append({'type': stype, 'spec_version': '2.1', 'id': oid, prop: e.value})
    # Un SDO `note` REQUIERE created/modified (sin ellos un TIP conforme -OpenCTI/
    # MISP- rechaza el note y el finding no importa). object_refs enlaza el note con
    # los SCOs de sus entidades para que la correlacion no quede flotando.
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')
    vistos_ap = {}
    for h in (findings or []):
        ents = getattr(h, 'entities', None) or []
        # id determinista (re-exportar = mismo note) pero que INCLUYE las entidades:
        # misma regla+mensaje sobre entidades distintas ya no colisionan al mismo
        # note--uuid (un TIP sobrescribiria el primero con el segundo).
        seed = f"{h.rule}:{h.message}:{','.join(sorted(map(str, ents)))}"
        note = {
            'type': 'note', 'spec_version': '2.1',
            'id': f'note--{_uuid.uuid5(_uuid.NAMESPACE_URL, seed)}',
            'created': now_iso, 'modified': now_iso,
            'abstract': f'[{h.severity}] {h.rule}', 'content': h.message,
        }
        refs = [oid_por_entidad[eid] for eid in ents
                if eid in oid_por_entidad]   # Finding.entities son ids de entidad
        refs += [_attack_pattern(t, objects, vistos_ap, now_iso) for t in (getattr(h, 'mitre', None) or [])]
        if not refs:
            # object_refs es OBLIGATORIO en un note STIX 2.1: si el hallazgo es sobre
            # entidades sin SCO (puertos, usuarios...) se enlaza a la identity del caso
            refs = [_identity_caso(objects, now_iso)]
        note['object_refs'] = refs
        objects.append(note)
    # las aristas del grafo como SROs: antes el bundle era una lista suelta
    for r in store.relations:
        a, b = oid_por_entidad.get(r.source), oid_por_entidad.get(r.target)
        if a and b and a != b:
            objects.append({'type': 'relationship', 'spec_version': '2.1',
                            'id': f'relationship--{_uuid.uuid5(_uuid.NAMESPACE_URL, f"{a}>{b}:{r.label}")}',
                            'created': now_iso, 'modified': now_iso,
                            'relationship_type': 'related-to', 'description': r.label or '',
                            'source_ref': a, 'target_ref': b})
    bundle = {'type': 'bundle',
              'id': f'bundle--{_uuid.uuid4()}', 'objects': objects}
    return json.dumps(bundle, ensure_ascii=False, indent=2)


_MISP_ATTR = {  # entity type -> (MISP attribute type, category)
    'domain': ('domain', 'Network activity'), 'subdomain': ('domain', 'Network activity'),
    'ip': ('ip-dst', 'Network activity'), 'url': ('url', 'Network activity'),
    'email': ('email-src', 'Payload delivery'), 'hash': ('sha256', 'Payload delivery'),
    'netblock': ('ip-dst', 'Network activity'),
}


def export_misp(store, meta=None) -> str:
    """A MISP event JSON: one attribute per mappable entity. Import via MISP's
    'Populate from... > JSON'."""
    meta = dict(meta or {})
    attrs = []
    for e in store.entities:
        m = _MISP_ATTR.get(e.type)
        if not m:
            continue
        atype, cat = m
        if e.type == 'hash':   # favicon mmh3 / pHash no son sha256: MISP los rechazaria
            atype = {32: 'md5', 40: 'sha1', 64: 'sha256', 128: 'sha512'}.get(len(e.value))
            if not atype or not all(c in '0123456789abcdefABCDEF' for c in e.value):
                continue
        attrs.append({'type': atype, 'category': cat, 'to_ids': False, 'value': e.value})
    event = {'Event': {
        'info': f"OBSIDIAN — {meta.get('workspace') or 'case'}",
        'date': datetime.datetime.now().strftime('%Y-%m-%d'),
        'analysis': '0', 'threat_level_id': '4', 'distribution': '0',
        'Attribute': attrs,
    }}
    return json.dumps(event, ensure_ascii=False, indent=2)


def _xml(s) -> str:
    # XML 1.0 prohibe la mayoria de los caracteres de control (p.ej. NUL); un banner
    # o string OSINT con uno dejaria el GraphML ilegible en Gephi/yEd/Maltego. Los
    # quitamos (dejando solo tab/LF/CR) ANTES de escapar las entidades.
    # ademas surrogates sueltos (rompen el encode UTF-8) y U+FFFE/U+FFFF (invalidos en XML)
    s = ''.join(c for c in str(s) if c in '\t\n\r' or (ord(c) >= 0x20 and not 0xD800 <= ord(c) <= 0xDFFF
                                                       and ord(c) not in (0xFFFE, 0xFFFF)))
    return (s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            .replace('"', '&quot;'))


def _extra_json(e) -> str:
    """Lo que el tipo+valor no lleva (properties, procedencia, confianza, fecha): viaja
    como un campo JSON para que importar el propio export no pierda nada."""
    return json.dumps({'properties': e.properties, 'sources': sorted(e.sources),
                       'provenance': e.provenance, 'confidence': e.confidence,
                       'created': e.created}, default=str, ensure_ascii=False)


def export_graphml(store) -> str:
    """GraphML (nodes + typed edges) — opens in Gephi, yEd, Cytoscape, and Maltego
    (via CSV/GraphML import). Keeps the whole graph structure, not just a flat list."""
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
           '<key id="type" for="node" attr.name="type" attr.type="string"/>',
           '<key id="value" for="node" attr.name="value" attr.type="string"/>',
           '<key id="tags" for="node" attr.name="tags" attr.type="string"/>',
           '<key id="obsidian" for="node" attr.name="obsidian" attr.type="string"/>',
           '<key id="label" for="edge" attr.name="label" attr.type="string"/>',
           '<graph edgedefault="directed">']
    for e in store.entities:
        out.append(f'<node id="{_xml(e.id)}"><data key="type">{_xml(e.type)}</data>'
                   f'<data key="value">{_xml(e.value)}</data>'
                   f'<data key="tags">{_xml(",".join(sorted(e.tags)))}</data>'
                   f'<data key="obsidian">{_xml(_extra_json(e))}</data></node>')
    for i, r in enumerate(store.relations):
        out.append(f'<edge id="e{i}" source="{_xml(r.source)}" target="{_xml(r.target)}">'
                   f'<data key="label">{_xml(r.label)}</data></edge>')
    out.append('</graph></graphml>')
    return '\n'.join(out)


# OBSIDIAN type -> (Maltego entity type, main property). Mirror of core.importar._MTG_TIPO;
# anything else goes out as maltego.Phrase with obsidian.type so the round trip keeps it.
_MTG_SALIDA = {
    'domain': ('maltego.Domain', 'fqdn'), 'subdomain': ('maltego.DNSName', 'fqdn'),
    'email': ('maltego.EmailAddress', 'email'), 'person': ('maltego.Person', 'person.fullname'),
    'phone': ('maltego.PhoneNumber', 'phonenumber'), 'user': ('maltego.Alias', 'alias'),
    'url': ('maltego.URL', 'url'), 'asn': ('maltego.AS', 'as.number'),
    'netblock': ('maltego.Netblock', 'ipv4-range'), 'org': ('maltego.Organization', 'title'),
    'hash': ('maltego.Hash', 'properties.hash'), 'country': ('maltego.Country', 'country'),
    'wallet': ('maltego.BTCAddress', 'btc.address'), 'cve': ('maltego.CVE', 'title'),
}


def _mtg_prop(name, value, display=None):
    return (f'<mtg:Property name="{_xml(name)}" type="string" displayName="{_xml(display or name)}">'
            f'<mtg:Value>{_xml(value)}</mtg:Value></mtg:Property>')


def export_mtgx(store) -> bytes:
    """Native Maltego graph (.mtgx = zip with Graphs/Graph1.graphml). Entity types map to
    Maltego's standard ones; tags and the OBSIDIAN type travel as extra properties, so
    importing the file back into OBSIDIAN restores them."""
    import zipfile
    g = ['<?xml version="1.0" encoding="UTF-8"?>',
         '<graphml xmlns="http://graphml.graphdrawing.org/xmlns" '
         'xmlns:mtg="http://maltego.paterva.com/xml/mtgx">',
         '<key attr.name="MaltegoEntity" for="node" id="d0"/>',
         '<key attr.name="MaltegoLink" for="edge" id="d1"/>',
         '<graph edgedefault="directed" id="G">']
    for e in store.entities:
        if e.type == 'ip':
            mtype, prop = ('maltego.IPv6Address', 'ipv6-address') if ':' in e.value \
                else ('maltego.IPv4Address', 'ipv4-address')
        else:
            mtype, prop = _MTG_SALIDA.get(e.type, ('maltego.Phrase', 'text'))
        valor = e.value[2:] if e.type == 'asn' and e.value.upper().startswith('AS') else e.value
        props = [_mtg_prop(prop, valor), _mtg_prop('obsidian.type', e.type, 'OBSIDIAN type')]
        if e.tags:
            props.append(_mtg_prop('obsidian.tags', ','.join(sorted(e.tags)), 'OBSIDIAN tags'))
        props.append(_mtg_prop('obsidian.json', _extra_json(e), 'OBSIDIAN data'))
        g.append(f'<node id="{_xml(e.id)}"><data key="d0"><mtg:MaltegoEntity type="{mtype}">'
                 f'<mtg:Properties>{"".join(props)}</mtg:Properties></mtg:MaltegoEntity></data></node>')
    for i, r in enumerate(store.relations):
        g.append(f'<edge id="e{i}" source="{_xml(r.source)}" target="{_xml(r.target)}"><data key="d1">'
                 f'<mtg:MaltegoLink type="maltego.link.manual-link"><mtg:Properties>'
                 f'{_mtg_prop("maltego.link.manual.type", r.label or "link", "Label")}'
                 f'</mtg:Properties></mtg:MaltegoLink></data></edge>')
    g.append('</graph></graphml>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('Graphs/Graph1.graphml', '\n'.join(g))
        z.writestr('Version.properties', 'maltego.graph.version=1.2\n')
    return buf.getvalue()
