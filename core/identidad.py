"""Resolucion de identidad: agrupa user / email / person que probablemente son la
misma persona, con la evidencia y una confianza. NO fusiona nada por su cuenta:
`enlazar()` solo agrega relaciones 'same identity' (reversible desde el grafo).

PURO: recibe un Store, sin red ni Flask."""
from __future__ import annotations
import re
import unicodedata

TIPOS = ('user', 'email', 'person')
MIN_SCORE = 0.5
# buzones de rol: coinciden con muchos usuarios y no dicen nada de una persona
_ROL = {'admin', 'administrator', 'info', 'contact', 'contacto', 'support', 'soporte', 'help',
        'abuse', 'noreply', 'no-reply', 'hostmaster', 'postmaster', 'webmaster', 'sales',
        'ventas', 'hello', 'hola', 'security', 'root', 'test', 'mail', 'office', 'team', 'dev'}


def _plano(s: str) -> str:
    """minusculas, sin acentos, sin separadores: 'Ana.López_' -> 'analopez'."""
    s = unicodedata.normalize('NFKD', s).encode('ascii', 'ignore').decode().lower()
    return re.sub(r'[^a-z0-9]', '', s)


def _local(email: str) -> str:
    return email.split('@', 1)[0].split('+', 1)[0].lower()


def _claves(e) -> dict:
    """Formas comparables de una entidad identidad."""
    if e.type == 'email':
        loc = _local(e.value)
        return {} if loc in _ROL or len(_plano(loc)) < 4 else {'local': _plano(loc)}
    if e.type == 'user':
        p = _plano(e.value)
        return {} if p in _ROL or len(p) < 4 else {'user': p}
    partes = [_plano(x) for x in e.value.split() if _plano(x)]
    if len(partes) < 2:
        return {}
    formas = {''.join(partes), partes[0] + partes[-1], partes[0][0] + partes[-1], partes[-1] + partes[0]}
    return {'nombre': formas}


def _pares(store):
    ents = [e for t in TIPOS for e in store.of_type(t)]
    claves = {e.id: _claves(e) for e in ents}
    idx = {e.id: e for e in ents}
    ev = {}

    def add(a, b, p, motivo):
        if a == b:
            return
        k = tuple(sorted((a, b)))
        ev.setdefault(k, []).append((p, motivo))

    # 1. relacion directa en el grafo (un transform saco uno del otro)
    for r in store.relations:
        if r.source in idx and r.target in idx:
            add(r.source, r.target, 0.7, f'linked in graph ({r.label or "link"})')
    # 2. coincidencias de forma
    por_forma = {}
    for eid, c in claves.items():
        for k in ('local', 'user'):
            if k in c:
                por_forma.setdefault(c[k], []).append((eid, k))
        for f in c.get('nombre', ()):
            por_forma.setdefault(f, []).append((eid, 'nombre'))
    for forma, quienes in por_forma.items():
        if len(quienes) > 6:     # forma demasiado comun en el caso: no discrimina
            continue
        for i, (a, ka) in enumerate(quienes):
            for b, kb in quienes[i + 1:]:
                tipos = {ka, kb}
                if tipos == {'local', 'user'}:
                    add(a, b, 0.8, f'email local part = username ({forma})')
                elif tipos == {'user'}:
                    add(a, b, 0.5, f'same username on several sources ({forma})')
                elif 'nombre' in tipos and len(tipos) == 2:
                    add(a, b, 0.6, f'name matches {"username" if "user" in tipos else "email"} ({forma})')
                elif tipos == {'local'}:
                    add(a, b, 0.55, f'same email local part on different domains ({forma})')
    return idx, ev


def _score(evidencias) -> float:
    q = 1.0
    for p, _ in evidencias:
        q *= (1 - p)
    return round(1 - q, 2)


def resolver(store, min_score: float = MIN_SCORE) -> list:
    """-> [{'ids', 'miembros': [{id,type,value}], 'confianza', 'evidencia': [str]}],
    mayor confianza primero. Solo grupos con al menos un user/email y 2+ miembros."""
    idx, ev = _pares(store)
    padre = {}

    def raiz(x):
        padre.setdefault(x, x)
        while padre[x] != x:
            padre[x] = padre[padre[x]]
            x = padre[x]
        return x

    fuertes = {k: v for k, v in ev.items() if _score(v) >= min_score}
    for a, b in fuertes:
        padre[raiz(a)] = raiz(b)
    grupos = {}
    for a, b in fuertes:
        grupos.setdefault(raiz(a), set()).update((a, b))
    out = []
    for ids in grupos.values():
        aristas = [(k, v) for k, v in fuertes.items() if k[0] in ids]
        if not any(idx[i].type in ('user', 'email') for i in ids):
            continue
        conf = min(_score(v) for _, v in aristas)    # el eslabon mas debil manda
        evid = []
        for (a, b), v in aristas:
            for _, m in v:
                evid.append(f'{idx[a].value} ~ {idx[b].value}: {m}')
        miembros = sorted(({'id': i, 'type': idx[i].type, 'value': idx[i].value} for i in ids),
                          key=lambda m: (TIPOS.index(m['type']), m['value']))
        out.append({'ids': [m['id'] for m in miembros], 'miembros': miembros,
                    'confianza': conf, 'evidencia': sorted(set(evid))[:20]})
    out.sort(key=lambda g: (-g['confianza'], -len(g['ids'])))
    return out


def enlazar(store, ids: list) -> dict:
    """Une un grupo bajo una persona: usa la 'person' del grupo o crea una con el mejor
    nombre disponible, y la relaciona 'same identity' con cada miembro. Reversible."""
    ents = [store.get(i) for i in ids]
    ents = [e for e in ents if e is not None and e.type in TIPOS]
    if len(ents) < 2:
        raise ValueError('need 2+ identity entities (user/email/person)')
    ancla = next((e for e in ents if e.type == 'person'), None)
    if ancla is None:
        base = next((e.value for e in ents if e.type == 'user'), None) or _local(ents[0].value)
        ancla = store.find('person', base)
        if ancla is None:   # solo la persona que CREAMOS es sintetica; una existente no se marca
            ancla = store.create('person', base)
            ancla.properties['identidad_sintetica'] = True
    n = 0
    for e in ents:
        if e.id != ancla.id:
            store.relate(ancla, e, 'same identity')
            n += 1
    ancla.tag('identity-resolved')
    return {'persona': ancla.id, 'valor': ancla.value, 'enlaces': n}
