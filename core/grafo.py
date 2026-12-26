"""Analisis estructural del grafo del caso: lo que el dibujo solo NO dice.

- convergencias: un dato alcanzado desde 2+ entidades distintas (la misma IP
  detras de dos dominios, el mismo email en dos perfiles) = el pivote real.
- hubs: entidades con mas conexiones (infra compartida, identidad central).
- camino: como se conectan A y B (BFS sin direccion).
- sin_explorar: entidades a las que nunca se les corrio un transform y que si
  tienen modulos -> la siguiente jugada sugerida.
- islas: componentes desconectados (sub-investigaciones que no se tocan).

Modulo PURO: recibe un Store, sin Flask ni red."""
from __future__ import annotations
from collections import defaultdict, deque


def _vecinos(store):
    ady = defaultdict(set)
    for r in store.relations:
        # un extremo que no esta en el store (fila danada, caso viejo) no es un nodo
        if r.source != r.target and store.get(r.source) and store.get(r.target):
            ady[r.source].add(r.target)
            ady[r.target].add(r.source)
    return ady


def _padres(store):
    """id -> set de entidades de las que salio (relaciones entrantes + provenance)."""
    padres = defaultdict(set)
    for r in store.relations:
        if r.source != r.target:
            padres[r.target].add(r.source)
    for e in store.entities:
        for p in e.provenance:
            if p.get('input') and p['input'] != e.id:
                padres[e.id].add(p['input'])
    return padres


def _mini(e):
    return {'id': e.id, 'type': e.type, 'value': e.value}


def convergencias(store, minimo=2):
    padres = _padres(store)
    out = []
    for eid, ps in padres.items():
        e = store.get(eid)
        # un nombre que solo contesta el DNS comodin apunta ahi como cualquiera inventado: no es coincidencia
        vivos = [x for p in ps if (x := store.get(p)) and 'wildcard' not in x.tags]
        if e and len(vivos) >= minimo:
            out.append({**_mini(e), 'desde': [_mini(p) for p in vivos]})
    return sorted(out, key=lambda x: -len(x['desde']))


def hubs(store, n=10):
    ady = _vecinos(store)
    top = sorted(ady.items(), key=lambda kv: -len(kv[1]))[:n]
    return [{**_mini(store.get(i)), 'grado': len(v)} for i, v in top if store.get(i) and len(v) > 1]


def camino(store, a, b):
    """Lista de entidades de a hasta b (inclusive) o [] si no se conectan."""
    if not store.get(a) or not store.get(b):
        return []
    if a == b:
        return [_mini(store.get(a))]
    ady = _vecinos(store)
    prev, cola = {a: None}, deque([a])
    while cola:
        cur = cola.popleft()
        for nx in ady[cur]:
            if nx not in prev:
                prev[nx] = cur
                if nx == b:
                    ruta = [b]
                    while prev[ruta[-1]] is not None:
                        ruta.append(prev[ruta[-1]])
                    return [_mini(store.get(i)) for i in reversed(ruta)]
                cola.append(nx)
    return []


def sin_explorar(store, modulos, n=15):
    """modulos(entity) -> cuantos transforms correria un recon sobre ella. Ordena por grado
    (lo mas conectado primero: pivotar ahi rinde mas)."""
    usados = {p.get('input') for e in store.entities for p in e.provenance}
    ady = _vecinos(store)
    out = []
    for e in store.entities:
        # con 'explorado' manda modulos(e) (lo pendiente); casos viejos: provenance
        viejo = e.id in usados and not e.properties.get('explorado')
        if viejo or e.tags & {'discarded', 'false-positive'}:
            continue
        m = modulos(e)
        if m:
            out.append({**_mini(e), 'modulos': m, 'grado': len(ady[e.id])})
    out.sort(key=lambda x: (-x['grado'], x['type'], x['value']))
    # intercalar por tipo: 300 subdominios no deben tapar al unico email
    por_tipo = defaultdict(deque)
    for x in out:
        por_tipo[x['type']].append(x)
    mezcla = []
    while por_tipo and len(mezcla) < n:
        for t in list(por_tipo):
            mezcla.append(por_tipo[t].popleft())
            if not por_tipo[t]:
                del por_tipo[t]
    return mezcla[:n]


def islas(store):
    ady = _vecinos(store)
    vistos, comps = set(), []
    for e in store.entities:
        if e.id in vistos:
            continue
        comp, cola = [], deque([e.id])
        vistos.add(e.id)
        while cola:
            cur = cola.popleft()
            comp.append(cur)
            for nx in ady[cur]:
                if nx not in vistos:
                    vistos.add(nx)
                    cola.append(nx)
        comps.append(comp)
    return sorted(comps, key=len, reverse=True)


def insights(store, modulos):
    comps = islas(store)
    return {
        'convergencias': convergencias(store)[:20],
        'hubs': hubs(store),
        'sin_explorar': sin_explorar(store, modulos),
        'islas': [{'tamano': len(c), 'ejemplo': _mini(store.get(c[0]))} for c in comps[:10]],
        'total_islas': len(comps),
    }
