"""Deshacer / rehacer sobre un Store.

Un paso es una operacion {quitar_e, quitar_r, poner_e, poner_r}; aplicarla devuelve su
inversa, asi que deshacer y rehacer son la misma funcion. Los pasos viven en memoria con
el Store (no se guardan en el caso). Modulo PURO; quien llama tiene el lock del caso."""
import contextlib

from core.modelo import Entity, Relation

MAX_PASOS = 50


def _guardar(store, op):
    store.pasos.append(op)
    del store.pasos[:-MAX_PASOS]
    store.rehechos.clear()


@contextlib.contextmanager
def paso(store, etiqueta, ids=()):
    """Registra como un paso lo que el bloque anada o borre, y los cambios de las entidades
    `ids`. Si el bloque lanza, no se registra nada."""
    ents, rels = dict(store._entities), dict(store._relations)
    antes = {i: ents[i].to_dict() for i in ids if i in ents}
    yield
    op = {'etiqueta': etiqueta,
          'quitar_e': [i for i in store._entities if i not in ents],
          'quitar_r': [i for i in store._relations if i not in rels],
          'poner_e': [e.to_dict() for i, e in ents.items() if i not in store._entities]
                     + [d for i, d in antes.items() if i in store._entities and store._entities[i].to_dict() != d],
          'poner_r': [r.to_dict() for i, r in rels.items() if i not in store._relations]}
    if any(op[k] for k in ('quitar_e', 'quitar_r', 'poner_e', 'poner_r')):
        _guardar(store, op)


def foto(store):
    """Punto de partida de una tarea larga (recon): ver registrar_altas."""
    return set(store._entities), set(store._relations), store.pasos[-1:]


def registrar_altas(store, etiqueta, inicio):
    """Un recon dura minutos y el analista sigue editando: el paso solo incluye lo que el
    recon ANADIO, sin lo que ya este en otro paso registrado mientras corria."""
    ents, rels, ultimo = inicio
    ajenas_e, ajenas_r = set(), set()
    for op in reversed(store.pasos):
        if ultimo and op is ultimo[0]:
            break
        ajenas_e |= set(op['quitar_e'])
        ajenas_r |= set(op['quitar_r'])
    op = {'etiqueta': etiqueta, 'poner_e': [], 'poner_r': [],
          'quitar_e': [i for i in store._entities if i not in ents and i not in ajenas_e],
          'quitar_r': [i for i in store._relations if i not in rels and i not in ajenas_r]}
    if op['quitar_e'] or op['quitar_r']:
        _guardar(store, op)


def _aplicar(store, op) -> dict:
    inv = {'etiqueta': op['etiqueta'], 'quitar_e': [], 'quitar_r': [], 'poner_e': [], 'poner_r': []}
    fuera = set(op['quitar_e'])
    for rid in op['quitar_r']:
        r = store._relations.get(rid)
        if r is not None:
            inv['poner_r'].append(r.to_dict())
            store.unrelate(rid)
    if fuera:   # borrar un nodo se lleva TODOS sus enlaces, tambien los posteriores al paso
        inv['poner_r'] += [r.to_dict() for r in store.relations if r.source in fuera or r.target in fuera]
    for i in op['quitar_e']:
        e = store.get(i)
        if e is not None:
            inv['poner_e'].append(e.to_dict())
    store.remove_many(fuera)
    for d in op['poner_e']:
        e = Entity.from_dict(d)
        viva = store.get(e.id)
        if viva is None:
            inv['quitar_e'].append(e.id)
        else:
            inv['poner_e'].append(viva.to_dict())
        store.reponer(e)
    for d in op['poner_r']:
        r = Relation.from_dict(d)
        if store.get(r.source) and store.get(r.target) and r.id not in store._relations:
            store.reponer_relacion(r)
            inv['quitar_r'].append(r.id)
    return inv


def deshacer(store):
    """Deshace el ultimo paso. Devuelve su etiqueta, o None si no hay."""
    if not store.pasos:
        return None
    op = store.pasos.pop()
    store.rehechos.append(_aplicar(store, op))
    return op['etiqueta']


def rehacer(store):
    if not store.rehechos:
        return None
    op = store.rehechos.pop()
    store.pasos.append(_aplicar(store, op))
    return op['etiqueta']


def estado(store) -> dict:
    return {'undo': store.pasos[-1]['etiqueta'] if store.pasos else None,
            'redo': store.rehechos[-1]['etiqueta'] if store.rehechos else None,
            'undo_n': len(store.pasos), 'redo_n': len(store.rehechos)}
