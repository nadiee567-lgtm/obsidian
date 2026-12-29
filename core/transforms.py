"""OBSIDIAN transform engine -- F2, steps 26-28.

Design copied from REAL, proven contracts, not invented:
  - Maltego: "a transform takes ONE input entity and produces ZERO OR MORE
    output entities", declared with a decorator with input/output type.
  - SpiderFoot: each module declares watchedEvents (consumes) / producedEvents
    (produces) / handleEvent (logic).

Here: @transform(input=<type>, outputs=(<types>)) registers a function
fn(entity, ctx). The Context (ctx) is the ergonomic API for the author: emit
output entities that are added to the store, related to the input and get
their provenance recorded -- automatic.

PURE module: no Flask, no network. Concrete transforms (with network/APIs) are
registered on top; the engine only orchestrates them and ISOLATES their
failures (step 38)."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Callable

from core import alcance as _alcance
from core.modelo import Store, Entity, valid_type, host_tipo

import logging

log = logging.getLogger("obsidian.transforms")


@dataclass
class Transform:
    """A transform's contract (step 26). input = entity type it runs on;
    outputs = types it can produce; requires_key = needs an API key."""
    name: str
    input: str
    outputs: tuple = ()
    fn: Callable = None
    requires_key: bool = False
    description: str = ''
    # toca objetivos DISTINTOS al dado (p.ej. toda la /24): recon nunca lo corre solo
    third_party: bool = False
    # solo habla con el objetivo (nmap, dig -x): unico que tiene sentido en IPs privadas
    local: bool = False
    # escaneo ACTIVO (puertos, nuclei, rutas sensibles): el perfil pasivo lo salta
    activo: bool = False
    # conecta con el host del objetivo desde tu IP (HTTP, TLS, navegador) aunque no
    # escanee: el objetivo ve la visita. El perfil pasivo lo salta; 'contacto' lo permite
    toca_objetivo: bool = False
    # segundos que puede tardar de verdad (nmap, sherlock...); 0 = el limite del batch
    tope: float = 0
    # gasta una cuota corta o es a proposito: solo cuando el analista lo pide, nunca en un recon
    a_mano: bool = False
    # archivo del plugin de usuario que lo registro ('' = integrado)
    plugin: str = ''

    def __post_init__(self):
        if not valid_type(self.input):
            raise ValueError(f"unknown input type: {self.input!r}")
        for s in self.outputs:
            if not valid_type(s):
                raise ValueError(f"unknown output type: {s!r}")


class _Registry:
    """Central transform catalog (step 27). Indexed by input type to answer
    quickly 'which transforms apply to this entity?' (step 35)."""
    def __init__(self):
        self._by_input: dict[str, list] = {}
        self._by_name: dict[str, Transform] = {}

    def registrar(self, t: Transform) -> Transform:
        if t.name in self._by_name:
            raise ValueError(f"duplicate transform: {t.name}")
        self._by_name[t.name] = t
        self._by_input.setdefault(t.input, []).append(t)
        return t

    def applicable(self, type: str) -> list:
        """Transforms that run on an entity of this type (step 35)."""
        return list(self._by_input.get(type, ()))

    def para_recon(self, type: str, value: str = '', con_keys: bool = False, pasivo: bool = False,
                   contacto: bool = False) -> list:
        """Lo que un recon automatico corre: nunca third_party; sin key salvo con_keys;
        en IP privada solo los locales (mandar 192.168.x.x a APIs externas no da nada
        y filtra la red interna a terceros). pasivo = solo fuentes de terceros (nada
        toca el objetivo); pasivo+contacto = tambien visitas ligeras (HTTP/TLS) pero
        sin escaneos; pasivo=False = todo."""
        ts = [t for t in self.applicable(type) if (con_keys or not t.requires_key) and not t.third_party and not t.a_mano
              and not (pasivo and t.activo) and not (pasivo and not contacto and t.toca_objetivo)]
        if type == 'ip':
            import ipaddress
            try:
                if not ipaddress.ip_address(value).is_global:
                    ts = [t for t in ts if t.local]
            except ValueError:
                pass
        return ts

    def quitar(self, name: str) -> None:
        t = self._by_name.pop(name, None)
        if t is not None:
            self._by_input[t.input] = [x for x in self._by_input.get(t.input, []) if x is not t]

    def by_name(self, name: str) -> Transform | None:
        return self._by_name.get(name)

    def all_transforms(self) -> list:
        return list(self._by_name.values())

    def clear(self):
        self._by_input.clear()
        self._by_name.clear()


REGISTRO = _Registry()


def transform(input: str, outputs=(), name=None, requires_key=False, description='', third_party=False, local=False,
              activo=False, toca_objetivo=False, tope=0, a_mano=False):
    """Decorator that registers a function as a transform.

    @transform(input='domain', outputs=('ip','subdomain'))
    def resolver(entity, ctx):
        ctx.emit('ip', '1.2.3.4', label='A')
    """
    def deco(fn):
        t = Transform(name=name or fn.__name__, input=input,
                      outputs=tuple(outputs), fn=fn,
                      requires_key=requires_key, description=description or (fn.__doc__ or '').strip(),
                      third_party=third_party, local=local, activo=activo, toca_objetivo=toca_objetivo, tope=tope, a_mano=a_mano)
        REGISTRO.registrar(t)
        return fn
    return deco


class Context:
    """API the transform author receives. `emit` creates an output entity, adds
    it to the store (dedup + events), relates it to the input and sets its
    provenance -- all automatic."""
    def __init__(self, store: Store, input: Entity, nombre_transform: str):
        self.store = store
        self.input = input
        self._nombre = nombre_transform
        self.emitidas: list = []
        self.status: str = 'ok'      # 'ok' | 'error' | 'empty'
        self.error: str | None = None

    def emit(self, type, value, label='', **properties) -> Entity | None:
        # One PSL-based host classifier applied before EVERY host emit (trans #7):
        # whatever a transform guesses, a hostname is typed domain-vs-subdomain by
        # its registrable structure, so the same host never becomes two nodes.
        if type in ('domain', 'subdomain'):
            type = host_tipo(value)
        try:
            ent = Entity(type=type, value=value, properties=properties)
        except ValueError:
            return None
        # basura tipo "[timeout 10s]" como domain: nunca al grafo. Hosts: solo chars
        # posibles en DNS (el validador estricto tiraria _dmarc.x.com reales)
        if ent.type in ('domain', 'subdomain') and not _HOST_OK.fullmatch(ent.value):
            return None
        if ent.type in ('ip', 'email') and not ent.well_formed():
            return None
        if ent.type == 'user' and ent.value.startswith('-'):   # un perfil ajeno puede llamarse '--proxy': sherlock lo leeria como opcion
            return None
        viva = self.store.add(ent)
        viva.note_provenance(self._nombre, input_id=self.input.id)
        if viva.id != self.input.id:   # la fuente devolvio el mismo dato: no es un enlace
            self.store.relate(self.input, viva, label)
        self.emitidas.append(viva)
        return viva

    def primeros(self, cosas, n: int) -> list:
        """The first n (sorted if it is a set, so every run picks the same ones). A cut is written on
        the node: showing 30 of 323 as if they were all is another way of lying."""
        cosas = sorted(cosas) if isinstance(cosas, (set, frozenset)) else list(cosas)
        clave = f'{self._nombre}_shown'
        self.input.properties.pop(clave, None)
        if len(cosas) > n:
            self.input.properties[clave] = f'{n} of {len(cosas)}'
        return cosas[:n]


import threading as _threading
import re as _re
_HOST_OK = _re.compile(r'[a-z0-9_.*-]+')

_SEMAFOROS: dict = {}
_LIMITES: dict = {}
_lock_lim = _threading.Lock()


def set_limite(name: str, max_concurrentes: int) -> None:
    """Configures a transform's max concurrency. <=0 removes the limit."""
    with _lock_lim:
        if max_concurrentes and max_concurrentes > 0:
            _LIMITES[name] = max_concurrentes
            _SEMAFOROS[name] = _threading.Semaphore(max_concurrentes)
        else:
            _LIMITES.pop(name, None)
            _SEMAFOROS.pop(name, None)


def limites() -> dict:
    return dict(_LIMITES)


# s maximos esperando turno: un worker colgado retiene su hueco para siempre y sin
# tope el siguiente que lo pide (con el lock global tomado) congelaba la app entera
ESPERA_LIMITE = 60


def _ejecutar(t: Transform, entity: Entity, store: Store) -> Context:
    """Corre el transform llenando el Context con el resultado y su ESTADO.
    Sigue aislando fallos (step 38) pero ya NO en silencio: un error se registra
    en el log y queda en ctx.status/ctx.error, para que la UI distinga 'fallo de
    la fuente' de 'objetivo limpio' (regla: nunca exito silencioso)."""
    if entity.type != t.input:
        raise ValueError(f"{t.name} expects '{t.input}', got '{entity.type}'")
    ctx = Context(store, entity, t.name)
    fila = None
    if _alcance.contacta(t):   # el unico punto por el que pasan todos: web, CLI, lotes, playbooks y monitor
        fila, motivo = _alcance.permiso(store, t.name, entity.value, _alcance.objetivo_de(t, entity.type, entity.value))
        if motivo:
            ctx.status, ctx.error = 'blocked', f'out of scope: {motivo}'
            return ctx
    sem = _SEMAFOROS.get(t.name)
    try:
        with _alcance.rigiendo(store.alcance if fila and not store.saltar_alcance else None):
            if sem is not None:
                if not sem.acquire(timeout=ESPERA_LIMITE):
                    raise TimeoutError(f"{t.name} still busy after {ESPERA_LIMITE}s (concurrency limit)")
                try:
                    t.fn(entity, ctx)
                finally:
                    sem.release()
            else:
                t.fn(entity, ctx)
    except Exception as e:
        ctx.status = 'error'
        from core.registro import redactar
        ctx.error = redactar(f"{e.__class__.__name__}: {e}")   # la URL del error traia la key
        # el caso recuerda a quien no pudo preguntar: que no haya datos no es que no existan
        entity.properties['fallaron'] = sorted(set(entity.properties.get('fallaron') or ()) | {t.name})
        log.warning("transform %s failed on %s=%s: %s",
                    t.name, entity.type, entity.value, ctx.error)
    else:
        if not ctx.emitidas:
            ctx.status = 'empty'
        # deja rastro aunque no saliera nada: NEXT MOVES no vuelve a sugerirlo
        hechos = set(entity.properties.get('explorado') or ())
        entity.properties['explorado'] = sorted(hechos | {t.name})
        pend = set(entity.properties.pop('fallaron', None) or ()) - {t.name}
        if pend:
            entity.properties['fallaron'] = sorted(pend)
    if fila:
        _alcance.cerrar(fila, ctx.status)
    return ctx


def run(t: Transform, entity: Entity, store: Store) -> list:
    """Runs a transform on an entity (step 28). Returns the produced entities.
    ISOLATES failures (step 38): if the transform crashes, it does not propagate
    -- it returns whatever it managed to emit (and the error is logged; use
    run_with_status to get the ok/error/empty status). Honors the rate limit (step 40)."""
    return _ejecutar(t, entity, store).emitidas


def run_with_status(t: Transform, entity: Entity, store: Store):
    """Como run() pero devuelve (entidades, status, error), status = 'ok' |
    'error' | 'empty' | 'blocked' (fuera del alcance del caso: no se corrio). Deja que la UI avise cuando una fuente fallo o fue
    baneada, en vez de pintarlo como 'sin resultados'."""
    ctx = _ejecutar(t, entity, store)
    return ctx.emitidas, ctx.status, ctx.error


def run_by_name(name: str, entity: Entity, store: Store) -> list:
    t = REGISTRO.by_name(name)
    if t is None:
        raise KeyError(f"transform not registered: {name}")
    return run(t, entity, store)


def run_batch(tasks, store: Store, max_workers: int = 8, lock=None,
                  on_progreso=None, task_timeout: float = 90) -> list:
    """Runs several transforms IN PARALLEL (step 102). Transforms are I/O-bound
    (network), so they are launched concurrently -- each in an ISOLATED Store, no
    shared state during the fetch. As EACH one finishes, its results are merged into
    `store` (dedup by deterministic id) from the calling thread, so a hung source does
    not hide the rest. If `lock` is passed, each merge runs under it.

    FAILURE ISOLATION: a transform that *raises* is isolated per-task (run_with_status
    marks it 'error'). A transform that *hangs* (while True, a request without a
    timeout, a dead-slow endpoint) gets `task_timeout` seconds from ITS OWN start (or
    `Transform.tope`, for tools that really take longer): then it is abandoned as
    'error: timeout' and another worker takes its slot, so the rest of the recon goes on. The
    workers are daemon threads, so they do not block process exit either. (A hung
    worker thread cannot be force-killed in Python, so it keeps running in the background -- hence transforms must still set their own
    request timeouts; this is the safety net, not a substitute.)

    on_progreso(name, n, hechas, total): optional callback called as EACH
    transform finishes (step 37, for progress streaming).

    tasks: iterable of (type, value, transform_name).
    Returns [(name, n_produced), ...]."""
    import contextlib
    import queue
    import time

    tasks = [(type, value, name) for type, value, name in tasks]
    if not tasks:
        return []

    def _uno(t):
        type, value, name = t
        local = store.aislado()
        n, status, error = 0, 'ok', None
        try:
            seed = local.create(type, value)
            tr = REGISTRO.by_name(name)
            if tr is None:
                status, error = 'error', f'transform no registrado: {name}'
                log.warning("run_batch: %s", error)
            else:
                ents, status, error = run_with_status(tr, seed, local)
                n = len(ents)
        except BaseException as e:   # SystemExit incluido: sin resultado el batch esperaria todo el presupuesto
            status, error = 'error', f"{e.__class__.__name__}: {e}"
            log.warning("run_batch %s failed: %s", name, error)
        return name, n, status, error, local

    results, total = [], len(tasks)
    workers = max(1, min(max_workers, total))
    topes = [max(task_timeout, getattr(REGISTRO.by_name(n), 'tope', 0)) for _, _, n in tasks]
    inicio: dict = {}   # indice -> cuando arranco: el limite es de cada uno, no del lote
    pendientes, hechos = queue.SimpleQueue(), queue.SimpleQueue()
    for i in range(total):
        pendientes.put(i)
    parar = _threading.Event()
    faltan, abandonados = set(range(total)), set()

    def _worker():
        while not parar.is_set():
            try:
                i = pendientes.get_nowait()
            except queue.Empty:
                return
            inicio[i] = time.monotonic()
            hechos.put((i, _uno(tasks[i])))
            if i in abandonados:   # lo dieron por colgado y su lugar ya lo tiene otro
                return

    def _avisar(name, n, status, error):
        results.append((name, n))
        if on_progreso:
            try:
                on_progreso(name, n, len(results), total, status, error)
            except TypeError:
                on_progreso(name, n, len(results), total)   # callbacks viejos de 4 args
            except Exception:
                pass

    ctx = lock if lock is not None else contextlib.nullcontext()
    with ctx:   # lo que el analista borre DURANTE el batch no debe resucitar al mezclar
        borradas_antes = set(getattr(store, '_borradas', ()))
    for _ in range(workers):
        _threading.Thread(target=_worker, daemon=True).start()
    try:
        while faltan:
            try:
                i, (name, n, status, error, local) = hechos.get(
                    timeout=max(0.05, min([inicio[j] + topes[j] for j in faltan if j in inicio],
                                          default=time.monotonic() + 1) - time.monotonic()))
            except queue.Empty:
                for j in sorted(faltan & set(inicio)):
                    if time.monotonic() - inicio[j] >= topes[j]:   # colgado: se abandona y otro toma su lugar
                        abandonados.add(j)
                        faltan.discard(j)
                        with ctx:   # el caso recuerda que esta fuente no contesto
                            e = store.find(*tasks[j][:2])
                            if e:
                                e.properties['fallaron'] = sorted(set(e.properties.get('fallaron') or ()) | {tasks[j][2]})
                        log.warning("run_batch: %s passed its limit (%.0fs), abandoned", tasks[j][2], topes[j])
                        _avisar(tasks[j][2], 0, 'error', f'timeout (> {topes[j]:.0f}s)')
                        _threading.Thread(target=_worker, daemon=True).start()
                continue
            if i in abandonados:
                continue   # llego despues de darlo por colgado
            faltan.discard(i)
            with ctx:
                recien = set(getattr(store, '_borradas', ())) - borradas_antes
                for e in local.entities:
                    if e.id not in recien:
                        store.add(e)
                for r in local.relations:
                    if r.source not in recien and r.target not in recien:
                        store.relate(r.source, r.target, r.label)
            _avisar(name, n, status, error)
    finally:
        # no esperamos a los hilos colgados (los que no arrancaron ya no arrancan)
        parar.set()
    return results


# tipos que el recon encadenado sigue: los demas (port, cve, tech, country...) son hojas
_SIGUE_HOST = ('domain', 'subdomain', 'url', 'email', 'ip')
_SIGUE_IDENTIDAD = ('user', 'email')
_PRIORIDAD = {'domain': 0, 'subdomain': 1, 'ip': 2, 'email': 3, 'user': 4, 'url': 8}
# proveedores de correo masivo: seguir @gmail.com seria hacer recon de Google
FREEMAIL = frozenset("""gmail.com googlemail.com outlook.com hotmail.com live.com msn.com yahoo.com
ymail.com icloud.com me.com mac.com aol.com proton.me protonmail.com gmx.com gmx.net mail.com
yandex.com yandex.ru zoho.com tutanota.com tuta.io fastmail.com hey.com qq.com 163.com""".split())


def en_alcance(seed: Entity, e: Entity, pasivo: bool = True, alcance: dict | None = None) -> bool:
    """Puede el recon encadenado seguir desde `e`? Semilla con dominio (domain,
    subdomain, url, email corporativo): solo hosts/emails/urls bajo SU dominio
    registrable; IPs solo en pasivo (en activo nmap terminaria en CDNs ajenas).
    Semilla de identidad (user, person, phone, wallet, email freemail): solo
    user/email, nunca dominios (el dominio de un gmail es Google)."""
    from core.modelo import registrable
    from urllib.parse import urlsplit

    if 'search-link' in e.tags:   # enlace de busqueda generado, no un hallazgo: no se pivota
        return False
    if 'no-dns' in e.tags or 'wildcard' in e.tags:   # nombre muerto/comodin: no gastar presupuesto
        return False
    if (alcance and alcance['in'] and e.type in ('domain', 'subdomain', 'ip')
            and not _alcance.decidir(alcance, _alcance.objetivo(e.type, e.value), dns=False)):
        return True   # lo autorizaron por nombre: se sigue aunque sea otro dominio o una IP

    def _host(x):
        if x.type in ('domain', 'subdomain'):
            return x.value
        if x.type == 'url':
            return urlsplit(x.value).hostname or ''
        if x.type == 'email':
            return x.value.rpartition('@')[2]
        return ''

    raiz = _host(seed)
    raiz = registrable(raiz) if raiz else ''
    if raiz and raiz not in FREEMAIL:
        if e.type == 'ip':
            return pasivo
        if e.type not in _SIGUE_HOST:
            return False
        h = _host(e)
        return bool(h) and (h == raiz or h.endswith('.' + raiz))
    if e.type not in _SIGUE_IDENTIDAD:
        return False
    return e.type != 'email' or e.value.rpartition('@')[2] in FREEMAIL or not raiz


def run_recursivo(store: Store, type: str, value: str, profundidad: int = 1, presupuesto: int = 80,
                  con_keys: bool = False, pasivo: bool = True, lock=None, on_progreso=None,
                  on_salto=None, task_timeout: float = 90, contacto: bool = False) -> dict:
    """Recon que se encadena solo (lo que SpiderFoot hace por eventos): salto 1 =
    transforms sobre la semilla; salto N = sobre las entidades NUEVAS del salto
    N-1 que esten en_alcance. Tope duro `presupuesto` = transforms totales, asi
    un dominio con 300 subdominios no lanza 3000 peticiones. Desde el salto 2 no
    repite lo ya `explorado`. on_salto(n, frontera, tareas) avisa cada salto."""
    import contextlib
    ctx = lock if lock is not None else contextlib.nullcontext()
    profundidad = max(1, min(int(profundidad), 4))
    presupuesto = max(1, int(presupuesto))
    with ctx:   # solo una semilla NUEVA es del analista: un recon sobre un hallazgo no lo vuelve cierto
        seed = store.find(type, value) or store.sembrar(type, value)
    frontera, vistos = [seed], {seed.id}
    gastado, saltos, results, fuera = 0, [], [], {}
    for n in range(1, profundidad + 1):
        tasks = []
        for e in frontera:
            hechos = set(e.properties.get('explorado') or ()) if n > 1 else set()
            tasks += [(e.type, e.value, t.name) for t in REGISTRO.para_recon(e.type, e.value, con_keys, pasivo, contacto)
                      if t.name not in hechos and not _fuera(store, t, e, fuera)]
        tasks = tasks[:presupuesto - gastado]
        if not tasks:
            break
        if on_salto:
            on_salto(n, len(frontera), len(tasks))
        with ctx:
            antes = {x.id for x in store.entities}
        results += run_batch(tasks, store, lock=lock, on_progreso=on_progreso, task_timeout=task_timeout)
        gastado += len(tasks)
        with ctx:
            nuevas = [x for x in store.entities if x.id not in antes]
        saltos.append({'salto': n, 'frontera': len(frontera), 'transforms': len(tasks), 'nuevas': len(nuevas)})
        # con presupuesto escaso, primero hosts (abren mas superficie) y al final las URLs
        frontera = sorted((x for x in nuevas if x.id not in vistos and en_alcance(seed, x, pasivo, store.alcance)),
                          key=lambda x: _PRIORIDAD.get(x.type, 9))
        vistos |= {x.id for x in frontera}
        if gastado >= presupuesto or not frontera:
            break
    return {'results': results, 'saltos': saltos, 'transforms': gastado,
            'agotado': gastado >= presupuesto, 'fuera': fuera}


def _fuera(store, t, e, fuera: dict) -> bool:
    """El alcance del caso no deja que `t` toque `e`: no gasta presupuesto y queda dicho en `fuera`."""
    if not store.alcance or not _alcance.contacta(t) or not (
            motivo := _alcance.decidir(store.alcance, _alcance.objetivo_de(t, e.type, e.value), dns=False)):
        return False
    fuera.setdefault(e.value, motivo)
    return True


@dataclass
class Machine:
    """A recipe: transforms in order that cascade from one type to the next.
    E.g. ['dns_resolver','port_scan'] -> domain->ips, then ips->ports."""
    name: str
    steps: tuple = ()
    description: str = ''


class Runner:
    """Runs transforms/machines over a store, remembering which
    (transform, entity) pairs already ran to avoid repeating them in the same session."""
    def __init__(self, store: Store):
        self.store = store
        self._hechos: set = set()

    def run(self, name: str, entity: Entity) -> list:
        key = (name, entity.id)
        if key in self._hechos:
            return []
        self._hechos.add(key)
        return run_by_name(name, entity, self.store)

    def run_machine(self, machine: Machine, seed: Entity) -> list:
        """Runs the recipe: each step runs on the entities of the type it
        expects (seed + what was produced before). The cache avoids re-running."""
        pool = {seed.id: seed}
        produced = []
        for step in machine.steps:
            t = REGISTRO.by_name(step)
            if t is None:
                continue
            targets = [e for e in list(pool.values()) if e.type == t.input]
            for ent in targets:
                for new_one in self.run(step, ent):
                    pool[new_one.id] = new_one
                    produced.append(new_one)
        return produced


def _escribible_por_otros(ruta: str) -> bool:
    """True si alguien que no es el dueño del proceso puede modificar `ruta`:
    cargar ese .py seria ejecutar codigo de otro usuario con nuestros permisos."""
    import os
    import stat
    try:
        st = os.lstat(ruta)   # lstat: un symlink se juzga a si mismo (y se rechaza abajo)
    except OSError:
        return True           # roto o borrado entre glob y stat: no se carga, no se truena
    if stat.S_ISLNK(st.st_mode):
        return True           # el destino puede ser de otro usuario: no seguir symlinks
    return bool(st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)) or (hasattr(os, 'getuid') and st.st_uid != os.getuid())


def load_plugins(directorio: str, strict: bool = False, errores: list | None = None,
                 verificar_permisos: bool = False) -> list:
    """Imports each .py in `directorio` (which self-registers via @transform).
    Extensible like Maltego's Transform Hub. Returns the loaded names.
    errores: if given, collects (file, reason) for each plugin that did not load.
    verificar_permisos: skip files/dir writable by other users (user plugin dir)."""
    import importlib.util
    import os
    import glob
    cargados = []
    if verificar_permisos and os.path.isdir(directorio) and _escribible_por_otros(directorio):
        msg = 'plugin directory is writable by other users -- not loading any plugin (chmod 700 it)'
        log.warning("%s: %s", directorio, msg)
        if errores is not None:
            errores.append((directorio, msg))
        return cargados
    for ruta in sorted(glob.glob(os.path.join(directorio, '*.py'))):
        base = os.path.splitext(os.path.basename(ruta))[0]
        if base.startswith('_'):
            continue
        if verificar_permisos and _escribible_por_otros(ruta):
            log.warning("plugin %s skipped: writable by other users (chmod 600)", base)
            if errores is not None:
                errores.append((os.path.basename(ruta), 'symlink, unreadable or writable by other users -- skipped (real file, chmod 600)'))
            continue
        previos = set(REGISTRO._by_name)
        try:
            spec = importlib.util.spec_from_file_location(f"obsidian_plugin_{base}", ruta)
            if spec is None or spec.loader is None:
                log.warning("plugin %s: no cargable (spec/loader None)", base)
                continue
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        except (Exception, SystemExit) as e:   # SystemExit en un plugin tumbaba el arranque
            # rollback: lo que el plugin alcanzo a registrar antes de fallar se quita
            # (salia como 'failed' y a la vez sus transforms seguian cargados)
            for nombre in set(REGISTRO._by_name) - previos:
                REGISTRO.quitar(nombre)
            if strict:   # transforms integrados: si uno no carga, es un bug -> que truene
                raise
            # A broken plugin is skipped LOUDLY, not fatal to the rest of the load.
            # (No sandboxing: local plugins are trusted by design, like Maltego's.)
            log.warning("plugin %s failed to load: %s: %s", base, e.__class__.__name__, e)
            if errores is not None:
                errores.append((os.path.basename(ruta), f'{e.__class__.__name__}: {e}'))
            continue
        cargados.append(base)
    return cargados
