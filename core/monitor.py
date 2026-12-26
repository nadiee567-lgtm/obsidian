"""Continuous monitoring -- F7 step 95.

Periodically re-runs the case transforms and ALERTS when something changes: a new
entity (a subdomain/ip that appeared), a new relation, a changed property (an
expired cert, a port's service) or a new tag (takeover, vulnerable). It is what
turns a one-off scan into surveillance.

Testable design by INJECTION: the Monitor knows nothing about network or Flask.
It receives
  - snapshot_fn(): returns the store's current state (dict),
  - refrescar_fn(): re-runs the transforms (mutates the store),
  - on_alerta(changes): optional callback (ntfy in step 96).
So tests inject fake functions and never touch the network. The thread only wraps
`cycle()`, which is pure except for the callbacks."""
from __future__ import annotations
import datetime
import logging
import threading
from dataclasses import dataclass, field

log = logging.getLogger("obsidian.monitor")

# contabilidad interna y texto del analista: no son cambios del objetivo
# contadores que cambian con DNS inestable: darian alertas falsas
_IGNORADAS = {'explorado', 'fallaron', 'nota', 'takeover_checked', 'typosquat_checked', 'yara_no_leidos'}


def _estable(v) -> str:
    """str() comparable: el orden de una lista (dig devuelve los TXT como quiere) no es un cambio."""
    return str(sorted(v, key=str)) if isinstance(v, (list, tuple, set)) else str(v)


def snapshot(store) -> dict:
    """Snapshot of the relevant state to detect changes."""
    ents = {}
    for e in store.entities:
        ents[e.id] = {
            'type': e.type,
            'value': e.value,
            'props': {k: _estable(v) for k, v in (e.properties or {}).items()
                      if k not in _IGNORADAS},
            'tags': sorted(e.tags),
        }
    return {'ents': ents, 'rels': {r.id for r in store.relations}}


@dataclass
class Changes:
    """What changed between two snapshots."""
    new_entities: list = field(default_factory=list)
    new_relations: list = field(default_factory=list)
    prop_changes: list = field(default_factory=list)

    def has_changes(self) -> bool:
        return bool(self.new_entities or self.new_relations or self.prop_changes)

    def summary(self) -> str:
        parts = []
        if self.new_entities:
            sample = ', '.join(e['value'] for e in self.new_entities[:3])
            more_n = f' (+{len(self.new_entities) - 3} more)' if len(self.new_entities) > 3 else ''
            parts.append(f'{len(self.new_entities)} new entity(ies): {sample}{more_n}')
        if self.prop_changes:
            parts.append(f'{len(self.prop_changes)} change(s) in existing data')
        if self.new_relations:
            parts.append(f'{len(self.new_relations)} new relation(s)')
        return ' · '.join(parts) or 'no changes'

    def to_dict(self) -> dict:
        return {'new_entities': self.new_entities,
                'new_relations': self.new_relations,
                'prop_changes': self.prop_changes}


def diff(before: dict, after: dict) -> Changes:
    """Compares two snapshots and returns the changes."""
    a, d = before['ents'], after['ents']
    new_ents = [{'type': d[i]['type'], 'value': d[i]['value']} for i in d if i not in a]
    new_rels = sorted(after['rels'] - before['rels'])
    changes = []
    for i in d:
        if i not in a:
            continue
        for k, v in d[i]['props'].items():
            if a[i]['props'].get(k) != v:
                changes.append({'entity': d[i]['value'], 'type': d[i]['type'],
                                'field': k, 'before': a[i]['props'].get(k), 'now': v})
        for t in sorted(set(d[i]['tags']) - set(a[i]['tags'])):
            changes.append({'entity': d[i]['value'], 'type': d[i]['type'],
                            'field': 'tag', 'before': None, 'now': t})
    return Changes(new_ents, new_rels, changes)


def _ahora() -> str:
    return datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')


class Monitor:
    """Runs `cycle()` every `interval` seconds in a daemon thread."""

    def __init__(self, snapshot_fn, refrescar_fn, on_alerta=None,
                 interval: int = 300, max_alertas: int = 100):
        self.snapshot_fn = snapshot_fn
        self.refrescar_fn = refrescar_fn
        self.on_alerta = on_alerta
        self.interval = interval
        self.max_alertas = max_alertas
        self.alerts: list = []
        self.last_cycle: str | None = None
        self._hilo: threading.Thread | None = None
        self._parar = threading.Event()
        self._lock = threading.Lock()

    @property
    def active(self) -> bool:
        return self._hilo is not None and self._hilo.is_alive()

    def cycle(self) -> Changes:
        """One cycle: snapshot, refresh, snapshot, diff, alert. Never raises (isolates failures)."""
        try:
            return self._cycle()
        except Exception:
            log.exception("monitor: ciclo fallido, se reintenta en el siguiente")
            return Changes()

    def _cycle(self) -> Changes:
        before = self.snapshot_fn()
        try:
            self.refrescar_fn()
        except Exception as e:
            log.warning("monitor: refresco fallido: %s: %s", e.__class__.__name__, e)
        after = self.snapshot_fn()
        changes = diff(before, after)
        self.last_cycle = _ahora()
        if changes.has_changes():
            alerta = {'ts': self.last_cycle, 'summary': changes.summary(),
                      'changes': changes.to_dict()}
            self.alerts.insert(0, alerta)
            del self.alerts[self.max_alertas:]
            if self.on_alerta:
                try:
                    self.on_alerta(changes)
                except Exception as e:
                    log.warning("monitor: aviso fallido: %s: %s", e.__class__.__name__, e)
        return changes

    def _loop(self):
        while not self._parar.wait(self.interval):
            self.cycle()

    def start(self):
        with self._lock:
            if self.active:
                return
            self._parar.clear()
            self._hilo = threading.Thread(target=self._loop, daemon=True)
            self._hilo.start()

    def stop(self):
        """Senala la parada y ESPERA a que el hilo muera antes de soltarlo. Si no
        se uniera, un start() inmediato veria _hilo=None (active=False) y lanzaria
        un SEGUNDO hilo mutando el mismo store a la vez (compone el bug de
        thread-safety). Si el ciclo actual es lento (red) y no termina a tiempo,
        dejamos _hilo intacto: active sigue True y start() no arranca otro."""
        with self._lock:
            self._parar.set()
            h = self._hilo
            if h is not None and h is not threading.current_thread():
                h.join(timeout=5)
                if h.is_alive():
                    return
            self._hilo = None
