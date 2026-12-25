"""Background task queue + events for SSE -- F2 step 37.

A long task (recon of many transforms) must not block the HTTP request: it is
launched in a thread, returns an id immediately, and the client listens to live
progress via Server-Sent Events. PURE module (knows nothing of Flask): exposes
events as a queue that the SSE endpoint drains.

The job receives an `emit(event)` to publish progress. When it finishes an event
{'type':'fin'} is enqueued."""
from __future__ import annotations
import queue
import threading
import time
import uuid

_TTL = 3600   # s que se conserva una tarea terminada (resultado + eventos en RAM)


class TaskManager:
    def __init__(self):
        self._tareas: dict = {}
        self._lock = threading.Lock()

    def create(self, trabajo, grupo=None) -> str:
        """Launches `trabajo(emit)` in a thread. Returns the task id. `grupo`: el caso al
        que pertenece, para poder preguntar si ESE caso tiene algo corriendo."""
        tid = uuid.uuid4().hex[:12]
        est = {'id': tid, 'estado': 'corriendo', 'eventos': queue.Queue(), 'result': None,
               'grupo': grupo}
        with self._lock:
            limite = time.monotonic() - _TTL
            for viejo in [k for k, t in self._tareas.items()
                          if t.get('terminada', limite) < limite]:
                del self._tareas[viejo]
            self._tareas[tid] = est

        def _run():
            try:
                est['result'] = trabajo(lambda ev: est['eventos'].put(ev))
                est['estado'] = 'hecho'
            except Exception as e:
                est['estado'] = 'error'
                est['result'] = {'error': str(e)}
            finally:
                est['terminada'] = time.monotonic()
                est['eventos'].put({'type': 'fin', 'estado': est['estado']})

        threading.Thread(target=_run, daemon=True).start()
        return tid

    def activas(self, *grupo) -> int:
        """Tareas corriendo; con un argumento, solo las de ese grupo."""
        with self._lock:
            return sum(1 for t in self._tareas.values()
                       if t['estado'] == 'corriendo' and (not grupo or t['grupo'] == grupo[0]))

    def estado(self, tid: str):
        with self._lock:
            return self._tareas.get(tid)

    def stream(self, tid: str):
        """Yields the task's events until 'fin' (blocking). Single consumer: a
        second one (reconnect, another tab) gets whatever is left and always 'fin'."""
        est = self.estado(tid)
        if not est:
            return
        q = est['eventos']
        while True:
            ev = q.get()
            if ev.get('type') == 'fin':
                q.put(ev)   # se queda en la cola: el siguiente consumidor no se cuelga
                yield ev
                break
            yield ev
