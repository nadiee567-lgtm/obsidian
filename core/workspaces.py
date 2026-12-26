"""OBSIDIAN workspace (case) manager -- F3, steps 43-47.

recon-ng model: each investigation is a WORKSPACE with its own isolated SQLite
database. Here only the management (create/list/open/delete/rename); reading and
writing the typed model is done by core/persistencia.

Security: names go through _case_slug (anti path traversal) and every path is
verified to be contained in the workspaces directory. PURE module (no Flask)."""
import os
import shutil
import glob
import sqlite3
import datetime

from core.modelo import Store
from core import alcance as _alcance
from core.persistencia import (save_store, load_store, record_event, read_history, leer_alcance,
                               fijar_alcance, leer_contactos)
from core.validacion import _case_slug


def _copiar_db(origen, destino):
    """Copia con la API de backup de SQLite: copiar el archivo a pelo mientras un
    autosave escribe daba snapshots corruptos."""
    src = sqlite3.connect(origen)
    try:
        dst = sqlite3.connect(destino)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()


class Manager:
    """Manages the workspaces inside a directory (one = one .db file)."""

    def __init__(self, directorio):
        self.dir = directorio
        os.makedirs(self.dir, exist_ok=True)
        # casos borrados en esta sesion: el autosave de un recon que seguia en vuelo
        # recreaba el .db (el caso borrado "resucitaba")
        self._borrados: set = set()

    def _path(self, name):
        """Sanitized .db path contained in self.dir, or None if the name is invalid."""
        slug = _case_slug(name)
        if not slug:
            return None
        ruta = os.path.join(self.dir, slug + '.db')
        if not os.path.realpath(ruta).startswith(os.path.realpath(self.dir) + os.sep):
            return None
        return ruta

    def list_ws(self):
        return sorted(os.path.splitext(os.path.basename(p))[0]
                      for p in glob.glob(os.path.join(self.dir, '*.db')))

    def exists(self, name):
        r = self._path(name)
        return bool(r and os.path.exists(r))

    def create(self, name):
        """Creates an empty workspace (with its schema). Returns its Store."""
        r = self._path(name)
        if not r:
            raise ValueError('invalid workspace name')
        if os.path.exists(r):
            raise ValueError('a workspace with that name already exists')
        self._borrados.discard(_case_slug(name))
        store = Store()
        save_store(store, r)
        return store

    def load(self, name):
        r = self._path(name)
        if not r or not os.path.exists(r):
            raise KeyError('workspace not found')
        return load_store(r)

    def save(self, name, store):
        r = self._path(name)
        if not r:
            raise ValueError('invalid workspace name')
        if _case_slug(name) in self._borrados:
            raise KeyError('workspace was deleted -- not recreated')
        save_store(store, r)

    def _ruta_snaps(self, name):
        slug = _case_slug(name)
        return os.path.join(self.dir, '_snapshots', slug) if slug else None

    def delete(self, name):
        """Borra el caso Y sus snapshots: antes quedaban en disco y un caso nuevo con el
        mismo nombre heredaba los snapshots del anterior."""
        r = self._path(name)
        if r and os.path.exists(r):
            os.remove(r)
            for extra in (r + '-wal', r + '-shm', r + '-journal'):
                if os.path.exists(extra):
                    os.remove(extra)
            snaps = self._ruta_snaps(name)
            if snaps and os.path.isdir(snaps):
                shutil.rmtree(snaps)
            self._borrados.add(_case_slug(name))
            return True
        return False

    def rename(self, old, new):
        rv, rn = self._path(old), self._path(new)
        if not rv or not os.path.exists(rv):
            raise KeyError('workspace not found')
        if not rn:
            raise ValueError('invalid new name')
        if os.path.exists(rn):
            raise ValueError('a workspace with the new name already exists')
        os.rename(rv, rn)
        sv, sn = self._ruta_snaps(old), self._ruta_snaps(new)
        if sv and os.path.isdir(sv) and not os.path.exists(sn):   # los snapshots viajan con el caso
            os.makedirs(os.path.dirname(sn), exist_ok=True)
            os.rename(sv, sn)
        self._borrados.add(_case_slug(old))
        self._borrados.discard(_case_slug(new))

    def record(self, name, transform, input, outputs):
        r = self._path(name)
        if r and os.path.exists(r):
            record_event(r, transform, input, outputs)

    def history(self, name):
        r = self._path(name)
        return read_history(r) if (r and os.path.exists(r)) else []

    def alcance(self, name, store, dentro=None, fuera=None):
        """Pone en `store` el alcance que hay en disco (otro proceso pudo cambiarlo). Con `dentro` y
        `fuera` lo cambia antes; el cambio queda en la bitacora. ValueError si una linea no se entiende."""
        r = self._path(name)
        if not r or not os.path.exists(r):
            raise KeyError('workspace not found')
        store.alcance = leer_alcance(r)
        if dentro is not None:
            nuevo = _alcance.crear(dentro, fuera or ())
            if nuevo != store.alcance:
                nota = 'removed' if not nuevo else 'allowed: ' + (', '.join(nuevo['in']) or 'everything else') + (
                    ' · excluded: ' + ', '.join(nuevo['out']) if nuevo['out'] else '')
                temporal = Store()
                _alcance.cerrar(_alcance.anotar(temporal, 'scope', name, 'scope', nota), 'ok')
                fijar_alcance(r, nuevo, temporal.contactos.values())
                store.alcance = nuevo
        return store.alcance

    def contactos(self, name):
        r = self._path(name)
        return leer_contactos(r) if (r and os.path.exists(r)) else []

    def _dir_snaps(self, name):
        slug = _case_slug(name)
        d = os.path.join(self.dir, '_snapshots', slug) if slug else None
        if d:
            os.makedirs(d, exist_ok=True)
        return d

    def snapshot(self, name):
        """Copies the case .db to a timestamped snapshot. Returns its id."""
        r = self._path(name)
        d = self._dir_snaps(name)
        if not r or not os.path.exists(r) or not d:
            raise KeyError('workspace not found')
        snap_id = datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')
        ruta = os.path.join(d, snap_id + '.db')
        try:
            _copiar_db(r, ruta + '.tmp')   # a medias (disco lleno) nunca se lista como snapshot
            os.replace(ruta + '.tmp', ruta)
        except BaseException:
            if os.path.exists(ruta + '.tmp'):
                os.remove(ruta + '.tmp')
            raise
        return snap_id

    def list_snapshots(self, name):
        d = self._dir_snaps(name)
        if not d:
            return []
        return sorted((os.path.splitext(os.path.basename(p))[0]
                       for p in glob.glob(os.path.join(d, '*.db'))), reverse=True)

    def load_snapshot(self, name, snap_id):
        """Loads a snapshot's Store WITHOUT restoring it (for historical diff, step 151)."""
        d = self._dir_snaps(name)
        sid = _case_slug(snap_id)
        ruta = os.path.join(d, sid + '.db') if (d and sid) else None
        if not ruta or not os.path.exists(ruta):
            raise KeyError('snapshot not found')
        return load_store(ruta)

    def restore(self, name, snap_id):
        """Reverts the case to an earlier snapshot (snapshots the current one first)."""
        r = self._path(name)
        d = self._dir_snaps(name)
        if not r or not d:
            raise KeyError('workspace not found')
        source = os.path.join(d, _case_slug(snap_id) + '.db') if _case_slug(snap_id) else None
        if not source or not os.path.exists(source):
            raise KeyError('snapshot not found')
        # volver atras el caso no borra lo que ya tocaste ni lo que te autorizaron
        previo = (leer_alcance(r), leer_contactos(r)) if os.path.exists(r) else None
        if previo:
            self.snapshot(name)
        _copiar_db(source, r)
        if previo:
            fijar_alcance(r, *previo)
