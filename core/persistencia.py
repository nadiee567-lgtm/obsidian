"""Typed-model persistence in SQLite -- F1 step 20.

Saves a Store (entities + relations) into SQLite tables, one row per entity --
queryable, unlike a JSON blob. Foundation of workspaces (F3), where each case
will have its own DB.

PURE module with respect to Flask: takes the DB path, does not depend on the server."""
import contextlib
import datetime
import json
import logging
import os
import sqlite3

from core.modelo import Entity, Store

log = logging.getLogger("obsidian.persistencia")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS entities (
    id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    properties TEXT,
    sources TEXT,
    tags TEXT,
    provenance TEXT,
    confidence REAL,
    created TEXT
);
CREATE TABLE IF NOT EXISTS relations (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    label TEXT
);
CREATE TABLE IF NOT EXISTS history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT,
    transform TEXT,
    input TEXT,
    outputs INTEGER
);
CREATE TABLE IF NOT EXISTS scope (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS contacts (
    id TEXT PRIMARY KEY,
    ts TEXT, tool TEXT, target TEXT, verdict TEXT, note TEXT, status TEXT, ended TEXT
);
CREATE INDEX IF NOT EXISTS idx_ent_type  ON entities(type);
CREATE INDEX IF NOT EXISTS idx_ent_value ON entities(value);
CREATE INDEX IF NOT EXISTS idx_rel_source ON relations(source);
CREATE INDEX IF NOT EXISTS idx_rel_target ON relations(target);
"""

# Las CLAVES son los nombres legacy en espanol: NO traducirlas (un renombrado masivo
# lo hizo y las filas 'dominio'/'usuario'/'objetivo' se borraban al migrar).
_TABLE_RENAME = {'entidades': 'entities', 'relaciones': 'relations', 'historial': 'history'}
_COLUMN_RENAME = {
    'entities': {'tipo': 'type', 'valor': 'value', 'propiedades': 'properties',
                 'origenes': 'sources', 'procedencia': 'provenance',
                 'confianza': 'confidence', 'creada': 'created'},
    'relations': {'origen': 'source', 'destino': 'target', 'etiqueta': 'label'},
    'history': {'entrada': 'input', 'salidas': 'outputs'},
}


def _migrate_schema(con) -> None:
    """Renames legacy Spanish tables/columns to English, in place (SQLite >= 3.25)."""
    tables = {r[0] for r in con.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    for old, new in _TABLE_RENAME.items():
        if old in tables and new not in tables:
            con.execute(f"ALTER TABLE {old} RENAME TO {new}")
            tables.discard(old)
            tables.add(new)
    for table, cols in _COLUMN_RENAME.items():
        if table not in tables:
            continue
        current = {r[1] for r in con.execute(f"PRAGMA table_info({table})")}
        for old, new in cols.items():
            if old in current and new not in current:
                con.execute(f"ALTER TABLE {table} RENAME COLUMN {old} TO {new}")


_TYPE_VALUE_RENAME = {
    'dominio': 'domain', 'subdominio': 'subdomain', 'usuario': 'user', 'username': 'user',
    'telefono': 'phone', 'plataforma': 'platform', 'credencial': 'credential',
    'archivo': 'file', 'imagen': 'image', 'puerto': 'port', 'pais': 'country',
    'persona': 'person', 'objetivo': 'target',
}


def _sha1_id(base: str) -> str:
    import hashlib
    return hashlib.sha1(base.encode('utf-8')).hexdigest()[:16]


def _migrate_type_values(con) -> None:
    """Rewrites legacy Spanish type values to English, recomputing entity ids and
    remapping relation endpoints. Runs at raw-SQL level (before the model would see
    the old Spanish type values) but builds each row THROUGH the model so the id and
    the stored value are normalized EXACTLY as load_store will recompute them --
    otherwise a non-normalized legacy value (`Example.COM`, a `www.`-prefixed host)
    migrates to a raw-value id while the entity loads under its normalized id, and
    the relation endpoints dangle. On an id collision (two legacy rows -> one
    normalized entity, e.g. `username:bob` + `user:bob`) it MERGES instead of
    silently overwriting (which lost data). No-op if already English + normalized."""
    try:
        tipos = {r[0] for r in con.execute("SELECT DISTINCT type FROM entities")}
    except sqlite3.OperationalError:
        return
    if not (tipos & set(_TYPE_VALUE_RENAME)):
        return
    rows = con.execute(
        "SELECT id,type,value,properties,sources,tags,provenance,confidence,created FROM entities "
        "ORDER BY created"   # lo mas nuevo se fusiona al final: a igual confianza, gana
    ).fetchall()
    rechazadas = []   # filas que el modelo no acepta: se conservan tal cual
    idmap = {}        # old (raw) id -> new (normalized) id
    por_id = {}       # new id -> Entity, merging collisions
    for (eid, type_, value, props, srcs, tags, prov, conf, created) in rows:
        ntype = _TYPE_VALUE_RENAME.get(type_, type_)
        try:
            e = Entity(
                type=ntype, value=value,
                properties=json.loads(props or '{}'),
                sources=set(json.loads(srcs or '[]')),
                provenance=json.loads(prov or '[]'),
                tags=set(json.loads(tags or '[]')),
                confidence=conf if conf is not None else 1.0,
            )
            e.created = created or e.created
        except (ValueError, TypeError) as ex:
            # value the model rejects (empty after normalize, malformed): load_store
            # skips it, but the row stays in the file -- a migration never deletes data.
            log.warning("migracion: fila no migrable type=%r value=%r: %s", type_, value, ex)
            rechazadas.append((eid, ntype, value, props, srcs, tags, prov, conf, created))
            continue
        idmap[eid] = e.id
        if e.id in por_id:
            por_id[e.id].merge(e)
        else:
            por_id[e.id] = e
    rels = con.execute("SELECT id,source,target,label FROM relations").fetchall()
    nrels = {}        # new rel id -> row, deduped
    for (_rid, src, tgt, label) in rels:
        ns, nt = idmap.get(src, src), idmap.get(tgt, tgt)
        rid = _sha1_id(f"{ns}>{nt}:{label or ''}")
        nrels[rid] = (rid, ns, nt, label)
    with con:
        con.execute("DELETE FROM entities")
        con.executemany(
            "INSERT OR REPLACE INTO entities "
            "(id,type,value,properties,sources,tags,provenance,confidence,created) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            [(e.id, e.type, e.value,
              json.dumps(e.properties, default=str),
              json.dumps(sorted(e.sources)),
              json.dumps(sorted(e.tags)),
              json.dumps(e.provenance, default=str),
              e.confidence, e.created) for e in por_id.values()])
        con.executemany(
            "INSERT OR IGNORE INTO entities "
            "(id,type,value,properties,sources,tags,provenance,confidence,created) "
            "VALUES (?,?,?,?,?,?,?,?,?)", rechazadas)
        con.execute("DELETE FROM relations")
        con.executemany(
            "INSERT OR REPLACE INTO relations (id,source,target,label) VALUES (?,?,?,?)",
            list(nrels.values()))


# Bump when normalize() starts producing different entity ids, so existing case
# DBs get their ids recomputed and their relation endpoints remapped exactly once.
#   2 -> normalize() extended (user/phone/email-host/IDN/repeated-www), 2026-11.
#   3 -> normalize('url'): scheme/host lower-cased + default port dropped, 2026-11.
#   4 -> normalize() idempotent ('@ bob'), www.com kept, IPv4-mapped IPv6, 2026-12.
_SCHEMA_USER_VERSION = 4


def _migrate_normalize_ids(con) -> None:
    """Recompute entity ids under the CURRENT normalize() and remap relation
    endpoints, so a case created before normalize() was extended keeps deduping and
    keeps its edges. Entities self-heal on load (the model recomputes the id), but
    RELATIONS stored with the old endpoint ids would dangle -- that is what this
    fixes. Same shape as _migrate_type_values: build each row THROUGH the model
    (recomputes value + id), merge on id collision, remap + dedup relations. Guarded
    by PRAGMA user_version so it runs once per DB, not on every connect."""
    try:
        if con.execute("PRAGMA user_version").fetchone()[0] >= _SCHEMA_USER_VERSION:
            return
        rows = con.execute(
            "SELECT id,type,value,properties,sources,tags,provenance,confidence,created FROM entities "
            "ORDER BY created"   # lo mas nuevo se fusiona al final: a igual confianza, gana
        ).fetchall()
    except sqlite3.OperationalError:
        return
    rechazadas = []   # filas que el modelo no acepta: se conservan tal cual
    idmap = {}        # old id -> id under the new normalize()
    por_id = {}       # new id -> Entity, merging collisions
    changed = False
    for (eid, type_, value, props, srcs, tags, prov, conf, created) in rows:
        try:
            e = Entity(
                type=type_, value=value,
                properties=json.loads(props or '{}'),
                sources=set(json.loads(srcs or '[]')),
                provenance=json.loads(prov or '[]'),
                tags=set(json.loads(tags or '[]')),
                confidence=conf if conf is not None else 1.0,
            )
            e.created = created or e.created
        except (ValueError, TypeError) as ex:
            # value the model now rejects (empty after normalize): load_store skips
            # it, but the row stays in the file -- a migration never deletes data.
            log.warning("migracion normalize: fila no migrable type=%r value=%r: %s", type_, value, ex)
            rechazadas.append((eid, type_, value, props, srcs, tags, prov, conf, created))
            continue
        idmap[eid] = e.id
        if e.id != eid:
            changed = True
        if e.id in por_id:
            por_id[e.id].merge(e)
            changed = True
        else:
            por_id[e.id] = e
    if not changed:
        con.execute(f"PRAGMA user_version = {_SCHEMA_USER_VERSION}")
        return
    rels = con.execute("SELECT id,source,target,label FROM relations").fetchall()
    nrels = {}        # new rel id -> row, deduped after endpoints are remapped
    for (_rid, src, tgt, label) in rels:
        ns, nt = idmap.get(src, src), idmap.get(tgt, tgt)
        rid = _sha1_id(f"{ns}>{nt}:{label or ''}")
        nrels[rid] = (rid, ns, nt, label)
    with con:
        con.execute("DELETE FROM entities")
        con.executemany(
            "INSERT OR REPLACE INTO entities "
            "(id,type,value,properties,sources,tags,provenance,confidence,created) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            [(e.id, e.type, e.value,
              json.dumps(e.properties, default=str),
              json.dumps(sorted(e.sources)),
              json.dumps(sorted(e.tags)),
              json.dumps(e.provenance, default=str),
              e.confidence, e.created) for e in por_id.values()])
        con.executemany(
            "INSERT OR IGNORE INTO entities "
            "(id,type,value,properties,sources,tags,provenance,confidence,created) "
            "VALUES (?,?,?,?,?,?,?,?,?)", rechazadas)
        con.execute("DELETE FROM relations")
        con.executemany(
            "INSERT OR REPLACE INTO relations (id,source,target,label) VALUES (?,?,?,?)",
            list(nrels.values()))
        con.execute(f"PRAGMA user_version = {_SCHEMA_USER_VERSION}")


def _connect(db_path):
    con = sqlite3.connect(db_path)
    _migrate_schema(con)
    con.executescript(_SCHEMA)
    _migrate_type_values(con)
    _migrate_normalize_ids(con)
    return con


_COLS = 'id,type,value,properties,sources,tags,provenance,confidence,created'


def _texto(s):
    """SQLite no acepta medio emoji (surrogate suelto): uno solo impedia guardar TODO el caso."""
    return s.encode('utf-8', 'replace').decode('utf-8') if isinstance(s, str) else s


def _fila(e) -> tuple:
    return (e.id, e.type, e.value,
            json.dumps(e.properties, default=str),
            json.dumps(sorted(e.sources)),
            json.dumps(sorted(e.tags)),
            json.dumps(e.provenance, default=str),
            e.confidence, _texto(e.created))


def _huella_archivo(db_path):
    try:
        st = os.stat(db_path)
        return os.path.realpath(db_path), st.st_dev, st.st_ino
    except OSError:
        return None


def save_store(store: Store, db_path: str) -> None:
    """Persists the store writing ONLY what changed since the last save/load of this same
    file (store._disco: hash of each row on disk). Another file, or a recreated one, gets
    a full dump. Entities are mutated in place all over the app, so the change is found by
    comparing rows, not by asking callers to flag it."""
    with store._lock:   # foto coherente: un merge a media serializacion daba filas mezcladas
        filas = [_fila(e) for e in store.entities]
        rels = [(r.id, r.source, r.target, r.label) for r in store.relations]
        pend, pend_rels = set(store._pend_db), set(store._pend_rels_db)
    contactos = [dict(c) for c in list(store.contactos.values())]
    huellas = {f[0]: hash(f) for f in filas}
    ids_rel = {r[0] for r in rels}
    antes = _huella_archivo(db_path)
    with contextlib.closing(_connect(db_path)) as con:
        previo = store._disco if antes and store._disco and store._disco['archivo'] == antes else None
        en_disco, rels_disco = (previo['ents'], previo['rels']) if previo else ({}, set())
        borradas = pend - huellas.keys()   # re-descubierta despues de borrarla: se queda
        with con:
            con.executemany(f"INSERT OR REPLACE INTO entities ({_COLS}) VALUES (?,?,?,?,?,?,?,?,?)",
                            [f for f in filas if en_disco.get(f[0]) != huellas[f[0]]])
            con.executemany("INSERT OR REPLACE INTO relations (id,source,target,label) VALUES (?,?,?,?)",
                            [r for r in rels if r[0] not in rels_disco])
            con.executemany("DELETE FROM entities WHERE id=?", [(i,) for i in borradas])
            con.executemany("DELETE FROM relations WHERE id=?", [(i,) for i in pend_rels - ids_rel])
            # sentencias separadas: con OR sqlite no usaba los indices (full scan por borrado)
            con.executemany("DELETE FROM relations WHERE source=?", [(i,) for i in borradas])
            con.executemany("DELETE FROM relations WHERE target=?", [(i,) for i in borradas])
            _escribir_contactos(con, contactos)
            if store.alcance:   # solo un archivo nuevo: el que manda es el del disco (fijar_alcance)
                con.execute("INSERT OR IGNORE INTO scope VALUES (1,?)", (json.dumps(store.alcance),))
    # solo tras el commit: si fallo, el siguiente guardado lo reintenta todo
    store._disco = {'archivo': _huella_archivo(db_path), 'ents': huellas, 'rels': ids_rel}
    store._pend_db -= pend
    store._pend_rels_db -= pend_rels
    for c in contactos:
        if c['ended']:   # los que siguen corriendo se quedan: el proximo guardado anota como acabaron
            store.contactos.pop(c['id'], None)


def load_store(db_path: str) -> Store:
    """Rebuilds a Store from the DB. SILENT load (no bus): does not fire events,
    because loading from disk is not 'discovering' new data."""
    store = Store()
    en_disco, rels_disco = {}, set()
    with contextlib.closing(_connect(db_path)) as con:
        for row in con.execute(f"SELECT {_COLS} FROM entities"):
            eid, type_, value, props, orig, tags, proc, conf, created = row
            try:
                e = Entity(
                    type=type_, value=value,
                    properties=json.loads(props or '{}'),
                    sources=set(json.loads(orig or '[]')),
                    provenance=json.loads(proc or '[]'),
                    tags=set(json.loads(tags or '[]')),
                    confidence=conf if conf is not None else 1.0,
                )
            except (ValueError, TypeError) as ex:   # una fila danada no impide abrir el caso
                log.warning("carga: fila omitida type=%r value=%r: %s", type_, value, ex)
                continue
            e.created = created or e.created
            en_disco[eid] = hash(row)
            store.add(e)
        for rid, src, tgt, label in con.execute("SELECT id,source,target,label FROM relations"):
            store.relate(src, tgt, label or '')
            rels_disco.add(rid)
        store._disco = {'archivo': _huella_archivo(db_path), 'ents': en_disco, 'rels': rels_disco}
        store.alcance = _leer_alcance(con)
    return store


_CONTACTO = ('id', 'ts', 'tool', 'target', 'verdict', 'note', 'status', 'ended')


def _escribir_contactos(con, filas) -> None:
    con.executemany(f"INSERT OR REPLACE INTO contacts ({','.join(_CONTACTO)}) VALUES (?,?,?,?,?,?,?,?)",
                    [tuple(_texto(c[k]) for k in _CONTACTO) for c in filas])


def _leer_alcance(con) -> dict | None:
    fila = con.execute("SELECT data FROM scope").fetchone()
    return json.loads(fila[0]) if fila else None


def leer_alcance(db_path: str) -> dict | None:
    with contextlib.closing(_connect(db_path)) as con:
        return _leer_alcance(con)


def fijar_alcance(db_path: str, alcance: dict | None, contactos=()) -> None:
    """Guarda el alcance del caso (None = quitarlo) y, en la misma transaccion, filas de bitacora."""
    with contextlib.closing(_connect(db_path)) as con, con:
        con.execute("INSERT OR REPLACE INTO scope VALUES (1,?)", (json.dumps(alcance),))
        _escribir_contactos(con, contactos)


def leer_contactos(db_path: str) -> list:
    """La bitacora completa, de lo mas viejo a lo mas nuevo."""
    with contextlib.closing(_connect(db_path)) as con:
        return [dict(zip(_CONTACTO, f)) for f in
                con.execute(f"SELECT {','.join(_CONTACTO)} FROM contacts ORDER BY ts, rowid")]


def cambio_en_disco(store: Store, db_path: str) -> bool:
    """True si OTRO proceso (p. ej. la CLI) cambio el archivo desde el ultimo save/load de
    este Store. Compara filas: la fecha del archivo tambien cambia con cada historial."""
    d = store._disco
    if not d or d['archivo'] != _huella_archivo(db_path):
        return True
    with contextlib.closing(_connect(db_path)) as con:
        return ({r[0]: hash(r) for r in con.execute(f"SELECT {_COLS} FROM entities")} != d['ents']
                or {r[0] for r in con.execute("SELECT id FROM relations")} != d['rels'])


def record_event(db_path: str, transform: str, input_: str, outputs: int) -> None:
    """Records that a transform ran (what, when, how many results)."""
    con = _connect(db_path)
    with con:
        con.execute(
            "INSERT INTO history (ts,transform,input,outputs) VALUES (?,?,?,?)",
            (datetime.datetime.now().isoformat(timespec='seconds'), transform, _texto(input_), outputs),
        )
    con.close()


def read_history(db_path: str, limite: int = 100) -> list:
    """Case history, most recent first."""
    con = _connect(db_path)
    con.row_factory = sqlite3.Row
    rows = con.execute(
        "SELECT ts,transform,input,outputs FROM history ORDER BY id DESC LIMIT ?",
        (limite,),
    ).fetchall()
    con.close()
    return [dict(f) for f in rows]
