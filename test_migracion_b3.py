"""Test for the Phase B3 data migration (Spanish schema+type values -> English)."""
import hashlib
import sqlite3
from core.persistencia import load_store, save_store


def _create_db_old(path):
    """Builds a DB with the OLD Spanish schema + Spanish type values + a relation."""
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE entidades (id TEXT PRIMARY KEY, tipo TEXT, valor TEXT,
            propiedades TEXT, origenes TEXT, tags TEXT, procedencia TEXT,
            confianza REAL, creada TEXT);
        CREATE TABLE relaciones (id TEXT PRIMARY KEY, origen TEXT, destino TEXT, etiqueta TEXT);
        CREATE TABLE history (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT,
            transform TEXT, input TEXT, outputs INTEGER);
    """)
    con.execute("INSERT INTO entidades VALUES ('OLD1','domain','x.com','{}','[]','[]','[]',1.0,'t')")
    con.execute("INSERT INTO entidades VALUES ('OLD2','ip','1.2.3.4','{}','[]','[]','[]',1.0,'t')")
    con.execute("INSERT INTO relaciones VALUES ('R1','OLD1','OLD2','resuelve')")
    con.commit(); con.close()


def test_migration_complete(tmp_path):
    db = str(tmp_path / 'old.db')
    _create_db_old(db)
    store = load_store(db)
    tipos = {e.type for e in store.entities}
    assert tipos == {'domain', 'ip'}
    dom = store.find('domain', 'x.com')
    assert dom is not None and dom.value == 'x.com'
    assert len(store.relations) == 1
    r = store.relations[0]
    ids = {e.id for e in store.entities}
    assert r.source in ids and r.target in ids and r.label == 'resuelve'
    save_store(store, db)
    alm2 = load_store(db)
    assert {e.type for e in alm2.entities} == {'domain', 'ip'}
    assert len(alm2.relations) == 1


def test_migration_idempotent(tmp_path):
    db = str(tmp_path / 'old.db')
    _create_db_old(db)
    load_store(db)
    a = load_store(db)
    assert {e.type for e in a.entities} == {'domain', 'ip'}
    assert len(a.entities) == 2


def test_migration_non_normalized_value_no_dangling(tmp_path):
    """Regression: a legacy value that is NOT normalized (upper-case, www.) must
    migrate to the SAME id the model computes on load, or its relation dangles."""
    db = str(tmp_path / 'old.db')
    con = sqlite3.connect(db)
    con.executescript("""
        CREATE TABLE entidades (id TEXT PRIMARY KEY, tipo TEXT, valor TEXT,
            propiedades TEXT, origenes TEXT, tags TEXT, procedencia TEXT,
            confianza REAL, creada TEXT);
        CREATE TABLE relaciones (id TEXT PRIMARY KEY, origen TEXT, destino TEXT, etiqueta TEXT);
    """)
    con.execute("INSERT INTO entidades VALUES ('A','domain','Example.COM','{}','[]','[]','[]',1.0,'t')")
    con.execute("INSERT INTO entidades VALUES ('B','subdominio','WWW.Example.COM','{}','[]','[]','[]',1.0,'t')")
    con.execute("INSERT INTO relaciones VALUES ('R','B','A','parent')")
    con.commit(); con.close()
    store = load_store(db)
    ids = {e.id for e in store.entities}
    assert len(store.relations) == 1
    r = store.relations[0]
    assert r.source in ids and r.target in ids, "relation endpoint dangles after migration"
    # values are stored normalized
    assert store.find('domain', 'example.com') is not None


def test_migration_id_collision_merges(tmp_path):
    """Regression: two legacy rows collapsing to one normalized id must MERGE
    (keep both sources), not silently overwrite (data loss)."""
    db = str(tmp_path / 'old.db')
    con = sqlite3.connect(db)
    con.executescript("""
        CREATE TABLE entidades (id TEXT PRIMARY KEY, tipo TEXT, valor TEXT,
            propiedades TEXT, origenes TEXT, tags TEXT, procedencia TEXT,
            confianza REAL, creada TEXT);
        CREATE TABLE relaciones (id TEXT PRIMARY KEY, origen TEXT, destino TEXT, etiqueta TEXT);
    """)
    con.execute("INSERT INTO entidades VALUES ('A','user','bob','{}','[\"srcA\"]','[]','[]',1.0,'2019')")
    con.execute("INSERT INTO entidades VALUES ('B','username','bob','{}','[\"srcB\"]','[]','[]',1.0,'2021')")
    con.commit(); con.close()
    store = load_store(db)
    bobs = [e for e in store.entities if e.type == 'user' and e.value == 'bob']
    assert len(bobs) == 1, "collision should merge into one entity, not duplicate"
    assert set(bobs[0].sources) == {'srcA', 'srcB'}, "merge must keep both sources"
    assert bobs[0].created == '2019'  # oldest wins


# ── Versioned normalize-id migration (core #6): modern English-schema DBs ─────
# These cases never had Spanish type values, so _migrate_type_values skips them;
# only the user_version-guarded _migrate_normalize_ids catches their stale ids.

def _old_id(type_, value):
    """The id the OLD normalize() (which left user/phone untouched) would store."""
    return hashlib.sha1(f"{type_}:{value}".encode()).hexdigest()[:16]


def _create_modern_db(path, rows, rels):
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE entities (id TEXT PRIMARY KEY, type TEXT, value TEXT,
            properties TEXT, sources TEXT, tags TEXT, provenance TEXT,
            confidence REAL, created TEXT);
        CREATE TABLE relations (id TEXT PRIMARY KEY, source TEXT, target TEXT, label TEXT);
    """)
    for (eid, t, v, srcs, created) in rows:
        con.execute("INSERT INTO entities VALUES (?,?,?,?,?,?,?,?,?)",
                    (eid, t, v, '{}', srcs, '[]', '[]', 1.0, created))
    for (rid, s, tgt, lab) in rels:
        con.execute("INSERT INTO relations VALUES (?,?,?,?)", (rid, s, tgt, lab))
    con.commit()
    con.close()


def _user_version(path):
    con = sqlite3.connect(path)
    v = con.execute("PRAGMA user_version").fetchone()[0]
    con.close()
    return v


def test_normalize_migration_remaps_relations(tmp_path):
    """core #6: a modern case stored 'Bob'/'Carol' before normalize() folded users;
    the migration must recompute ids AND remap the edge, or it dangles."""
    db = str(tmp_path / 'modern.db')
    bob, carol = _old_id('user', 'Bob'), _old_id('user', 'Carol')
    _create_modern_db(
        db,
        rows=[(bob, 'user', 'Bob', '["gh"]', '2020'),
              (carol, 'user', 'Carol', '["tw"]', '2021')],
        rels=[('R', bob, carol, 'knows')],
    )
    store = load_store(db)
    ids = {e.id for e in store.entities}
    assert {e.value for e in store.entities} == {'bob', 'carol'}, "values renormalized"
    assert len(store.relations) == 1
    r = store.relations[0]
    assert r.source in ids and r.target in ids, "relation endpoint dangles after migration"
    assert r.label == 'knows'
    from core.persistencia import _SCHEMA_USER_VERSION
    assert _user_version(db) == _SCHEMA_USER_VERSION, "migration must stamp user_version so it runs once"


def test_normalize_migration_merges_and_is_idempotent(tmp_path):
    """Two stale spellings of one user collapse + merge; a second load is a no-op."""
    db = str(tmp_path / 'modern.db')
    a, b = _old_id('user', 'Bob'), _old_id('user', '@bob')
    _create_modern_db(
        db,
        rows=[(a, 'user', 'Bob', '["a"]', '2019'),
              (b, 'user', '@bob', '["b"]', '2022')],
        rels=[],
    )
    store = load_store(db)
    bobs = [e for e in store.entities if e.value == 'bob']
    assert len(bobs) == 1 and set(bobs[0].sources) == {'a', 'b'}
    assert bobs[0].created == '2019'  # oldest wins
    again = load_store(db)  # user_version==2 now -> skipped, data stable
    assert len([e for e in again.entities if e.value == 'bob']) == 1


def test_url_normalize_migration_v2_a_v3(tmp_path):
    """normalize('url') ahora pliega esquema/host y puerto por defecto (v3). Un caso
    ya sellado en v2 con 'HTTP://Example.COM:80/' y 'http://example.com' debe
    fusionarlos en UN nodo y no dejar la arista colgando."""
    db = str(tmp_path / 'v2.db')
    u1, u2 = _old_id('url', 'HTTP://Example.COM:80'), _old_id('url', 'http://example.com')
    dom = _old_id('domain', 'example.com')
    _create_modern_db(
        db,
        rows=[(u1, 'url', 'HTTP://Example.COM:80/', '["crawl"]', '2020'),
              (u2, 'url', 'http://example.com', '["wayback"]', '2021'),
              (dom, 'domain', 'example.com', '[]', '2019')],
        rels=[('R', dom, u1, 'serves')],
    )
    con = sqlite3.connect(db); con.execute("PRAGMA user_version = 2"); con.commit(); con.close()
    store = load_store(db)
    urls = [e for e in store.entities if e.type == 'url']
    assert len(urls) == 1 and urls[0].value == 'http://example.com'
    assert set(urls[0].sources) == {'crawl', 'wayback'}
    ids = {e.id for e in store.entities}
    assert len(store.relations) == 1
    assert store.relations[0].target in ids and store.relations[0].source in ids
