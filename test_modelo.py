"""Tests for the typed data model (F1). Roadmap steps 13-17, 21-22.

Run:  ../.venv/bin/python -m pytest test_modelo.py -q
"""
import pytest
from core.modelo import Entity, Relation, Store, normalize, TYPES, valid_type
from core.eventos import Bus, ENTITY_NEW, ENTITY_UPDATED, RELATION_NEW


def test_id_deterministic_same_data():
    a = Entity('domain', 'Example.com')
    b = Entity('domain', 'www.example.com.')
    assert a.id == b.id, "the same domain must give the same id"

def test_normalization():
    assert normalize('domain', 'WWW.Example.COM.') == 'example.com'
    assert normalize('email', 'A@B.COM') == 'a@b.com'
    assert normalize('ip', '2001:4860:4860:0:0:0:0:8888') == '2001:4860:4860::8888'
    assert normalize('url', 'http://x.com/') == 'http://x.com'


def test_normalization_extended():
    """core #6 / #11: dedup must hold for the types that fell through before."""
    # user: casefold + strip a leading '@'
    assert normalize('user', 'Bob') == 'bob'
    assert normalize('user', '@Bob') == 'bob'
    # phone: digits only, so punctuation/spacing don't split one number into two
    assert normalize('phone', '+1 (555) 123') == normalize('phone', '1555123')
    # email host gets the same treatment as a domain (trailing dot stripped)
    assert normalize('email', 'a@B.com.') == 'a@b.com'
    # repeated leading www. (the old code stripped only one)
    assert normalize('domain', 'www.www.x.com') == 'x.com'
    # IDN: the Unicode form and its punycode form are the SAME node
    assert normalize('domain', 'BÜCHER.de') == normalize('domain', 'xn--bcher-kva.de')
    assert normalize('domain', 'xn--bcher-kva.de') == 'xn--bcher-kva.de'
    # hash is case-insensitive hex
    assert normalize('hash', 'DEADBEEF') == 'deadbeef'


def test_host_tipo_clasifica():
    """trans #7: domain vs subdomain by registrable structure, not raw dot-count."""
    from core.modelo import host_tipo
    assert host_tipo('example.com') == 'domain'
    assert host_tipo('WWW.Example.com') == 'domain'       # www/case don't matter
    assert host_tipo('foo.example.com') == 'subdomain'
    assert host_tipo('a.b.example.com') == 'subdomain'
    assert host_tipo('example.co.uk') == 'domain'         # multi-label suffix -> apex
    assert host_tipo('foo.example.co.uk') == 'subdomain'


def test_dedup_extended_types():
    """The headline guarantee (same datum -> one node) now holds for user/phone."""
    store = Store()
    store.create('user', 'Alice', sources={'github'})
    store.create('user', '@alice', sources={'twitter'})
    assert len(store) == 1, "user must dedup across case + '@'"
    assert store.find('user', 'ALICE').sources == {'github', 'twitter'}
    store.create('phone', '+1 (555) 000-1234', sources={'a'})
    store.create('phone', '15550001234', sources={'b'})
    assert len(store) == 2, "the two phone spellings collapse into one node"


def test_junk_phone_rejected():
    """A value with no digits is no longer accepted as a phone (was silent junk)."""
    with pytest.raises(ValueError):
        Entity('phone', 'not-a-number')

def test_ids_distinct_per_type_value():
    assert Entity('domain', 'x.com').id != Entity('user', 'x.com').id
    assert Entity('ip', '8.8.8.8').id != Entity('ip', '1.1.1.1').id


def test_type_invalid_fails():
    with pytest.raises(ValueError):
        Entity('inventado', 'x')

def test_value_empty_fails():
    with pytest.raises(ValueError):
        Entity('domain', '   ')

def test_store_concurrent_add_and_iterate():
    """Thread-safety regression (#1 / test-gap #1 'no concurrency tests'): concurrent
    add() while other threads iterate of_type()/entities must not raise 'Set changed
    size during iteration' nor lose writes. Verified to catch a reintroduced
    unsnapshotted iteration in of_type() (reproduces the original crash)."""
    import threading
    store = Store()
    errors = []
    stop = threading.Event()

    def writer(n):
        try:
            for i in range(500):
                store.create('ip', f'10.{n}.{i // 256}.{i % 256}')
        except Exception as e:                       # noqa: BLE001
            errors.append(repr(e))

    def reader():
        try:
            while not stop.is_set():
                _ = store.of_type('ip')
                for e in store.entities:
                    _ = e.value
        except Exception as e:                        # noqa: BLE001
            errors.append(repr(e))

    readers = [threading.Thread(target=reader) for _ in range(3)]
    writers = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
    for t in readers + writers:
        t.start()
    for t in writers:
        t.join(timeout=20)
    stop.set()
    for t in readers:
        t.join(timeout=5)
    assert not errors, f'concurrent access raised: {errors[:3]}'
    assert len(store.of_type('ip')) == 4 * 500, 'no writes may be lost under contention'


def test_all_types_catalog_work():
    # 'prueba1' survives every normalizer: phone keeps the digit ('1'), the rest
    # stay non-empty. (A digit-less value is now correctly rejected as a phone.)
    for type in TYPES:
        assert valid_type(type)
        Entity(type, 'prueba1')


def test_merge_merges_sources_props():
    a = Entity('ip', '8.8.8.8', sources={'shodan'}, properties={'country': 'US'}, confidence=0.5)
    b = Entity('ip', '8.8.8.8', sources={'nmap'}, properties={'port': 53}, confidence=0.9)
    a.merge(b)
    assert a.sources == {'shodan', 'nmap'}
    assert a.properties == {'country': 'US', 'port': 53}
    assert a.confidence == 0.9

def test_min_created_not_lexicographic():
    """core #11: oldest-wins must be by real time, not string order."""
    from core.modelo import _min_created
    a = '2020-01-01T10:00:00+00:00'   # 10:00 UTC
    b = '2020-01-01T09:00:00-05:00'   # 14:00 UTC -> LATER in real time
    assert _min_created(a, b) == a    # a is older
    assert min(a, b) == b             # plain lexicographic min picks the wrong one
    assert _min_created('zzz', 'aaa') == 'aaa'   # non-ISO -> string fallback


def test_merge_different_id_fails():
    with pytest.raises(ValueError):
        Entity('ip', '8.8.8.8').merge(Entity('ip', '1.1.1.1'))


def test_merge_confidence_aware_properties():
    """core #11: a lower-confidence source can't clobber a good value; higher wins."""
    good = Entity('ip', '8.8.8.8', properties={'org': 'Google'}, confidence=0.9)
    good.merge(Entity('ip', '8.8.8.8', properties={'org': 'Unknown'}, confidence=0.3))
    assert good.properties['org'] == 'Google'        # weak source did NOT overwrite
    base = Entity('ip', '8.8.8.8', properties={'org': 'Guess'}, confidence=0.2)
    base.merge(Entity('ip', '8.8.8.8', properties={'org': 'Hetzner'}, confidence=0.95))
    assert base.properties['org'] == 'Hetzner'       # higher-confidence source wins


def test_store_dedup():
    store = Store()
    store.create('domain', 'example.com', sources={'whois'})
    store.create('domain', 'WWW.example.com', sources={'crtsh'})
    assert len(store) == 1, "must collapse into a single entity"
    ent = store.find('domain', 'example.com')
    assert ent.sources == {'whois', 'crtsh'}, "merged sources"

def test_store_of_type_and_find():
    store = Store()
    store.create('ip', '8.8.8.8')
    store.create('ip', '1.1.1.1')
    store.create('email', 'a@b.com')
    assert len(store.of_type('ip')) == 2
    assert store.find('email', 'A@B.com') is not None


def test_find_usa_mismo_algoritmo_de_id_que_entity(monkeypatch):
    """Regresion (auditoria 2, eng H6): Store.find() computaba el id a mano, una
    copia del algoritmo de Entity. Si el esquema de id cambia, find() debe seguir
    encontrando la entidad -- ambos pasan por core.modelo.entity_id(). Cambiamos el
    esquema y comprobamos que no se desincronizan."""
    import core.modelo as m
    monkeypatch.setattr(m, 'entity_id',
                        lambda type, value: 'ESQUEMA-NUEVO:' + type + ':' + value)
    store = Store()
    e = store.create('domain', 'Example.com')
    assert e.id == 'ESQUEMA-NUEVO:domain:example.com'   # Entity uso el esquema nuevo
    assert store.find('domain', 'www.example.com.') is e  # find() tambien -> los halla


def test_relations_dedup():
    store = Store()
    d = store.create('domain', 'example.com')
    i = store.create('ip', '93.184.216.34')
    store.relate(d, i, 'resuelve_a')
    store.relate(d, i, 'resuelve_a')
    assert len(store.relations) == 1


def test_store_roundtrip():
    store = Store()
    d = store.create('domain', 'example.com', sources={'whois'}, properties={'reg': 'GoDaddy'})
    i = store.create('ip', '93.184.216.34', sources={'dns'})
    store.relate(d, i, 'resuelve_a')

    d2 = store.to_dict()
    alm2 = Store.from_dict(d2)

    assert len(alm2) == 2
    assert len(alm2.relations) == 1
    ent = alm2.find('domain', 'example.com')
    assert ent.sources == {'whois'}
    assert ent.properties == {'reg': 'GoDaddy'}


def test_tags():
    e = Entity('ip', '8.8.8.8')
    e.tag('interesting', 'revisar')
    assert e.tags == {'interesting', 'revisar'}
    e.untag('revisar')
    assert e.tags == {'interesting'}
    assert set(e.to_dict()['tags']) == {'interesting'}
    assert Entity.from_dict(e.to_dict()).tags == {'interesting'}

def test_tags_merge():
    a = Entity('ip', '8.8.8.8', tags={'a'})
    b = Entity('ip', '8.8.8.8', tags={'b'})
    a.merge(b)
    assert a.tags == {'a', 'b'}


def test_value_well_formed():
    assert Entity('ip', '8.8.8.8').well_formed() is True
    assert Entity('domain', 'example.com').well_formed() is True
    assert Entity('email', 'a@b.com').well_formed() is True
    assert Entity('ip', '999.999.999.999').well_formed() is False
    assert Entity('person', 'Juan Perez Garcia').well_formed() is True


def test_provenance():
    e = Entity('subdomain', 'mail.example.com')
    e.note_provenance('transform_subdominios', input_id='abc123')
    assert 'transform_subdominios' in e.sources
    assert {'transform': 'transform_subdominios', 'input': 'abc123'} in e.provenance
    e.note_provenance('transform_subdominios', input_id='abc123')
    assert len(e.provenance) == 1


def test_bus_publica_entidad_nueva_actualizada():
    bus = Bus()
    nuevas, actualizadas = [], []
    bus.subscribe(ENTITY_NEW, lambda e: nuevas.append(e))
    bus.subscribe(ENTITY_UPDATED, lambda e: actualizadas.append(e))
    store = Store(bus=bus)
    store.create('domain', 'example.com')
    store.create('domain', 'www.example.com')
    assert len(nuevas) == 1
    assert len(actualizadas) == 1

def test_bus_publishes_new_relation():
    bus = Bus()
    rels = []
    bus.subscribe(RELATION_NEW, lambda r: rels.append(r))
    store = Store(bus=bus)
    d = store.create('domain', 'example.com')
    i = store.create('ip', '93.184.216.34')
    store.relate(d, i, 'resuelve_a')
    store.relate(d, i, 'resuelve_a')
    assert len(rels) == 1

def test_bus_aisla_fallos_suscriptor():
    bus = Bus()
    ok = []
    bus.subscribe(ENTITY_NEW, lambda e: (_ for _ in ()).throw(RuntimeError("boom")))
    bus.subscribe(ENTITY_NEW, lambda e: ok.append(e))
    errores = bus.publish(ENTITY_NEW, Entity('ip', '8.8.8.8'))
    assert len(ok) == 1, "the second subscriber runs even if the first fails"
    assert len(errores) == 1


def test_normalize_url_rfc3986():
    from core.modelo import normalize as n
    assert n('url', 'HTTP://Example.COM/') == 'http://example.com'
    assert n('url', 'https://Example.com:443/Path/A?q=X') == 'https://example.com/Path/A?q=X'
    assert n('url', 'http://x.com:8080') == 'http://x.com:8080'           # puerto NO default se queda
    assert n('url', 'http://[2001:DB8::1]:80/a') == 'http://[2001:db8::1]/a'
    assert n('url', 'https://münchen.de/') == 'https://xn--mnchen-3ya.de'
    assert n('url', 'ex.com/Foo/') == 'ex.com/Foo'                         # sin esquema: como antes
    # decision documentada: http y https son nodos distintos
    assert n('url', 'http://example.com') != n('url', 'https://example.com')
