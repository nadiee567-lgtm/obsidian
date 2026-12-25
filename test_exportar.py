"""Tests for the JSON/CSV exporters (F7 step 94).

Run:  ../.venv/bin/python -m pytest test_exportar.py -q
"""
import csv
import io
import json

from core.modelo import Store
from core.correlacion import Finding
from core.exportar import export_json, export_csv, export_stix, export_graphml


def _demo():
    store = Store()
    d = store.create('domain', 'target.com', properties={'org': 'ACME'})
    ip = store.create('ip', '93.184.216.34')
    ip.tag('threat-listed')
    store.relate(d.id, ip.id, 'resuelve')
    return store, d, ip


def test_json_reimportable():
    store, d, ip = _demo()
    h = [Finding('ip-listed', 'high', 'x', [ip.id])]
    txt = export_json(store, h, score=20, meta={'workspace': 'c1'})
    obj = json.loads(txt)
    assert obj['meta']['workspace'] == 'c1'
    assert obj['score'] == 20
    assert len(obj['findings']) == 1
    alm2 = Store.from_dict(obj)
    assert len(alm2) == len(store) == 2
    assert {e.value for e in alm2.entities} == {'target.com', '93.184.216.34'}
    assert len(alm2.relations) == 1


def test_csv_tiene_cabecera_filas():
    store, _, _ = _demo()
    rows = list(csv.reader(io.StringIO(export_csv(store))))
    assert rows[0] == ['type', 'value', 'tags', 'sources', 'confidence', 'properties']
    assert len(rows) == 1 + 2
    valores = {f[1] for f in rows[1:]}
    assert valores == {'target.com', '93.184.216.34'}


def test_csv_neutraliza_inyeccion_formulas():
    """A tag starting with a formula (=+-@) must not stay executable in the cell."""
    store = Store()
    e = store.create('email', 'a@b.com')
    e.tag('=HYPERLINK(evil)')
    rows = list(csv.reader(io.StringIO(export_csv(store))))
    tags = rows[1][2]
    assert not tags.startswith('=')
    assert tags.startswith("'")


def test_csv_value_dangerous_at_start():
    store = Store()
    store.create('user', '=cmd')
    rows = list(csv.reader(io.StringIO(export_csv(store))))
    assert rows[1][1] == "'=cmd"


def test_csv_cell_leading_whitespace_formula():
    """test-gap #8: a formula preceded by whitespace is still neutralized (the app
    strips leading space before parsing, so ' =cmd' would otherwise run)."""
    from core.exportar import _cell
    assert _cell(' =cmd').startswith("'")
    assert _cell('\t+evil').startswith("'")
    assert _cell('normal') == 'normal'
    assert _cell('  hola mundo') == '  hola mundo'   # leading space, no formula -> intact


def test_csv_ninguna_celda_empieza_with_formula():
    """Invariant: NO data cell starts with a formula character."""
    store = Store()
    store.create('user', '+evil')
    store.create('user', '-2+3')
    u = store.create('email', 'x@y.com'); u.tag('@cmd')
    rows = list(csv.reader(io.StringIO(export_csv(store))))
    for fila in rows[1:]:
        for celda in fila:
            assert not (celda and celda[0] in ('=', '+', '-', '@')), f'dangerous cell: {celda!r}'


def test_stix_note_valido_con_timestamps_y_refs():
    """core #7: un SDO note REQUIERE created/modified; object_refs enlaza el
    finding con los SCOs de sus entidades (y si existe, no va vacio)."""
    store, d, ip = _demo()
    h = [Finding('ip-listed', 'high', 'ip en lista negra', [ip.id])]
    bundle = json.loads(export_stix(store, h))
    notes = [o for o in bundle['objects'] if o['type'] == 'note']
    assert len(notes) == 1
    note = notes[0]
    assert note.get('created') and note.get('modified')   # requeridos
    # el ip es mappable -> debe haber object_refs apuntando a su SCO
    scos = {o['id'] for o in bundle['objects'] if o['type'] != 'note'}
    assert note.get('object_refs') and set(note['object_refs']) <= scos


def test_stix_note_sin_entidades_mappables_apunta_a_la_identity():
    """object_refs es OBLIGATORIO en un note STIX 2.1 (ni vacio ni ausente): sin SCOs
    el note referencia la identity del caso."""
    store, d, ip = _demo()
    h = [Finding('regla-x', 'low', 'sin entidades', [])]
    bundle = json.loads(export_stix(store, h))
    note = [o for o in bundle['objects'] if o['type'] == 'note'][0]
    ids = {o['id'] for o in bundle['objects'] if o['type'] == 'identity'}
    assert note['object_refs'] and set(note['object_refs']) <= ids
    assert note.get('created') and note.get('modified')


def test_graphml_quita_control_chars():
    """core #8: un valor con byte de control no debe aparecer crudo en el XML
    (dejaria el GraphML ilegible)."""
    store = Store()
    store.create('user', 'ba\x00d\x07name')
    xml = export_graphml(store)
    assert '\x00' not in xml and '\x07' not in xml
    assert 'badname' in xml   # el resto del valor se conserva


def test_stix_note_misma_regla_entidades_distintas_no_colisionan():
    """auditoria 2 · H9: dos findings con misma regla+mensaje sobre entidades
    distintas daban el MISMO note--uuid (un TIP sobrescribia el primero)."""
    store = Store()
    a = store.create('ip', '1.1.1.1'); b = store.create('ip', '8.8.8.8')
    h = [Finding('ip-listed', 'high', 'ip en lista negra', [a.id]),
         Finding('ip-listed', 'high', 'ip en lista negra', [b.id])]
    notes = [o for o in json.loads(export_stix(store, h))['objects'] if o['type'] == 'note']
    assert len({n['id'] for n in notes}) == 2
    # y sigue siendo determinista: re-exportar da los mismos ids
    notes2 = [o for o in json.loads(export_stix(store, h))['objects'] if o['type'] == 'note']
    assert [n['id'] for n in notes] == [n['id'] for n in notes2]
