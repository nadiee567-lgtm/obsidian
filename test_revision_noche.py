"""Regresiones de la revision de la noche del 25-dic (agente revisor)."""
import os
import time

import obsidian_web as W
from core import correlacion as C
from core.identidad import enlazar
from core.modelo import Store
from core.transforms import load_plugins


def test_symlink_roto_en_plugins_no_tumba_el_arranque(tmp_path):
    d = tmp_path / 'p'; d.mkdir(mode=0o700); os.chmod(d, 0o700)
    os.symlink(str(tmp_path / 'no-existe.py'), str(d / 'roto.py'))
    real = tmp_path / 'real.py'; real.write_text('x = 1\n')
    os.symlink(str(real), str(d / 'enlace.py'))
    errores = []
    assert load_plugins(str(d), errores=errores, verificar_permisos=True) == []
    assert {f for f, _ in errores} == {'roto.py', 'enlace.py'}


def test_falsos_positivos_no_cuentan_en_min_count_ni_related():
    s = Store()
    for i in range(3):
        e = s.create('email', f'u{i}@example.com'); e.tag('leaked')
        if i:
            e.tag('false-positive')
    regla = [{'name': 't-mass', 'when': {'type': 'email', 'tag': 'leaked'}, 'min_count': 3}]
    assert not [f for f in C.correlate(s, yaml_rules=regla) if f.rule == 't-mass']
    s2 = Store()
    d = s2.create('domain', 'example.com'); d.tag('spoofable')
    e = s2.create('email', 'a@example.com'); e.tag('leaked', 'false-positive')
    s2.relate(d, e, 'email')
    assert 'spoofable-with-leaks' not in {f.rule for f in C.correlate(s2, yaml_rules=[])}


def test_contains_en_lista_de_numeros():
    s = Store(); s.create('ip', '1.2.3.4', properties={'ports': [22, 443]})
    regla = [{'name': 't-ssh', 'when': {'type': 'ip', 'properties': [{'name': 'ports', 'op': 'contains', 'value': 22}]}}]
    assert any(f.rule == 't-ssh' for f in C.correlate(s, yaml_rules=regla))


def test_enlazar_no_marca_como_sintetica_una_persona_existente():
    s = Store()
    manual = s.create('person', 'ana_lopez'); manual.properties['fuente'] = 'manual'
    u = s.create('user', 'ana_lopez'); e = s.create('email', 'ana_lopez@example.org')
    out = enlazar(s, [u.id, e.id])
    assert out['persona'] == manual.id and 'identidad_sintetica' not in manual.properties


def test_blocklist_parcial_se_reintenta_pronto(monkeypatch):
    W._BLOCKLIST['nets'] = {'hosts': {}, 'nets': [], 'caidos': ['Spamhaus']}
    W._BLOCKLIST['ts'] = time.time() - 700        # > 10 min: con feeds caidos debe recargar
    llamadas = []
    monkeypatch.setattr(W.SESSION, 'get', lambda url, **k: llamadas.append(url) or type('R', (), {'status_code': 503})())
    try:
        try:
            W._load_blocklist()
        except RuntimeError:
            pass
        assert llamadas
    finally:
        W._BLOCKLIST['nets'] = None
