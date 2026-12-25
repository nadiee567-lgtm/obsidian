"""t12: Keybase / Wikipedia / Lichess -- parsing y contrato H4 sin red."""
import obsidian_web as ob
from core.modelo import Store
from core.transforms import REGISTRO, run_with_status
from core.identidad import resolver


class _R:
    def __init__(self, status=200, js=None):
        self.status_code, self._js = status, js

    def json(self):
        return self._js


def _run(nombre, valor):
    s = Store()
    e = s.create('user', valor)
    ents, st, err = run_with_status(REGISTRO.by_name(nombre), e, s)
    return s, e, ents, st, err


KB = {'status': {'code': 0}, 'them': [{
    'basics': {'ctime': 1391653108}, 'profile': {'full_name': 'Chris Coyne', 'location': 'Maine'},
    'proofs_summary': {'all': [
        {'proof_type': 'twitter', 'nametag': 'malgorithms', 'state': 1, 'service_url': 'https://twitter.com/malgorithms'},
        {'proof_type': 'dns', 'nametag': 'chriscoyne.com', 'state': 1, 'service_url': 'http://chriscoyne.com'},
        {'proof_type': 'github', 'nametag': 'revocada', 'state': 2},
    ]}}]}


def test_keybase_pruebas_verificadas_y_identidad(monkeypatch):
    monkeypatch.setattr(ob, '_get_json', lambda *a, **k: KB)
    s, e, ents, st, err = _run('keybase_user', 'chris')
    vals = {(x.type, x.value) for x in ents}
    assert ('user', 'malgorithms') in vals and ('domain', 'chriscoyne.com') in vals and ('person', 'Chris Coyne') in vals
    assert ('user', 'revocada') not in vals and e.properties['keybase_pruebas'] == 2
    assert e.properties['keybase_desde'] == '2014-02-06'
    g = resolver(s)
    assert g and {'chris', 'malgorithms'} <= {m['value'] for m in g[0]['miembros']}
    monkeypatch.setattr(ob, '_get_json', lambda *a, **k: {'status': {'code': 0}, 'them': [None]})
    assert _run('keybase_user', 'x')[3] == 'empty'
    monkeypatch.setattr(ob, '_get_json', lambda *a, **k: {'status': {'code': 100, 'name': 'BAD'}})
    assert _run('keybase_user', 'x')[3] == 'error'


def test_wikipedia(monkeypatch):
    llamadas = []

    def gj(fuente, url, **k):
        llamadas.append(k.get('headers'))
        return {'query': {'users': [{'name': 'Ana lopez', 'editcount': 10, 'registration': '2010-01-02T00:00:00Z'}]}}
    monkeypatch.setattr(ob, '_get_json', gj)
    _, e, ents, st, _ = _run('wikipedia_user', 'ana_lopez')
    assert e.properties['wikipedia_nombre'] == 'Ana lopez' and e.properties['wikipedia_desde'] == '2010-01-02'
    assert 'OBSIDIAN' in llamadas[0]['User-Agent']
    monkeypatch.setattr(ob, '_get_json', lambda *a, **k: {'query': {'users': [{'name': 'X', 'missing': ''}]}})
    assert _run('wikipedia_user', 'x')[3] == 'empty'
    monkeypatch.setattr(ob, '_get_json', lambda *a, **k: {})
    assert _run('wikipedia_user', 'x')[3] == 'error'


def test_lichess(monkeypatch):
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: _R(js={
        'url': 'https://lichess.org/@/ana', 'createdAt': 1290415680000,
        'profile': {'realName': 'Ana Lopez', 'links': 'github.com/ana\njavascript:alert(1)\nhttps://ana.dev/x'}}))
    _, e, ents, st, _ = _run('lichess_user', 'ana')
    vals = {(x.type, x.value) for x in ents}
    assert ('person', 'Ana Lopez') in vals and ('url', 'https://github.com/ana') in vals
    assert not any('javascript' in v for _, v in vals)
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: _R(404))
    assert _run('lichess_user', 'ana')[3] == 'empty'
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: _R(429))
    assert _run('lichess_user', 'ana')[3] == 'error'
