"""Alcance del encargo (core.alcance): que bloquea, que no, y que todo contacto quede anotado."""
import sqlite3
import threading

import pytest

import obsidian_cli as C
import obsidian_web as W
from core import alcance as A
from core.modelo import Store
from core.persistencia import load_store, save_store
from core.transforms import REGISTRO, run_batch, run_recursivo, run_with_status, transform
from core.workspaces import Manager
from test_casos_y_deshacer import cl, en  # noqa: F401  (fixture)


@pytest.fixture
def toques(monkeypatch):
    """Transforms falsos que solo anotan a quien 'tocaron'."""
    visto = []
    for n, tipo, kw in (('z_scan', 'ip', {'activo': True}), ('z_red', 'ip', {'activo': True, 'third_party': True}),
                        ('z_web', 'domain', {'toca_objetivo': True}), ('z_websub', 'subdomain', {'toca_objetivo': True}),
                        ('z_pasivo', 'domain', {})):
        transform(input=tipo, outputs=('domain',), name=n, **kw)(lambda e, ctx, n=n: visto.append((n, e.value)))
    monkeypatch.setattr(A, 'resolver', None)
    yield visto
    for n in ('z_scan', 'z_red', 'z_web', 'z_websub', 'z_pasivo'):
        REGISTRO.quitar(n)


def _corre(s, n, tipo, valor):
    return run_with_status(REGISTRO.by_name(n), s.sembrar(tipo, valor), s)[1]


@pytest.mark.parametrize('mal', ['foo', '*.com', '*.co.uk', '*.github.io', '192.168.1.5/24', '10.0.0.0/99', 'https://a.com/x',
                                 'a.com:8080', '10.0.0.9-10.0.0.1', '300.1.1.1', 'a b.com', '-oN.com', '1.2.3.4-foo'])
def test_una_linea_que_no_se_entiende_no_se_ignora(mal):
    with pytest.raises(ValueError):
        A.crear([mal])


def test_entradas_validas_se_normalizan():
    assert A.crear([' HTTPS://Acme.com/ ', '*.ACME.com', '10.0.0.5-20', '10.0.0.0/8', '2001:db8::/32', '1.2.3.4/32', 'mi-host.com', ''])['in'] == [
        'acme.com', '*.acme.com', '10.0.0.5-10.0.0.20', '10.0.0.0/8', '2001:db8::/32', '1.2.3.4', 'mi-host.com']
    assert A.crear([], ['']) is None
    assert A.leer_texto('a.com # web\n\n!vpn.a.com\n# nada\n! 10.0.0.1') == (['a.com'], ['vpn.a.com', '10.0.0.1'])


@pytest.mark.parametrize('que,ok', [
    ('acme.com', True), ('www.acme.com', False), ('a.wild.com', True), ('wild.com', False), ('notwild.com', False),
    ('x.vpn.wild.com', False), ('vpn.wild.com', False), ('acme.com.evil.net', False),
    ('10.0.0.5', True), ('10.0.0.21', False), ('10.0.0.7', False), ('10.0.0.0/24', False), ('8.8.8.8', False)])
def test_quien_entra(que, ok, monkeypatch):
    monkeypatch.setattr(A, 'resolver', None)
    a = A.crear(['acme.com', '*.wild.com', '10.0.0.5-20'], ['vpn.wild.com', '10.0.0.7'])
    assert (A.decidir(a, (A._redes(que) or [que])[0]) == '') is ok


def test_solo_exclusiones_deja_pasar_el_resto():
    a = A.crear([], ['malo.com'])
    assert not A.decidir(a, 'otro.com') and A.decidir(a, 'a.malo.com')


def test_un_nombre_permitido_que_apunta_a_una_ip_excluida_se_bloquea(monkeypatch):
    monkeypatch.setattr(A, 'resolver', lambda h: ['10.0.0.7'])
    assert 'resolves to 10.0.0.7' in A.decidir(A.crear(['acme.com'], ['10.0.0.0/8']), 'acme.com')


def test_sin_alcance_nada_cambia_pero_queda_anotado(toques):
    s = Store()
    assert _corre(s, 'z_scan', 'ip', '9.9.9.9') == 'empty' and toques == [('z_scan', '9.9.9.9')]
    assert [(c['tool'], c['verdict'], c['status']) for c in s.contactos.values()] == [('z_scan', 'no scope set', 'empty')]


def test_bloquea_lo_activo_y_nunca_lo_pasivo(toques):
    s = Store()
    s.alcance = A.crear(['1.1.1.1', 'acme.com'])
    assert [_corre(s, *x) for x in (('z_scan', 'ip', '9.9.9.9'), ('z_web', 'domain', 'otro.com'), ('z_pasivo', 'domain', 'otro.com'),
                                    ('z_scan', 'ip', '1.1.1.1'), ('z_red', 'ip', '1.1.1.1'))] == [
        'blocked', 'blocked', 'empty', 'empty', 'blocked']   # z_red barre la /24 entera
    assert toques == [('z_pasivo', 'otro.com'), ('z_scan', '1.1.1.1')]
    e = s.find('ip', '9.9.9.9')
    assert not e.properties.get('explorado') and not e.properties.get('fallaron')   # ni revisado ni caido: no se corrio


def test_saltarselo_queda_con_el_motivo(toques):
    s = Store()
    s.alcance, s.saltar_alcance = A.crear(['1.1.1.1']), 'me lo pidio el cliente'
    assert _corre(s, 'z_scan', 'ip', '9.9.9.9') == 'empty'
    c, = s.contactos.values()
    assert c['verdict'] == 'override' and c['note'].startswith('me lo pidio el cliente')


def test_el_lote_y_el_recon_tambien_obedecen(toques, monkeypatch):
    s = Store()
    s.alcance = A.crear(['1.1.1.1'])
    estados = {}
    run_batch([('ip', '9.9.9.9', 'z_scan'), ('ip', '1.1.1.1', 'z_scan')], s,
              on_progreso=lambda n, k, h, t, st, er: estados.setdefault(st, 0))
    assert set(estados) == {'blocked', 'empty'} and toques == [('z_scan', '1.1.1.1')]
    toques.clear()
    monkeypatch.setattr(REGISTRO, 'para_recon', lambda t, *a, **k: [x for x in REGISTRO.applicable(t) if x.name.startswith('z_')])
    r = run_recursivo(s, 'domain', 'otro.com', pasivo=False)
    assert list(r['fuera']) == ['otro.com'] and r['transforms'] == 1 and toques == [('z_pasivo', 'otro.com')]


def test_una_redireccion_no_saca_del_alcance(toques, monkeypatch):
    class R:
        headers, status_code = {'Location': 'https://fuera.net/'}, 302
        def close(self): pass
    pedidas = []
    monkeypatch.setattr(W.SESSION, 'get', lambda u, **k: pedidas.append(u) or R())
    monkeypatch.setattr(W, '_public_ip', lambda u: '93.184.216.34')
    monkeypatch.setattr(W, '_sin_dns', lambda h: False)
    with A.rigiendo(A.crear(['acme.com'])), pytest.raises(A.FueraDeAlcance, match='fuera.net'):
        W._fetch_seguro('https://acme.com/')
    assert pedidas == ['https://acme.com/']
    assert A.vigente() is None


def test_se_guarda_con_el_caso_y_sobrevive(tmp_path, toques):
    g = Manager(str(tmp_path))
    s = g.create('c')
    g.alcance('c', s, ['1.1.1.1'], ['2.2.2.2'])
    snap = g.snapshot('c')
    _corre(s, 'z_scan', 'ip', '1.1.1.1')
    _corre(s, 'z_scan', 'ip', '3.3.3.3')
    _corre(s, 'z_scan', 'ip', '3.3.3.3')   # el mismo bloqueo del mismo dia: una fila
    g.save('c', s)
    assert not s.contactos and [c['verdict'] for c in g.contactos('c')] == ['scope', 'in scope', 'blocked']
    g.alcance('c', g.load('c'), ['4.4.4.4'], [])
    g.save('c', s)          # una copia vieja en memoria no pisa el alcance nuevo del disco
    assert g.load('c').alcance == {'in': ['4.4.4.4'], 'out': []}
    g.restore('c', snap)    # volver atras no borra lo que se toco ni lo autorizado
    assert g.load('c').alcance['in'] == ['4.4.4.4'] and len(g.contactos('c')) == 4
    g.alcance('c', s, [], [])
    assert s.alcance is None and g.load('c').alcance is None


def test_lo_que_no_termino_se_anota_igual(tmp_path):
    s = Store()
    f = A.anotar(s, 'nmap', '1.1.1.1', 'in scope')
    db = str(tmp_path / 'x.db')
    save_store(s, db)
    leer = lambda: sqlite3.connect(db).execute('SELECT status, ended FROM contacts').fetchall()
    assert leer() == [('', '')] and s.contactos
    A.cerrar(f, 'ok')
    save_store(s, db)
    assert leer()[0][0] == 'ok' and not s.contactos and load_store(db).alcance is None


def test_web_alcance_bloqueo_y_motivo(cl, toques):
    assert cl.get('/api/v2/scope').status_code == 400   # sin caso no hay alcance
    cl.post('/api/v2/workspaces', json={'name': 'uno'})
    cl.post('/api/v2/workspaces', json={'name': 'dos'})
    assert cl.post('/api/v2/scope', json={'in': ['no es']}, headers=en('uno')).status_code == 400
    assert cl.post('/api/v2/scope', json={'in': 'a.com'}, headers=en('uno')).status_code == 400
    assert cl.post('/api/v2/scope', json={'in': ['1.1.1.1'], 'out': []}, headers=en('uno')).json['scope']['in'] == ['1.1.1.1']
    d = {'type': 'ip', 'value': '9.9.9.9', 'transform': 'z_scan'}
    for ruta in ('run', 'scratch'):
        assert cl.post(f'/api/v2/{ruta}', json=d, headers=en('uno')).json['status'] == 'blocked'
    assert toques == []
    assert cl.post('/api/v2/run', json=d, headers=en('dos')).json['status'] == 'empty'   # el alcance es de un caso
    assert cl.post('/api/v2/run', json={**d, 'out_of_scope_reason': 'permiso por correo'}, headers=en('uno')).json['status'] == 'empty'
    j = cl.get('/api/v2/scope', headers=en('uno')).json
    assert [c['verdict'] for c in j['contacts']] == ['override', 'blocked', 'scope']
    assert [x['value'] for x in j['review']['unlisted']] == ['9.9.9.9'] and j['review']['unlisted'][0]['touched']
    html = cl.get('/api/v2/report?grafo=0', headers=en('uno')).data.decode()
    assert 'Scope and activity' in html and 'permiso por correo' in html


def test_repetidor_y_herramientas_del_host(cl, monkeypatch):
    monkeypatch.setattr(W, '_public_ip', lambda u: '93.184.216.34')
    monkeypatch.setattr(W, '_terminal_allowed', lambda: True)
    corridas = []
    monkeypatch.setattr(W, '_host_tool_run', lambda c, t, a: corridas.append(a) or {'output': 'x'})
    monkeypatch.setattr(W.SESSION, 'request', lambda *a, **k: pytest.fail('salio a la red'))
    cl.post('/api/v2/workspaces', json={'name': 'uno'})
    cl.post('/api/v2/scope', json={'in': ['acme.com', '10.0.0.0/24']})
    assert cl.post('/api/v2/repeater', json={'url': 'https://otro.com/a?b=1'}).status_code == 403
    for arg, ok in (('acme.com', 1), ('https://otro.com/x', 0), ('10.0.0.0/25', 1), ('10.0.0.0/16', 0), ('10.0.0.5:80', 1), ('hola', 1)):
        n = len(corridas)
        r = cl.post('/api/v2/distro/run', json={'distro': 'kali', 'tool': 'nmap', 'arg': arg})
        assert (r.status_code == 200, len(corridas) - n) == (bool(ok), ok), arg
    assert {c['target'] for c in W._gestor.contactos('uno') if c['verdict'] == 'in scope'} == {'acme.com', '10.0.0.0/25', '10.0.0.5'}


def test_playbook_dice_los_pasos_que_no_corrio(cl, toques, monkeypatch):
    monkeypatch.setattr(W.playbooks, 'buscar', lambda n: {'name': 'p', 'input': 'domain', 'steps': ['z_pasivo', 'z_web']})
    cl.post('/api/v2/workspaces', json={'name': 'uno'})
    cl.post('/api/v2/scope', json={'in': ['acme.com']})
    r = cl.post('/api/v2/playbook', json={'playbook': 'p', 'value': 'otro.com'}).json
    assert [b['tool'] for b in r['blocked']] == ['z_web'] and toques == [('z_pasivo', 'otro.com')]


def test_la_cli_que_cambia_el_alcance_manda_sobre_la_web_abierta(cl, toques):
    cl.post('/api/v2/workspaces', json={'name': 'uno'})
    Manager(W._gestor.dir).alcance('uno', Store(), ['1.1.1.1'], [])
    assert cl.post('/api/v2/run', json={'type': 'ip', 'value': '9.9.9.9', 'transform': 'z_scan'}).json['status'] == 'blocked'


def test_cli(tmp_path, monkeypatch, capsys, toques):
    monkeypatch.setattr(C, '_gestor', Manager(str(tmp_path)))
    cli = lambda *a: C.main(list(a))
    f = tmp_path / 'alcance.txt'
    f.write_text('acme.com\n*.acme.com\n!vpn.acme.com\n')
    assert cli('scope', '-w', 'c') == 1                       # no existe y no se crea por mirar
    assert cli('scope', '-w', 'c', '--file', str(f), '--allow', '1.1.1.1') == 0
    assert cli('scope', '-w', 'c', '--check', 'www.acme.com', '1.1.1.1') == 0
    assert cli('scope', '-w', 'c', '--check', 'vpn.acme.com') == 1
    assert cli('run', 'ip', '9.9.9.9', 'z_scan', '-w', 'c') == 1 and toques == []
    assert cli('run', 'ip', '9.9.9.9', 'z_scan', '-w', 'c', '--out-of-scope', 'ok') == 0 and len(toques) == 1
    assert cli('scope', '-w', 'c', '--remove', 'nada.com') == 1
    assert cli('scope', '-w', 'c', '--remove', 'acme.com', '*.acme.com', '1.1.1.1') == 1   # vaciarlo lo abriria todo
    assert set(C._gestor.load('c').alcance['in']) == {'acme.com', '*.acme.com', '1.1.1.1'}
    capsys.readouterr()
    assert cli('scope', '-w', 'c', '--log') == 0
    s = capsys.readouterr().out
    assert 'blocked' in s and 'override' in s
    assert cli('scope', '-w', 'c', '--clear') == 0 and C._gestor.load('c').alcance is None


def test_los_hilos_de_un_transform_heredan_el_alcance():
    import contextvars
    visto = []
    with A.rigiendo({'in': ['a.com'], 'out': []}):
        t = threading.Thread(target=contextvars.copy_context().run, args=(lambda: visto.append(A.vigente()),))
        t.start(); t.join()
    assert visto[0]['in'] == ['a.com']
