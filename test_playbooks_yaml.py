"""Playbooks: integrados validos + del usuario en YAML (validacion, API, CLI, pasos activos)."""
import obsidian_cli as cli
import obsidian_web as W
from core import playbooks as P
from core.transforms import REGISTRO


def test_integrados_todos_los_pasos_existen():
    for p in P.INTEGRADOS:
        assert all(REGISTRO.by_name(s) for s in p['steps']), p['name']
    assert 'wp_users' in P.activos(P.buscar('bug_bounty'))
    assert P.activos(P.buscar('defense_posture')) == []      # el blue team es pasivo


def test_parse_valida_todo():
    ok, err = P.parse("""
- {name: mio, input: domain, description: d, steps: [crtsh, takeover]}
- {name: mio, input: domain, steps: [crtsh]}
- {name: external_recon, input: domain, steps: [crtsh]}
- {name: X Y, input: domain, steps: [crtsh]}
- {name: tipo, input: planeta, steps: [crtsh]}
- {name: vacio, input: domain, steps: []}
- {name: typo, input: domain, steps: [crtsh, crt_sh]}
""")
    assert [p['name'] for p in ok] == ['mio'] and ok[0]['user'] and len(err) == 6
    assert any('crt_sh' in e for e in err)
    assert P.parse('{a: 1}')[1] and P.parse('[: :')[1]


def test_api_y_ejecucion(tmp_path, monkeypatch):
    monkeypatch.setattr(W, '_PLAYBOOKS_FILE', str(tmp_path / 'pb.yaml'))
    monkeypatch.setattr(P, '_USUARIO', [])
    cl = W.app.test_client()
    with cl.session_transaction() as ses:
        ses['auth'] = True
    r = cl.post('/api/v2/playbooks/yaml', json={'yaml': "- {name: mio, input: domain, steps: [dns_a]}\n"})
    assert r.status_code == 200 and r.get_json()['cargados'] == 1
    bueno = (tmp_path / 'pb.yaml').read_text()
    assert cl.post('/api/v2/playbooks/yaml', json={'yaml': '- {name: m, input: domain, steps: [nope]}'}).status_code == 400
    assert (tmp_path / 'pb.yaml').read_text() == bueno
    lista = cl.get('/api/v2/playbooks').get_json()['playbooks']
    mio = next(p for p in lista if p['name'] == 'mio')
    assert mio['user'] and next(p for p in lista if p['name'] == 'bug_bounty')['active_steps']
    llamados = []
    monkeypatch.setitem(REGISTRO._by_name['dns_a'].__dict__, 'fn', lambda e, ctx: llamados.append(e.value))
    monkeypatch.setattr(W, '_ws_activo', None)
    r = cl.post('/api/v2/playbook', json={'playbook': 'mio', 'value': 'example.com'})
    assert r.status_code == 200 and llamados == ['example.com']
    assert cl.get('/api/v2/playbooks/yaml').get_json()['yaml'] == bueno


def test_cli(monkeypatch, capsys):
    monkeypatch.setattr(P, '_USUARIO', [])
    monkeypatch.setattr(W, '_load_user_playbooks', lambda: None)
    assert cli.main(['playbooks']) == 0 and 'bug_bounty' in capsys.readouterr().out
    assert cli.main(['playbook', 'no-existe', 'example.com']) == 1
    # pasos activos sin --activo: no corre nada
    assert cli.main(['playbook', 'bug_bounty', 'example.com']) == 1
    assert 'ACTIVE steps' in capsys.readouterr().err
    llamados = []
    monkeypatch.setitem(REGISTRO._by_name['dns_a'].__dict__, 'fn', lambda e, ctx: llamados.append(e.value))
    P._USUARIO[:] = [{'name': 'mio', 'input': 'domain', 'description': '', 'steps': ['dns_a'], 'user': True}]
    assert cli.main(['playbook', 'mio', 'example.com']) == 0 and llamados == ['example.com']
