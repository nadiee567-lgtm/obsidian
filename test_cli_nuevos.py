"""CLI: findings (+ATT&CK y rutas), identities, rules, monitor --once, export de formatos nuevos."""
import json
import os
import zipfile

import obsidian_cli as cli
import obsidian_web as W
from core.modelo import Store


def _ws(nombre='cli-nuevos'):
    s = Store()
    e = s.create('email', 'ana_lopez@example.com'); e.tag('leaked')
    s.create('user', 'ana_lopez')
    s.create('subdomain', 'login.example.com').tag('login-panel')
    if cli._gestor.exists(nombre):
        cli._gestor.delete(nombre)
    cli._gestor.create(nombre)
    cli._gestor.save(nombre, s)
    return nombre


def test_findings_con_rutas_y_mitre(capsys):
    ws = _ws()
    assert cli.main(['findings', '-w', ws]) == 0
    out = capsys.readouterr().out
    assert 'PATH [' in out and 'T1078' in out and 'risk ' in out
    assert cli.main(['findings', '-w', ws, '--json']) == 0
    d = json.loads(capsys.readouterr().out)
    assert d['attack_paths'] and all('mitre' in f for f in d['findings'])
    assert cli.main(['findings', '-w', 'no-existe-xyz']) == 1


def test_identities_y_link(capsys):
    ws = _ws()
    assert cli.main(['identities', '-w', ws]) == 0
    assert 'email local part = username' in capsys.readouterr().out
    assert cli.main(['identities', '-w', ws, '--link', '9']) == 1
    assert cli.main(['identities', '-w', ws, '--link', '1']) == 0
    s = cli._gestor.load(ws)
    assert any(r.label == 'same identity' for r in s.relations)


def test_rules_check_install_con_respaldo(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(W, '_RULES_FILE', str(tmp_path / 'reglas.yaml'))
    bueno = tmp_path / 'b.yaml'; bueno.write_text("- {name: r1, when: {tag: x}}\n")
    malo = tmp_path / 'm.yaml'; malo.write_text("- {name: r2, when: {value_regex: '('}}\n")
    assert cli.main(['rules', 'check', str(bueno)]) == 0
    assert cli.main(['rules', 'check', str(malo)]) == 1
    assert cli.main(['rules', 'install', str(malo)]) == 1 and not os.path.exists(W._RULES_FILE)
    assert cli.main(['rules', 'install', str(bueno)]) == 0
    (tmp_path / 'reglas.yaml').write_text('# mias\n')
    assert cli.main(['rules', 'install', str(bueno)]) == 0
    assert (tmp_path / 'reglas.yaml.bak').read_text() == '# mias\n'
    assert cli.main(['rules', 'install']) == 1
    assert cli.main(['rules', 'list']) == 0
    assert 'built-in pack' in capsys.readouterr().out


def test_export_formatos_nuevos(tmp_path, capsys):
    ws = _ws()
    out = tmp_path / 'c.mtgx'
    assert cli.main(['export', 'mtgx', '-w', ws, '-o', str(out)]) == 0
    assert 'Graphs/Graph1.graphml' in zipfile.ZipFile(out).namelist()
    for fmt, marca in (('stix', '"bundle"'), ('misp', 'Attribute'), ('graphml', '<graphml')):
        assert cli.main(['export', fmt, '-w', ws]) == 0
        assert marca in capsys.readouterr().out


def test_monitor_once(monkeypatch, capsys):
    ws = _ws()
    seed = 'example.com'
    s = cli._gestor.load(ws)
    d = s.create('domain', seed)
    d.sources.add('dns_a')
    cli._gestor.save(ws, s)
    llamadas = []
    monkeypatch.setattr(W, '_monitor_refrescar', lambda: llamadas.append(1) or W._store.create('ip', '93.184.216.34'))
    monkeypatch.setattr(W, '_target_of_store', lambda: seed)
    monkeypatch.setattr(W, '_ntfy_topic', lambda: None)
    assert cli.main(['monitor', '-w', ws, '--once', '--interval', '30']) == 0
    out = capsys.readouterr().out
    assert llamadas and 'new entity' in out
    assert cli._gestor.load(ws).find('ip', '93.184.216.34') is not None   # el ciclo guardo el caso
    assert cli.main(['monitor', '-w', 'no-existe-xyz', '--once']) == 1


def test_un_dato_hostil_no_manda_ordenes_a_la_terminal(capsys):
    import obsidian_cli
    obsidian_cli.print('titulo\x1b]0;pwn\x07', 'a\u202emoc.x', 'normal\tñ\n', 7)
    out = capsys.readouterr().out
    assert not set(out) & {'\x1b', '\x07', '\u202e'} and 'normal\tñ\n 7' in out


def test_el_comando_que_sugiere_el_espejo_se_puede_pegar(monkeypatch, capsys):
    """Orden de argumentos correcto y valores hostiles entre comillas."""
    import shlex

    import obsidian_cli as cli
    from core.modelo import Store
    s = Store()
    r = s.sembrar('domain', 'example.com')
    e = s.create('user', 'ana')
    e.note_provenance('crtsh', r.id)
    monkeypatch.setattr(cli, '_store', lambda *a, **k: s)
    monkeypatch.setattr(cli, 'espejo', lambda *a, **k: {**_espejo(s, cli.REGISTRO), 'pruebas': [
        {'value': 'x', 'nivel': 'guess', 'transform': 'crtsh', 'toca': False,
         'sobre': {'type': 'domain', 'value': 'a.com; rm -rf ~'}}]})
    assert cli.main(['mirror', '-w', 'caso']) == 0
    linea = next(x for x in capsys.readouterr().out.splitlines() if 'obsidian run' in x)
    args = shlex.split(linea.split('obsidian ', 1)[1])
    a = cli.build_parser().parse_args(args)
    assert (a.type, a.value, a.transform, a.workspace) == ('domain', 'a.com; rm -rf ~', 'crtsh', 'caso')


from core.espejo import espejo as _espejo  # noqa: E402


def test_reforzar_corre_solo_pruebas_que_no_tocan_al_objetivo(monkeypatch, capsys):
    from core.modelo import Store
    s = Store()
    r = s.sembrar('domain', 'example.com')
    e = s.create('subdomain', 'mail.example.com')
    e.note_provenance('crtsh', r.id)
    corridos = []

    def _corre(t, ent, store):
        corridos.append(t)
        assert not t.toca_objetivo and not t.activo and not t.requires_key
        ent.properties['explorado'] = sorted({*ent.properties.get('explorado', ()), t.name})
        if t.name == 'dns_resolve_sub':
            ent.properties['resolves'] = True
        return [], 'ok', None
    monkeypatch.setattr(cli, '_store', lambda *a, **k: s)
    monkeypatch.setattr(cli, '_save', lambda *a, **k: None)
    monkeypatch.setattr(cli, '_preparar_red', lambda a: '')
    monkeypatch.setattr(cli, 'run_with_status', _corre)
    assert cli.main(['mirror', '-w', 'caso', '--strengthen', '3']) == 0
    assert 1 <= len(corridos) <= 3 and 'FIRMNESS 0% → 100%' in capsys.readouterr().out
