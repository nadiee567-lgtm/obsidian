"""Plugins de usuario: cargan, no pisan integrados, permisos, errores visibles, plantilla valida."""
import os

import obsidian_cli as cli
import obsidian_web as W
from core.transforms import REGISTRO, load_plugins, run_with_status
from core.modelo import Store

PLUG = '''
from core.transforms import transform
@transform(input='domain', outputs=('subdomain',), name='{n}')
def _t(entity, ctx):
    ctx.emit('subdomain', 'p.' + entity.value, label='plugin')
'''


def _dir(tmp_path):
    d = tmp_path / 'plugins'
    d.mkdir(mode=0o700)
    os.chmod(d, 0o700)
    return d


def _limpiar(*nombres):
    for n in nombres:
        t = REGISTRO._by_name.pop(n, None)
        if t:
            REGISTRO._by_input[t.input].remove(t)


def test_carga_y_marca_origen(tmp_path, monkeypatch):
    d = _dir(tmp_path)
    (d / 'mio.py').write_text(PLUG.format(n='plug_ok_1')); os.chmod(d / 'mio.py', 0o600)
    (d / 'roto.py').write_text('import no_existe_xyz\n'); os.chmod(d / 'roto.py', 0o600)
    (d / 'choca.py').write_text(PLUG.format(n='dns_a')); os.chmod(d / 'choca.py', 0o600)
    monkeypatch.setattr(W, 'USER_PLUGINS_DIR', str(d))
    try:
        nuevos = W._cargar_plugins_usuario()
        assert [t.name for t in nuevos] == ['plug_ok_1'] and nuevos[0].plugin == 'mio.py'
        fallidos = dict(W._PLUGINS_FALLIDOS)
        assert 'ModuleNotFoundError' in fallidos['roto.py'] and 'duplicate transform' in fallidos['choca.py']
        assert REGISTRO.by_name('dns_a').plugin == ''          # el integrado sigue intacto
        s = Store(); e = s.create('domain', 'example.com')
        ents, st, _ = run_with_status(REGISTRO.by_name('plug_ok_1'), e, s)
        assert st == 'ok' and ents[0].value == 'p.example.com'
        cl = W.app.test_client()
        with cl.session_transaction() as ses:
            ses['auth'] = True
        j = cl.get('/api/v2/plugins').get_json()
        assert j['loaded'][0]['file'] == 'mio.py' and len(j['failed']) == 2
    finally:
        _limpiar('plug_ok_1')
        W._PLUGINS_FALLIDOS.clear()


def test_permisos_inseguros_no_cargan(tmp_path):
    d = _dir(tmp_path)
    (d / 'a.py').write_text(PLUG.format(n='plug_perm_1')); os.chmod(d / 'a.py', 0o666)
    errores = []
    assert load_plugins(str(d), errores=errores, verificar_permisos=True) == []
    assert 'writable by other users' in errores[0][1] and REGISTRO.by_name('plug_perm_1') is None
    os.chmod(d / 'a.py', 0o600); os.chmod(d, 0o777)
    errores = []
    try:
        assert load_plugins(str(d), errores=errores, verificar_permisos=True) == []
        assert 'directory is writable' in errores[0][1]
    finally:
        os.chmod(d, 0o700)


def test_plugin_new_genera_plantilla_que_carga(tmp_path, monkeypatch, capsys):
    d = tmp_path / 'p2'
    monkeypatch.setattr(W, 'USER_PLUGINS_DIR', str(d))
    assert cli.main(['plugin', 'new', 'plug_tpl_1']) == 0
    f = d / 'plug_tpl_1.py'
    assert oct(os.stat(f).st_mode & 0o777) == '0o600' and oct(os.stat(d).st_mode & 0o777) == '0o700'
    assert cli.main(['plugin', 'new', 'plug_tpl_1']) == 1          # no pisa
    assert cli.main(['plugin', 'new', 'dns_a']) == 1               # nombre de integrado
    assert cli.main(['plugin', 'new', 'Mal-Nombre']) == 1
    try:
        assert [t.name for t in W._cargar_plugins_usuario()] == ['plug_tpl_1']
        assert not W._PLUGINS_FALLIDOS
        assert cli.main(['plugins']) == 0 and 'plug_tpl_1' in capsys.readouterr().out
    finally:
        _limpiar('plug_tpl_1')
