"""Un solo idioma en la fuente (ingles) y un diccionario español que no se queda viejo."""
import ast
import glob
import html
import json
import re

AQUI = __file__.rsplit('/', 1)[0]
_ES = re.compile(r"[áéíóúñ¿¡]|\b(no se|requiere|sin (key|token|datos|resultados)|no pudimos|instalado|rechazad[oa]|invalid[oa]s?|"
                 r"fallo|respondio|devolvio|desconocid[oa]|agotad[oa]|falta|debe ser|la IP|el email)\b")


def test_mensajes_del_servidor_en_ingles():
    malos = []
    for f in [f'{AQUI}/obsidian_web.py', f'{AQUI}/obsidian_cli.py'] + [
            x for d in ('core', 'blueprints', 'obsidian_transforms') for x in glob.glob(f'{AQUI}/{d}/*.py')]:
        for n in ast.walk(ast.parse(open(f, encoding='utf-8').read())):
            llamada = isinstance(n, ast.Call) and getattr(n.func, 'id', '') in ('_error', '_err', 'print')
            if not (llamada or isinstance(n, ast.Raise)):
                continue
            malos += [f'{f}:{m.lineno} {m.value[:80]}' for m in ast.walk(n)
                      if isinstance(m, ast.Constant) and isinstance(m.value, str) and _ES.search(m.value)]
    assert not malos, '\n'.join(malos)


def test_diccionario_y_ui_coinciden():
    es = open(f'{AQUI}/web/es.js', encoding='utf-8').read()
    dic = json.loads(es[es.index('{'):es.rindex('}') + 1])
    ui = open(f'{AQUI}/web/v2.html', encoding='utf-8').read()
    usados = {m.replace("\\'", "'").strip() for m in re.findall(r"_t\('((?:[^'\\]|\\.)*)'\)", ui)}
    faltan = usados - set(dic)
    assert not faltan, f'en la UI sin traduccion: {sorted(faltan)}'
    plano = html.unescape(ui)
    sobran = [k for k in dic if k not in usados and html.unescape(k) not in plano]
    fuente = open(f'{AQUI}/obsidian_web.py').read() + ''.join(open(f'{AQUI}/{f}').read() for f in ('blueprints/busqueda.py', 'core/clave.py', 'core/espejo.py', 'core/alcance.py', 'core/mapa.py'))
    sobran = [k for k in sobran if k not in fuente and not k.endswith('needs an API key (keys panel)')]
    assert not sobran, f'traducciones que ya nadie usa: {sobran}'
    assert all(v and '<' not in v for v in dic.values())   # van a innerHTML


def test_ruta_del_diccionario():
    import obsidian_web as W
    c = W.app.test_client()
    assert c.get('/v2/es.js').status_code in (302, 401)
    with c.session_transaction() as s:
        s['auth'] = True
    r = c.get('/v2/es.js')
    assert r.status_code == 200 and 'javascript' in r.mimetype and 'const ES' in r.text
