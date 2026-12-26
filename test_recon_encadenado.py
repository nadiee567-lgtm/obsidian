"""Recon encadenado (run_recursivo): saltos, alcance, presupuesto, pasivo por defecto."""
import pytest

from core.modelo import Store, Entity, registrable
from core.transforms import REGISTRO, Transform, run_recursivo, en_alcance


@pytest.fixture
def falsos(monkeypatch):
    """Registra transforms de prueba y deja SOLO esos visibles para el recon."""
    llamadas = []

    def sub(e, ctx):
        llamadas.append(('sub', e.value))
        ctx.emit('subdomain', 'a.' + e.value)
        ctx.emit('subdomain', 'b.' + e.value)
        ctx.emit('domain', 'ajeno.org')          # fuera de alcance: no se sigue

    def sub_ip(e, ctx):
        llamadas.append(('sub_ip', e.value))
        ctx.emit('ip', '93.184.216.34')

    def ip_info(e, ctx):
        llamadas.append(('ip_info', e.value))
        ctx.emit('asn', 'AS15133')

    def escaneo(e, ctx):
        llamadas.append(('escaneo', e.value))

    ts = [Transform('_r_sub', 'domain', ('subdomain',), sub),
          Transform('_r_sub_ip', 'subdomain', ('ip',), sub_ip),
          Transform('_r_ip', 'ip', ('asn',), ip_info),
          Transform('_r_escaneo', 'subdomain', (), escaneo, activo=True)]
    monkeypatch.setattr(REGISTRO, 'applicable', lambda t: [x for x in ts if x.input == t])
    for t in ts:
        REGISTRO._by_name[t.name] = t
    yield llamadas
    for t in ts:
        REGISTRO._by_name.pop(t.name, None)


def test_un_salto_es_el_recon_de_siempre(falsos):
    s = Store()
    r = run_recursivo(s, 'domain', 'example.com', profundidad=1)
    assert [x[0] for x in falsos] == ['sub']
    assert r['transforms'] == 1 and len(r['saltos']) == 1


def test_encadena_dentro_del_alcance_y_salta_activos(falsos):
    s = Store()
    r = run_recursivo(s, 'domain', 'example.com', profundidad=3)
    hechos = sorted(falsos)
    # salto 2: sub_ip en a./b.example.com; ajeno.org NO se sigue; escaneo activo NO corre
    assert ('sub_ip', 'a.example.com') in hechos and ('sub_ip', 'b.example.com') in hechos
    assert not any(v == 'ajeno.org' for _, v in hechos)
    assert not any(n == 'escaneo' for n, _ in hechos)
    # salto 3: la IP se sigue en pasivo (una sola vez aunque la emitan dos subdominios)
    assert hechos.count(('ip_info', '93.184.216.34')) == 1
    assert s.find('asn', 'AS15133') is not None
    assert [x['salto'] for x in r['saltos']] == [1, 2, 3]


def test_activo_corre_escaneo_pero_no_sigue_ips(falsos):
    run_recursivo(Store(), 'domain', 'example.com', profundidad=3, pasivo=False)
    nombres = [n for n, _ in falsos]
    assert 'escaneo' in nombres and 'ip_info' not in nombres


def test_presupuesto_es_tope_duro(falsos):
    r = run_recursivo(Store(), 'domain', 'example.com', profundidad=3, presupuesto=2)
    assert r['transforms'] == 2 and r['agotado'] and len(falsos) == 2


def test_alcance_identidad_no_salta_a_dominios():
    seed = Entity('user', 'alguien')
    assert en_alcance(seed, Entity('email', 'alguien@gmail.com'))
    assert not en_alcance(seed, Entity('domain', 'gmail.com'))
    corp = Entity('email', 'yo@empresa.co.uk')
    assert en_alcance(corp, Entity('subdomain', 'mail.empresa.co.uk'))
    assert not en_alcance(corp, Entity('domain', 'otra.co.uk'))
    # email freemail: es identidad, no dominio -> nunca recon de Google
    free = Entity('email', 'yo@gmail.com')
    assert not en_alcance(free, Entity('domain', 'gmail.com'))
    assert registrable('x.y.example.co.uk') == 'example.co.uk'


def test_api_recon_pasivo_por_defecto(monkeypatch):
    import obsidian_web as W
    visto = {}

    def falso(store, type, value, prof, pres, con_keys, pasivo, **k):
        visto.update(prof=prof, pres=pres, pasivo=pasivo)
        return {'results': [], 'saltos': [], 'transforms': 0, 'agotado': False, 'fuera': {}}
    monkeypatch.setattr(W, 'run_recursivo', falso)
    monkeypatch.setattr(W, '_store', Store())
    monkeypatch.setattr(W, '_ws_activo', None)
    c = W.app.test_client()
    with c.session_transaction() as ses:
        ses['auth'] = True
    r = c.post('/api/v2/recon', json={'type': 'domain', 'value': 'example.com'})
    assert r.status_code == 200 and visto == {'prof': 1, 'pres': 80, 'pasivo': True}
    c.post('/api/v2/recon', json={'type': 'domain', 'value': 'example.com', 'activo': True,
                                  'profundidad': 9, 'presupuesto': 5})
    assert visto == {'prof': 4, 'pres': 5, 'pasivo': False}
    assert c.post('/api/v2/recon', json={'type': 'domain', 'value': 'example.com',
                                         'profundidad': 'x'}).status_code == 400


def test_frontera_prioriza_hosts_sobre_urls(monkeypatch):
    orden = []

    def semilla(e, ctx):
        ctx.emit('url', 'https://example.com/a')
        ctx.emit('subdomain', 'z.example.com')

    def sobre_url(e, ctx):
        orden.append('url')

    def sobre_sub(e, ctx):
        orden.append('sub')
    ts = [Transform('_p_seed', 'domain', (), semilla), Transform('_p_url', 'url', (), sobre_url),
          Transform('_p_sub', 'subdomain', (), sobre_sub)]
    monkeypatch.setattr(REGISTRO, 'applicable', lambda t: [x for x in ts if x.input == t])
    for t in ts:
        REGISTRO._by_name[t.name] = t
    try:
        run_recursivo(Store(), 'domain', 'example.com', profundidad=2, presupuesto=2)
    finally:
        for t in ts:
            REGISTRO._by_name.pop(t.name, None)
    assert orden == ['sub']
