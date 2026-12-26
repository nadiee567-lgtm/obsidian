"""El Espejo: firmeza, fractura, contradicciones y huella (core/espejo.py)."""
import random

import pytest

import obsidian_web as ob
from core import espejo as E
from core.correlacion import Finding
from core.modelo import Entity, Store
from core.transforms import REGISTRO, Transform, run_batch, run_with_status


def _caso():
    s = Store()
    raiz = s.sembrar('domain', 'example.com')
    def pon(tipo, valor, *prov, **props):
        e = s.create(tipo, valor, properties=props)
        for t, padre in prov:
            e.note_provenance(t, padre.id if padre else None)
        return e
    return s, raiz, pon


def test_todo_transform_tiene_origen_declarado():
    """Un transform nuevo sin origen contaria como voz independiente sin serlo."""
    sin = [t.name for t in REGISTRO.all_transforms()
           if not t.plugin and not t.name.startswith('_test') and t.name not in E._POR_TRANSFORM and t.name not in E.LOCALES]
    assert not sin
    conocidos = {t.name for t in REGISTRO.all_transforms()} | {'shodan_search', 'netlas_search'}
    citados = set(E._POR_TRANSFORM) | E.LOCALES | E._ADIVINAN | set(E._API_OFICIAL.values()) | {
        t for ts in E._VERIFICAN.values() for t in ts}
    assert not citados - conocidos
    assert E._DIRECTOS <= set(E._ORIGENES)


def test_dos_registros_de_certificados_son_una_voz():
    s, r, pon = _caso()
    eco = pon('subdomain', 'a.example.com', ('crtsh', r), ('ct_certspotter', r))
    dos = pon('subdomain', 'b.example.com', ('crtsh', r), ('rapiddns', r))
    uno = pon('subdomain', 'c.example.com', ('crtsh', r))
    adivina = pon('platform', 'GitLab', ('sherlock', r))
    d = E.espejo(s, REGISTRO)
    n = {i: x['propio'] for i, x in d['entidades'].items()}
    assert (n[r.id], n[eco.id], n[dos.id], n[uno.id], n[adivina.id]) == (
        'yours', 'echo', 'corroborated', 'single source', 'guess')
    assert d['firmeza'] == 25 and d['total'] == 4      # la semilla no puntua
    assert [x['value'] for x in d['ecos']] == ['a.example.com'] and d['ecos'][0]['origen'] == 'Certificate Transparency'


def test_un_agregador_no_cuenta_doble():
    assert E._independientes([E.origenes('takeover'), E.origenes('crtsh')]) == 1
    assert E._independientes([E.origenes('breaches'), E.origenes('breaches_xon'), E.origenes('email_breaches')]) == 2


def test_lo_que_cuelga_de_una_corazonada_no_es_mas_firme_que_ella():
    s, r, pon = _caso()
    parecido = pon('domain', 'examp1e.com', ('dnstwister', r))
    ip = pon('ip', '9.9.9.9', ('dns_a', parecido))
    x = E.espejo(s, REGISTRO)['entidades'][ip.id]
    assert x['propio'] == 'seen directly' and x['nivel'] == 'guess'
    ip.note_provenance('dns_a', r.id)      # ahora tambien se llega por un camino bueno
    assert E.espejo(s, REGISTRO)['entidades'][ip.id]['nivel'] == 'seen directly'


def test_resolver_un_subdominio_lo_confirma():
    s, r, pon = _caso()
    sub = pon('subdomain', 'a.example.com', ('crtsh', r))
    pon('ip', '9.9.9.9', ('dns_resolve_sub', sub))
    assert E.espejo(s, REGISTRO)['entidades'][sub.id]['propio'] == 'corroborated'
    vivo = pon('subdomain', 'v.example.com', ('crtsh', r), resolves=True)
    muerto = pon('subdomain', 'm.example.com', ('crtsh', r), resolves=False)
    d = E.espejo(s, REGISTRO)
    assert d['entidades'][vivo.id]['propio'] == 'corroborated' and d['entidades'][muerto.id]['propio'] == 'single source'
    assert not any(p['transform'] == 'dns_resolve_sub' for p in d['pruebas'])


def test_fractura_por_dato_por_fuente_y_por_descarte():
    s, r, pon = _caso()
    a = pon('subdomain', 'a.example.com', ('crtsh', r))
    ip = pon('ip', '9.9.9.9', ('dns_resolve_sub', a))
    puerto = pon('port', '9.9.9.9:22', ('internetdb', ip))
    b = pon('subdomain', 'b.example.com', ('rapiddns', r))
    assert set(E.fractura(s, id_=a.id)['caen']) == {ip.id, puerto.id}
    assert set(E.fractura(s, fuente='Certificate Transparency')['caen']) == {a.id, ip.id, puerto.id}
    ip.note_provenance('dns_resolve_sub', b.id)        # segundo camino: ya no se cae
    assert E.fractura(s, id_=a.id)['caen'] == []
    a.tag('false-positive'); b.tag('discarded')
    d = E.espejo(s, REGISTRO)
    assert {x['value'] for x in d['sin_sosten']} == {'9.9.9.9', '9.9.9.9:22'}
    assert d['entidades'][ip.id]['nivel'] == 'unsupported'


def test_dominadores_igual_que_quitar_uno_por_uno():
    """La cuenta rapida (dominadores) contra la definicion, en grafos al azar con ciclos."""
    az = random.Random(7)
    for _ in range(60):
        s = Store()
        es = [s.create('person', f'p{i}') for i in range(az.randint(2, 25))]
        for e in es[1:]:
            for _ in range(az.randint(0, 3)):
                e.note_provenance('whois_x', az.choice(es + [None]) and az.choice(es).id)
        for e in az.sample(es, len(es) // 6):
            e.tag('discarded')
        caso = E._Caso(s)
        vivos, caen = caso.alcanza(), caso.dominadores()
        assert set(caen) == vivos
        for i in vivos:
            assert caen[i] == len(vivos - caso.alcanza(sin_id=i) - {i})


def test_ciclo_y_semilla_reencontrada():
    s = Store()
    a, b = s.create('domain', 'a.com'), s.create('domain', 'b.com')   # caso viejo: nada dice cual es la semilla
    a.created, b.created = '2026-01-01T00:00:00', '2026-01-02T00:00:00'
    a.note_provenance('dns_ns', b.id); b.note_provenance('dns_ns', a.id)
    assert E.fractura(s, id_=a.id)['caen'] == [b.id] and E.fractura(s, id_=b.id)['caen'] == []
    s.sembrar('domain', 'b.com')
    assert E.fractura(s, id_=a.id)['caen'] == []


def test_contradicciones():
    s, r, pon = _caso()
    r.properties.update(created='2015-03-01T00:00:00Z', wayback_since='20010727')
    ip = pon('ip', '9.9.9.9', ('dns_a', r), country_code='US', pais_ipwhois='DE', pais_maxmind='US')
    pon('asn', 'AS1', ('geo_ip', ip)); pon('asn', 'AS2', ('ripe_netinfo', ip))
    u = s.sembrar('user', 'ana')
    pon('platform', 'GitLab', ('sherlock', u)); pon('platform', 'Lichess', ('sherlock', u))
    u.properties.update(explorado=['gitlab_user', 'lichess_user', 'sherlock'], fallaron=['lichess_user'])
    c = {(x['value'], x['que']) for x in E.espejo(s, REGISTRO)['contradicciones']}
    # Lichess no contesto: no desmiente a nadie
    assert c == {('example.com', 'age'), ('9.9.9.9', 'location'), ('9.9.9.9', 'ASN'), ('ana', 'account on GitLab')}
    ip.properties['pais_ipwhois'] = 'US'
    pon('asn', 'AS1', ('ripe_netinfo', ip))            # multi-origen: coinciden en uno, no hay choque
    r.properties['wayback_since'] = '20160101'
    assert {x['que'] for x in E.espejo(s, REGISTRO)['contradicciones']} == {'account on GitLab'}


def test_prueba_siguiente_es_de_otro_origen():
    s, r, pon = _caso()
    pon('subdomain', 'a.example.com', ('crtsh', r))
    p = E.espejo(s, REGISTRO)['pruebas'][0]
    assert p['transform'] == 'dns_resolve_sub' and p['sobre']['value'] == 'a.example.com' and not p['toca']
    for x in E.espejo(s, REGISTRO)['pruebas']:
        t = REGISTRO.by_name(x['transform'])
        assert not (t.requires_key or t.activo or t.third_party)


def test_huella_y_hallazgos():
    s, r, pon = _caso()
    a = pon('subdomain', 'a.example.com', ('crtsh', r))
    r.properties['explorado'] = ['crtsh', 'ct_certspotter', 'dorks', 'ssl']
    a.properties['explorado'] = ['http_probe_sub']
    d = E.espejo(s, REGISTRO, [Finding('x', 'high', 'm', [a.id]), Finding('y', 'low', 'n', [])])
    assert d['huella']['objetivo'] == [{'quien': 'example.com', 'veces': 2}]
    assert d['huella']['terceros'] == [{'quien': 'Certificate Transparency', 'veces': 2, 'datos': 1}]
    assert [(h['rule'], h['nivel'], h['flojo']) for h in d['hallazgos']] == [('x', 'single source', True)]


def test_enlaces_de_busqueda_no_cuentan_y_caso_vacio():
    s, r, pon = _caso()
    pon('url', 'https://google.com/?q=x', ('local_engines', r)).tag('search-link')
    assert E.espejo(s, REGISTRO)['firmeza'] is None and E.espejo(Store(), REGISTRO)['total'] == 0


@pytest.fixture
def fuente_caprichosa():
    estado = {'falla': True}
    def fn(e, ctx):
        if estado['falla']:
            raise RuntimeError('HTTP 503')
        ctx.emit('ip', '9.9.9.9')
    REGISTRO.registrar(Transform('caprichosa', 'domain', ('ip',), fn))
    yield estado
    REGISTRO.quitar('caprichosa')


def test_el_caso_recuerda_quien_no_contesto(fuente_caprichosa):
    s = Store()
    s.sembrar('domain', 'x.com')
    run_batch([('domain', 'x.com', 'caprichosa')], s)
    d = s.find('domain', 'x.com')
    assert d.properties['fallaron'] == ['caprichosa'] and 'explorado' not in d.properties
    assert E.espejo(s, REGISTRO)['fallaron'][0]['transforms'] == ['caprichosa']
    fuente_caprichosa['falla'] = False
    run_batch([('domain', 'x.com', 'caprichosa')], s)
    assert 'fallaron' not in d.properties and d.properties['explorado'] == ['caprichosa']


def test_otro_transform_no_borra_el_fallo_ajeno(fuente_caprichosa):
    """/api/v2/run mezcla una copia de la semilla: el fallo de uno no lo limpia el exito de otro."""
    viva = Entity('domain', 'x.com', properties={'explorado': ['a'], 'fallaron': ['a', 'b']})
    viva.merge(Entity('domain', 'x.com', properties={'explorado': ['a', 'c'], 'fallaron': ['a', 'b']}))
    assert viva.properties == {'explorado': ['a', 'c'], 'fallaron': ['a', 'b']}
    s = Store()
    e = s.create('domain', 'x.com')
    run_with_status(REGISTRO.by_name('caprichosa'), e, s)
    fuente_caprichosa['falla'] = False
    run_with_status(REGISTRO.by_name('caprichosa'), e, s)
    assert 'fallaron' not in e.properties


@pytest.fixture
def cliente(monkeypatch):
    s, r, pon = _caso()
    pon('subdomain', 'a.example.com', ('crtsh', r))
    monkeypatch.setattr(ob, '_store', s)
    monkeypatch.setattr(ob, '_ws_activo', None)
    c = ob.app.test_client()
    with c.session_transaction() as ses:
        ses['auth'] = True
    return c, s, r


def test_rutas(cliente):
    c, s, r = cliente
    d = c.get('/api/v2/mirror').get_json()
    assert d['total'] == 1 and d['entidades'][r.id]['caen'] == 1
    assert len(c.get(f'/api/v2/mirror/fracture?id={r.id}').get_json()['caen']) == 1
    assert len(c.get('/api/v2/mirror/fracture?source=Certificate Transparency').get_json()['caen']) == 1
    assert c.get('/api/v2/mirror/fracture').status_code == 400
    assert c.get('/api/v2/mirror/fracture?id=nada').status_code == 404
    assert len(s) == 2       # preguntar no cambia el caso


def test_reporte_dice_que_tan_solido_es_y_escapa():
    from core.reporte import generate_report
    s, r, pon = _caso()
    malo = pon('org', '<script>alert(1)</script>', ('shodan', r))
    pon('person', 'Ana', ('shodan', malo))
    html = generate_report(s, [Finding('x', 'high', 'm', [malo.id])], 10)
    assert 'How solid this is' in html and 'evidence: <b>single source</b>' in html
    assert '<script>alert(1)' not in html


def test_mismo_alias_no_es_misma_persona():
    s = Store()
    u = s.sembrar('user', 'torvalds')
    otro, bueno = s.create('person', 'Hemant'), s.create('person', 'Linus Torvalds')
    otro.note_provenance('huggingface_user', u.id)
    bueno.note_provenance('github_user', u.id)
    n = E.espejo(s, REGISTRO)['entidades']
    assert n[otro.id]['nivel'] == n[bueno.id]['nivel'] == 'guess'
    bueno.note_provenance('github_commit_emails', u.id)   # GitHub otra vez: sigue siendo una voz
    assert E.espejo(s, REGISTRO)['entidades'][bueno.id]['nivel'] == 'guess'
    bueno.note_provenance('keybase_user', u.id)           # dos plataformas dicen lo mismo
    n = E.espejo(s, REGISTRO)['entidades']
    assert n[bueno.id]['nivel'] == 'corroborated' and n[otro.id]['nivel'] == 'guess'


def test_un_nombre_del_dns_comodin_no_se_corrobora():
    """nmap.org contesta a cualquier nombre: 86 inventados salian "corroborados" por dos DNS pasivos."""
    s, r, pon = _caso()
    basura = pon('subdomain', 'zz1.example.com', ('rapiddns', r), ('subdomain_center', r))
    pedido = pon('subdomain', 'svn.example.com', ('crtsh', r), ('rapiddns', r))
    real = pon('subdomain', 'www.example.com', ('rapiddns', r), ('subdomain_center', r))
    ip = pon('ip', '9.9.9.9', ('rapiddns', basura), ('rapiddns', pedido))
    basura.tag('wildcard')
    pedido.tag('wildcard')
    f = E._Caso(s).firmeza()
    assert f[basura.id][1] == E.CORAZONADA and f[pedido.id][1] == E.UN_TESTIGO and f[real.id][1] == E.CORROBORADO
    from core.grafo import convergencias
    assert ip.id not in {c['id'] for c in convergencias(s)}
