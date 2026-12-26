"""Regresiones de la critica externa 25-dic (tanda 2: OPSEC del perfil pasivo y falsos positivos)."""
import obsidian_web as ob
from core.transforms import REGISTRO
from core.modelo import Store, Entity
from core.transforms import run_with_status


def _run(name, type_, value, props=None):
    store = Store()
    seed = store.add(Entity(type_, value, properties=dict(props or {})))
    prod, status, err = run_with_status(REGISTRO.by_name(name), seed, store)
    return seed, status, err, store


def test_pasivo_estricto_no_toca_el_objetivo():
    nombres = {t.name for t in REGISTRO.para_recon('domain', 'example.com', pasivo=True)}
    for t in ('http_probe', 'screenshot', 'ssl', 'tech', 'takeover', 'web_links', 'favicon_hash'):
        assert t not in nombres
    assert 'dns_a' in nombres and 'crtsh' in nombres


def test_contacto_permite_visitas_pero_no_escaneos():
    nombres = {t.name for t in REGISTRO.para_recon('domain', 'example.com', pasivo=True, contacto=True)}
    assert 'http_probe' in nombres and 'ssl' in nombres
    assert not any(REGISTRO.by_name(n).activo for n in nombres)


def test_subdominios_se_resuelven_en_pasivo():
    assert 'dns_resolve_sub' in {t.name for t in REGISTRO.para_recon('subdomain', 'a.example.com', pasivo=True)}


def test_dns_resolve_sub_nxdomain_marca_no_dns(monkeypatch):
    monkeypatch.setattr(ob, '_nxdomain', lambda h: True)
    e, status, _, _ = _run('dns_resolve_sub', 'subdomain', 'viejo.example.com')
    assert 'no-dns' in e.tags


def test_dns_resolve_sub_comodin(monkeypatch):
    monkeypatch.setattr(ob, '_nxdomain', lambda h: False)
    monkeypatch.setattr(ob, '_dig', lambda n, t, **k: ['9.9.9.9'] if t == 'A' else [])
    monkeypatch.setattr(ob, '_ips_comodin', lambda n: {'9.9.9.9'})
    e, _, _, store = _run('dns_resolve_sub', 'subdomain', 'x.example.com')
    assert 'wildcard' in e.tags and not store.of_type('ip')


def test_dns_resolve_sub_emite_ip(monkeypatch):
    monkeypatch.setattr(ob, '_nxdomain', lambda h: False)
    monkeypatch.setattr(ob, '_dig', lambda n, t, **k: ['93.184.216.34'] if t == 'A' else [])
    monkeypatch.setattr(ob, '_ips_comodin', lambda n: set())
    _, _, _, store = _run('dns_resolve_sub', 'subdomain', 'www.example.com')
    assert [i.value for i in store.of_type('ip')] == ['93.184.216.34']


def test_dns_posture_sin_respuesta_dmarc_no_es_spoofable(monkeypatch):
    monkeypatch.setattr(ob, '_dig_lote', lambda ns, t: {ns[0]: ['v=spf1 -all']})
    monkeypatch.setattr(ob, '_dig', lambda *a, **k: [])
    e, status, err, _ = _run('dns_posture', 'domain', 'example.com')
    assert status == 'error' and 'spoofable' not in e.tags


def test_intelx_status_3_no_es_limpio(monkeypatch):
    class R:
        def __init__(self, d): self.d, self.status_code = d, 200
        def json(self): return self.d
    monkeypatch.setattr(ob, '_rotating_key', lambda s: 'k')
    monkeypatch.setattr(ob.SESSION, 'post', lambda *a, **k: R({'id': 'x'}))
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: R({'status': 3, 'records': []}))
    import time
    monkeypatch.setattr(time, 'sleep', lambda s: None)
    _, status, err, _ = _run('intelx', 'email', 'a@b.com')
    assert status == 'error' and 'status 3' in err


def test_cert_pivot_cdn_compartido_no_emite(monkeypatch):
    monkeypatch.setattr(ob, '_pivot_ips', lambda c: {f'1.2.{i // 250}.{i % 250}' for i in range(800)})
    e, _, _, store = _run('cert_pivot', 'domain', 'example.com', {'cert_cn': '*.cdn.net'})
    assert not store.of_type('ip') and e.properties['cert_pivot_shared'] == 800


def test_blocklist_mayoria_caida_no_es_limpio(monkeypatch):
    monkeypatch.setattr(ob, '_load_blocklist', lambda: {'hosts': {}, 'nets': [],
                                                        'caidos': [f for f, _, _ in ob._THREAT_FEEDS][:4]})
    _, status, err, _ = _run('ip_blocklist', 'ip', '8.8.8.8')
    assert status == 'error' and 'feeds caidos' in err


def test_breaches_leakcheck_not_found_cuenta_como_respuesta(monkeypatch):
    class R:
        def __init__(self, c, d): self.status_code, self.d = c, d
        def json(self): return self.d
    monkeypatch.setattr(ob, '_rotating_key', lambda s: None)
    monkeypatch.setenv('HIBP_API_KEY', '')
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, *a, **k:
                        R(503, {}) if 'xposedornot' in url else R(200, {'success': False, 'error': 'Not found'}))
    e, status, _, _ = _run('breaches', 'email', 'a@b.com')
    assert status != 'error' and e.properties['breach_sources_failed'] == ['XposedOrNot']


def test_telefono_sin_codigo_no_adivina_pais(monkeypatch):
    monkeypatch.delenv('OBSIDIAN_PHONE_REGION', raising=False)
    _, status, err, store = _run('phone_info', 'phone', '5512345678')
    assert status == 'error' and not store.of_type('country')
    monkeypatch.setenv('OBSIDIAN_PHONE_REGION', 'MX')
    _, status, _, store = _run('phone_info', 'phone', '5512345678')
    assert [c.value for c in store.of_type('country')] == ['Mexico']


def test_btc_con_checksum():
    assert ob._ES_BTC.match('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa')
    assert ob._ES_BTC.match('bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq')
    assert not ob._ES_BTC.match('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb')
    assert ob._WALLET_RE['btc'].findall('id 1abcdefghijkmnopqrstuvwxyz12345') == []


def test_harvester_no_toma_dominio_de_otro_tld(monkeypatch):
    monkeypatch.setattr(ob, '_which', lambda b: '/usr/bin/theHarvester')
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: 'a.example.com\nmail.example.com.br\nx@example.com.mx\n')
    _, _, _, store = _run('theharvester', 'domain', 'example.com')
    assert {s.value for s in store.of_type('subdomain')} == {'a.example.com'}
    assert not store.of_type('email')


def test_takeover_sin_evidencia_es_candidato(monkeypatch):
    class R:
        status_code = 200
        def json(self): return [{'name_value': 'blog.example.com'}]
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: R())
    monkeypatch.setattr(ob, '_dig_lote', lambda ns, t: {'blog.example.com': ['example.github.io.']})
    monkeypatch.setattr(ob, '_nxdomain', lambda h: False)
    class P:
        text = 'a real blog'
    monkeypatch.setattr(ob, '_fetch_seguro', lambda *a, **k: P())
    _, _, _, store = _run('takeover', 'domain', 'example.com')
    s = store.find('subdomain', 'blog.example.com')
    assert 'takeover-candidate' in s.tags and 'takeover' not in s.tags


def test_takeover_cname_colgando_es_vulnerable(monkeypatch):
    class R:
        status_code = 200
        def json(self): return [{'name_value': 'blog.example.com'}]
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: R())
    monkeypatch.setattr(ob, '_dig_lote', lambda ns, t: {'blog.example.com': ['gone.herokuapp.com.']})
    monkeypatch.setattr(ob, '_nxdomain', lambda h: h == 'gone.herokuapp.com')
    _, _, _, store = _run('takeover', 'domain', 'example.com')
    assert 'takeover' in store.find('subdomain', 'blog.example.com').tags


def test_github_sec_no_guarda_secreto_en_claro():
    import inspect
    fuente = inspect.getsource(REGISTRO.by_name('github_sec').fn)
    assert "ctx.emit('credential', oculto" in fuente


def test_variantes_reservadas_iana_no_son_typosquat(monkeypatch):
    monkeypatch.setattr(ob, '_dig', lambda *a, **k: (_ for _ in ()).throw(RuntimeError('sin red')))
    assert ob._variantes_mismo_dueno('example.com', ['example.org', 'exampel.com']) == {'example.org'}


def test_validar_subdominios_marca_muertos_y_vivos(monkeypatch, validacion_dns):
    s = Store()
    seed = s.create('domain', 'example.com')
    subs = [s.create('subdomain', f'{n}.example.com') for n in ('vivo', 'muerto', 'falla')]
    monkeypatch.setattr(ob, '_dig_lote', lambda ns, t, **k: {'vivo.example.com': ['93.184.216.34'],
                                                             'muerto.example.com': []})
    monkeypatch.setattr(ob, '_ips_comodin', lambda n: set())
    monkeypatch.setattr(ob.SESSION, 'proxies', {})
    validacion_dns(seed, subs)
    vivo, muerto, falla = subs
    assert vivo.properties['resolves'] is True and 'no-dns' in muerto.tags
    assert 'resolves' not in falla.properties   # consulta fallida: sin veredicto
    assert seed.properties['subdomains_alive'] == '1 of 3 resolve'


def test_validar_subdominios_no_corre_con_tor(monkeypatch, validacion_dns):
    s = Store()
    seed = s.create('domain', 'example.com')
    sub = s.create('subdomain', 'a.example.com')
    monkeypatch.setattr(ob.SESSION, 'proxies', {'https': 'socks5h://127.0.0.1:9050'})
    monkeypatch.setattr(ob, '_dig_lote', lambda *a, **k: (_ for _ in ()).throw(AssertionError('fuga DNS')))
    validacion_dns(seed, [sub])
    assert 'resolves' not in sub.properties


def test_recon_no_pivota_sobre_nombres_muertos():
    from core.transforms import en_alcance
    seed = Entity('domain', 'example.com')
    assert not en_alcance(seed, Entity('subdomain', 'viejo.example.com', tags={'no-dns'}))
    assert en_alcance(seed, Entity('subdomain', 'www2.example.com'))


def test_validar_subdominios_suma_entre_fuentes(monkeypatch, validacion_dns):
    from core.modelo import Store
    monkeypatch.setattr(ob, '_dig_lote', lambda n, t, **k: {x: ['1.2.3.4'] if x.startswith('a') else [] for x in n})
    monkeypatch.setattr(ob, '_ips_comodin', lambda n: set())
    s = Store()
    raiz = s.create('domain', 'acme.example')
    a, b, c = (s.create('subdomain', f'{x}.acme.example') for x in ('a', 'b', 'a2'))
    validacion_dns(raiz, [a, b])
    validacion_dns(raiz, [a, c])   # 'a' ya estaba revisado
    assert raiz.properties['subdomains_alive'] == '2 of 3 resolve'
