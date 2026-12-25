"""Regresiones de la critica externa 25-dic (tanda 1: seguridad y OPSEC)."""
import pytest
import obsidian_web as W
import core.validacion as V
from core.modelo import Store, Entity


@pytest.fixture
def cliente():
    c = W.app.test_client()
    return c


@pytest.fixture
def anonimo(monkeypatch):
    monkeypatch.setattr(W.SESSION, 'proxies', {'http': 'socks5h://127.0.0.1:9050',
                                                'https': 'socks5h://127.0.0.1:9050'})


def test_body_enorme_sin_login_no_se_lee(cliente):
    r = cliente.post('/api/v2/entity', data=b'x' * (70 * 2**20), content_type='application/json')
    assert r.status_code == 401


def test_body_enorme_con_login_413(cliente):
    with cliente.session_transaction() as s:
        s['auth'] = True
    r = cliente.post('/api/v2/entity', data=b'x' * (70 * 2**20), content_type='application/json')
    assert r.status_code == 413


@pytest.mark.parametrize('ruta', ['/static/./ela/x', '/x/../static/ela/x', '/static//ela/x',
                                  '/static/ela', '/static/./screenshots/a.png'])
def test_evidencia_estatica_pide_login(cliente, ruta):
    assert cliente.get(ruta).status_code == 302


def test_fetch_por_proxy_no_resuelve_localmente(monkeypatch, anonimo):
    def _prohibido(*a, **k):
        raise AssertionError('DNS local con modo anonimo = fuga')
    monkeypatch.setattr(V, '_orig_getaddrinfo', _prohibido)

    class R:
        status_code = 200
        headers = {}
        def iter_content(self, n):
            yield b'ok'
        def close(self):
            pass
    monkeypatch.setattr(W.SESSION, 'get', lambda url, **k: R())
    assert W._fetch_seguro('https://example.com')._content == b'ok'
    for interna in ('http://localhost/', 'http://10.0.0.1/', 'http://169.254.169.254/',
                    'http://intranet/', 'http://db.internal/'):
        with pytest.raises(ValueError):
            W._fetch_seguro(interna)


def test_nxdomain_no_pregunta_al_dns_local_si_anonimo(monkeypatch, anonimo):
    monkeypatch.setattr(W.socket, 'getaddrinfo', lambda *a, **k: (_ for _ in ()).throw(AssertionError))
    assert W._nxdomain('example.com') is False


def test_herramientas_directas_bloqueadas_si_anonimo(anonimo):
    assert W._bloqueo_directo('nmap')
    assert W._bloqueo_directo('tls-socket')
    assert not W._bloqueo_directo('exiftool')


def test_playwright_usa_el_proxy(anonimo):
    assert W._playwright_proxy() == {'server': 'socks5://127.0.0.1:9050'}


def test_playwright_sin_proxy(monkeypatch):
    monkeypatch.setattr(W.SESSION, 'proxies', {})
    assert W._playwright_proxy() is None


def test_semilla_no_revive_tag_quitado_ni_pisa_property_nueva():
    snap = Entity('domain', 'a.com', tags={'takeover'}, properties={'http_status': 200}).to_dict()
    tras_red = Entity.from_dict(snap)
    tras_red.properties['nuevo'] = 'x'
    d = W._delta_semilla(tras_red, snap)
    assert 'takeover' not in d.tags and 'http_status' not in d.properties
    assert d.properties['nuevo'] == 'x'
    viva = Entity('domain', 'a.com', properties={'http_status': 503})
    viva.merge(d)
    assert viva.properties['http_status'] == 503 and 'takeover' not in viva.tags


@pytest.mark.parametrize('perfil', [{'proxies': 'socks5://1.2.3.4:9050'},
                                    {'proxies': ['nota-un-proxy']},
                                    {'jitter_max': float('inf')},
                                    {'jitter_min': 5, 'jitter_max': 1},
                                    {'jitter_max': 1e9}])
def test_perfil_opsec_invalido_se_rechaza(perfil):
    assert W._perfil_valido(perfil) is None


def test_perfil_anonimo_sin_tor_bloquea(monkeypatch):
    monkeypatch.setattr(W, '_read_profiles', lambda: {'caso': {'anonimo': True}})
    monkeypatch.setattr(W, '_tor_disponible', lambda: False)
    try:
        W._apply_opsec_profile('caso')
        with pytest.raises(ValueError):
            W._opsec_guard()
    finally:
        W._OPSEC['requiere_anon'] = False
        W._set_anonimo(False)


def test_activar_aplica_pool_del_perfil(monkeypatch):
    monkeypatch.setattr(W, '_read_profiles', lambda: {'caso': {'proxies': ['socks5h://5.6.7.8:1080']}})
    viejo = W._store, W._ws_activo
    try:
        W._activar(Store(), 'caso')
        assert W.SESSION.proxies['https'] == 'socks5h://5.6.7.8:1080'
    finally:
        W._activar(*viejo)
        W._PROXIES['pool'] = []
        W._OPSEC['requiere_anon'] = False
        W.SESSION.proxies = {}


def test_no_se_cambia_de_caso_con_tarea_corriendo(cliente, monkeypatch):
    with cliente.session_transaction() as s:
        s['auth'] = True
    monkeypatch.setattr(W, '_ocupado', lambda: True)
    assert cliente.post('/api/v2/workspaces/open', json={'name': 'x'}).status_code == 409
    assert cliente.post('/api/v2/workspaces', json={'name': 'x'}).status_code == 409


@pytest.mark.parametrize('pat', ['^(a+)+$', '^(a|aa)+$', '(a*)*', '((ab)+)+', '(x+){2,}'])
def test_regla_redos_rechazada(pat):
    from core.correlacion import parse_yaml_rules
    ok, err = parse_yaml_rules(f"- name: r\n  when: {{type: domain, value_regex: '{pat}'}}\n")
    assert not ok and err


@pytest.mark.parametrize('pat', ['^admin', '(dev|stage)\\.', '[a-z]+\\.(com|net)$', '([ab])+'])
def test_regla_regex_normal_aceptada(pat):
    from core.correlacion import parse_yaml_rules
    ok, err = parse_yaml_rules(f"- name: r\n  when: {{type: domain, value_regex: '{pat}'}}\n")
    assert ok and not err


def test_xxe_en_utf16_rechazado():
    from core.importar import _xml
    x = '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE a [<!ENTITY b "c">]><a>&b;</a>'
    with pytest.raises(ValueError):
        _xml(x.encode('utf-16'))
    assert _xml('<a>ñ</a>'.encode('utf-16')).tag == 'a'


def test_host_desconocido_rechazado(cliente):
    assert cliente.get('/login', headers={'Host': 'evil.attacker.com'}).status_code == 403
    assert cliente.get('/login', headers={'Host': '127.0.0.1:8767'}).status_code == 200
    assert cliente.get('/login', headers={'Host': '[::1]:8767'}).status_code == 200


def test_terminal_no_detras_de_proxy(monkeypatch):
    monkeypatch.delenv('OBSIDIAN_TERMINAL_EXPOSED', raising=False)
    monkeypatch.delenv('OBSIDIAN_HOST', raising=False)
    with W.app.test_request_context('/', environ_base={'REMOTE_ADDR': '127.0.0.1'}):
        assert W._terminal_allowed()
    with W.app.test_request_context('/', environ_base={'REMOTE_ADDR': '127.0.0.1'},
                                    headers={'X-Forwarded-For': '8.8.8.8'}):
        assert not W._terminal_allowed()
    with W.app.test_request_context('/', environ_base={'REMOTE_ADDR': '192.168.1.5'}):
        assert not W._terminal_allowed()


def test_webhook_token_corto_rechazado(cliente):
    with cliente.session_transaction() as s:
        s['auth'] = True
    assert cliente.post('/api/v2/webhook', json={'token': 'x'}).status_code == 400
