"""Tests for OBSIDIAN's security validators.

Goal: the closed vulnerabilities (command injection and argument injection) can
NOT come back without a test screaming. Roadmap F0 · step 12.

Run:  ../.venv/bin/python -m pytest test_seguridad.py -q
"""
import pytest
import obsidian_web as ob


def test_argument_injection_nmap_bloqueada():
    assert ob._validate('-oG/home/user/.bashrc', 'ip') is False
    assert ob._validate('-oN/tmp/x', 'ip') is False
    assert ob._safe_target('-oG/algo') is False


def test_command_injection_bloqueada():
    payloads = [
        'x; rm -rf ~', 'a && curl evil', 'b | nc attacker 1', '`id`',
        '$(whoami)', 'foo\nbar', 'a > /etc/passwd', "q' OR '1'='1",
    ]
    for p in payloads:
        assert ob._validate(p, 'domain') is False, p
        assert ob._validate(p, 'ip') is False, p
        assert ob._safe_target(p) is False, p


def test_targets_valid_pass():
    assert ob._validate('example.com', 'domain')
    assert ob._validate('sub.example.co.uk', 'domain')
    assert ob._validate('8.8.8.8', 'ip')
    assert ob._validate('2001:4860:4860::8888', 'ip')
    assert ob._validate('user_name-1.x', 'user')
    assert ob._validate('a@b.com', 'email')


def test_edges():
    assert ob._validate('', 'domain') is False
    assert ob._validate('   ', 'ip') is False
    assert ob._validate('-example.com', 'domain') is False
    assert ob._validate('exam ple.com', 'domain') is False
    assert ob._validate('a' * 300, 'domain') is False
    from core.validacion import _is_ip
    assert _is_ip('999.999.999.999') is False


def test_modules_shell_have_type():
    for mod in ('user', 'domain', 'ip', 'email', 'ssl', 'typosquatting', 'takeover'):
        assert mod in ob._MODULE_TYPE


def test_ssrf_urls_internas_bloqueadas():
    internas = [
        'http://127.0.0.1/', 'http://127.0.0.1:8767/api/status',
        'http://localhost/', 'http://169.254.169.254/latest/meta-data/',
        'http://10.0.0.1/', 'http://192.168.1.1/', 'http://172.16.0.5/',
        'http://[::1]/', 'http://0.0.0.0/',
        'file:///etc/passwd', 'ftp://internal/', 'gopher://x/',
    ]
    for u in internas:
        assert ob._public_url(u) is False, u

def test_ssrf_urls_publicas_ok():
    assert ob._public_url('http://8.8.8.8/') is True
    assert ob._public_url('https://1.1.1.1/') is True


def test_ssrf_public_ip_returns_ip_to_pin():
    assert ob._public_ip('http://8.8.8.8/') == '8.8.8.8'
    assert ob._public_ip('http://127.0.0.1/') is None
    assert ob._public_ip('http://169.254.169.254/') is None


def test_ssrf_fetch_seguro_verify_false_sigue_bloqueando():
    """Regresion (auditoria 2, seg ALTO-1): el parametro verify=False que usan las
    rutas legacy de recon (toleran certs malos) NO abre un bypass -- una URL interna
    sigue levantando ValueError, pasa por el mismo guard SSRF."""
    with pytest.raises(ValueError):
        ob._fetch_seguro('http://169.254.169.254/', verify=False)
    with pytest.raises(ValueError):
        ob._fetch_seguro('https://10.0.0.1/favicon.ico', verify=False)


def test_ssrf_render_js_bloquea_antes_de_navegar(monkeypatch):
    """Regresion (auditoria 2, seg ALTO-1): render_js valida _public_url ANTES de
    que chromium navegue -- chromium resuelve por su cuenta y el pin de socket no lo
    cubre, asi que un objetivo interno nunca llega al page.goto()."""
    monkeypatch.setattr(ob, '_save_datum', lambda *a, **k: None)
    d = ob._recon_render_js('http://169.254.169.254/latest/meta-data/')
    assert 'SSRF' in d['results'].get('error', '')


def test_ssrf_dns_rebinding_pin_defeats_toctou(monkeypatch):
    """seg #4: validation sees a public IP; a rebind would then return a private
    IP, but inside pin_host() resolution yields ONLY the validated public IP."""
    import socket
    import core.validacion as val
    PUBLIC, PRIVATE = '93.184.216.34', '169.254.169.254'
    calls = {'n': 0}

    def fake(host, port, *a, **k):
        calls['n'] += 1                      # 1st = validation, later = the connect
        ip = PUBLIC if calls['n'] == 1 else PRIVATE
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', (ip, port))]

    monkeypatch.setattr(val, '_orig_getaddrinfo', fake)
    ip = ob._public_ip('https://rebind.example/')
    assert ip == PUBLIC
    # the rebind is armed: an UNpinned resolve now hands back the private IP
    assert socket.getaddrinfo('rebind.example', 443)[0][4][0] == PRIVATE
    # pinned, the connect resolves to the validated public IP, not the rebind
    with ob.pin_host('rebind.example', 443, ip):
        assert socket.getaddrinfo('rebind.example', 443)[0][4][0] == PUBLIC


def test_pin_host_restores_after_exit():
    import socket
    import core.validacion as val
    with ob.pin_host('example.test', 80, '203.0.113.7'):
        assert socket.getaddrinfo('example.test', 80)[0][4][0] == '203.0.113.7'
    assert not getattr(val._pin, 'map', {}), 'no stale pin may leak past the block'


def test_path_traversal_bloqueado():
    for malo in ['../../etc/passwd', '../../../home/user/.bashrc', '..', '.', '/etc/shadow',
                 'a/b', 'x\\y', '....//....//x']:
        assert ob._safe_case_path(malo) is None, malo

def test_valid_case_names_ok():
    for bueno in ['caso1', 'target.com', 'Investigacion 2026', 'mi_caso-01']:
        path = ob._safe_case_path(bueno)
        assert path is not None
        import os
        assert os.path.realpath(path).startswith(os.path.realpath(ob.CASES_DIR) + os.sep)


# ── seg #2 (HIGH): ejecucion de tools en host/distro gateada + sin lectura de archivos ──

def test_host_tool_run_bloquea_ruta_absoluta(monkeypatch):
    """_safe_target permite '/', asi que sin guard un arg = ruta de la llave del
    vault llegaria al template 'strings {arg} | head' y la filtraria. Debe cortarse
    ANTES de ejecutar nada."""
    monkeypatch.setattr(ob, '_which', lambda b: True)        # fingir binario instalado
    ejecutado = []
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: ejecutado.append(a) or 'NUNCA')
    fake = {'cat': [{'id': 'strings_cmd', 'name': 'strings', 'cmd': 'strings {arg} | head -100'}]}
    # la ruta de la llave del vault pega en el guard de rutas (fuera de SAMPLES_DIR)
    r = ob._host_tool_run(fake, 'strings_cmd', '/home/x/.obsidian/vault.key')
    assert 'error' in r and 'samples folder' in r['error'].lower()
    # ~ y traversal tambien quedan bloqueados (por un guard u otro); lo clave: 'error'
    for mal in ('~/.ssh/id_rsa', '../../etc/passwd'):
        assert 'error' in ob._host_tool_run(fake, 'strings_cmd', mal), mal
    assert ejecutado == []   # el binario jamas se corrio con una ruta del host


def test_host_tool_run_permite_target_normal(monkeypatch):
    """Un target de recon normal (dominio) sigue pasando."""
    monkeypatch.setattr(ob, '_which', lambda b: True)
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: 'OK-OUTPUT')
    fake = {'cat': [{'id': 'nmap_cmd', 'name': 'nmap', 'cmd': 'nmap {arg}'}]}
    r = ob._host_tool_run(fake, 'nmap_cmd', 'example.com')
    assert r.get('output') == 'OK-OUTPUT' and 'error' not in r


def _auth():
    c = ob.app.test_client()
    with c.session_transaction() as s:
        s['auth'] = True
    return c


def test_distro_y_tools_gateados_en_bind_no_loopback(monkeypatch):
    """En un bind expuesto (_terminal_allowed() False) las rutas de ejecucion en
    host/contenedor devuelven 403 -- no mas RCE/lectura remota via distro-run."""
    monkeypatch.setattr(ob, '_terminal_allowed', lambda: False)
    c = _auth()
    assert c.post('/api/v2/distro/run',
                  json={'distro': 'kali', 'tool': 'x', 'arg': 'example.com'}).status_code == 403
    for ruta in ('/api/kali', '/api/parrot', '/api/remnux', '/api/blackarch'):
        assert c.post(ruta, json={'tool': 'x', 'arg': 'example.com'}).status_code == 403, ruta


def test_distro_run_permitido_en_loopback(monkeypatch):
    """En loopback (default) el gate deja pasar (el 404 es por toolset desconocido,
    no por el gate -- lo que importa es que NO es 403)."""
    monkeypatch.setattr(ob, '_terminal_allowed', lambda: True)
    c = _auth()
    r = c.post('/api/v2/distro/run', json={'distro': 'noexiste', 'tool': 'x', 'arg': 'a.com'})
    assert r.status_code != 403


# ── seg #1/#3: hardening de cookie + guard CSRF por Origin ──

def test_cookie_endurecida():
    assert ob.app.config['SESSION_COOKIE_SAMESITE'] == 'Strict'
    assert ob.app.config['SESSION_COOKIE_HTTPONLY'] is True


def test_csrf_origin_ajeno_rechazado():
    """Un POST autenticado con Origin de otro sitio (lo que mandaria una pagina
    maliciosa) se rechaza con 403 antes de tocar la logica."""
    c = _auth()
    r = c.post('/api/v2/scratch', json={'name': 'x'},
               headers={'Origin': 'https://evil.example'})
    assert r.status_code == 403
    assert 'cross-origin' in r.get_json().get('error', '').lower()


def test_csrf_origin_propio_pasa():
    """Mismo origen (Origin.host == Host): el guard NO interfiere."""
    c = _auth()
    r = c.post('/api/v2/scratch', json={'name': 'x'},
               headers={'Origin': 'http://localhost', 'Host': 'localhost'})
    assert r.status_code != 403


def test_csrf_sin_origin_pasa():
    """curl/CLI/webhook no mandan Origin -> no se bloquean por el guard."""
    c = _auth()
    r = c.post('/api/v2/scratch', json={'name': 'x'})
    assert r.status_code != 403


# ── seg #8: headers de seguridad en toda respuesta ──

def test_security_headers_presentes():
    c = _auth()
    h = c.get('/api/status').headers
    assert h.get('X-Frame-Options') == 'DENY'
    assert h.get('X-Content-Type-Options') == 'nosniff'
    assert h.get('Referrer-Policy') == 'same-origin'   # no-referrer => Origin: null en POST => CSRF guard bloquea el login
    csp = h.get('Content-Security-Policy', '')
    assert "frame-ancestors 'none'" in csp and "object-src 'none'" in csp
    assert "default-src 'self'" in csp


# ── seg #7: XSS en UI legacy escapado + control chars rechazados en /api/run ──

def test_api_run_rechaza_control_chars():
    c = _auth()
    for mal in ('a\nb', 'x\x00y', 'tar\rget'):
        r = c.post('/api/run', json={'module': 'person', 'argument': mal})
        assert r.status_code == 400, repr(mal)
        assert 'control' in r.get_json().get('error', '').lower()


# ── seg #6: _login_attempts se poda (no crece sin limite) ──

def test_login_attempts_prune(monkeypatch):
    now = 1_000_000.0
    ob._login_attempts.clear()
    ob._login_attempts['1.1.1.1'] = [3, now + 100]            # bloqueo vivo -> se queda
    ob._login_attempts['2.2.2.2'] = [5, now - 10]             # recien expirado -> se queda (ventana)
    ob._login_attempts['3.3.3.3'] = [5, now - ob._LOCK_SECONDS - 50]  # ocioso viejo -> se va
    ob._prune_login_attempts(now)
    assert '1.1.1.1' in ob._login_attempts
    assert '2.2.2.2' in ob._login_attempts
    assert '3.3.3.3' not in ob._login_attempts
    ob._login_attempts.clear()


# ── auditoria 2 · MEDIO-1: XSS indirecto (resumen IA, workspace, URLs externas) ──

def _v2_html():
    import pathlib
    return (pathlib.Path(__file__).parent / 'web' / 'v2.html').read_text(encoding='utf-8')


def test_v2_resumen_ia_no_va_crudo_a_innerhtml():
    h = _v2_html()
    # el resumen del LLM y la revision del 2o escudo NO se concatenan a innerHTML
    assert "'+(d.summary||" not in h and "'+d.summary" not in h
    assert "+r.hallazgo+" not in h
    assert "x.textContent=d.summary||d.error||'no response'" in h


def test_v2_datos_externos_escapados():
    h = _v2_html()
    assert "esc(d.workspace||'no workspace')" in h      # nombre de workspace (lo pone el usuario/import)
    assert "esc(MAP_NOTES.webcams||'no cameras')" in h  # nota/error que viene de la API de Windy
    assert "+t+' ('+n+')'" not in h                    # tipo de entidad en chips de filtro
    assert 'src="\'+c.embed+\'"' not in h               # embed de webcam ya no se concatena a HTML
    assert "esc(p.embed)" not in h and "safeUrl(p.embed)" in h   # popup del mapa: esc() solo no frena javascript:


def test_v2_urls_externas_pasan_por_safeurl():
    h = _v2_html()
    assert 'function safeUrl(' in h
    assert 'link.href=a.url;' not in h                 # noticias GDELT: bloquea javascript:
    assert h.count('link.href=safeUrl(a.url)') == 2


# ── auditoria 2 · MEDIO-2: lectura de archivos del host via distrobox ──

from core.validacion import _tool_arg_ok


def test_tool_arg_ok_targets_de_recon_pasan(tmp_path):
    for t in ('example.com', '8.8.8.8', '10.0.0.0/24', 'https://example.com/a/b',
              'd41d8cd98f00b204e9800998ecf8427e', 'octocat'):
        ok, _, final = _tool_arg_ok(t, base=str(tmp_path))
        assert ok and final == t, t


def test_tool_arg_ok_rutas_fuera_de_samples_bloqueadas(tmp_path):
    base = tmp_path / 'samples'; base.mkdir()
    for mal in ('/home/x/.obsidian/vault.key', '/etc/passwd', '../../etc/passwd',
                'sub/../../fuera'):
        ok, motivo, _ = _tool_arg_ok(mal, base=str(base))
        assert not ok and 'samples folder' in motivo, mal
    # relativa = relativa a SAMPLES_DIR: la tool recibe samples/.obsidian/vault.key,
    # NUNCA ~/.obsidian/vault.key (el hueco del guard viejo, que la pasaba tal cual al cwd)
    ok, _, final = _tool_arg_ok('.obsidian/vault.key', base=str(base))
    assert ok and final == str(base / '.obsidian' / 'vault.key')
    # una 'URL' con '..' se trata como ruta y tambien queda confinada a samples
    ok, _, final = _tool_arg_ok('https://x/../../etc', base=str(base))
    assert not ok or final.startswith(str(base) + '/')


def test_tool_arg_ok_symlink_que_escapa_bloqueado(tmp_path):
    base = tmp_path / 'samples'; base.mkdir()
    secreto = tmp_path / 'vault.key'; secreto.write_text('x')
    (base / 'trampa').symlink_to(secreto)
    ok, _, _ = _tool_arg_ok(str(base / 'trampa'), base=str(base))
    assert not ok


def test_tool_arg_ok_muestra_dentro_de_samples_pasa_absoluta(tmp_path):
    base = tmp_path / 'samples'; base.mkdir()
    (base / 'mal.exe').write_text('MZ')
    ok, _, final = _tool_arg_ok('./mal.exe', base=str(base))
    assert ok and final == str(base / 'mal.exe')   # la tool recibe la ruta ya resuelta
    ok, _, final = _tool_arg_ok(str(base / 'mal.exe'), base=str(base))
    assert ok and final == str(base / 'mal.exe')


def test_distrobox_y_kali_no_leen_llave_del_vault(monkeypatch):
    monkeypatch.setattr(ob, '_distro_exists', lambda d: True)
    ejecutado = []
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: ejecutado.append(a) or 'NUNCA')
    fake = {'cat': [{'id': 'strings_r', 'name': 'strings', 'cmd': 'strings {arg} | head'}]}
    llave = ob.HOME + '/.obsidian/vault.key'
    r = ob._distrobox_run('remnux', fake, 'strings_r', llave)
    assert 'error' in r and 'samples folder' in r['error']
    kali_id = next(t['id'] for cat in ob.KALI_TOOLS.values() for t in cat if '{arg}' in t['cmd'])
    r = ob._kali_run(kali_id, llave)
    assert 'error' in r and 'samples folder' in r['error']
    assert ejecutado == []


def test_distrobox_target_normal_sigue_pasando(monkeypatch):
    monkeypatch.setattr(ob, '_distro_exists', lambda d: True)
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: 'OK')
    fake = {'cat': [{'id': 'nm', 'name': 'nmap', 'cmd': 'nmap {arg}'}]}
    r = ob._distrobox_run('parrot', fake, 'nm', 'example.com')
    assert r.get('output') == 'OK' and r['cmd'] == 'nmap example.com'


def test_tool_arg_ok_nombre_suelto_se_busca_en_samples(tmp_path):
    base = tmp_path / 'samples'; base.mkdir()
    (base / 'mal.exe').write_text('MZ')
    ok, _, final = _tool_arg_ok('mal.exe', base=str(base))
    assert ok and final == str(base / 'mal.exe')


# ── auditoria 2 · MEDIO-3: WebSocket PTY exige Origin propio (anti-CSWSH) ──

def test_ws_origin_ok_exige_origin_propio():
    casos = [
        ({'Origin': 'http://127.0.0.1:8767'}, True),
        ({'Origin': 'http://evil.example'}, False),
        ({'Origin': 'http://127.0.0.1:9999'}, False),   # otro puerto = otro origen
        ({}, False),                                    # handshake sin Origin: rechazado
        ({'Origin': 'null'}, False),                    # iframe sandbox / file://
    ]
    for headers, esperado in casos:
        with ob.app.test_request_context('/ws/terminal', base_url='http://127.0.0.1:8767',
                                         headers=headers):
            assert ob._ws_origin_ok() is esperado, headers


def test_ws_terminal_handler_chequea_origin():
    import inspect
    src = inspect.getsource(ob)
    i = src.index("@sock.route('/ws/terminal')")
    assert '_ws_origin_ok()' in src[i:i + 800]


def test_ws_terminal_cross_origin_403_antes_del_upgrade():
    c = _auth()
    r = c.get('/ws/terminal', headers={'Origin': 'http://evil.example'})
    assert r.status_code == 403
    r = c.get('/ws/terminal')                       # sin Origin tambien
    assert r.status_code == 403


def test_csp_permite_lo_que_usa_la_ui_y_nada_mas():
    """Con connect-src 'self' a secas el mapa salia negro en Chromium real (worker
    blob: y tiles bloqueados) y Live TV/webcams no se embebian. Allowlist CERRADA:
    sin comodin https: en connect/frame."""
    csp = _auth().get('/api/status').headers.get('Content-Security-Policy', '')
    d = {p.split()[0]: p.split()[1:] for p in csp.split('; ') if p}
    assert 'blob:' in d['worker-src']                               # worker de MapLibre
    assert 'https://server.arcgisonline.com' in d['connect-src']     # mapa base
    assert 'https://tilecache.rainviewer.com' in d['connect-src']    # radar de lluvia
    assert 'https://www.youtube.com' in d['frame-src']               # Live TV
    assert 'https://webcams.windy.com' in d['frame-src']             # webcams
    for k in ('connect-src', 'frame-src', 'script-src'):
        assert 'https:' not in d[k] and '*' not in d[k], k


def test_ssrf_backslash_cgnat_y_espacios_bloqueados():
    from core.validacion import _public_ip
    for u in ('http://127.0.0.1:9\\@8.8.8.8/', 'http://100.64.1.1/',
              'http://a b@8.8.8.8/', 'http://8.8.8.8\t@127.0.0.1/'):
        assert _public_ip(u) is None, u


def test_pin_host_usa_punycode():
    from core.validacion import pin_host, _pin
    with pin_host('bücher.example', 443, '93.184.216.34'):
        assert ('xn--bcher-kva.example', 443) in _pin.map


def test_recon_rechaza_valores_que_parecen_flags(monkeypatch):
    """'-oN/tmp/pwn' en recon llegaba a nmap como flag; valor vacio daba 500."""
    import obsidian_web as ob
    llamadas = []
    monkeypatch.setattr(ob, 'run_batch', lambda *a, **k: llamadas.append(a) or [])
    c = ob.app.test_client()
    with c.session_transaction() as s:
        s['auth'] = True
    for url in ('/api/v2/recon', '/api/v2/recon_async'):
        for t, v in (('ip', '-oN/tmp/pwn'), ('email', '-a@b.com'), ('domain', '')):
            r = c.post(url, json={'type': t, 'value': v})
            assert r.status_code == 400, (url, t, v, r.status_code)
    assert llamadas == []


def test_login_en_paralelo_respeta_el_bloqueo(monkeypatch):
    """60 contrasenas en paralelo daban 60x401 y el contador quedaba en 1."""
    import obsidian_web as ob
    from concurrent.futures import ThreadPoolExecutor
    ob._login_attempts.clear()
    orig = ob._hash_password
    monkeypatch.setattr(ob, '_hash_password', lambda pw, salt: (__import__('time').sleep(0.05), orig(pw, salt))[1])
    def uno(_):
        return ob.app.test_client().post('/login', data={'password': 'mal'}).status_code
    with ThreadPoolExecutor(20) as ex:
        codigos = list(ex.map(uno, range(30)))
    assert codigos.count(401) <= ob._LOCK_THRESHOLD and 429 in codigos
    ob._login_attempts.clear()


def test_logout_invalida_cookie_copiada():
    import obsidian_web as ob
    c = ob.app.test_client()
    with c.session_transaction() as s:
        s['auth'] = True
        s['epoch'] = ob._epoch()
    assert c.get('/api/v2/workspaces').status_code == 200
    ob._epoch(nuevo=True)                     # = lo que hace /logout
    assert c.get('/api/v2/workspaces').status_code == 401


def test_login_secuencial_bloquea_al_quinto():
    """La poda borraba cada intento sin bloqueo: el lockout nunca se activaba."""
    import obsidian_web as ob
    ob._login_attempts.clear()
    c = ob.app.test_client()
    codigos = [c.post('/login', data={'password': 'mal'}).status_code for _ in range(7)]
    assert codigos[:5] == [401] * 5 and codigos[5:] == [429, 429]
    ob._login_attempts.clear()


def test_fetch_seguro_corta_respuestas_gigantes(monkeypatch):
    import obsidian_web as ob, pytest
    class R:
        status_code = 200; headers = {}
        def iter_content(self, n):
            while True:
                yield b'x' * n
        def close(self): pass
    monkeypatch.setattr(ob, '_public_ip', lambda u: '93.184.216.34')
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: R())
    with pytest.raises(ValueError, match='too large'):
        ob._fetch_seguro('https://example.com/')


def test_static_evidencia_pide_login_y_icono_acotado():
    import obsidian_web as ob
    c = ob.app.test_client()
    assert c.get('/static/ela/x.png').status_code in (302, 401)
    assert c.get('/static/screenshots/x.png').status_code in (302, 401)
    assert c.get('/icon-abc.png').status_code != 500
