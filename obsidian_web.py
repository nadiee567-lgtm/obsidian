"""OBSIDIAN Web — Local OSINT & Security Framework"""
import subprocess, html, requests, json, os, re, threading, time, datetime, socket, hashlib, secrets
import importlib.util, shutil, tempfile, base64, posixpath, contextlib, contextvars, collections
import xml.etree.ElementTree as ET, ipaddress
from urllib.parse import urlparse, urljoin, unquote
from flask import Flask, request, jsonify, Response, stream_with_context, send_from_directory, session, redirect
from werkzeug.exceptions import HTTPException

from core.config import VERSION, HOME, HOME_INIT, CASES_DIR, SAMPLES_DIR, STATIC_DIR, PORT, WORKSPACES_DIR, VIS_FILE as _VIS
from core.validacion import (_NOMBRES_INTERNOS, _validate,
                             _safe_target, _tool_arg_ok, _case_slug, _public_url,
                             _public_ip, _public_url_sin_dns, pin_host)
from core.registro import get_logger
from core.modelo import Store, Entity, valid_type, TYPES, host_tipo, normalize
from core.transforms import REGISTRO, run_by_name, run_with_status, run_recursivo
from core import grafo as _grafo
from core import espejo as _espejo
from core import alcance as _alcance
from core import mapa as _mapa
from core.workspaces import Manager
from core.boveda import Vault
from core.correlacion import correlate, risk_score, load_yaml_rules, exposure_score
from core.ataque import rutas as rutas_ataque
from core import playbooks
from core.identidad import resolver as resolver_identidades, enlazar as enlazar_identidad
from core.reporte import generate_report
from core.monitor import Monitor, snapshot as _snap_estado
from core.notificar import send_ntfy
from core.estado import render_estado
from core.motores import traducir as _motor_query, traducir_todos
from core.tasks import TaskManager
from core.personas import PersonaManager
from core.extraccion import extract_entities
from core import dns_lote
from core import deshacer as _deshacer
from core.persistencia import cambio_en_disco
from core import multiidioma as _ml
import core.ia as ia

log = get_logger()

app   = Flask(__name__,
              static_folder=os.path.join(HOME_INIT, 'obsidian-static'),
              static_url_path='/static')
os.makedirs(CASES_DIR, exist_ok=True)
os.makedirs(STATIC_DIR, exist_ok=True)

# Optional WebSocket support (flask-sock) for the interactive PTY terminal.
try:
    from flask_sock import Sock
    sock = Sock(app)
except Exception:
    sock = None

def _error(message, codigo=400):
    """Consistent JSON error response: {'error': msg, 'code': n}."""
    return jsonify({'error': message, 'code': codigo}), codigo

_ARCHIVOS_DE_ENTRADA = ('obsidian_web.py', os.path.join('core', 'modelo.py'), os.path.join('core', 'validacion.py'))

def _error_de_entrada(e):
    """El fallo nacio leyendo/validando la peticion (la ruta o el modelo) y no dentro de
    persistencia, transforms o red: solo entonces es 422. Antes TODO TypeError/KeyError
    en un POST salia como 'invalid input' y escondia bugs internos."""
    tb = e.__traceback__
    while tb is not None and tb.tb_next is not None:
        tb = tb.tb_next
    return tb is not None and tb.tb_frame.f_code.co_filename.endswith(_ARCHIVOS_DE_ENTRADA)


@app.errorhandler(Exception)
def _manejar_error(e):
    """Any error ends as uniform JSON for /api routes. Unhandled exceptions are
    logged in full server-side, but the client only gets a generic message --
    do not leak the stack trace."""
    if isinstance(e, HTTPException):
        if request.path.startswith('/api/'):
            return _error(e.description or e.name, e.code)
        return e
    log.exception("unhandled error in %s %s", request.method, request.path)
    # campo JSON del tipo equivocado ({"value": 5} donde va texto): es culpa de la entrada,
    # no del servidor -> 400. El traceback queda completo en el log por si fuera un bug real.
    if (request.path.startswith('/api/') and request.method in ('POST', 'PUT', 'DELETE')
            and isinstance(e, (TypeError, AttributeError, ValueError, KeyError)) and request.is_json
            and _error_de_entrada(e)):
        return _error(f'invalid input: {e.__class__.__name__}', 422)   # 422: distinto de las validaciones 400
    if request.path.startswith('/api/'):
        return _error('Internal server error', 500)
    return 'Internal server error', 500

_HERE = os.path.dirname(os.path.abspath(__file__))
_WEB_DIR = os.path.join(_HERE, 'web')
def _load_web(name):
    """Loads a UI file (HTML/JS/CSS) from web/. The front-end lives in files, not
    embedded in the .py. It is read as text: the usual .replace()/.format() still
    apply (no Jinja, which would clash with the CSS braces and the ${} of JS)."""
    with open(os.path.join(_WEB_DIR, name), encoding='utf-8') as _f:
        return _f.read()

if not os.path.exists(os.path.join(STATIC_DIR, _VIS)) and os.path.exists(os.path.join(_HERE, _VIS)):
    shutil.copy(os.path.join(_HERE, _VIS), os.path.join(STATIC_DIR, _VIS))

# MapLibre GL (live map). Served locally like vis.js. Auto-fetch once if missing so a
# fresh install still gets the map; best-effort and non-fatal (the map just won't load).
_MAPLIBRE = {
    # vis.js del grafo: esta en .gitignore, asi que sin esto un clone nuevo no tenia grafo
    'vis-network.min.js': 'https://cdn.jsdelivr.net/npm/vis-network@9.1.9/dist/vis-network.min.js',
    'maplibre-gl.min.js': 'https://cdn.jsdelivr.net/npm/maplibre-gl@5.24.0/dist/maplibre-gl.js',
    'maplibre-gl.css': 'https://cdn.jsdelivr.net/npm/maplibre-gl@5.24.0/dist/maplibre-gl.css',
    'submarine-cables.geojson': 'https://raw.githubusercontent.com/lintaojlu/submarine_cable_information/master/web/public/api/v3/cable/cable-geo.json',
    'land-110m.geojson': 'https://raw.githubusercontent.com/nvkelso/natural-earth-vector/v5.1.2/geojson/ne_110m_land.geojson',   # costas, dominio publico
    'satellite.min.js': 'https://cdn.jsdelivr.net/npm/satellite.js@5.0.0/dist/satellite.min.js',
    'xterm.js': 'https://cdn.jsdelivr.net/npm/xterm@5.3.0/lib/xterm.js',
    'xterm.css': 'https://cdn.jsdelivr.net/npm/xterm@5.3.0/css/xterm.css',
    'xterm-addon-fit.js': 'https://cdn.jsdelivr.net/npm/xterm-addon-fit@0.8.0/lib/xterm-addon-fit.js',
}
for _fn, _url in ({} if os.environ.get('OBSIDIAN_NO_FETCH') else _MAPLIBRE).items():
    _dst = os.path.join(STATIC_DIR, _fn)
    if not os.path.exists(_dst):
        try:
            import urllib.request
            # .part + replace: una descarga cortada ya no queda guardada para siempre
            with urllib.request.urlopen(_url, timeout=15) as _r, open(_dst + '.part', 'wb') as _f:
                shutil.copyfileobj(_r, _f)
            os.replace(_dst + '.part', _dst)
        except Exception:
            pass  # map is optional; UI degrades with a clear message
OLLAMA    = 'http://localhost:11434'
MODEL     = 'qwen2.5:3b'

CONFIG_DIR     = os.path.join(HOME, '.obsidian')
SECRET_KEY_FILE = os.path.join(CONFIG_DIR, 'secret_key')
AUTH_FILE       = os.path.join(CONFIG_DIR, 'auth.json')
os.makedirs(CONFIG_DIR, exist_ok=True)

def _load_secret_key():
    if os.path.exists(SECRET_KEY_FILE):
        with open(SECRET_KEY_FILE) as f: return f.read().strip()
    key = secrets.token_hex(32)
    with open(SECRET_KEY_FILE, 'w') as f: f.write(key)
    os.chmod(SECRET_KEY_FILE, 0o600)
    return key

def _hash_password(pw, salt):
    return hashlib.pbkdf2_hmac('sha256', pw.encode(), salt, 200_000).hex()

def _load_or_create_auth():
    env_pw = os.environ.get('OBSIDIAN_PASSWORD')
    if env_pw:
        salt = secrets.token_bytes(16)
        return {'salt': salt.hex(), 'hash': _hash_password(env_pw, salt)}
    if os.path.exists(AUTH_FILE):
        with open(AUTH_FILE) as f: return json.load(f)
    salt = secrets.token_bytes(16)
    pw = secrets.token_urlsafe(9)
    auth = {'salt': salt.hex(), 'hash': _hash_password(pw, salt)}
    with open(AUTH_FILE, 'w') as f: json.dump(auth, f)
    os.chmod(AUTH_FILE, 0o600)
    print(f"\n[OBSIDIAN] Generated password: {pw}")
    print(f"[OBSIDIAN] Save it -- it is not shown again. To change it: delete {AUTH_FILE} or use OBSIDIAN_PASSWORD=your_key\n")
    return auth

app.secret_key = _load_secret_key()
app.permanent_session_lifetime = datetime.timedelta(days=7)
# Hardening de la cookie de sesion (seg #1/#3). SameSite=Strict: el navegador NO
# manda la cookie en una peticion cross-site, asi que una pagina maliciosa no puede
# dispararle POSTs autenticados al terminal/distro/caso (CSRF). Secure solo si se
# sirve por HTTPS (OBSIDIAN_HTTPS=1); ponerlo siempre romperia el login sobre http
# loopback/LAN, que es el modo por defecto.
app.config.update(
    # sin tope, un POST enorme SIN login se leia entero a memoria (DoS); 64 MB cubre imports de casos
    MAX_CONTENT_LENGTH=int(os.environ.get('OBSIDIAN_MAX_BODY_MB', '64')) * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Strict',
    SESSION_COOKIE_SECURE=(os.environ.get('OBSIDIAN_HTTPS') == '1'),
)
# Perezoso: importar obsidian_web (CLI, tests) NO debe generar e imprimir la password
# del web -- se imprimia una sola vez en la salida de un comando de la CLI y se perdia.
_AUTH = None
def _auth():
    global _AUTH
    if _AUTH is None:
        _AUTH = _load_or_create_auth()
    return _AUTH
_login_attempts = {}
_login_lock = threading.Lock()
_EPOCH_FILE = os.path.join(CONFIG_DIR, 'session_epoch')


def _epoch(nuevo=False):
    """Version de sesion: cambia al hacer logout o al cambiar la contrasena (va atada al
    hash), asi una cookie copiada deja de servir. Antes valia 7 dias pasara lo que pasara."""
    if nuevo or not os.path.exists(_EPOCH_FILE):
        os.makedirs(CONFIG_DIR, exist_ok=True)
        fd = os.open(_EPOCH_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(secrets.token_hex(8))
    with open(_EPOCH_FILE) as f:
        return f.read().strip() + _auth()['hash'][:8]


_LOCK_THRESHOLD = 5
_LOCK_SECONDS   = 300
_PUBLIC_PATHS   = {'/login', '/manifest.json', '/sw.js', '/cert.pem'}
_PUBLIC_PREFIXES = ('/static/', '/icon-', '/api/v2/webhook/')  # webhook verifies its own token

_LOGIN_HTML = _load_web('login.html')

_SAFE_METHODS = {'GET', 'HEAD', 'OPTIONS'}

@app.before_request
def _csrf_origin_guard():
    """Defensa CSRF de segunda capa (ademas de SameSite=Strict). Si una peticion que
    MUTA trae cabecera Origin (todo navegador la manda en POST/PUT/DELETE), su host
    debe coincidir con el Host de la peticion. Una pagina maliciosa en otro origen que
    intente postear al terminal/distro/caso trae un Origin ajeno -> 403. Clientes
    same-origin, curl, el CLI y el webhook no-navegador no mandan Origin -> pasan."""
    if request.path == '/ws/terminal' and not _ws_origin_ok():
        return jsonify({'error': 'cross-origin websocket rejected'}), 403   # antes del upgrade
    if request.method in _SAFE_METHODS:
        return
    origin = request.headers.get('Origin')
    if not origin:
        return
    if not _same_origin(origin):
        return jsonify({'error': 'cross-origin request rejected (CSRF guard)'}), 403

def _same_origin(origin):
    """True si la cabecera Origin apunta a este mismo host:puerto."""
    from urllib.parse import urlparse
    return bool(origin) and urlparse(origin).netloc == request.host

def _ws_origin_ok():
    """Handshake WebSocket (es un GET, el guard CSRF no lo ve). Todo navegador manda
    Origin en el upgrade, asi que aqui es OBLIGATORIO y debe ser el propio: cierra
    Cross-Site WebSocket Hijacking hacia la PTY aunque SameSite fallara."""
    return _same_origin(request.headers.get('Origin'))

def _host_permitido(h):
    """Defensa DNS rebinding: un dominio del atacante que resuelve a 127.0.0.1 llegaba al
    login (y podia bloquearlo o mandar bodies enormes). Se aceptan IPs literales, el
    nombre de esta maquina, localhost, *.ts.net y lo que diga OBSIDIAN_ALLOWED_HOSTS."""
    h = (h or '').lower()
    if h.startswith('['):
        h = h[1:].split(']')[0]
    elif h.count(':') == 1:
        h = h.split(':')[0]
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    extra = {x.strip().lower() for x in os.environ.get('OBSIDIAN_ALLOWED_HOSTS', '').split(',') if x.strip()}
    propio = socket.gethostname().lower()
    return (h in {'localhost', propio, propio + '.local'} | extra or h.endswith('.ts.net')
            or h.endswith('.localhost'))


@app.before_request
def _host_guard():
    if not _host_permitido(request.host):
        return jsonify({'error': 'unknown Host header (DNS rebinding guard) -- set OBSIDIAN_ALLOWED_HOSTS'}), 403


@app.before_request
def _require_auth():
    # /static/ es publico (assets del login), pero ela/ y screenshots/ son evidencia del
    # caso con nombres derivados del objetivo: esas piden login
    # normpath: /static/./ela/x, /x/../static/ela/x y %2e (ya decodificado) se saltaban el chequeo
    ruta = posixpath.normpath(request.path) + ('/' if request.path.endswith('/') else '')
    privado = ruta.startswith(('/static/ela/', '/static/screenshots/')) or ruta in ('/static/ela', '/static/screenshots')
    if not privado and (ruta in _PUBLIC_PATHS or ruta.startswith(_PUBLIC_PREFIXES)):
        return
    # 'epoch' ausente = cookie emitida antes de este cambio (o tests); se acepta
    if session.get('auth') and session.get('epoch', _epoch()) == _epoch():
        return
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Not authenticated'}), 401
    if request.headers.get('Sec-Fetch-Dest', 'document') == 'document' and request.path != '/favicon.ico':
        session['next'] = request.path   # solo paginas: el icono que pide solo el navegador dejaba en un 404 tras entrar
    return redirect('/login')

@app.before_request
def _json_debe_ser_objeto():
    """Toda ruta hace (request.json or {}).get(...): un body JSON valido que no es objeto
    (5, "x", [..]) tronaba con AttributeError -> 500. Se rechaza aqui, una sola vez."""
    if request.method in ('POST', 'PUT', 'DELETE') and request.is_json:
        d = request.get_json(silent=True)
        if request.get_data(cache=True) and not isinstance(d, dict):
            return _error('JSON body must be an object', 400)

_SIN_CASO = {'api_v2_workspaces', 'api_v2_workspace_abrir'}   # funcionan aunque el caso de la pestana ya no exista

@app.before_request
def _elegir_caso():
    """Fija el caso de ESTA peticion. Un caso borrado o inexistente es 410, nunca "el que
    este activo": si no, una pestana vieja escribiria evidencia en el caso de otra."""
    _caso_ctx.set(None)   # el hilo puede atender varias peticiones seguidas
    pedido = unquote(request.headers.get('X-Obsidian-Case') or '') or request.args.get('case')
    if not pedido or request.endpoint in (None, 'static') or request.path.startswith('/api/v2/webhook/'):
        return
    if pedido == '~':     # caso efimero (sin workspace)
        with _almacen_lock:
            if _ws_activo is not None:
                _caso_ctx.set(Caso(_casos.setdefault('', Store()), None))
        return
    slug = _case_slug(pedido)
    if slug and slug == _ws_activo:
        _caso_ctx.set(Caso(_store, slug))
        return
    if not slug or not _gestor.exists(slug):
        return None if request.endpoint in _SIN_CASO else _error(f'case "{pedido}" no longer exists -- open another one', 410)
    with _almacen_lock:
        store = _casos.get(slug)
        if store is None:
            store = _abrir_caso(slug)
        _caso_ctx.set(Caso(store, slug))


@app.teardown_request
def _soltar_caso(_exc=None):
    _caso_ctx.set(None)


# CSP permite inline a proposito: la UI (v2.html) usa <script> inline,
# style="" y onclick= por todas partes; quitarlos seria un refactor grande, no un
# arreglo contenido. Aun asi este CSP bloquea lo que de verdad convierte un XSS en
# algo grave: cargar scripts EXTERNOS, enmarcar la pagina (clickjacking), <object>/
# <embed> y secuestro de <base>. Defensa en profundidad junto al escape de v2.html.
# Allowlist CERRADA de lo que la UI carga de fuera (verificado en Chromium real: con
# connect-src 'self' a secas el mapa salia negro -- tiles y worker bloqueados -- y
# Live TV / webcams no podian embeberse). Nada de comodin https: en connect/frame.
_CSP_TILES  = "https://tilecache.rainviewer.com"   # el mapa base pasa por /api/v2/map/tile
_CSP_FRAMES = "https://www.youtube.com https://www.youtube-nocookie.com https://webcams.windy.com"
_CSP = ("default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "worker-src 'self' blob:; "                 # MapLibre arranca su worker desde un blob:
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob: https:; "
        f"connect-src 'self' {_CSP_TILES}; "          # 'self' cubre tambien ws:// del PTY
        f"frame-src {_CSP_FRAMES}; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'")

@app.after_request
def _security_headers(resp):
    resp.headers.setdefault('Content-Security-Policy', _CSP)
    resp.headers.setdefault('X-Frame-Options', 'DENY')          # clickjacking (navegadores viejos sin CSP)
    resp.headers.setdefault('X-Content-Type-Options', 'nosniff')
    # 'same-origin' y NO 'no-referrer': con no-referrer el navegador manda Origin: null
    # en TODO POST (incluso same-origin) y el guard CSRF lo rechazaba -> el login y
    # cada boton POST daban 403 en Chrome/Brave reales. same-origin conserva el OPSEC
    # (cero Referer hacia sitios externos: el target no se filtra) y da Origin real.
    resp.headers.setdefault('Referrer-Policy', 'same-origin')
    return resp

def _prune_login_attempts(now):
    """Evita que _login_attempts crezca sin limite (DoS de memoria lento, p.ej. un
    atacante distribuido con muchas IPs). Quita entradas ya ociosas (sin bloqueo
    activo y mas viejas que la ventana de bloqueo) y, como tope duro, si el dict
    sigue enorme deja solo las entradas con bloqueo vivo."""
    # v = [intentos, bloqueado_hasta, ultimo_intento]. Antes se media solo contra
    # bloqueado_hasta, que vale 0 sin bloqueo: cada intento fallido se podaba en el
    # siguiente request, el contador nunca llegaba a 5 y el bloqueo NUNCA se activaba.
    for ip in [ip for ip, v in _login_attempts.items()
               if now >= v[1] and now - max(v[1], v[-1]) > _LOCK_SECONDS]:
        _login_attempts.pop(ip, None)
    if len(_login_attempts) > 2048:
        for ip in [ip for ip, v in _login_attempts.items() if now >= v[1]]:
            _login_attempts.pop(ip, None)

@app.route('/login', methods=['GET', 'POST'])
def login():
    ip = request.remote_addr
    now = time.time()
    with _login_lock:
        _prune_login_attempts(now)
        intentos, bloqueado_hasta = _login_attempts.get(ip, [0, 0])[:2]
        if now < bloqueado_hasta:
            err = f'<div class="err">Too many attempts. Wait {int(bloqueado_hasta - now)}s.</div>'
            return _LOGIN_HTML.format(error_html=err), 429
        if request.method == 'POST':
            # el intento se cuenta ANTES de hashear: 60 en paralelo ya no pasan todos
            intentos += 1
            _login_attempts[ip] = [intentos, now + _LOCK_SECONDS if intentos >= _LOCK_THRESHOLD else 0, now]
    if request.method == 'POST':
        pw = request.form.get('password', '')
        salt = bytes.fromhex(_auth()['salt'])
        if secrets.compare_digest(_hash_password(pw, salt), _auth()['hash']):
            dest = session.get('next', '/')
            session.clear()
            session['auth'] = True
            session['epoch'] = _epoch()
            session.permanent = True
            with _login_lock:
                _login_attempts.pop(ip, None)
            if not dest.startswith('/') or dest.startswith('//'):
                dest = '/'
            return redirect(dest)
        return _LOGIN_HTML.format(error_html='<div class="err">Incorrect password</div>'), 401
    return _LOGIN_HTML.format(error_html='')

@app.route('/logout')
def logout():
    session.clear()
    _epoch(nuevo=True)   # invalida tambien copias de la cookie
    return redirect('/login')


SESSION = requests.Session()
SESSION.headers.update({'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0'})

# Resiliencia de red (responde a la critica "wrapper fragil"): reintento con
# BACKOFF EXPONENCIAL + respeto de Retry-After en fallos transitorios (429 de
# ip-api/crt.sh, 5xx). Antes un 429 se traducia a "0 resultados"; ahora la
# SESSION espera lo que pida la fuente y reintenta. Se monta UNA vez y lo heredan
# los ~60 SESSION.get/post sin tocar un solo call-site. Por defecto Retry solo
# reintenta metodos idempotentes (GET), nunca POST (no re-enviar formularios).
# raise_on_status=False: si tras los reintentos sigue fallando, devuelve la
# respuesta normal para que el call-site la maneje como siempre (r.ok / status).
try:
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
    class _RetryAcotado(Retry):
        # Retry-After lo fija el servidor: sin tope, un "3600" dormia el hilo una hora
        def get_retry_after(self, response):
            seg = super().get_retry_after(response)
            return min(seg, 10) if seg else seg
    # read=0: un read timeout es un servidor lento; reintentarlo solo triplica la espera
    # (Wayback CDX: 20s -> 62s por recon). connect y 429/5xx si se reintentan.
    _RETRY = _RetryAcotado(total=3, connect=2, read=0, backoff_factor=0.6,
                           status_forcelist=(429, 500, 502, 503, 504),
                           respect_retry_after_header=True, raise_on_status=False)
    _RETRY_ADAPTER = HTTPAdapter(max_retries=_RETRY)
    SESSION.mount('http://', _RETRY_ADAPTER)
    SESSION.mount('https://', _RETRY_ADAPTER)
    # GDELT exige 1 req/5s: reintentar su 429 en segundos solo alarga el baneo y
    # bloqueaba el briefing ~40s por pais. Mismo SESSION (proxies/Tor intactos), sin retry.
    SESSION.mount('https://api.gdeltproject.org', HTTPAdapter(max_retries=0))
except Exception as _e:
    log.warning("no se pudo montar backoff/retry en SESSION: %s", _e)


_store = Store()

_gestor = Manager(WORKSPACES_DIR)
_ws_activo = None

# ── Caso de la peticion ──────────────────────────────────────────────────────
# Cada pestana dice en que caso trabaja (cabecera X-Obsidian-Case, o ?case= en enlaces y
# SSE, que no pueden mandar cabeceras). Sin eso vale el caso por defecto: _store/_ws_activo.
Caso = collections.namedtuple('Caso', 'store ws')
_casos: dict = {}            # slug ('' = efimero) -> Store abierto
_caso_ctx = contextvars.ContextVar('obsidian_caso', default=None)

def _st():
    c = _caso_ctx.get()
    return _store if c is None else c.store

def _ws():
    c = _caso_ctx.get()
    return _ws_activo if c is None else c.ws

@contextlib.contextmanager
def _en_caso(caso):
    """Trabaja sobre `caso` en este hilo (monitor). None = el caso por defecto."""
    marca = _caso_ctx.set(caso)
    try:
        yield
    finally:
        _caso_ctx.reset(marca)

_boveda = Vault(os.path.join(HOME, '.obsidian'))

SYSTEM = """You are OBSIDIAN AI, an OSINT intelligence analysis engine.
ROLE: Expert analyst. Correlate data, find patterns, generate actionable conclusions.
RULES: NEVER fabricate data. Be direct and technical. Use [!] critical, [+] positive, [-] negative.
Always respond in English."""


# herramientas que no tocan la red: unicas permitidas con el kill-switch encendido
_OFFLINE_TOOLS = {'exiftool', 'tesseract', 'yara', 'which', 'file', 'strings'}


def _bloqueo_directo(tool):
    """nmap/dig/sherlock... abren sus propios sockets sin pasar por Tor/proxy: con el
    kill-switch ON, o con el modo anonimo/proxy activo, saldrian desde la IP real.
    Devuelve el motivo del bloqueo o ''."""
    if os.path.basename(tool) in _OFFLINE_TOOLS:
        return ''
    if _OPSEC.get('killswitch'):
        return f'OPSEC kill-switch: {os.path.basename(tool)} would go out directly (no Tor/proxy) -- blocked'
    if SESSION.proxies:
        return f'OPSEC: anonymous/proxy mode is on and {os.path.basename(tool)} would go out directly with your real IP -- blocked'
    return ''


def run_tool(argv, timeout=25, stdin=None, discard_stderr=False):
    """Runs a tool WITHOUT a shell: argv is a list, not a string. Closes
    metacharacter injection (;, |, `, $()...) because it never passes through a
    shell interpreter. To ALSO close argument injection (a value starting with
    '-' is read as a flag), validate the target by type with _validate() BEFORE
    calling here.

    This is how transforms and tools run external commands -- no shell=True here. The
    one deliberate exception is the loopback-gated web terminal (search 'deliberate
    shell=True'), which runs what the analyst types. A few pentest tools are shell pipelines by design (echo | tool,
    tool | head): those pass the pipeline as an explicit run_tool(['bash','-c',
    pipeline]) with an arg already checked by _safe_target(), so the shell is
    localized and auditable, not a blanket helper.

    discard_stderr=True mirrors the old `2>/dev/null`: stderr is dropped and only
    stdout is returned (for tools like dig/whois that are noisy on stderr).
    """
    if argv and _bloqueo_directo(argv[0]):
        return f'[Error: {_bloqueo_directo(argv[0])}]'
    try:
        stderr = subprocess.DEVNULL if discard_stderr else subprocess.STDOUT
        r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=stderr, text=True,
                           timeout=timeout, cwd=HOME, env={**os.environ, 'HOME': HOME, 'PYTHONUNBUFFERED': '1'},
                           input=stdin)
        return (r.stdout or '').strip() or '(no output)'
    except subprocess.TimeoutExpired as e:   # con lo que ya habia impreso: un sherlock cortado traia hallazgos
        parcial = e.stdout or ''
        if isinstance(parcial, bytes):
            parcial = parcial.decode('utf-8', 'replace')
        return f'[Timeout {timeout}s]\n{parcial.strip()}'.strip()
    except FileNotFoundError:
        return f'[Error: {argv[0] if argv else "?"} not found]'
    except Exception as e:
        return f'[Error: {e}]'

def _check_tool(out):
    """run_tool devuelve los fallos como texto ([Timeout], [Error], traceback de un
    wrapper roto). Para un transform eso NO es "sin resultados": se convierte en error."""
    head = (out or '')[:400]
    if head.startswith(('[Timeout', '[Error:')) or "can't open file" in head \
            or 'Traceback (most recent call last)' in head:
        head = head.splitlines()[0] if head.startswith('[Timeout') else head[:200]
        raise RuntimeError(f'tool failed -- did NOT run properly: {head}')
    return out

_FETCH_MAX = 25 * 2**20

_CHARSETS = re.compile(rb"""<meta[^>]{0,200}?charset\s*=\s*["']?\s*(utf-?8|iso-8859-\d+|windows-125\d|shift_jis|euc-(?:jp|kr)|
                           gbk|gb2312|gb18030|big5|koi8-[ru])\b""", re.I | re.X)

def _letras(r):
    """Without a charset header, requests reads any page as Latin-1 ('MÃ©xico'). Do what a
    browser does: the page's <meta charset>, else UTF-8, else Windows-1252."""
    if 'charset' in r.headers.get('content-type', '').lower():
        return
    m = _CHARSETS.search(r._content[:4096])
    if m:
        r.encoding = m.group(1).decode()
        return
    try:
        r._content.decode('utf-8')
        r.encoding = 'utf-8'
    except UnicodeDecodeError:
        r.encoding = 'cp1252'


def _ips_de(host):
    """Las IPs de un host, para las exclusiones por IP del alcance. Por Tor/proxy no se pregunta (fuga DNS)."""
    if SESSION.proxies:
        return []
    try:
        return sorted({x[4][0] for x in socket.getaddrinfo(host, None)})
    except OSError:   # no resuelve: tampoco habra a quien contactar
        return []

_alcance.resolver = _ips_de


def _fetch_seguro(url, timeout=10, stream=False, max_redirs=3, verify=True, headers=None, method='GET'):
    """GET that closes SSRF: validates that EVERY hop points to a public IP. It
    follows redirects manually and revalidates each one (a public site can
    redirect to 169.254.169.254). Raises ValueError if any destination is internal.

    Also closes DNS rebinding (seg #4): each hop is resolved + validated ONCE and
    the connection is PINNED to that public IP, so DNS can't swap in a private IP
    between the check and the socket connect (TOCTOU). The URL is unchanged, so TLS
    SNI and certificate verification still use the real hostname."""
    if '://' not in url:   # un host a secas: los sitios viejos solo tienen http
        resto = dict(timeout=timeout, stream=stream, max_redirs=max_redirs, verify=verify, headers=headers, method=method)
        try:
            return _fetch_seguro('https://' + url, **resto)
        except requests.ConnectionError as _e:
            try:
                return _fetch_seguro('http://' + url, **resto)
            except requests.RequestException:
                raise _e from None
    for _ in range(max_redirs + 1):
        _alcance.exigir_url(url)   # tambien cada redireccion
        p = urlparse(url)
        port = p.port or (443 if p.scheme == 'https' else 80)
        if SESSION.proxies:
            # por Tor/proxy: NO resolver localmente (fuga DNS); el proxy resuelve
            if not _public_url_sin_dns(url):
                raise ValueError('URL blocked (SSRF): internal/private network or disallowed scheme')
            fijar = contextlib.nullcontext()
        else:
            if _sin_dns(p.hostname):
                raise requests.ConnectionError(f'{p.hostname} does not resolve (no such name in DNS)')
            ip = _public_ip(url)
            if ip is None:
                raise ValueError('URL blocked (SSRF): internal/private network or disallowed scheme')
            fijar = pin_host(p.hostname, port, ip)
        with fijar:
            kw = dict(timeout=timeout, stream=True, allow_redirects=False, verify=verify)
            if headers:
                kw['headers'] = headers
            r = SESSION.get(url, **kw) if method == 'GET' else SESSION.request(method, url, **kw)
        if r.status_code in (301, 302, 303, 307, 308) and r.headers.get('Location'):
            r.close()
            url = urljoin(url, r.headers['Location'])
            continue
        if not stream:   # tope: un objetivo hostil mandaba 80 MB y se cargaban enteros
            with (contextlib.nullcontext() if SESSION.proxies else pin_host(p.hostname, port, ip)):
                datos = b''
                for trozo in r.iter_content(65536):
                    datos += trozo
                    if len(datos) > _FETCH_MAX:
                        r.close()
                        raise ValueError(f'response too large (> {_FETCH_MAX // 2**20} MB)')
            r._content = datos
            _letras(r)
        return r
    raise ValueError('Too many redirects')

# ── ip-api.com con caché TTL (trans #3) ──────────────────────────────────────
# El mismo IP lo consultan geo_ip e ip_reputation (y el flujo legacy), y re-correr
# un caso repetía cada lookup -> eso es lo que dispara el límite keyless de ip-api
# (45 req/min) y el ban. Una caché de 1h por IP, pidiendo TODOS los campos una vez,
# colapsa esas N llamadas en una. Un fallo de FUENTE (HTTP/transporte) se propaga
# (el runner lo marca 'error', no 'objetivo limpio'); un 'fail' legítimo (IP
# reservada/privada) se devuelve tal cual. Solo se cachean lookups exitosos.
_ipapi_cache: dict = {}
_IPAPI_TTL = 3600
_ipapi_lock = threading.Lock()
_IPAPI_FIELDS = ('status,message,country,countryCode,regionName,city,'
                 'isp,org,as,asname,lat,lon,mobile,proxy,hosting')

def _ipapi_get(ip):
    now = time.time()
    with _ipapi_lock:
        hit = _ipapi_cache.get(ip)
        if hit and now - hit[0] < _IPAPI_TTL:
            return hit[1]
    r = SESSION.get(f'http://ip-api.com/json/{ip}?fields={_IPAPI_FIELDS}', timeout=8)
    if r.status_code != 200:
        raise RuntimeError(f'ip-api HTTP {r.status_code}')
    d = r.json()
    if d.get('status') == 'success':
        with _ipapi_lock:
            _ipapi_cache[ip] = (now, d)
    return d

def _which(cmd):
    return subprocess.run(['which',cmd], capture_output=True).returncode == 0




def _get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception: return '127.0.0.1'

def _tailscale_ip():
    """Tailscale IP (100.64.0.0/10) if the mesh is up, else None."""
    try:
        out = subprocess.run(['tailscale', 'ip', '-4'], capture_output=True,
                             text=True, timeout=3)
        ip = (out.stdout or '').strip().splitlines()[0].strip() if out.stdout else ''
        return ip if ip.startswith('100.') else None
    except Exception:
        return None





















KALI_TOOLS = {
    'recon': [
        {'id':'nmap',         'name':'nmap',         'desc':'Scan ports and services',               'cmd':'nmap -sT -sV --open {arg}',               'placeholder':'IP or domain'},
        {'id':'nmap_full',    'name':'nmap full',    'desc':'Full scan with versions and scripts',   'cmd':'nmap -sT -sV -sC {arg}',                  'placeholder':'IP or domain'},
        {'id':'harvester',    'name':'theHarvester', 'desc':'Emails and subdomains from OSINT',      'cmd':'theHarvester -d {arg} -b google,bing,duckduckgo', 'placeholder':'domain.com'},
        {'id':'whatweb',      'name':'whatweb',      'desc':'Detect website technologies',           'cmd':'whatweb {arg}',                            'placeholder':'http://target.com'},
        {'id':'wafw00f',      'name':'wafw00f',      'desc':'Detect WAF firewall',                   'cmd':'wafw00f {arg}',                            'placeholder':'http://target.com'},
        {'id':'dmitry',       'name':'dmitry',       'desc':'Full domain reconnaissance',            'cmd':'dmitry -winsepfb {arg}',                   'placeholder':'domain.com'},
        {'id':'whois_kali',   'name':'whois',        'desc':'Domain registration info',              'cmd':'whois {arg}',                              'placeholder':'domain.com'},
        {'id':'dig_kali',     'name':'dig',          'desc':'Full DNS queries',                      'cmd':'dig {arg} ANY',                            'placeholder':'domain.com'},
    ],
    'web': [
        {'id':'nikto',        'name':'nikto',        'desc':'Scan web vulnerabilities',              'cmd':'nikto -h {arg}',                           'placeholder':'http://target.com'},
        {'id':'gobuster',     'name':'gobuster',     'desc':'Directory brute force',                 'cmd':'gobuster dir -u {arg} -w /usr/share/wordlists/dirb/common.txt -q', 'placeholder':'http://target.com'},
        {'id':'dirb',         'name':'dirb',         'desc':'Find hidden directories',               'cmd':'dirb {arg}',                               'placeholder':'http://target.com'},
        {'id':'sqlmap',       'name':'sqlmap',       'desc':'Detect SQL injection',                  'cmd':'sqlmap -u {arg} --batch --dbs',            'placeholder':'http://target.com/page?id=1'},
        {'id':'wfuzz',        'name':'wfuzz',        'desc':'Advanced web fuzzing',                  'cmd':'wfuzz -c -w /usr/share/wordlists/dirb/common.txt {arg}/FUZZ', 'placeholder':'http://target.com'},
    ],
    'passwords': [
        {'id':'hashid',       'name':'hashid',       'desc':'Identify hash type',                    'cmd':'hashid {arg}',                             'placeholder':'paste hash here'},
        {'id':'john',         'name':'john',         'desc':'Crack hash with rockyou',               'cmd':'f=$(mktemp) && echo {arg} > "$f" && john "$f" --wordlist=/usr/share/wordlists/rockyou.txt; rm -f "$f"', 'placeholder':'paste hash here'},
        {'id':'hashcat_md5',  'name':'hashcat MD5',  'desc':'Crack MD5 hash',                        'cmd':'hashcat -m 0 -a 0 {arg} /usr/share/wordlists/rockyou.txt --force', 'placeholder':'MD5 hash'},
        {'id':'hashcat_sha1', 'name':'hashcat SHA1', 'desc':'Crack SHA1 hash',                       'cmd':'hashcat -m 100 -a 0 {arg} /usr/share/wordlists/rockyou.txt --force', 'placeholder':'SHA1 hash'},
        {'id':'crunch',       'name':'crunch',       'desc':'Generate custom wordlist',              'cmd':'crunch {arg} | head -50',                  'placeholder':'6 8 abc123'},
        {'id':'cewl',         'name':'cewl',         'desc':'Wordlist from website',                 'cmd':'cewl {arg} -d 2 -m 5',                     'placeholder':'http://target.com'},
    ],
    'forensics': [
        {'id':'binwalk',      'name':'binwalk',      'desc':'Analyze firmware/binaries',             'cmd':'binwalk {arg}',                            'placeholder':'file (in ~/obsidian-samples)'},
        {'id':'exiftool_k',   'name':'exiftool',     'desc':'File metadata extractor',               'cmd':'exiftool {arg}',                           'placeholder':'image.jpg (in ~/obsidian-samples)'},
        {'id':'strings_cmd',  'name':'strings',      'desc':'Extract strings from binaries',         'cmd':'strings {arg} | head -100',                'placeholder':'binary (in ~/obsidian-samples)'},
        {'id':'file_cmd',     'name':'file',         'desc':'Identify file type',                    'cmd':'file {arg}',                               'placeholder':'file (in ~/obsidian-samples)'},
        {'id':'steghide_ext', 'name':'steghide',     'desc':'Extract hidden data from image',        'cmd':'steghide extract -sf {arg} -p ""',         'placeholder':'image.jpg (in ~/obsidian-samples)'},
    ],
    'exploits': [
        {'id':'searchsploit', 'name':'searchsploit', 'desc':'Search exploits in ExploitDB',          'cmd':'searchsploit {arg}',                       'placeholder':'apache 2.4 or wordpress 5.0'},
        {'id':'msfvenom_lin', 'name':'msfvenom Linux','desc':'Generate Linux reverse shell payload', 'cmd':'msfvenom -p linux/x86/shell_reverse_tcp LHOST=127.0.0.1 LPORT=4444 -f elf 2>&1 | head -5', 'placeholder':'(no argument needed)'},
    ],
    'network': [
        {'id':'netstat_k',    'name':'netstat',      'desc':'Active network connections',            'cmd':'ss -tulnp',                                'placeholder':'(no argument needed)'},
        {'id':'arp_scan',     'name':'arp-scan',     'desc':'Discover hosts on local network',       'cmd':'arp-scan {arg}',                           'placeholder':'192.168.1.0/24'},
        {'id':'nc_banner',    'name':'netcat banner','desc':'Grab service banner',                   'cmd':'nc -w3 {arg}',                             'placeholder':'IP port (e.g. 192.168.1.1 80)'},
    ],
}

PARROT_TOOLS = {
    'anonymity': [
        {'id':'anonsurf_start', 'name':'anonsurf start', 'desc':'Route ALL traffic through Tor',    'cmd':'anonsurf start',                           'placeholder':'(no argument needed)'},
        {'id':'anonsurf_stop',  'name':'anonsurf stop',  'desc':'Disable Tor anonymity',            'cmd':'anonsurf stop',                            'placeholder':'(no argument needed)'},
        {'id':'anonsurf_ip',    'name':'my anon IP',     'desc':'Show current public IP via Tor',   'cmd':'anonsurf myip',                            'placeholder':'(no argument needed)'},
    ],
    'osint': [
        {'id':'spiderfoot',     'name':'spiderfoot',     'desc':'Full automated OSINT',             'cmd':'spiderfoot -s {arg} -m all -q 2>&1 | head -80', 'placeholder':'domain.com or IP'},
        {'id':'masscan',        'name':'masscan',        'desc':'Ultra-fast port scanner',          'cmd':'masscan {arg} -p1-1024 --rate=500 2>&1',   'placeholder':'192.168.1.0/24'},
        {'id':'amass',          'name':'amass',          'desc':'Advanced subdomain enumeration',   'cmd':'amass enum -passive -d {arg} 2>&1 | head -50', 'placeholder':'domain.com'},
    ],
    'wifi': [
        {'id':'wifite',         'name':'wifite',         'desc':'Automated WiFi auditing',          'cmd':'wifite --kill --all 2>&1 | head -40',      'placeholder':'(no argument needed)'},
        {'id':'wifiphisher',    'name':'wifiphisher',    'desc':'Advanced evil twin attack',        'cmd':'wifiphisher --essid {arg} 2>&1 | head -30', 'placeholder':'WiFi network name'},
    ],
    'passwords': [
        {'id':'crunch_p',       'name':'crunch',         'desc':'Generate custom wordlist',         'cmd':'crunch {arg} | head -100',                 'placeholder':'6 8 abc123'},
        {'id':'cewl_p',         'name':'cewl',           'desc':'Wordlist from website',            'cmd':'cewl {arg} -d 2 -m 5',                     'placeholder':'http://target.com'},
        {'id':'medusa',         'name':'medusa',         'desc':'Network service brute force',      'cmd':'medusa -h {arg} -M ssh 2>&1 | head -30',   'placeholder':'IP user'},
    ],
    'forensics': [
        {'id':'faraday_p',      'name':'faraday',        'desc':'Vulnerability management dashboard','cmd':'faraday-server --port 5985 &',             'placeholder':'(no argument needed)'},
        {'id':'autopsy_p',      'name':'autopsy',        'desc':'Full forensic suite with GUI',     'cmd':'autopsy',                                  'placeholder':'(no argument needed)'},
    ],
}

REMNUX_TOOLS = {
    'malware': [
        {'id':'capa',           'name':'capa',           'desc':'Detect malware capabilities',      'cmd':'capa {arg}',                               'placeholder':'malware.exe (in ~/obsidian-samples)'},
        {'id':'manalyze',       'name':'manalyze',       'desc':'Analyze PE binary for malware',    'cmd':'manalyze {arg}',                           'placeholder':'malware.exe (in ~/obsidian-samples)'},
        {'id':'peframe',        'name':'peframe',        'desc':'PE file internal structure',       'cmd':'peframe {arg}',                            'placeholder':'malware.exe (in ~/obsidian-samples)'},
        {'id':'speakeasy',      'name':'speakeasy',      'desc':'Emulate malware without running',  'cmd':'f=$(mktemp --suffix=.json) && speakeasy -t {arg} -o "$f" && cat "$f"; rm -f "$f"', 'placeholder':'malware.exe (in ~/obsidian-samples)'},
        {'id':'flarestrings',   'name':'flarestrings',   'desc':'Smart string extraction from malware','cmd':'flarestrings {arg}',                    'placeholder':'malware.exe (in ~/obsidian-samples)'},
    ],
    'documents': [
        {'id':'olevba',         'name':'olevba',         'desc':'Extract VBA macros from Office docs','cmd':'olevba {arg}',                           'placeholder':'document.doc (in ~/obsidian-samples)'},
        {'id':'oledump',        'name':'oledump',        'desc':'Analyze internal OLE structure',   'cmd':'oledump.py {arg}',                         'placeholder':'document.doc (in ~/obsidian-samples)'},
        {'id':'mraptor',        'name':'mraptor',        'desc':'Detect malicious macros',          'cmd':'mraptor {arg}',                            'placeholder':'document.doc (in ~/obsidian-samples)'},
        {'id':'vmonkey',        'name':'vmonkey',        'desc':'Emulate VBA macros safely',        'cmd':'vmonkey {arg}',                            'placeholder':'document.doc (in ~/obsidian-samples)'},
        {'id':'pdfid',          'name':'pdfid',          'desc':'Detect dangerous elements in PDF', 'cmd':'pdfid.py {arg}',                           'placeholder':'document.pdf (in ~/obsidian-samples)'},
        {'id':'pdfparser',      'name':'pdf-parser',     'desc':'Full PDF structure analysis',      'cmd':'pdf-parser.py {arg}',                      'placeholder':'document.pdf (in ~/obsidian-samples)'},
        {'id':'peepdf',         'name':'peepdf',         'desc':'Deep analysis of malicious PDFs',  'cmd':'peepdf -f {arg}',                          'placeholder':'document.pdf (in ~/obsidian-samples)'},
    ],
    'analysis': [
        {'id':'vol3',           'name':'volatility3',    'desc':'RAM memory dump analysis',         'cmd':'vol3 -f {arg} windows.pslist 2>&1 | head -50', 'placeholder':'memory.raw (in ~/obsidian-samples)'},
        {'id':'binwalk_r',      'name':'binwalk',        'desc':'Analyze and extract firmware',     'cmd':'binwalk {arg}',                            'placeholder':'file.bin (in ~/obsidian-samples)'},
        {'id':'yara',           'name':'yara-rules',     'desc':'Detect malware families with YARA','cmd':'yara-rules /etc/yara/ {arg} 2>&1 | head -30', 'placeholder':'malware.exe (in ~/obsidian-samples)'},
        {'id':'strings_r',      'name':'strings',        'desc':'Extract text from any binary',     'cmd':'strings {arg} | grep -E "http|cmd|pass|key|token" | head -50', 'placeholder':'file (in ~/obsidian-samples)'},
        {'id':'exiftool_r',     'name':'exiftool',       'desc':'Full metadata from any file',      'cmd':'exiftool {arg}',                           'placeholder':'file (in ~/obsidian-samples)'},
    ],
    'crypto': [
        {'id':'xortool',        'name':'xortool',        'desc':'Analyze and decrypt XOR data',     'cmd':'xortool {arg}',                            'placeholder':'file.bin (in ~/obsidian-samples)'},
        {'id':'chepy',          'name':'chepy',          'desc':'Crypto ops: base64, hex, etc.',    'cmd':'chepy {arg} b64_decode str_to_hex',        'placeholder':'text or file'},
        {'id':'trid',           'name':'trid',           'desc':'Identify real file type',          'cmd':'trid {arg}',                               'placeholder':'file (in ~/obsidian-samples)'},
    ],
}

BLACKARCH_TOOLS = {
    'recon': [
        {'id':'nmap',        'name':'nmap',        'desc':'Port and service scanner',                    'cmd':'nmap -sT -sV --open {arg}',                       'placeholder':'IP or domain'},
        {'id':'rustscan',    'name':'rustscan',    'desc':'Ultrafast scanner, passes results to nmap',   'cmd':'rustscan -a {arg} -- -sV -sC',                    'placeholder':'IP or range'},
        {'id':'masscan',     'name':'masscan',     'desc':'Mass scan millions of IPs per second',        'cmd':'masscan {arg} -p1-65535 --rate=1000',             'placeholder':'IP or CIDR'},
        {'id':'amass',       'name':'amass',       'desc':'Subdomain enumeration and ASN mapping',       'cmd':'amass enum -d {arg}',                             'placeholder':'domain.com'},
        {'id':'subfinder',   'name':'subfinder',   'desc':'Passive subdomain discovery',                 'cmd':'subfinder -d {arg}',                              'placeholder':'domain.com'},
        {'id':'dnsx',        'name':'dnsx',        'desc':'Mass DNS resolution with response filtering', 'cmd':'echo {arg} | dnsx -a -resp',                      'placeholder':'domain.com'},
        {'id':'httpx',       'name':'httpx',       'desc':'HTTP probing with tech detection',            'cmd':'echo {arg} | httpx-pd -title -tech-detect -sc',   'placeholder':'domain.com'},
    ],
    'web': [
        {'id':'gobuster',    'name':'gobuster',    'desc':'Directory and file brute force',              'cmd':'gobuster dir -u {arg} -w /usr/share/wordlists/dirb/common.txt', 'placeholder':'https://target.com'},
        {'id':'ffuf',        'name':'ffuf',        'desc':'Fast web fuzzer with filters',                'cmd':'ffuf -u {arg}/FUZZ -w /usr/share/wordlists/dirb/common.txt -mc 200,301,302', 'placeholder':'https://target.com'},
        {'id':'feroxbuster', 'name':'feroxbuster', 'desc':'Recursive auto fuzzer (Rust)',                'cmd':'feroxbuster -u {arg} -w /usr/share/wordlists/dirb/common.txt', 'placeholder':'https://target.com'},
        {'id':'nuclei',      'name':'nuclei',      'desc':'Vulnerability scanner using templates',       'cmd':'nuclei -u {arg} -severity medium,high,critical',  'placeholder':'https://target.com'},
        {'id':'sqlmap',      'name':'sqlmap',      'desc':'Automated SQL injection detection',           'cmd':'sqlmap -u {arg} --dbs --batch --level=2',          'placeholder':'https://target.com/page?id=1'},
    ],
    'passwords': [
        {'id':'hashcat',     'name':'hashcat',     'desc':'GPU/CPU hash cracker — all modes',            'cmd':'hashcat -m 0 {arg} /opt/wordlists/rockyou.txt',   'placeholder':'hash.txt or hash value'},
        {'id':'john',        'name':'john',        'desc':'John the Ripper — hashes and files',          'cmd':'john --wordlist=/opt/wordlists/rockyou.txt {arg}', 'placeholder':'hash.txt'},
    ],
    'windows': [
        {'id':'cme_smb',     'name':'crackmapexec smb',   'desc':'SMB recon and attack on AD',          'cmd':'cme smb {arg} --shares',                          'placeholder':'IP or 192.168.1.0/24'},
        {'id':'cme_ldap',    'name':'crackmapexec ldap',  'desc':'LDAP enumeration on Active Directory','cmd':'cme ldap {arg} -u "" -p "" --users',              'placeholder':'domain-controller-IP'},
        {'id':'evil_winrm',  'name':'evil-winrm',         'desc':'WinRM shell for Windows targets',     'cmd':'evil-winrm -i {arg} -u Administrator',            'placeholder':'target-IP'},
        {'id':'responder',   'name':'responder',          'desc':'LLMNR/NBT-NS poisoning — capture hashes','cmd':'sudo responder -I eth0 -wv',                  'placeholder':'(run on local network)'},
        {'id':'psexec',      'name':'impacket-psexec',    'desc':'Remote exec via SMB with credentials','cmd':'impacket-psexec {arg}',                           'placeholder':'domain/user:pass@IP'},
        {'id':'secretsdump', 'name':'secretsdump',        'desc':'Dump SAM, LSA, NTDS.dit remotely',   'cmd':'impacket-secretsdump {arg}',                      'placeholder':'domain/user:pass@IP'},
    ],
    'wireless': [
        {'id':'airmon',      'name':'airmon-ng',   'desc':'Enable monitor mode on WiFi adapter',        'cmd':'sudo airmon-ng start {arg}',                      'placeholder':'wlan0'},
        {'id':'airodump',    'name':'airodump-ng', 'desc':'Capture WiFi packets and handshakes',        'cmd':'sudo airodump-ng {arg}',                          'placeholder':'wlan0mon'},
        {'id':'aircrack',    'name':'aircrack-ng', 'desc':'Crack WPA/WEP captured handshakes',          'cmd':'aircrack-ng -w /opt/wordlists/rockyou.txt {arg}', 'placeholder':'capture.cap'},
    ],
    'forensics': [
        {'id':'volatility',  'name':'volatility3', 'desc':'RAM memory forensics analysis',              'cmd':'vol -f {arg} windows.pslist',                     'placeholder':'memory.dmp (in ~/obsidian-samples)'},
        {'id':'vol_netscan', 'name':'vol netscan', 'desc':'Network connections from memory dump',       'cmd':'vol -f {arg} windows.netscan',                    'placeholder':'memory.dmp (in ~/obsidian-samples)'},
        {'id':'vol_cmdline', 'name':'vol cmdline', 'desc':'Command lines executed from memory',         'cmd':'vol -f {arg} windows.cmdline',                    'placeholder':'memory.dmp (in ~/obsidian-samples)'},
    ],
}

_DISTRO_CACHE = {'t': 0.0, 'names': set()}


def _distro_exists(distro):
    """True if a distrobox container with that name exists (cached 30s)."""
    now = time.time()
    if now - _DISTRO_CACHE['t'] > 30:
        try:
            out = run_tool(['distrobox', 'list'], timeout=10)
        except Exception:
            out = ''
        names = set()
        for ln in out.splitlines()[1:]:
            parts = [p.strip() for p in ln.split('|')]
            if len(parts) >= 2 and parts[1]:
                names.add(parts[1].lower())
        _DISTRO_CACHE['t'] = now
        _DISTRO_CACHE['names'] = names
    return distro.lower() in _DISTRO_CACHE['names']












NETLAS_KEY = os.environ.get('NETLAS_API_KEY') or os.environ.get('NETLAS_KEY', '')



SHODAN_KEY = os.environ.get('SHODAN_API_KEY', '')






monitor_state = {'active': False, 'thread': None, 'alerts': [], 'target': None, 'interval': 3600}






@app.route('/cert.pem')
def serve_cert():
    return send_from_directory(HOME, 'obsidian-cert.pem', mimetype='application/x-pem-file')

@app.route('/manifest.json')
def manifest():
    return jsonify({
        "name": "OBSIDIAN",
        "short_name": "OBSIDIAN",
        "description": "OSINT & Recon Framework",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#0a0a0e",
        "theme_color": "#d99a4e",
        "orientation": "portrait-primary",
        "icons": [
            {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
            {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"}
        ]
    })

@app.route('/icon-<size>.png')
def icon(size):
    # ruta publica: sin tope, /icon-99999.png pedia un PNG gigante a rsvg-convert
    sz = int(size) if size.isdigit() and 16 <= int(size) <= 1024 else 192
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="{sz}" height="{sz}" viewBox="0 0 100 100">
  <rect width="100" height="100" fill="#0a0a0e"/>
  <polygon points="50,10 90,30 90,70 50,90 10,70 10,30" fill="#16161c" stroke="#d99a4e" stroke-width="3"/>
  <polygon points="50,20 80,35 80,65 50,80 20,65 20,35" fill="#0a0a0e" stroke="#d99a4e" stroke-width="1"/>
  <polygon points="50,30 70,40 70,60 50,70 30,60 30,40" fill="#d99a4e" opacity="0.8"/>
  <rect x="44" y="44" width="12" height="12" fill="#0a0a0e"/>
</svg>'''
    from flask import Response
    import subprocess
    try:
        result = subprocess.run(['rsvg-convert', '-w', str(sz), '-h', str(sz), '-f', 'png'],
                              input=svg.encode(), capture_output=True, timeout=5)
        if result.returncode == 0:
            return Response(result.stdout, mimetype='image/png')
    except Exception as _e: log.debug("source unavailable: %s", _e)
    return Response(svg.encode(), mimetype='image/svg+xml')

@app.route('/v2/es.js')
def v2_es():
    """Spanish dictionary of the UI (web/es.js)."""
    return Response(_load_web('es.js'), mimetype='text/javascript')

@app.route('/sw.js')
def service_worker():
    sw = """
const CACHE = 'obsidian-v2';
const ASSETS = ['/', '/static/vis-network.min.js'];
self.addEventListener('install', e => e.waitUntil(caches.open(CACHE).then(c => c.addAll(ASSETS))));
self.addEventListener('fetch', e => e.respondWith(
  fetch(e.request).catch(() => caches.match(e.request))
));
"""
    from flask import Response
    return Response(sw, mimetype='application/javascript')

@app.route('/')
def index():
    # Default (and only) entry point is the interactive graph (v2).
    return redirect('/v2')

@app.route('/api/status')
def api_status():
    with _almacen_lock:
        return jsonify({'ok': True, 'workspace': _ws(), 'entities': len(_st())})








def _texto_plano(nombre, r):
    """r.text of a source that answers in plain text. A 200 with an HTML page (notice, challenge,
    moved feed) is not an empty list: taking it as one marked everything as clean."""
    if r.text.lstrip('\ufeff \r\n\t').startswith('<'):
        raise RuntimeError(f'{nombre} answered with a web page instead of data -- could not check')
    return r.text


_CLAVES_ERROR = {'error', 'errors', 'message', 'msg', 'detail', 'details', 'reason', 'status', 'code', 'success', 'ok'}

def _get_json(fuente, url, **kw):
    """GET -> JSON donde todo lo que no sea 200 LANZA (H4). El error de red sube sin la
    URL: en varias APIs la key va en el query y acabaria en el log y en la UI."""
    try:
        r = SESSION.get(url, **kw)
    except requests.RequestException as _e:
        raise RuntimeError(f'{fuente}: {type(_e).__name__} -- could not check') from None
    if r.status_code != 200:
        raise RuntimeError(f'{fuente} HTTP {r.status_code} -- could not check')
    d = r.json()
    # 200 con solo un mensaje de error dentro. "No encontrado" si es respuesta. Sin citar el mensaje: puede traer la key
    if (isinstance(d, dict) and (d.get('error') or d.get('errors')) and not set(d) - _CLAVES_ERROR
            and not re.search(r'not.?found|unknown|unable to geocode|no.(?:results?|records?|data|matches)', str(d), re.I)):
        raise RuntimeError(f'{fuente} answered 200 with an error message -- could not check')
    return d


def _fetch_ok(url, **kw):
    """_fetch_seguro que lanza con 4xx/5xx: una pagina 403/404 no es el objetivo."""
    r = _fetch_seguro(url, **kw)
    if r.status_code >= 400:
        raise RuntimeError(f'HTTP {r.status_code}')
    return r


def _playwright_proxy():
    """Chromium sale por el mismo Tor/proxy que SESSION (antes salia directo con la IP
    real aunque el modo anonimo estuviera activo). socks5 en Chromium resuelve DNS remoto."""
    px = SESSION.proxies.get('https') or SESSION.proxies.get('http')
    if not px:
        return None
    u = urlparse(px)
    cfg = {'server': f"{u.scheme.replace('socks5h', 'socks5')}://{u.hostname}:{u.port}"}
    if u.username:
        cfg.update(username=u.username, password=u.password or '')
    return cfg


def _playwright_guard(pagina):
    """Cada peticion del navegador (redirects, subrecursos, JS) pasa el guard SSRF:
    antes solo se validaba la URL inicial y un redirect llevaba a 169.254.169.254."""
    alcance = _alcance.vigente()
    def _filtro(route):
        url = route.request.url
        ok = url.startswith(('data:', 'blob:', 'about:')) or (
            _public_url_sin_dns(url) if SESSION.proxies else _public_url(url))
        # lo que la pagina incrusta (CDN, fuentes) lo carga cualquier visita; NAVEGAR fuera del alcance, no
        if ok and alcance and route.request.is_navigation_request():
            ok = not _alcance.decidir(alcance, _alcance.objetivo('url', url))
        route.continue_() if ok else route.abort()
    pagina.route('**/*', _filtro)


def _host_publico(url):
    """False = host interno (guard SSRF, vacio intencional). Si no resuelve, LANZA:
    _public_url da False en ambos casos y "no existe" no es "revisado y limpio"."""
    if SESSION.proxies:   # anonimo: sin DNS local (fuga); el proxy resuelve
        return _public_url_sin_dns(url)
    if _public_url(url):
        return True
    socket.getaddrinfo(urlparse(url).hostname, None)
    return False


def _pivot_ips(campos):
    """Searches FOFA + Shodan by unified `campos` and returns the set of matching
    IPs. Basis of the pivots (favicon, cert). Free cross-engine dedup (set).
    Raises if NO engine answered (no key, bad key, 429): that is not "no matches"."""
    ips, ok, fallos = set(), 0, []
    cred = _rotating_key('fofa') or os.environ.get('FOFA_KEY', '')
    if cred and ':' in cred:
        email, key = cred.split(':', 1)
        try:
            qb = base64.b64encode(_motor_query('fofa', campos).encode()).decode()
            d = _get_json('FOFA', 'https://fofa.info/api/v1/search/all',
                          params={'email': email, 'key': key, 'qbase64': qb,
                                  'fields': 'ip', 'size': 100}, timeout=12) or {}
            if d.get('error'):
                raise RuntimeError(f"FOFA: {d.get('errmsg') or 'error'}")
            for row in d.get('results', []):
                ips.add(row[0] if isinstance(row, list) else row)
            ok += 1
        except Exception as _e:
            fallos.append(str(_e))
            log.debug("pivote fofa: %s", _e)
    skey = _rotating_key('shodan') or os.environ.get('SHODAN_API_KEY', '')
    if skey:
        try:
            d = _get_json('Shodan', 'https://api.shodan.io/shodan/host/search',
                          params={'key': skey, 'query': _motor_query('shodan', campos)}, timeout=12) or {}
            for m in d.get('matches', []):
                if m.get('ip_str'):
                    ips.add(m['ip_str'])
            ok += 1
        except Exception as _e:
            fallos.append(str(_e))
            log.debug("pivote shodan: %s", _e)
    if ok == 0:
        raise RuntimeError('NOT pivoted: ' + ('; '.join(fallos) or 'FOFA or Shodan API key missing'))
    return ips

# A default framework favicon (nginx/Apache/WordPress welcome page) is served by
# thousands of unrelated hosts, so pivoting on it floods the graph with noise (trans
# #11). We don't ship a hash denylist (couldn't verify one offline without fabricating
# it); instead we use the signal we CAN compute -- the breadth of the result: a pivot
# that matches more than this many hosts is almost certainly a non-distinctive icon.
_FAVICON_PIVOT_MAX = 50


def _pastes_github(entity):
    """Target mentions + secret indicators in public GitHub code (where credentials
    really leak). psbdmp is dead; this is the real path, but it needs a free
    GitHub token (in the vault)."""
    token = _rotating_key('github') or os.environ.get('GITHUB_TOKEN', '')
    if not token:
        raise RuntimeError('GitHub code search needs GITHUB_TOKEN (free) -- NOT searched')
    # una pregunta por palabra: con parentesis la API contesta 422, y sin ellos lee OR como AND
    n = max(_get_json('GitHub code search', 'https://api.github.com/search/code',
                      params={'q': f'"{entity.value}" {palabra}', 'per_page': 1},
                      headers={'Authorization': f'Bearer {token}', 'Accept': 'application/vnd.github+json'},
                      timeout=12).get('total_count') or 0 for palabra in ('password', 'secret', 'token'))
    if n:
        entity.properties['github_mentions'] = n
        entity.tag('github-mentioned')


def _doh(name, rtype):
    """Lo mismo que _dig por HTTPS (Cloudflare) -> rdata, o None si tampoco contesta. Para cuando
    el DNS de esta red se calla: hay routers y resolvedores con DNSSEC que nunca contestan
    "no existe" y cada nombre costaba el timeout entero. Va por SESSION: respeta Tor/proxy."""
    if _OPSEC.get('killswitch') and not SESSION.proxies:
        return None
    try:
        d = SESSION.get('https://cloudflare-dns.com/dns-query', params={'name': name, 'type': rtype},
                        headers={'Accept': 'application/dns-json'}, timeout=6).json()
    except (requests.RequestException, ValueError):
        return None
    if d.get('Status') not in (0, 3):   # 3 = no existe
        return None
    quiero = _DNS_NUM.get(rtype)
    return [a['data'] for a in d.get('Answer') or [] if quiero is None or a.get('type') == quiero]


_DNS_NUM = {'A': 1, 'NS': 2, 'CNAME': 5, 'SOA': 6, 'PTR': 12, 'MX': 15, 'TXT': 16, 'AAAA': 28, 'SRV': 33, 'CAA': 257}


_DNS_MUDO = {'hasta': 0.0}   # el DNS local se callo y HTTPS si contesto: no esperarlo tanto un rato

def _dig(name, rtype, timeout=10):
    """rdata de los registros `rtype` de `name`; [] = el DNS contesto que no hay
    (NOERROR/NXDOMAIN). Todo lo demas LANZA. Sin `+short` a proposito: con SERVFAIL
    imprime nada y sale con rc=0, igual que "no hay registro"."""
    # '_' es legal en nombres DNS de servicio (_dmarc, default._domainkey): se valida
    # la forma con '_'->'x' (sigue rechazando '-' inicial / metacaracteres / espacios)
    if not _validate(name.replace('_', 'x'), 'domain'):
        raise ValueError(f'invalid domain: {name!r}')
    n = '1' if time.time() < _DNS_MUDO['hasta'] else '2'
    out = run_tool(['dig', name, rtype, f'+time={n}', f'+tries={n}', '+noall', '+comments', '+answer'], timeout=timeout)
    if out.startswith('[Timeout') and (rr := _doh(name, rtype)) is not None:
        _DNS_MUDO['hasta'] = time.time() + 300
        return rr
    _check_tool(out)
    datos = []
    for l in out.splitlines():
        l = l.strip()
        if not l or l.startswith(';') or l == '(no output)':
            continue
        m = re.fullmatch(r'\S+\s+\d+\s+IN\s+(\S+)\s+(.*)', l)
        if m and m.group(1) != rtype:
            continue   # el CNAME que precede a la respuesta
        datos.append(m.group(2) if m else l)
    st = re.search(r'->>HEADER<<-.*?status: (\w+)', out)
    if (st.group(1) not in ('NOERROR', 'NXDOMAIN')) if st else not datos:
        rr = _doh(name, rtype) if not st else None   # se callo (SERVFAIL si es respuesta: no se tapa)
        if rr is None:
            raise RuntimeError(f'dig {rtype} {name}: {st.group(1) if st else "DNS did not answer"} -- could not check')
        _DNS_MUDO['hasta'] = time.time() + 300
        return rr
    return datos


_DNS_LOTE_MAX = 100

def _dns_nativo(nombres, rtype):
    """Lote por UDP (core.dns_lote). {} si el tipo no aplica o si hay Tor/proxy: igual
    que dig, UDP saldria directo con la IP real."""
    if rtype not in dns_lote.TIPOS or _bloqueo_directo('dig'):
        return {}
    return dns_lote.resolver([n for n in nombres if _validate(n.replace('_', 'x'), 'domain')], rtype)

def _dig_lote(nombres, rtype, workers=20):
    """{nombre: rdata} de los que el DNS SI contesto (los demas faltan, para poder
    decir "N de M"). Lanza si no contesto ninguno."""
    from concurrent.futures import ThreadPoolExecutor
    nombres = list(nombres)
    ok = _dns_nativo(nombres, rtype)
    faltan = [n for n in nombres if n not in ok]
    if faltan and not _bloqueo_directo('dig'):   # antes que un dig por nombre: ese tambien esperaria al que se calla
        validos = [n for n in faltan if _validate(n.replace('_', 'x'), 'domain')]
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for i in range(0, len(validos), workers):
                tanda = validos[i:i + workers]
                hay = {n: rr for n, rr in zip(tanda, pool.map(lambda n: _doh(n, rtype), tanda)) if rr is not None}
                if not hay:
                    break   # tampoco hay salida por HTTPS: no se espera el timeout de los demas
                ok.update(hay)
        faltan = [n for n in faltan if n not in ok]
    if ok and len(nombres) > _DNS_LOTE_MAX:
        # lote grande: ya se reintento 3 veces por UDP; un dig por cada uno costaba mas que todo
        # el lote. Quedan sin veredicto, no como "no existe"
        if faltan:
            log.debug("dig lote: %d de %d sin veredicto", len(faltan), len(nombres))
        return ok
    def _uno(n):
        try:
            return n, _dig(n, rtype, timeout=4)
        except Exception as _e:
            log.debug("dig lote: %s", _e)
            return n, None
    with ThreadPoolExecutor(max_workers=workers) as pool:
        ok.update((n, rr) for n, rr in pool.map(_uno, faltan) if rr is not None)
    if nombres and not ok:
        raise RuntimeError(f'none of the {len(nombres)} DNS queries was answered -- could not check')
    return ok


# RFC 2606 / 6761: reservados por IANA, nadie los puede registrar para un ataque
_RESERVADOS_IANA = {'example.com', 'example.net', 'example.org', 'example.edu'}


def _variantes_mismo_dueno(original, variantes):
    """Variantes registradas cuyo NS es identico al del original: registro defensivo del
    mismo dueno (example.org/.net de IANA), no typosquat. Solo NS: por IP no sirve
    (un CDN compartido haria 'mismo dueno' a cualquiera). Fallo de DNS -> set() (no se
    descarta nada)."""
    reservadas = {v for v in variantes if v.lower() in _RESERVADOS_IANA}
    try:
        ns = {x.lower().rstrip('.') for x in _dig(original, 'NS')}
    except Exception:
        return reservadas
    if not ns:
        return reservadas
    lote = _dig_lote(sorted(variantes), 'NS') if variantes else {}
    return reservadas | {v for v, rr in lote.items() if rr and {x.lower().rstrip('.') for x in rr} == ns}


def _validar_subdominios(semilla, subs, tope=1500):
    """Resuelve en lote los subdominios que una fuente pasiva (CT logs, theHarvester)
    acaba de emitir: los que ya no existen quedan 'no-dns', los que solo resuelven por
    el comodin 'wildcard'. Antes 994 de 1047 entidades de un recon eran nombres
    historicos sin validar (muestra de 60: ninguno existia). Por el resolver, nunca
    contra el servidor del objetivo. Con Tor/proxy no se hace (dig saldria directo)."""
    subs = [e for e in subs if e.type == 'subdomain' and 'resolves' not in e.properties
            and 'wildcard' not in e.tags][:tope]
    if not subs or _bloqueo_directo('dig'):
        return
    try:
        res = _dig_lote([e.value for e in subs], 'A', workers=40)
    except Exception as _e:
        log.debug("validar subdominios: %s", _e)
        return
    vivos = 0
    for e in subs:
        rr = res.get(e.value)
        if rr is None:
            continue   # esa consulta fallo: sin veredicto
        ips = [x for x in rr if re.fullmatch(r'[\d.]+', x)]
        if not ips:
            e.properties['resolves'] = False
            e.tag('no-dns')
            continue
        comodin = _ips_comodin(e.value)
        if comodin and set(ips) <= comodin:
            e.tag('wildcard')
            continue
        e.properties['resolves'] = True
        e.properties['a'] = ips[:4]
        vivos += 1
    # varias fuentes por recon: cada una suma los suyos (los ya revisados no vuelven a contar)
    v0, n0 = map(int, re.findall(r'\d+', semilla.properties.get('subdomains_alive', '0 of 0'))[:2])
    semilla.properties['subdomains_alive'] = f'{v0 + vivos} of {n0 + len(subs)} resolve'


_comodin_cache: dict = {}

def _ips_comodin(nombre):
    """IPs a las que resuelve un label aleatorio del dominio padre (DNS comodin), o set()
    si no hay comodin. Cacheado por dominio: sin esto cada subdominio basura de los CT
    logs parecia vivo en dominios con *.dominio."""
    padre = nombre.split('.', 1)[1] if nombre.count('.') >= 2 else nombre
    if padre not in _comodin_cache:
        prueba = f'zz{secrets.token_hex(6)}.{padre}'
        try:
            _comodin_cache[padre] = {x for x in _dig(prueba, 'A') + _dig(prueba, 'AAAA')
                                     if re.fullmatch(r'[\d.]+|[0-9a-fA-F:]+', x)}
        except Exception:
            return set()   # no se pudo comprobar: no se descarta nada
    return _comodin_cache[padre]


def _dig_txt(name):
    """Registros TXT de `name` via dig. [] = NO hay registros (respuesta valida).
    Si dig no esta, hace timeout o no llega a ningun DNS (';; connection timed out')
    LANZA: "no pude preguntar" no es lo mismo que "no hay registro" -- confundirlos
    pintaba 'spoofable' o guardaba el texto de error como si fuera un TXT."""
    # cada TXT puede venir partido en varios "trozos" entre comillas -> unir
    return [''.join(re.findall(r'"((?:[^"\\]|\\.)*)"', l)) or l.strip('"')
            for l in _dig(name, 'TXT')]


def _spoof_eval(domain):
    """Evaluacion unica de spoofing (la usan el transform y la ruta legacy). Lanza
    si dig falla: el llamador decide (transform -> 'error'; legacy -> lo anota)."""
    spf = next((t for t in _dig_txt(domain) if t.lower().startswith('v=spf1')), '')
    dmarc = next((t for t in _dig_txt(f'_dmarc.{domain}') if t.lower().startswith('v=dmarc1')), '')
    tag = 'p'
    if not dmarc:
        # RFC 7489 6.6.3: sin registro propio manda el del dominio organizacional (sp=, o p=)
        org = normalize('domain', domain)
        while host_tipo(org) == 'subdomain':
            org = org.split('.', 1)[1]
        if org != domain.lower():
            dmarc = next((t for t in _dig_txt(f'_dmarc.{org}') if t.lower().startswith('v=dmarc1')), '')
            if re.search(r'(?:^|;)\s*sp\s*=', dmarc, re.I):
                tag = 'sp'
    m = re.search(rf'(?:^|;)\s*{tag}\s*=\s*(\w+)', dmarc, re.I)
    politica = (m.group(1).lower() if m else '')
    spf_debil = bool(re.search(r'[+?]all\b', spf)) or not re.search(r'[-~]all\b|redirect=', spf)
    motivos = []
    if not spf:
        motivos.append('no SPF')
    elif spf_debil:
        motivos.append('weak SPF (+all/?all or no -all/~all)')
    if politica not in ('quarantine', 'reject'):
        motivos.append('DMARC missing' if not dmarc else f'DMARC p={politica or "none"} (not enforced)')
    return {'spf': spf[:200] or 'NOT CONFIGURED', 'dmarc': dmarc[:200] or 'NOT CONFIGURED',
            'dmarc_policy': politica or 'none', 'reasons': motivos}

def _nxdomain(host):
    """True solo si el DNS dice que el nombre NO existe / no tiene direcciones
    (subdominios viejos de los CT logs). Un fallo temporal del resolver NO cuenta:
    eso sigue siendo error (H4)."""
    if SESSION.proxies:   # anonimo: preguntar al DNS local filtraria el objetivo
        return False
    if _which('dig'):   # el resolver del sistema tardaba 30 s por nombre muerto con un DNS que se calla
        try:
            if _dig(host, 'A') or _dig(host, 'AAAA'):
                return False
            with contextlib.suppress(OSError), open('/etc/hosts', encoding='utf-8', errors='replace') as f:
                return host.lower() not in f.read().lower().split()   # nombres de laboratorio
            return True
        except Exception as _e:
            log.debug('nxdomain %s: %s', host, _e)
            return False   # no se pudo preguntar: no es "no existe"
    try:
        socket.getaddrinfo(host, None)
        return False
    except socket.gaierror as e:
        return e.errno in (socket.EAI_NONAME, getattr(socket, 'EAI_NODATA', -5))


_SIN_DNS = {}   # host -> hora: el resolver del sistema tarda 30 s o mas en cada nombre muerto

def _sin_dns(host):
    """_nxdomain with a 5 minute memory, for fetches. IP literals always 'exist'."""
    # los nombres internos no se preguntan: con el DNS callado irian a parar a Cloudflare
    if not host or ':' in host or re.fullmatch(r'[\d.]+', host) or host.endswith(_NOMBRES_INTERNOS):
        return False
    if time.time() - _SIN_DNS.get(host, 0) < 300:
        return True
    if _nxdomain(host):
        _SIN_DNS[host] = time.time()
        return True
    return False


def _muerto(entity):
    """Marca el host como sin DNS y devuelve True: para un probe es una respuesta."""
    if _nxdomain(entity.value):
        entity.properties['resolves'] = False
        entity.tag('no-dns')
        return True
    return False


def _screenshot(entity):
    """Web capture with a headless browser (step 68). Does not capture internal
    hosts (_public_url). Saves the PNG in static and leaves the URL as a prop."""
    if _muerto(entity) or not _host_publico('https://' + entity.value):
        return
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise RuntimeError('playwright not installed -- NOT captured') from None
    shots = os.path.join(STATIC_DIR, 'screenshots')
    os.makedirs(shots, exist_ok=True)
    archivo = hashlib.md5(entity.value.encode()).hexdigest()[:12] + '.png'
    with sync_playwright() as p:
        navegador = p.chromium.launch(headless=True, proxy=_playwright_proxy())
        pagina = navegador.new_page(viewport={'width': 1280, 'height': 800})
        _playwright_guard(pagina)
        try:
            pagina.goto('https://' + entity.value, timeout=15000, wait_until='domcontentloaded')
        except Exception:   # sin https: los sitios viejos solo tienen http
            pagina.goto('http://' + entity.value, timeout=15000, wait_until='domcontentloaded')
        pagina.screenshot(path=os.path.join(shots, archivo))
        navegador.close()
    entity.properties['screenshot'] = '/static/screenshots/' + archivo
    entity.tag('has-screenshot')


def _nuclei(entity):
    """Vulnerability scan with nuclei templates (step 69). Public hosts only.
    Runs via run_tool (argv, no shell); medium+ severity so it does not drag on."""
    if _muerto(entity) or not _host_publico('https://' + entity.value):
        return   # sin DNS, o host interno (guard SSRF): no se escanea (vacio intencional)
    if not _which('nuclei'):
        raise RuntimeError('nuclei not installed -- NOT scanned, this is NOT "no vulnerabilities"')
    out = run_tool(['nuclei', '-u', 'https://' + entity.value, '-jsonl', '-silent',
                    '-severity', 'medium,high,critical', '-timeout', '5',
                    # con alcance, sin seguir redirecciones: nuclei iria solo a hosts no autorizados
                    *(['-dr'] if _alcance.vigente() else [])], timeout=150)
    _check_tool(out)
    found = []
    for linea in out.splitlines():
        try:
            j = json.loads(linea)
        except Exception:
            continue
        info = j.get('info', {}) or {}
        found.append({'id': j.get('template-id'), 'sev': info.get('severity'), 'name': info.get('name')})
        if info.get('severity') in ('high', 'critical'):
            entity.tag('vulnerable')
    if found:
        entity.properties['nuclei'] = found[:20]


def _http_probe(entity):
    """Probes a host over HTTP and enriches the entity. Uses _fetch_seguro:
    does not probe internal IPs (SSRF) and revalidates redirects. Unreachable
    host -> raises (H4); a name that does not exist in DNS is an answer (no-dns)."""
    if _muerto(entity):
        return
    r = _fetch_seguro(entity.value, timeout=8, stream=False)
    entity.properties['http_status'] = r.status_code
    entity.properties['http_server'] = r.headers.get('Server', '?')
    powered = r.headers.get('X-Powered-By')
    if powered:
        entity.properties['http_tech'] = powered
    try:
        m = re.search(r'<title[^>]*>(.*?)</title>', r.text[:8000], re.I | re.S)
        if m:
            entity.properties['http_title'] = re.sub(r'\s+', ' ', html.unescape(m.group(1))).strip()[:120]
    except Exception:
        pass
    if str(r.url).rstrip('/') not in (f'https://{entity.value}', f'http://{entity.value}'):
        entity.properties['http_redirect'] = str(r.url)
    entity.tag('http-live')
    cuerpo = (r.text[:8000] or '').lower()
    titulo = (entity.properties.get('http_title', '') or '').lower()
    signals = ('login', 'log in', 'sign in', 'iniciar sesión', 'admin', 'dashboard',
               'wp-admin', 'phpmyadmin', 'authentication', 'panel')
    if (any(s in titulo for s in signals)
            or 'type="password"' in cuerpo or "type='password'" in cuerpo):
        entity.tag('login-panel')

def _tech_detect(entity):
    """Lightweight technology fingerprint from the HTTP response (server,
    powered-by, meta generator, common hints). Not Wappalyzer, but it works.
    Unreachable host -> raises (H4); name not in DNS -> no-dns, empty."""
    if _muerto(entity):
        return []
    r = _fetch_seguro(entity.value, timeout=8, stream=False)
    techs = set()
    for cab in ('Server', 'X-Powered-By'):
        v = r.headers.get(cab)
        if v:
            # con la version: sin ella no se sabe que CVE le tocan ni si sigue con soporte
            techs.add(' '.join(_tec_version(v)).strip() if _tec_version(v)[1] else v.split('/')[0].strip())
    try:
        m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', r.text[:10000], re.I)
        if m:
            nombre, ver = _tec_version(m.group(1))
            techs.add(f'{nombre} {ver}' if ver else nombre.split()[0])
    except Exception:
        pass
    cuerpo = r.text[:20000].lower()
    for pista, name in [('wp-content', 'WordPress'), ('/_next/', 'Next.js'), ('drupal', 'Drupal'),
                          ('joomla', 'Joomla'), ('cf-ray', 'Cloudflare'), ('x-shopify', 'Shopify')]:
        if pista in cuerpo and not any(t.lower().startswith(name.lower()) for t in techs):
            techs.add(name)
    return {t for t in techs if t and len(t) < 40}


def _cvss_severity(cve):
    """baseSeverity de un CVE del NVD (CVSS v3.1/v3.0/v4.0/v2), en mayusculas o ''."""
    m = cve.get('metrics', {}) or {}
    for key in ('cvssMetricV31', 'cvssMetricV30', 'cvssMetricV40', 'cvssMetricV2'):
        arr = m.get(key) or []
        if arr:
            data = arr[0].get('cvssData', {}) or {}
            sev = data.get('baseSeverity') or arr[0].get('baseSeverity')
            if sev:
                return sev.upper()
    return ''

_NVD_CACHE: dict = {}      # keyword -> (ts, vulnerabilities list)
_NVD_TTL = 3600
_NVD_PAGE = 2000   # el maximo de NVD; con 200, nginx (535) perdia los de 2021 sin avisar
_NVD_TOTAL: dict = {}      # keyword -> cuantos tiene NVD, para saber si se vieron todos
_nvd_lock = threading.Lock()

def _nvd_cves(keyword, filtro='keywordSearch'):
    """NVD keyword search with a 1h TTL cache (trans #8): several `tech` entities (or
    a re-run) reuse results instead of each hitting NVD's keyless 5-req/30s limit,
    which was silently emptying results. A source failure (rate-limited / non-200)
    raises -> the runner marks it 'error', not 'clean'. Only successes are cached.
    Newest first. shortcut: solo los ultimos _NVD_PAGE CVEs (_NVD_TOTAL dice cuantos
    hay), paginar todo si hace falta mas (cada pagina cuesta 1 de las 5 peticiones/30s)."""
    now = time.time()
    with _nvd_lock:
        hit = _NVD_CACHE.get(keyword)
        if hit and now - hit[0] < _NVD_TTL:
            return hit[1]
    def _pagina(inicio):
        # 'http_server' (nombre CPE) no aparece asi en las descripciones que busca NVD
        return _get_json('NVD', 'https://services.nvd.nist.gov/rest/json/cves/2.0',
                         params={filtro: keyword.replace('_', ' ') if filtro == 'keywordSearch' else keyword,
                                 'resultsPerPage': _NVD_PAGE, 'startIndex': inicio}, timeout=40)
    d = _pagina(0)
    total = d.get('totalResults') or 0
    if total > _NVD_PAGE:   # NVD ordena del mas viejo al mas nuevo: los recientes van al final
        d = _pagina(total - _NVD_PAGE)
    vulns = d.get('vulnerabilities', [])[::-1]
    with _nvd_lock:
        _NVD_CACHE[keyword] = (now, vulns)
        _NVD_TOTAL[keyword] = total
    return vulns


def _nvd_de_version(kw, ver, vulns):
    """Extra CVEs of kw+ver when the keyword search did not fit (php: 13,000). NVD can
    filter by version, but it needs the vendor and skips some ranges (tested: it misses
    CVE-2021-23017 for nginx 1.18.0), so it only ADDS to what was already downloaded."""
    quien = collections.Counter(
        (p[2], p[3], p[4]) for v in vulns for c in (v.get('cve') or {}).get('configurations') or []
        for n in c.get('nodes') or [] for m in n.get('cpeMatch') or []
        if len(p := (m.get('criteria') or '').lower().split(':')) > 4 and p[4] == kw.lower().replace(' ', '_'))
    if not quien:
        return []
    return _nvd_cves(':'.join(('cpe:2.3',) + quien.most_common(1)[0][0] + (ver,)), 'virtualMatchString')

# producto + version escritos juntos ('nginx 1.18.0', 'Apache/2.4.41 (Ubuntu)')
_TEC_VERSION = re.compile(r'^(.*?[A-Za-z].*?)[\s/]+v?(\d+(?:\.\d+)*(?:p\d+|[a-z])?)(?=[\s(,;]|$)')

def _tec_version(texto):
    """('nginx', '1.18.0') from 'nginx/1.18.0'; ('nginx', '') when there is no version."""
    texto = (texto or '').strip()
    m = _TEC_VERSION.match(texto)
    return (m.group(1).strip(), m.group(2)) if m else (texto, '')


def _clave_version(v):
    """Sortable key: 1.18 == 1.18.0, 8.2p1 == 8.2 (NVD keeps the patch elsewhere), 1.1.1 < 1.1.1k.
    shortcut: a beta/rc sorts after its release, only matters on the exact boundary."""
    k = [(1, int(x)) if x.isdigit() else (0, x)
         for x in re.findall(r'\d+|[a-z]+', re.sub(r'p\d+$', '', str(v).lower()))]
    while k and k[-1] == (1, 0):
        k.pop()
    return k


def _version_afectada(m, ver):
    """Does this cpeMatch cover version `ver`? '*' without limits = every version."""
    if m.get('vulnerable') is False:
        return False
    partes = (m.get('criteria') or '').split(':')
    exacta = partes[5] if len(partes) > 5 else '*'
    v = _clave_version(ver)
    if exacta != '*':
        return exacta != '-' and _clave_version(exacta) == v
    return not any((lim := m.get(campo)) and falla(v, _clave_version(lim)) for campo, falla in (
        ('versionStartIncluding', lambda a, b: a < b), ('versionStartExcluding', lambda a, b: a <= b),
        ('versionEndIncluding', lambda a, b: a > b), ('versionEndExcluding', lambda a, b: a >= b)))


def _cpe_matches(configurations, kw, ver=''):
    """True if `kw` is the vendor or product of any CPE in the config (trans #8).
    Parses the CPE structure (cpe:2.3:part:vendor:product:version:...) and matches
    those two fields exactly, instead of substring-searching a json.dumps blob --
    which also matched version fields and JSON keys (false positives). A multi-word
    kw ('f5 nginx', from a CPE) matches if every word is in vendor+product. With `ver`
    the PRODUCT must match (not just the vendor) and the range must cover it. Never raises."""
    kw = (kw or '').lower()
    palabras = set(re.split(r'[\s_]+', kw.strip()))
    for conf in configurations or []:
        for node in (conf.get('nodes') or []):
            for m in (node.get('cpeMatch') or []):
                parts = (m.get('criteria') or '').lower().split(':')
                if len(parts) > 4 and (kw in ((parts[4],) if ver else (parts[3], parts[4])) or (
                        len(palabras) > 1 and palabras <= set(f'{parts[3]}_{parts[4]}'.split('_')))) and (
                        not ver or _version_afectada(m, ver)):
                    return True
    return False


_KEV_CACHE = {'ts': 0.0, 'set': None}
_KEV_TTL = 86400

def _cisa_kev_set():
    """CISA Known-Exploited-Vulnerabilities catalog (CVE ids), cached for a day.
    H4: si el feed no carga NO se devuelve set vacio (el llamador diria 'no explotado
    activamente' = falso) -- lanza y NO cachea el fallo. Solo se cachea el exito."""
    now = time.time()
    if _KEV_CACHE['set'] is not None and (now - _KEV_CACHE['ts'] < _KEV_TTL):
        return _KEV_CACHE['set']
    r = SESSION.get('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
                    timeout=20)
    if r.status_code != 200:
        raise RuntimeError(f'CISA KEV HTTP {r.status_code} -- could not check active exploitation')
    data = r.json()
    s = {v.get('cveID') for v in (data.get('vulnerabilities') or []) if v.get('cveID')}
    _KEV_CACHE.update({'ts': now, 'set': s})
    return s


_TAKEOVER_FP = {
    'github.io': "There isn't a GitHub Pages site here", 'herokuapp.com': 'No such app',
    'amazonaws.com': 'NoSuchBucket', 'azurewebsites.net': '404 Web Site not found',
    'netlify.app': 'Not Found - Request ID',   # 'Not Found' a secas = cualquier 404
    'surge.sh': 'project not found',
    'readme.io': "Project doesnt exist", 'zendesk.com': 'Help Center Closed',
    'shopify.com': 'Sorry, this shop is currently unavailable',
}


_SECRET_PATTERNS = [
    ('API Key', r'api[_-]?key\s*[=:]\s*["\']?([a-zA-Z0-9_\-]{20,})'),
    ('Secret', r'secret\s*[=:]\s*["\']?([a-zA-Z0-9_\-]{20,})'),
    ('Password', r'password\s*[=:]\s*["\']?([^\s"\']{8,})'),
    ('Token', r'token\s*[=:]\s*["\']?([a-zA-Z0-9_\-\.]{20,})'),
    ('AWS Key', r'(AKIA[0-9A-Z]{16})'),
    ('Private Key', r'-----BEGIN (?:RSA|EC|OPENSSH) PRIVATE KEY-----'),
]

# Filtro de falsos positivos para github_sec. Reusa la logica de forge_scan.py
# (entropia Shannon + allowlist de placeholders): sin esto, cualquier
# apiKey:"AbCd0123..." en codigo de ejemplo/test/vendored emitia una 'credential'
# que r_secreto_github promovia a hallazgo CRITICO -> ruido vendido como fuga real.
_SECRET_PLACEHOLDERS = ('example', 'placeholder', 'changeme', 'your_', 'your-',
                        'xxxx', 'dummy', 'redacted', 'insert_', '<your', 'faketoken',
                        'sample', 'lorem', 'test-', 'test_', 'foobar', 'deadbeef')
_SECRET_FILE_RUIDO = ('/test', 'test/', '_test.', '.test.', 'tests/', '.spec.',
                      'spec/', 'example', 'sample', 'mock', 'fixture', 'vendor/',
                      '.min.', 'node_modules', '/demo', 'demo/')

def _shannon_entropy(s):
    import math
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())

def _secreto_creible(nombre_pat, valor, contexto, filename):
    """True solo si el match parece un secreto real (no ejemplo/test ni basura de
    baja entropia). AWS Key / Private Key son estructuralmente ciertos -> pasan sin
    umbral de entropia (pero igual se descartan si estan en archivo/linea de ejemplo)."""
    if any(p in (filename or '').lower() for p in _SECRET_FILE_RUIDO):
        return False
    if any(p in (contexto or '').lower() for p in _SECRET_PLACEHOLDERS):
        return False
    if nombre_pat in ('AWS Key', 'Private Key'):
        return True
    return _shannon_entropy(valor) >= 3.0

def _gh_raise_si_falla(r, contexto=''):
    """Un fallo de FUENTE de la GitHub API (rate-limit, token invalido, 5xx) debe
    PROPAGARSE para que el runner marque el transform 'error', nunca 'objetivo
    limpio' (auditoria 2, H4): en una herramienta de seguridad, "0 secretos" por
    rate-limit es un falso negativo peligroso. 200 y 404 no son fallo -- 404 = la
    cuenta no existe, el llamador decide si es 'vacio' legitimo."""
    if r.status_code in (200, 404):
        return
    if r.status_code in (403, 429) and r.headers.get('X-RateLimit-Remaining') == '0':
        req = getattr(r, 'request', None)
        con_token = bool(req and 'Authorization' in (getattr(req, 'headers', {}) or {}))
        raise RuntimeError(f'GitHub rate limit used up{contexto} -- incomplete result, NOT "clean"'
                           + ('' if con_token else ' (no token: only 60 req/h, export GITHUB_TOKEN)'))
    raise RuntimeError(f'GitHub HTTP {r.status_code}{contexto}')


_EXPOSED_PATHS = [
    '/.env', '/.git/HEAD', '/.git/config', '/config.php.bak', '/wp-config.php.bak',
    '/.htpasswd', '/.htaccess', '/backup.zip', '/backup.sql', '/database.sql', '/dump.sql',
    '/.DS_Store', '/.svn/entries', '/docker-compose.yml', '/.npmrc', '/.dockercfg',
    '/.vscode/sftp.json', '/server-status', '/phpinfo.php', '/.aws/credentials',
]
_EXPOSED_SIG = {
    '/.env':        lambda t: '=' in t,
    '/.git/HEAD':   lambda t: t.strip().startswith('ref:'),
    '/.git/config': lambda t: '[core]' in t,
    '/.htpasswd':   lambda t: ':' in t,
    '/.svn/entries': lambda t: t.strip()[:1].isdigit(),
    '/phpinfo.php': lambda t: 'phpinfo()' in t or 'PHP Version' in t,
}


_SECRET_RE = [
    ('AWS access key',  re.compile(r'AKIA[0-9A-Z]{16}')),
    ('Google API key',  re.compile(r'AIza[0-9A-Za-z_\-]{35}')),
    ('Stripe live key', re.compile(r'sk_live_[0-9A-Za-z]{24,}')),
    ('GitHub token',    re.compile(r'gh[pousr]_[0-9A-Za-z]{36,}')),
    ('Slack token',     re.compile(r'xox[baprs]-[0-9A-Za-z-]{10,}')),
    ('JWT',             re.compile(r'eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{6,}')),
    ('Private key',     re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----')),
]


TOR_PROXY = os.environ.get('OBSIDIAN_TOR', 'socks5h://127.0.0.1:9050')

def _tor_disponible():
    try:
        with socket.create_connection(('127.0.0.1', 9050), timeout=2):
            return True
    except Exception:
        return False

def _fetch_tor(url, timeout=25):
    """GET over Tor (socks5h resolves .onion through Tor itself)."""
    r = SESSION.get(url, proxies={'http': TOR_PROXY, 'https': TOR_PROXY},
                    timeout=timeout, headers={'User-Agent': 'Mozilla/5.0'})
    _letras(r)
    return r


_TG_SESSION = os.path.join(HOME, '.obsidian', 'telegram.session')

def _tg_mensajes(username, limite=30):
    """Fetches the latest messages from a Telegram user/channel. Returns
    (True, (id, [texts])) or (False, failure_reason). Shared by the Telegram
    transforms (steps 130, 131)."""
    cred = _boveda.get('telegram') or os.environ.get('TELEGRAM_API', '')
    if not cred or ':' not in cred:
        return False, 'missing api_id:api_hash (free at my.telegram.org) in the vault'
    if not os.path.exists(_TG_SESSION):
        return False, 'login once first: python telegram_login.py'
    api_id, api_hash = cred.split(':', 1)
    try:
        import asyncio
        from telethon import TelegramClient

        async def _run():
            cli = TelegramClient(_TG_SESSION, int(api_id), api_hash)
            await cli.connect()
            if not await cli.is_user_authorized():
                return None
            target = await cli.get_entity(username)
            textos = [m.text async for m in cli.iter_messages(target, limit=limite) if m.text]
            await cli.disconnect()
            return getattr(target, 'id', None), textos

        res = asyncio.run(_run())
        if not res:
            return False, 'unauthorized session -- re-login'
        return True, res
    except Exception as e:
        return False, f'error: {e}'


_LEAK_KW = ['leak', 'breach', 'database', 'combolist', 'stealer', 'ransomware',
            'dump', 'fullz', 'rdp access', 'initial access', 'database', 'filtracion']

def leak_matches(textos, keywords=None):
    """Messages that mention leak/breach terms (step 131). PURE/testable."""
    kws = keywords or _LEAK_KW
    hits = []
    for t in textos:
        tl = t.lower()
        kw = next((k for k in kws if k in tl), None)
        if kw:
            hits.append({'keyword': kw, 'text': t[:200]})
    return hits


_HAYSTAK_ONION = ('http://haystak5njsmn2hqkewecpaxetahtwhsbsa64jom2k22z5afxhnpxfid.onion')


def _download_image(url):
    """Downloads an image to a temp file (anti-SSRF). Returns the path; raises if it fails."""
    try:
        r = _fetch_ok(url, timeout=10, stream=True)
    except Exception as _e:
        raise RuntimeError(f'could not download ({_e}) -- NOT analyzed') from _e
    with tempfile.NamedTemporaryFile(delete=False, suffix='.img') as f:
        for chunk in r.iter_content(8192):
            f.write(chunk)
            if f.tell() > 15_000_000:
                break
        return f.name


_WALLET_RE = {
    'btc': None,   # se llena abajo con _BtcRe (regex + checksum)
    'eth': re.compile(r'\b0x[a-fA-F0-9]{40}\b'),
}

_B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
_B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'


def _btc_valida(addr):
    """Checksum real: base58check (1.../3...) o bech32/bech32m (bc1...). Sin esto
    cualquier ID aleatorio de 26-35 chars en una pagina salia como wallet."""
    if addr.startswith('bc1'):
        if addr.lower() != addr and addr.upper() != addr:
            return False
        a = addr.lower()
        datos = [_B32.find(c) for c in a[3:]]
        if -1 in datos or len(datos) < 7:
            return False
        gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
        chk = 1
        for v in [ord(c) >> 5 for c in 'bc'] + [0] + [ord(c) & 31 for c in 'bc'] + datos:
            b = chk >> 25
            chk = (chk & 0x1ffffff) << 5 ^ v
            for i in range(5):
                chk ^= gen[i] if (b >> i) & 1 else 0
        return chk in (1, 0x2bc830a3)   # bech32 (v0) / bech32m (taproot)
    n = 0
    for c in addr:
        i = _B58.find(c)
        if i < 0:
            return False
        n = n * 58 + i
    raw = n.to_bytes(25, 'big') if n.bit_length() <= 200 else b''
    if len(raw) != 25 or raw[0] not in (0, 5):
        return False
    return hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


class _BtcRe:
    """Interfaz de re.Pattern (.match/.findall) + checksum: lo usan los transforms."""
    _rx = re.compile(r'(?:bc1[a-zA-Z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\Z')
    _todas = re.compile(r'\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b')

    def match(self, s):
        m = self._rx.match(s or '')
        return m if m and _btc_valida(s) else None

    def findall(self, texto):
        return [a for a in self._todas.findall(texto) if _btc_valida(a)]


_ES_BTC = _BtcRe()
_WALLET_RE['btc'] = _ES_BTC


_ES_ETH = re.compile(r'0x[a-fA-F0-9]{40}\Z')


_RANSOM = {'addrs': None, 'ts': 0}

def _ransom_addrs():
    """Known ransomware addresses (Ransomwhere, CC0). 6h cache. Raises if the feed
    fails or comes empty: an empty set would mark every wallet as clean."""
    if _RANSOM['addrs'] is not None and time.time() - _RANSOM['ts'] < 21600:
        return _RANSOM['addrs']
    d = _get_json('Ransomwhere', 'https://api.ransomwhe.re/export', timeout=20) or {}
    addrs = {x.get('address') for x in d.get('result', []) if x.get('address')}
    if not addrs:
        raise RuntimeError('Ransomwhere returned an empty feed -- the wallet is NOT "clean"')
    _RANSOM.update({'addrs': addrs, 'ts': time.time()})
    return addrs


_BLOCKLIST = {'nets': None, 'ts': 0}

# (nombre, url, tag). threat-listed = alta confianza (C2, redes secuestradas, hosts
# comprometidos); abusive = IP vista atacando honeypots (ruidoso: escaneo masivo, VPNs).
_THREAT_FEEDS = [
    ('Feodo Tracker (botnet C2)', 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt', 'threat-listed'),
    ('Spamhaus DROP (hijacked netblocks)', 'https://www.spamhaus.org/drop/drop.txt', 'threat-listed'),
    ('Emerging Threats compromised hosts', 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt', 'threat-listed'),
    ('CINS Army (attacking honeypots)', 'https://cinsscore.com/list/ci-badguys.txt', 'abusive'),
    ('blocklist.de (attacking servers)', 'https://lists.blocklist.de/lists/all.txt', 'abusive'),
]

def _load_blocklist():
    """{'hosts': {ip: [(fuente, tag)]}, 'nets': [(red, fuente, tag)], 'caidos': [fuente]}.
    IPs sueltas en dict (O(1)): con ~50k entradas recorrer la lista por IP era lento."""
    ttl = 600 if (_BLOCKLIST['nets'] or {}).get('caidos') else 21600   # carga parcial: reintentar pronto
    if _BLOCKLIST['nets'] is not None and time.time() - _BLOCKLIST['ts'] < ttl:
        return _BLOCKLIST['nets']
    hosts, redes, caidos = {}, [], []
    ok = 0
    for source, url, tag in _THREAT_FEEDS:
        try:
            r = SESSION.get(url, timeout=15)
            if r.status_code != 200:
                raise RuntimeError(f'HTTP {r.status_code}')
            for linea in _texto_plano(source, r).splitlines():
                linea = linea.split(';', 1)[0].split('#', 1)[0].strip()   # Spamhaus usa ';'
                if not linea:
                    continue
                try:
                    red = ipaddress.ip_network(linea.split()[0], strict=False)
                except ValueError:
                    continue
                if red.num_addresses == 1:
                    hosts.setdefault(str(red.network_address), []).append((source, tag))
                else:
                    redes.append((red, source, tag))
            ok += 1
        except Exception as _e:
            caidos.append(source)
            log.debug("feed %s unavailable: %s", url, _e)
    # H4: si NINGUN feed cargo, no se puede afirmar "IP no listada". No cachear el
    # fallo (si lo cacheaba, toda IP salia "limpia" 6h) y propagar como error.
    if ok == 0:
        raise RuntimeError('no threat feed could be loaded -- the IP is NOT "clean"')
    nets = {'hosts': hosts, 'nets': redes, 'caidos': caidos}
    _BLOCKLIST['nets'] = nets
    _BLOCKLIST['ts'] = time.time()
    return nets


# ── Transforms: los 114 viven en obsidian_transforms/tNN_*.py (auditoria 2, H1) ──
# Se cargan AQUI, donde estaba el ultimo: todo helper que lean ya existe en este
# modulo (los plugins lo leen como W.<nombre> en tiempo de llamada). strict=True:
# un transform integrado que no carga es un error FATAL, no un warning silencioso.
from core.transforms import load_plugins as _load_plugins
_TRANSFORMS_INTEGRADOS = _load_plugins(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), 'obsidian_transforms'), strict=True)

# plugins del usuario: despues de los integrados (no pueden pisarlos: nombre duplicado = no carga)
USER_PLUGINS_DIR = os.path.join(CONFIG_DIR, 'plugins')
_PLUGINS_FALLIDOS = []

def _cargar_plugins_usuario():
    antes = {t.name for t in REGISTRO.all_transforms()}
    _PLUGINS_FALLIDOS.clear()
    archivos = _load_plugins(USER_PLUGINS_DIR, errores=_PLUGINS_FALLIDOS, verificar_permisos=True) \
        if os.path.isdir(USER_PLUGINS_DIR) else []
    nuevos = [t for t in REGISTRO.all_transforms() if t.name not in antes]
    for t in nuevos:
        mod = getattr(t.fn, '__module__', '') or ''
        t.plugin = mod.replace('obsidian_plugin_', '', 1) + '.py'
    if nuevos:
        log.info("user plugins: %d transform(s) from %s", len(nuevos), ', '.join(archivos))
    return nuevos

_cargar_plugins_usuario()


@app.route('/api/v2/plugins')
def api_v2_plugins():
    """User plugins: where they live, what loaded, what failed and why."""
    return jsonify({'dir': USER_PLUGINS_DIR,
                    'loaded': [{'name': t.name, 'input': t.input, 'file': t.plugin}
                               for t in REGISTRO.all_transforms() if t.plugin],
                    'failed': [{'file': f, 'error': e} for f, e in _PLUGINS_FALLIDOS]})

@app.route('/api/v2/transforms/<type>')
def api_v2_transforms(type):
    """Transforms that apply to an entity type (step 35)."""
    ts = [{'name': t.name, 'outputs': list(t.outputs),
           'requires_key': t.requires_key, 'description': t.description, 'plugin': t.plugin}
          for t in REGISTRO.applicable(type)]
    return jsonify({'type': type, 'transforms': ts})

_almacen_lock = threading.RLock()

def _autosave():
    """Guarda el caso de esta peticion si tiene workspace (el efimero vive solo en RAM)."""
    if _ws():
        try:
            _gestor.save(_ws(), _st())
        except Exception as _e:
            log.warning("autosave failed: %s", _e)

def _delta_semilla(e, snap):
    """Solo lo que el transform CAMBIO en la semilla respecto a la copia inicial. Mezclar
    la copia entera revivia tags que el analista quito durante la corrida y devolvia
    properties viejas (un http_status nuevo 503 volvia a 200)."""
    d = Entity.from_dict(e.to_dict())
    d.tags = set(e.tags) - set(snap.get('tags') or ())
    viejas = snap.get('properties') or {}
    d.properties = {k: v for k, v in e.properties.items() if k in ('explorado', 'fallaron') or viejas.get(k) != v}
    prov = snap.get('provenance') or []
    d.provenance = [x for x in e.provenance if x not in prov]
    return d


def _al_dia(ws, store):
    """El alcance vigente es el del disco: la CLI pudo cambiarlo con el caso abierto aqui."""
    if ws and _gestor.exists(ws):
        _gestor.alcance(ws, store)


def _correr_aislado(seed, fn, etiqueta=None, motivo=''):
    """Corre fn(store_local, seed_local) -- la parte de RED -- fuera de _almacen_lock, en
    un Store aislado, y luego mezcla en el caso que estaba activo al empezar. Antes se
    retenia el lock durante la red: una fuente colgada congelaba toda la app.
    Devuelve (store, ws, lo_que_devuelva_fn). `etiqueta`: deja la mezcla como un paso
    que se puede deshacer."""
    with _almacen_lock:
        store, ws = _st(), _ws()
        viva = store.find(seed.type, seed.value)
        snap = None
        if viva is not None:   # copia: el transform ve las properties ya conocidas
            snap = viva.to_dict()
            seed = Entity.from_dict(snap)
        else:
            seed = Store().sembrar(seed.type, seed.value)   # la tecleo el analista: queda dicho
        borradas_antes = set(store._borradas)
        _al_dia(ws, store)
        local = store.aislado()
    local.saltar_alcance = motivo   # solo esta corrida
    out = fn(local, local.add(seed))
    with _almacen_lock:
        # lo que el analista borro MIENTRAS corria la red no resucita al mezclar
        recien = store._borradas - borradas_antes
        if seed.id in recien:   # borraron la semilla: sus resultados tampoco entran (quedarian huerfanos)
            return store, ws, out
        marco = (_deshacer.paso(store, etiqueta, [e.id for e in local.entities]) if etiqueta
                 else contextlib.nullcontext())
        with marco:
            for e in local.entities:
                if e.id in recien:
                    continue
                if snap is not None and e.id == seed.id:
                    e = _delta_semilla(e, snap)   # la copia vieja no pisa lo que el analista cambio
                store.add(e)
            for r in local.relations:
                if r.source not in recien and r.target not in recien:
                    store.relate(r.source, r.target, r.label)
    return store, ws, out


def _run_transform_internal(type, value, name, deshacible=True, motivo=''):
    """Runs a transform and persists (autosave). Shared by /run and the monitor.
    Raises ValueError/KeyError on bad input/unknown transform; a FAILURE of the
    source itself (timeout, ban, 500) does NOT raise -- it comes back as
    status='error' so the UI can tell 'source failed' from 'clean target'.
    `motivo`: the analyst's reason to run it out of the case scope (it is logged).
    Returns (produced, status, error), status = 'ok' | 'error' | 'empty' | 'blocked'."""
    if not valid_type(type):
        raise ValueError('invalid entity type')
    seed = Entity(type, (value or '').strip())
    if not seed.well_formed() or seed.value.startswith('-'):
        raise ValueError(f'malformed value for {type}')
    tr = REGISTRO.by_name(name)
    if tr is None:
        raise KeyError(f'transform not registered: {name}')
    with _red_de(_ws()):
        _opsec_guard()   # kill-switch: fail CLOSED if anonymity can't be verified
        return _correr_transform(tr, seed, name, value, deshacible, motivo)


def _correr_transform(tr, seed, name, value, deshacible, motivo=''):
    if _PROXIES['pool']:
        _rotate_proxy()
    _request_hygiene()
    _jitter()
    _record_footprint(name, seed.type, value)
    res = {}
    def _uno(loc, sd):
        res['r'] = run_with_status(tr, sd, loc)
        return res['r'][0]
    store, ws, _ = _correr_aislado(seed, _uno, f'{name} · {value[:60]}' if deshacible else None, motivo)
    produced, status, error = res['r']
    with _almacen_lock:
        if ws:
            try:
                _gestor.save(ws, store)
                if status != 'blocked':
                    _gestor.record(ws, name, value, len(produced))
            except Exception as _e:
                log.warning("autosave failed: %s", _e)
    return produced, status, error

def _motivo(d):
    """Por que el analista se salta el alcance ('' = no se lo salta). Va a la bitacora."""
    return str(d.get('out_of_scope_reason') or '').strip()[:300]


def _tocar(herramienta, blanco, que, d):
    """Para lo que contacta a un objetivo SIN ser un transform (repetidor, herramientas del host).
    Devuelve (fila, None) o (None, respuesta 403). Quien llama cierra la fila y guarda."""
    with _almacen_lock:
        store, ws = _st(), _ws()
        _al_dia(ws, store)
        tmp = store.aislado()
    tmp.saltar_alcance = _motivo(d)
    fila, motivo = _alcance.permiso(tmp, herramienta, blanco, que)
    if motivo:
        _guardar_bitacora(ws, store)
        return None, (jsonify({'error': f'out of scope: {motivo}', 'status': 'blocked'}), 403)
    return fila, None


def _guardar_bitacora(ws, store):
    if ws:
        with _almacen_lock:
            try:
                _gestor.save(ws, store)
            except Exception as _e:
                log.warning("autosave failed: %s", _e)


@app.route('/api/v2/scope', methods=['GET', 'POST'])
def api_v2_scope():
    """Alcance autorizado del caso. POST {in: [...], out: [...]} lo cambia (las dos vacias = quitarlo).
    GET: alcance, activos frente a el (con lo que el Espejo dice de cada uno) y la bitacora."""
    ws, store = _ws(), _st()
    if not ws:
        return _error('open or create a workspace first: the scope belongs to a case', 400)
    with _almacen_lock:
        if request.method == 'POST':
            d = request.json or {}
            listas = [d.get('in') or [], d.get('out') or []]
            if not all(isinstance(x, list) and len(x) <= 5000 and all(isinstance(i, str) for i in x) for x in listas):
                return _error('in/out: lists of text', 400)
            try:
                _gestor.alcance(ws, store, *listas)
            except ValueError as e:
                return _error(str(e), 400)
        else:
            _al_dia(ws, store)
        _guardar_bitacora(ws, store)
        contactos = _gestor.contactos(ws)
        rev = _alcance.revision(store, _espejo.espejo(store, REGISTRO), contactos) if store.alcance else None
    return jsonify({'scope': store.alcance, 'review': rev, 'total_contacts': len(contactos),
                    'contacts': contactos[::-1][:200]})


@app.route('/api/v2/run', methods=['POST'])
def api_v2_run():
    """Runs a transform on an entity {type, value} (step 36)."""
    d = request.json or {}
    try:
        produced, status, error = _run_transform_internal(
            d.get('type', ''), d.get('value', ''), d.get('transform', ''), motivo=_motivo(d))
    except (KeyError, ValueError) as e:
        return _error(str(e), 400)
    return jsonify({'produced': [e.to_dict() for e in produced],
                    'status': status, 'error': error,
                    'total_entities': len(_st()), 'workspace': _ws()})


@app.route('/api/v2/distros')
def api_v2_distros():
    """Which pentest distrobox containers exist right now."""
    return jsonify({d: _distro_exists(d) for d in ('kali', 'parrot', 'remnux')})


@app.route('/api/v2/scratch', methods=['POST'])
def api_v2_scratch():
    """Runs a transform in a throwaway store: returns results only, nothing is
    saved to the case (ad-hoc lookups from the Tools view)."""
    from core.modelo import Store
    d = request.json or {}
    tp = d.get('type', '')
    if not valid_type(tp):
        return _error('invalid entity type', 400)
    try:
        seed = Entity(tp, (d.get('value', '') or '').strip())
    except ValueError as e:   # valor vacio: era 500
        return _error(str(e), 400)
    if not seed.well_formed() or seed.value.startswith('-'):
        return _error(f'malformed value for {tp}', 400)
    with _almacen_lock:
        caso, ws = _st(), _ws()
        _al_dia(ws, caso)
        tmp = caso.aislado()   # no guarda resultados, pero lo que toca SI queda en la bitacora
    tmp.saltar_alcance = _motivo(d)
    seed = tmp.add(seed)
    tr = REGISTRO.by_name(d.get('transform', ''))
    if tr is None:
        return _error(f"transform not registered: {d.get('transform', '')}", 400)
    try:
        _opsec_guard()   # kill-switch also guards ad-hoc Tools lookups
    except ValueError as e:
        return _error(str(e), 400)
    # status/error: la vista Tools mostraba una fuente caida como "nada nuevo"
    produced, status, error = run_with_status(tr, seed, tmp)
    if _alcance.contacta(tr):
        _guardar_bitacora(ws, caso)
    return jsonify({'seed': seed.to_dict(), 'status': status, 'error': error,
                    'produced': [e.to_dict() for e in produced]})


_TOOLSETS = {'kali': KALI_TOOLS, 'parrot': PARROT_TOOLS,
             'remnux': REMNUX_TOOLS, 'blackarch': BLACKARCH_TOOLS}


def _host_tool_run(tool_dict, tool_id, arg):
    """Runs a pentest tool directly on the host (no container needed)."""
    tool = None
    for cat in tool_dict.values():
        for t in cat:
            if t['id'] == tool_id:
                tool = t
                break
    if not tool:
        return {'error': f'unknown tool: {tool_id}'}
    binary = tool['cmd'].strip().split()[0]
    if not _which(binary):
        return {'error': f'{binary} is not installed on the host', 'needs_install': binary}
    if not _safe_target(arg):
        return {'error': 'invalid argument: disallowed characters'}
    # Estos templates corren en el HOST. Varias plantillas leen archivos
    # (strings/exiftool/file/binwalk {arg}); _safe_target permite '/', asi que sin
    # esto un arg como /home/<user>/.obsidian/vault.key filtraria la llave maestra
    # del vault. Rechazamos rutas absolutas y traversal: un target de recon es un
    # dominio/IP/URL, no una ruta del host (para analizar un archivo local esta la
    # terminal, que SI esta gateada).
    # Ahora: solo rutas dentro de SAMPLES_DIR (realpath), tambien relativas
    # (antes '.obsidian/vault.key' relativo al cwd se colaba).
    ok, motivo, a = _tool_arg_ok(arg)
    if not ok:
        return {'error': f'invalid argument: {motivo}'}
    cmd = tool['cmd'].replace('{arg}', a)
    # These host tool templates are shell pipelines (echo | tool, tool | head, && ),
    # so bash -c is required -- but it is the ONLY shell in the app, localized here
    # with an arg already checked by _safe_target above.
    return {'tool': tool['name'], 'cmd': cmd, 'output': run_tool(['bash', '-c', cmd], timeout=90)}


@app.route('/api/v2/distro/tools/<distro>')
def api_v2_distro_tools(distro):
    """Flat tool list for a pentest toolset, with per-tool host availability."""
    cat = _TOOLSETS.get(distro)
    if cat is None:
        return _error('unknown toolset', 404)
    tools = [{'id': t['id'], 'name': t['name'], 'desc': t.get('desc', ''),
              'placeholder': t.get('placeholder', ''),
              'installed': bool(_which(t['cmd'].strip().split()[0]))}
             for group in cat.values() for t in group]
    return jsonify({'toolset': distro, 'tools': tools})


@app.route('/api/v2/distro/run', methods=['POST'])
def api_v2_distro_run():
    """Runs one pentest tool on the host (clear notice if it's not installed)."""
    if not _terminal_allowed():
        return _error('host tool execution is disabled on a non-loopback bind '
                      '(set OBSIDIAN_TERMINAL_EXPOSED=1 to opt in)', 403)
    d = request.json or {}
    cat = _TOOLSETS.get((d.get('distro', '') or '').lower())
    if cat is None:
        return _error('unknown toolset', 404)
    tool, arg = str(d.get('tool', '')), str(d.get('arg', ''))
    filas = []
    plantilla = next((t for g in cat.values() for t in g if t['id'] == tool), {})
    for blanco, que in _blancos(arg, plantilla):
        fila, err = _tocar(f'{d.get("distro", "").lower()}:{tool}', blanco, que, d)
        if err:
            for f in filas:   # no se corre nada
                _alcance.cerrar(f, 'not run')
            _guardar_bitacora(_ws(), _st())
            return err
        filas.append(fila)
    r = _host_tool_run(cat, tool, arg)
    for f in filas:
        _alcance.cerrar(f, 'error' if r.get('error') else 'ok')
    if filas:
        _guardar_bitacora(_ws(), _st())
    return jsonify(r)


_PIDE_RED = re.compile(r'https?:|domain|\bIP\b|\d/\d+$', re.I)


def _blancos(arg, plantilla=None):
    """Los hosts, IPs y redes que hay en el argumento de una herramienta. Un archivo de muestras no
    es un objetivo aunque 'mal.exe' tenga forma de dominio. Si la herramienta sale a la red, lo que no se
    entiende ('127.1', '10.0.0-3.1', 'localhost') tambien es un blanco: (texto, None), que un alcance bloquea."""
    r, p = [], plantilla or {}
    red_ = bool(_PIDE_RED.search(p.get('placeholder') or '')) and '{arg}' in p.get('cmd', '')
    solo_el_primero = bool(re.match(r'IP (port|user)', p.get('placeholder') or ''))   # nc 1.2.3.4 80
    for n, x in enumerate(arg.replace(',', ' ').split()):
        if os.path.exists(os.path.join(SAMPLES_DIR, x)):
            continue
        dudoso = red_ and not (n and solo_el_primero)
        if '://' not in x and '@' in x:   # psexec: dominio/usuario:clave@1.2.3.4. La clave no va a la bitacora
            x = x.rpartition('@')[2]
        host = x if '://' in x or re.fullmatch(r'[\d./:a-fA-F]+/\d+', x) else x.split('/')[0]
        try:
            limpia = _alcance.entrada(re.sub(r'^(\w+://[^/?#]+).*', r'\1', re.sub(r':\d+(?=/|$)', '', host)))
        except ValueError:
            if dudoso:
                r.append((x[:200], None))
            continue
        redes = _alcance._redes(limpia)
        r += [(limpia, red) for red in redes] or [(limpia, limpia)]
    return r

def _status_data():
    """Collects system health (touches disk/processes)."""
    por_tipo = {}
    con_key = []
    total = 0
    for tp in TYPES:
        ts = REGISTRO.applicable(tp)
        if ts:
            por_tipo[tp] = len(ts)
            total += len(ts)
            con_key += [t.name for t in ts if t.requires_key]
    def _existe(cmd):
        return shutil.which(cmd) is not None
    pw = importlib.util.find_spec('playwright') is not None
    herramientas = {'dig': _existe('dig'), 'nmap': _existe('nmap'),
                    'whois': _existe('whois'), 'exiftool': _existe('exiftool'),
                    'nuclei': _existe('nuclei'), 'tailscale': _existe('tailscale'),
                    'playwright': pw}
    try:
        keys = _boveda.servicios()
    except Exception:
        keys = []
    try:
        modelo = ia.installed_model(ia.MODELO)
    except RuntimeError:   # Ollama sin ningun modelo: el estado no se cae por eso
        modelo = ''
    return {
        'version': VERSION,
        'generado': datetime.datetime.now().strftime('%Y-%m-%d %H:%M'),
        'transforms': {'total': total, 'por_tipo': por_tipo, 'con_key': sorted(set(con_key))},
        'herramientas': herramientas,
        'keys': keys,
        'ia': {'available': ia.available(), 'modelo': modelo},
        'workspaces': len(_gestor.list_ws()),
        'monitor': bool(_monitor and _monitor.active),
        'ntfy': bool(_ntfy_topic()),
    }

_RULES_FILE = os.path.join(HOME, '.obsidian', 'reglas.yaml')

def _load_user_rules():
    try:
        if os.path.exists(_RULES_FILE):
            with open(_RULES_FILE, encoding='utf-8') as f:
                n = load_yaml_rules(f.read())
                log.info("user YAML rules loaded: %d", n)
    except Exception as _e:
        log.warning("could not load YAML rules: %s", _e)

@app.route('/api/v2/rules', methods=['GET', 'POST'])
def api_v2_reglas():
    """User YAML correlation rules (step 63). POST {yaml} loads and persists them;
    GET returns the active ones."""
    from core.correlacion import _YAML_RULES, _PACK_RULES, parse_yaml_rules
    if request.method == 'POST':
        text = (request.json or {}).get('yaml', '')
        if not isinstance(text, str) or len(text) > 200_000:
            return _error('yaml must be text (max 200 KB)', 400)
        specs, errores = parse_yaml_rules(text)
        if text.strip() and not specs and errores:
            # nada usable: no pisar el archivo bueno que ya habia
            return jsonify({'ok': False, 'cargadas': 0, 'errores': errores}), 400
        n = load_yaml_rules(text)
        try:
            os.makedirs(os.path.dirname(_RULES_FILE), exist_ok=True)
            with open(_RULES_FILE, 'w', encoding='utf-8') as f:
                f.write(text)
        except Exception as _e:
            log.warning("could not save reglas.yaml: %s", _e)
        return jsonify({'ok': True, 'cargadas': n, 'errores': errores})
    texto = ''
    if os.path.exists(_RULES_FILE):
        with open(_RULES_FILE, encoding='utf-8') as f:
            texto = f.read()
    return jsonify({'reglas': _YAML_RULES, 'yaml': texto, 'paquete': [r['name'] for r in _PACK_RULES]})

@app.route('/api/v2/find/translate', methods=['POST'])
def api_v2_find_translate():
    """Translates a unified query to EACH engine's dialect (F8 step 117).
    Body: {campos:{ip,domain,favicon,cert,port,...}, cn:true|false|null}."""
    d = request.json or {}
    campos = {k: v for k, v in (d.get('campos') or {}).items() if v}
    return jsonify({'campos': campos, 'queries': traducir_todos(campos, d.get('cn'))})

@app.route('/api/v2/status')
def api_v2_estado():
    """System health in JSON (step 105)."""
    return jsonify(_status_data())

@app.route('/v2/status')
def v2_estado():
    """System status page (step 105)."""
    return Response(render_estado(_status_data()), mimetype='text/html')

def _recon_params(d):
    """Valida el cuerpo de recon y recon_async. Devuelve (params, None) o (None, respuesta 400)."""
    type = d.get('type', '')
    value = (d.get('value', '') or '').strip()
    if not valid_type(type):
        return None, _error('invalid entity type', 400)
    # igual que /run: sin esto '-oN/tmp/x' llegaba a nmap como flag (inyeccion de argumentos)
    try:
        # '-' inicial: email/phone/person lo aceptan y llegaria a holehe/nmap como flag
        ok = Entity(type, value).well_formed() and not value.startswith('-')
    except ValueError:   # valor vacio: antes 500 en recon y 'hecho' falso en async
        ok = False
    if not ok:
        return None, _error(f'malformed value for {type}', 400)
    try:
        prof = int(d.get('profundidad', 1))
        pres = int(d.get('presupuesto', 80))
    except (TypeError, ValueError):
        return None, _error('profundidad/presupuesto must be integers', 400)
    return {'type': type, 'value': value, 'con_keys': bool(d.get('con_keys')),
            # pasivo POR DEFECTO: nmap/nuclei/rutas sensibles solo si piden activo
            'pasivo': bool(d.get('pasivo', True)) and not d.get('activo'),
            # contacto: visitas ligeras al objetivo (HTTP/TLS/navegador), sin escaneos
            'contacto': bool(d.get('contacto')),
            'profundidad': max(1, min(prof, 4)), 'presupuesto': max(1, min(pres, 300))}, None


def _guardar_recon(ws, store, donde, inicio, value):
    with _almacen_lock:
        _deshacer.registrar_altas(store, f'recon · {value[:60]}', inicio)
        if ws:
            try:
                _gestor.save(ws, store)
            except Exception as _e:
                log.warning("autosave %s failed: %s", donde, _e)


@app.route('/api/v2/recon', methods=['POST'])
def api_v2_recon():
    """Runs all transforms applicable to the seed in parallel (step 102); with
    profundidad>1 it chains onto the new in-scope entities (run_recursivo)."""
    p, err = _recon_params(request.json or {})
    if err:
        return err
    with _almacen_lock:   # caso fijado al inicio: si abren otro a media corrida no se pierde
        store, ws = _st(), _ws()
        _al_dia(ws, store)
    errores = {}
    def _prog(name, n, hechas, total, status, error):
        if status == 'error':
            errores[name] = error
    try:
        with _red_de(ws):
            inicio = _deshacer.foto(store)
            r = run_recursivo(store, p['type'], p['value'], p['profundidad'], p['presupuesto'],
                              p['con_keys'], p['pasivo'], lock=_almacen_lock, on_progreso=_prog,
                              contacto=p['contacto'])
    except ValueError as e:
        return _error(str(e), 409)
    _guardar_recon(ws, store, 'recon', inicio, p['value'])
    return jsonify({'results': r['results'], 'errors': errores, 'saltos': r['saltos'],
                    'agotado': r['agotado'], 'out_of_scope': r['fuera'],
                    'total_entities': len(store), 'workspace': ws})

_tareas = TaskManager()

@app.route('/api/v2/recon_async', methods=['POST'])
def api_v2_recon_async():
    """Launches the recon in the background (step 37) and returns a job_id. Progress
    is listened to on /api/v2/task/<id>/stream (SSE). Does not block the request."""
    p, err = _recon_params(request.json or {})
    if err:
        return err
    with _almacen_lock:   # caso fijado al lanzar (ver api_v2_recon)
        store, ws = _st(), _ws()
        _al_dia(ws, store)

    def trabajo(emit):
        try:
            return _recon(emit)
        finally:
            _red_soltar(ws)

    def _recon(emit):
        with _almacen_lock:
            inicio = _deshacer.foto(store)
        def salto(n, frontera, tareas):
            emit({'type': 'salto', 'salto': n, 'frontera': frontera, 'total': tareas})
            if n == 1:
                emit({'type': 'inicio', 'total': tareas})

        def prog(name, n, h, total, status='ok', error=None):
            emit({'type': 'progreso', 'transform': name, 'nuevas': n,
                  'hechas': h, 'total': total, 'entities': len(store),
                  'status': status, 'error': error})
        r = run_recursivo(store, p['type'], p['value'], p['profundidad'], p['presupuesto'],
                          p['con_keys'], p['pasivo'], lock=_almacen_lock, on_progreso=prog, on_salto=salto,
                          contacto=p['contacto'])
        if not r['saltos']:
            emit({'type': 'inicio', 'total': 0})
        _guardar_recon(ws, store, 'recon_async', inicio, p['value'])
        return {'results': r['results'], 'saltos': r['saltos'], 'agotado': r['agotado'], 'out_of_scope': r['fuera'],
                'total_entities': len(store)}

    try:
        _red_tomar(ws)   # aqui, no en el hilo: el conflicto de perfil se le dice al usuario
    except ValueError as e:
        return _error(str(e), 409)
    return jsonify({'job_id': _tareas.create(trabajo, grupo=ws)})

@app.route('/api/v2/task/<tid>')
def api_v2_tarea(tid):
    est = _tareas.estado(tid)
    if not est:
        return _error('task not found', 404)
    return jsonify({'id': est['id'], 'estado': est['estado'], 'result': est['result']})

@app.route('/api/v2/task/<tid>/stream')
def api_v2_tarea_stream(tid):
    if not _tareas.estado(tid):
        return _error('task not found', 404)
    def gen():
        for ev in _tareas.stream(tid):
            yield f'data: {json.dumps(ev)}\n\n'
    return Response(stream_with_context(gen()), mimetype='text/event-stream')

@app.route('/api/v2/entity', methods=['POST'])
def api_v2_entidad():
    """Adds a seed entity to the graph WITHOUT running transforms (Maltego-style:
    you add the node, then right-click -> transform). F6."""
    d = request.json or {}
    type = d.get('type', '')
    value = (d.get('value', '') or '').strip()
    if not valid_type(type):
        return _error('invalid entity type', 400)
    try:
        ent = Entity(type, value)
    except ValueError as e:
        return _error(str(e), 400)
    if not ent.well_formed():
        return _error(f'malformed value for {type}', 400)
    with _almacen_lock:   # sin lock competia con el merge de un recon y el autosave
        with _deshacer.paso(_st(), f'add {ent.value[:60]}', [ent.id]):
            ent = _st().sembrar(ent.type, ent.value)
        _autosave()
    return jsonify({'ok': True, 'id': ent.id})

@app.route('/api/v2/entity/delete', methods=['POST'])
def api_v2_entity_delete():
    """Manual graph editing (Maltego-style): delete a node and its links. Acepta 'ids'
    (lista) para borrar una seleccion en UNA peticion y un solo autosave: antes la UI
    hacia una peticion por nodo, en serie."""
    d = request.json or {}
    ids = d.get('ids') if isinstance(d.get('ids'), list) else [d.get('id', '')]
    ids = [i for i in ids if isinstance(i, str) and i]
    rels = [i for i in d.get('relations') or () if isinstance(i, str)] if isinstance(d.get('relations'), list) else []
    que = ' + '.join(f'{len(l)} {n}(s)' for l, n in ((ids, 'node'), (rels, 'link')) if l)
    with _almacen_lock:
        with _deshacer.paso(_st(), f'delete {que}'):
            enlaces = sum(bool(_st().unrelate(r)) for r in rels)
            borrados = _st().remove_many(ids)
        if not borrados and not enlaces:
            return _error('entity not found', 404)
        _autosave()
    return jsonify({'ok': True, 'deleted': borrados, 'deleted_relations': enlaces, 'not_found': len(ids) - borrados,
                    'total_entities': len(_st())})

@app.route('/api/v2/relation', methods=['POST'])
def api_v2_relation_add():
    """Manual link between two existing nodes, with an analyst label."""
    d = request.json or {}
    label = (d.get('label') or 'manual').strip()[:60]
    with _almacen_lock:
        a, b = _st().get(d.get('source', '')), _st().get(d.get('target', ''))
        if not a or not b:
            return _error('entity not found', 404)
        if a.id == b.id:
            return _error('cannot link a node to itself', 400)
        with _deshacer.paso(_st(), f'link {a.value[:30]} → {b.value[:30]}'):
            r = _st().relate(a, b, label)
        _autosave()
    return jsonify({'ok': True, 'id': r.id})

@app.route('/api/v2/identities')
def api_v2_identities():
    """Groups of user/email/person that are probably the same person, with evidence."""
    with _almacen_lock:
        return jsonify({'grupos': resolver_identidades(_st())})

@app.route('/api/v2/identities/link', methods=['POST'])
def api_v2_identities_link():
    """Ties a group under one person with 'same identity' links (non-destructive)."""
    ids = (request.json or {}).get('ids')
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids) or len(ids) > 50:
        return _error('ids must be a list of entity ids (max 50)', 400)
    with _almacen_lock:
        try:
            with _deshacer.paso(_st(), 'link identity', ids):
                out = enlazar_identidad(_st(), ids)
        except ValueError as e:
            return _error(str(e), 400)
        _autosave()
    return jsonify({'ok': True, **out})

@app.route('/api/v2/relation/delete', methods=['POST'])
def api_v2_relation_delete():
    with _almacen_lock:
        with _deshacer.paso(_st(), 'delete link'):
            ok = _st().unrelate((request.json or {}).get('id', ''))
        if not ok:
            return _error('relation not found', 404)
        _autosave()
    return jsonify({'ok': True})

@app.route('/api/v2/entity/note', methods=['POST'])
def api_v2_note():
    """Analyst note on an entity (F6 step 88)."""
    d = request.json or {}
    with _almacen_lock:   # sin lock, el autosave podia correr a la vez que una mezcla de recon
        e = _st().get(str(d.get('id', '')))
        if not e:
            return _error('entity not found', 404)
        with _deshacer.paso(_st(), f'note on {e.value[:60]}', [e.id]):
            e.properties['nota'] = str(d.get('nota', '') or '')[:1000]
        _autosave()
    return jsonify({'ok': True})

@app.route('/api/v2/entity/tag', methods=['POST'])
def api_v2_tag():
    """Toggle an analyst tag (interesante/descartado/falso-positivo)."""
    d = request.json or {}
    tag = str(d.get('tag', '') or '').strip()[:30]
    if not tag:
        return _error('missing tag', 400)
    varios = isinstance(d.get('ids'), list)   # seleccion: pone el tag a todas (no alterna una por una)
    with _almacen_lock:
        ents = [e for e in map(_st().get, (d['ids'] if varios else [str(d.get('id', ''))])) if e]
        if not ents:
            return _error('entity not found', 404)
        quitar = all(tag in e.tags for e in ents)
        with _deshacer.paso(_st(), f'tag {tag} · {len(ents)} node(s)', [e.id for e in ents]):
            for e in ents:
                e.tags.discard(tag) if quitar else e.tags.add(tag)
        tags = sorted(ents[0].tags)
        _autosave()
    return jsonify({'ok': True, 'tags': tags})

@app.route('/api/v2/undo', methods=['GET', 'POST'])
@app.route('/api/v2/redo', methods=['POST'], endpoint='api_v2_redo')
def api_v2_undo():
    """Undo/redo of graph edits, transforms, recons and imports of this case (in memory:
    the stack is lost when the server restarts)."""
    if request.method == 'GET':
        return jsonify(_deshacer.estado(_st()))
    fn = _deshacer.rehacer if request.endpoint == 'api_v2_redo' else _deshacer.deshacer
    with _almacen_lock:
        hecho = fn(_st())
        if hecho is None:
            return _error('nothing to redo' if request.endpoint == 'api_v2_redo' else 'nothing to undo', 400)
        _autosave()
        return jsonify({'ok': True, 'done': hecho, 'total_entities': len(_st()), **_deshacer.estado(_st())})

@app.route('/api/v2/grafo')
def api_v2_graph():
    """Typed graph of the active workspace."""
    return jsonify(_st().to_dict())

def _n_modulos(e):
    hechos = set(e.properties.get('explorado') or ())   # lo que '▶ recon' aun no corrio
    return sum(t.name not in hechos for t in REGISTRO.para_recon(e.type, e.value))

@app.route('/api/v2/grafo/insights')
def api_v2_graph_insights():
    """Analisis estructural: convergencias, hubs, sin explorar, islas."""
    return jsonify(_grafo.insights(_st(), _n_modulos))

@app.route('/api/v2/mirror')
def api_v2_mirror():
    """El Espejo: que tan cierto es cada dato del caso, que lo sostiene y quien se entero."""
    with _almacen_lock:
        return jsonify(_espejo.espejo(_st(), REGISTRO, correlate(_st())))

@app.route('/api/v2/mirror/fracture')
def api_v2_mirror_fracture():
    """Que se cae del caso si ?id=<entidad> o ?source=<origen> fuera falso. No cambia nada."""
    id_, fuente = request.args.get('id'), request.args.get('source')
    if bool(id_) == bool(fuente):
        return _error('give either id or source', 400)
    if id_ and not _st().get(id_):
        return _error('entity not found', 404)
    with _almacen_lock:
        return jsonify(_espejo.fractura(_st(), id_, fuente))

@app.route('/api/v2/grafo/camino')
def api_v2_graph_path():
    """Camino mas corto entre ?a=<id>&b=<id> (sin direccion)."""
    return jsonify({'camino': _grafo.camino(_st(), request.args.get('a', ''), request.args.get('b', ''))})

def _activar(store, ws):
    """Hace de `ws` el caso POR DEFECTO (el de las peticiones que no dicen caso: pestana
    nueva, curl, webhook, CLI) y le aplica su perfil OPSEC si la red esta libre. El caso
    anterior sigue abierto para la pestana o el monitor que lo este usando."""
    global _store, _ws_activo
    with _almacen_lock:
        _casos[_ws_activo or ''] = _store
        _store, _ws_activo = store, ws
        _casos[ws or ''] = store
        _podar_casos()
    try:
        _red_asegurar(ws, forzar=True)
    except ValueError:   # otro caso esta usando la red con otro perfil: se aplicara al usarla
        log.info("OPSEC: perfil de %s pendiente, la red la usa otro caso", ws)


_CASOS_MAX = 12

def _podar_casos():
    """Los casos abiertos viven en RAM: se sueltan los que llevan mas sin usarse (ya estan
    en disco). Nunca el que tiene una tarea, el del monitor, el efimero ni el actual."""
    for ws in list(_casos):
        if len(_casos) <= _CASOS_MAX:
            return
        if ws and ws != _ws_activo and not _ocupado(ws):
            del _casos[ws]


def _ocupado(ws):
    """Ese caso tiene un recon, un transform o el monitor escribiendo en el."""
    return (_tareas.activas(ws) > 0 or _red['casos'].get(ws, 0) > 0
            or bool(_monitor and _monitor.active and _monitor_caso and _monitor_caso.ws == ws))


def _abrir_caso(ws):
    """Store de un caso: el que ya esta abierto (dos pestanas en el mismo caso comparten
    memoria) o el de disco. Si otro proceso (la CLI) lo cambio en disco, se recarga."""
    with _almacen_lock:
        store = _casos.pop(ws, None)
        if store is not None and not _ocupado(ws) and cambio_en_disco(store, _gestor._path(ws)):
            _gestor.save(ws, store)   # lo de memoria primero: recargar no pierde nada
            store = None
        if store is None:
            store = _gestor.load(ws)
        _casos[ws] = store   # al final del dict = usado mas recientemente
        if ws == _ws_activo:
            globals()['_store'] = store
        return store


@app.route('/api/v2/workspaces', methods=['GET', 'POST', 'DELETE'])
def api_v2_workspaces():
    """Workspace CRUD (F3 step 44). Each one is an isolated SQLite case."""
    if request.method == 'GET':
        return jsonify({'workspaces': _gestor.list_ws(), 'active': _ws()})
    name = (request.json or {}).get('name', '')
    slug = _case_slug(name)
    if request.method == 'POST':
        try:
            nuevo = _gestor.create(name)
        except ValueError as e:
            return _error(str(e), 400)
        _activar(nuevo, slug)
        return jsonify({'ok': True, 'active': slug})
    if slug and _ocupado(slug):
        return _error('a recon, task or monitor is using this case -- stop it or wait before deleting', 409)
    if not _gestor.delete(name):
        return _error('workspace not found', 404)
    with _almacen_lock:
        _casos.pop(slug, None)
    if _ws_activo == slug:
        _activar(Store(), None)
        _casos.pop(slug, None)
    return jsonify({'ok': True, 'active': None if _ws() == slug else _ws()})

@app.route('/api/v2/workspaces/open', methods=['POST'])
def api_v2_workspace_abrir():
    """Opens a workspace (F3 step 45). The tab that asked keeps working on it by sending
    X-Obsidian-Case; other tabs stay on theirs."""
    slug = _case_slug((request.json or {}).get('name', ''))
    if not slug or not _gestor.exists(slug):
        return _error('workspace not found', 404)
    store = _abrir_caso(slug)
    _activar(store, slug)
    return jsonify({'ok': True, 'active': slug, 'total_entities': len(store)})

@app.route('/api/v2/workspaces/history')
def api_v2_ws_historial():
    """Transform history of the active workspace (F3 step 48)."""
    return jsonify({'history': _gestor.history(_ws()) if _ws() else []})

@app.route('/api/v2/workspaces/snapshot', methods=['GET', 'POST'])
def api_v2_ws_snapshot():
    """Create (POST) or list (GET) snapshots of the active workspace (F3 step 49)."""
    if not _ws():
        return _error('no active workspace', 400)
    if request.method == 'POST':
        try:
            sid = _gestor.snapshot(_ws())
        except KeyError:
            return _error('workspace not found', 404)
        return jsonify({'ok': True, 'snapshot': sid})
    return jsonify({'snapshots': _gestor.list_snapshots(_ws())})

_OPSEC = {'anonimo': False}

def _set_anonimo(on):
    _OPSEC['anonimo'] = bool(on)
    SESSION.proxies = {'http': TOR_PROXY, 'https': TOR_PROXY} if on else {}
    SESSION.cookies.clear()   # cookies de la IP real no deben viajar por Tor (y al reves)

_FOOTPRINT = []

def _record_footprint(name, type, value):
    """Records which transform you ran on which target and whether it was anonymized
    -- your footprint/exposure while investigating (F13 step 160)."""
    _FOOTPRINT.insert(0, {'ts': datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                       'transform': name, 'target': f'{type}:{value}',
                       'anonimo': _OPSEC['anonimo'] or bool(_PROXIES['pool'])})
    del _FOOTPRINT[500:]

@app.route('/api/v2/opsec/footprint')
def api_v2_opsec_footprint():
    """Your footprint: what you touched and how much was un-anonymized (exposure). Step 160."""
    expuestos = sum(1 for h in _FOOTPRINT if not h['anonimo'])
    return jsonify({'total': len(_FOOTPRINT), 'expuestos': expuestos, 'huella': _FOOTPRINT[:100]})

_KEY_ROT = {}

def _rotating_key(service):
    """A service's key, rotating across several accounts if 'k1|k2|k3' was saved
    (spreads load across accounts of the same service). Step 159. Backward-compatible:
    a single key is returned as-is."""
    raw = _boveda.get(service)
    if not raw or '|' not in raw:
        return raw
    keys = [k.strip() for k in raw.split('|') if k.strip()]
    if not keys:
        return None
    i = _KEY_ROT.get(service, 0)
    _KEY_ROT[service] = i + 1
    return keys[i % len(keys)]

_USER_AGENTS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15',
    'Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0',
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1',
]
_OPSEC_HIGIENE = {'on': False}

def _request_hygiene():
    """Randomizes the User-Agent so it does not look like a bot (F13 step 155)."""
    if _OPSEC_HIGIENE['on']:
        SESSION.headers['User-Agent'] = secrets.choice(_USER_AGENTS)

@app.route('/api/v2/opsec/hygiene', methods=['GET', 'POST'])
def api_v2_opsec_hygiene():
    if request.method == 'POST':
        _OPSEC_HIGIENE['on'] = bool((request.json or {}).get('on'))
    return jsonify({'higiene': _OPSEC_HIGIENE['on']})

def _evaluate_leak(anon, ip_session, ip_real):
    """LEAK if anonymous mode is on but the IP seen by Obsidian == the real IP
    (i.e. traffic does NOT go out via Tor/proxy). Pure/testable. Step 158."""
    return bool(anon and ip_session and ip_real and ip_session == ip_real)

@app.route('/api/v2/opsec/leak')
def api_v2_opsec_fuga():
    """IP/DNS leak detection before a sensitive transform (F13 step 158).
    (WebRTC only applies in a browser -- here the server's IP leak is covered.)"""
    anon = _OPSEC['anonimo'] or bool(_PROXIES['pool'])
    ip_session = ip_real = None
    try:
        ip_session = SESSION.get('https://api.ipify.org', timeout=8).text.strip()
    except Exception:
        pass
    try:
        ip_real = requests.get('https://api.ipify.org', timeout=8).text.strip()
    except Exception:
        pass
    fuga = _evaluate_leak(anon, ip_session, ip_real)
    return jsonify({'anonimo': anon, 'ip_via_obsidian': ip_session, 'ip_real': ip_real, 'fuga': fuga,
                    'nota': '⚠ LEAK: your real IP is exposed despite anonymous mode' if fuga
                    else ('ok -- traffic anonymized' if anon else 'anonymous mode off')})

_OPSEC_JITTER = {'min': 0.0, 'max': 0.0}

def _jitter():
    """Waits a random time between requests to look like normal traffic (F13 step 156)."""
    lo, hi = _OPSEC_JITTER['min'], _OPSEC_JITTER['max']
    if hi <= 0:
        return 0.0
    d = lo + (hi - lo) * (secrets.randbelow(1000) / 1000.0)
    time.sleep(d)
    return d

@app.route('/api/v2/opsec/jitter', methods=['GET', 'POST'])
def api_v2_opsec_jitter():
    if request.method == 'POST':
        d = request.json or {}
        _OPSEC_JITTER['min'] = max(0.0, float(d.get('min', 0)))
        _OPSEC_JITTER['max'] = max(0.0, float(d.get('max', 0)))
    return jsonify(dict(_OPSEC_JITTER))

_PROXIES = {'pool': [], 'i': 0}

def _rotate_proxy():
    """Sets the next proxy from the pool on the SESSION (round-robin). Step 154."""
    pool = _PROXIES['pool']
    if not pool:
        return None
    p = re.sub(r'^socks5://', 'socks5h://', pool[_PROXIES['i'] % len(pool)])   # socks5:// le cuenta los nombres al DNS de casa
    _PROXIES['i'] += 1
    SESSION.proxies = {'http': p, 'https': p}
    SESSION.cookies.clear()   # una cookie compartida enlazaria las salidas del pool
    return p

@app.route('/api/v2/opsec/proxies', methods=['GET', 'POST', 'DELETE'])
def api_v2_opsec_proxies():
    """Pool of proxies rotated per transform (F13 step 154)."""
    if request.method == 'POST':
        _PROXIES['pool'] = [p for p in ((request.json or {}).get('pool') or []) if p]
        _PROXIES['i'] = 0
        return jsonify({'pool_size': len(_PROXIES['pool'])})
    if request.method == 'DELETE':
        _PROXIES['pool'] = []
        SESSION.proxies = {}
        return jsonify({'pool_size': 0})
    return jsonify({'pool_size': len(_PROXIES['pool']), 'actual': SESSION.proxies.get('https')})

@app.route('/api/v2/opsec/anonymous', methods=['GET', 'POST'])
def api_v2_opsec_anonimo():
    """Routes ALL of Obsidian's traffic over Tor so your IP is not exposed (F13 step 153)."""
    if request.method == 'POST':
        on = bool((request.json or {}).get('on'))
        if on and not _tor_disponible():
            return _error('Tor unavailable (start the tor service)', 503)
        _set_anonimo(on)
    return jsonify({'anonimo': _OPSEC['anonimo'], 'tor': _tor_disponible()})

_OPSEC_PROFILES = os.path.join(HOME, '.obsidian', 'opsec_profiles.json')

def _read_profiles():
    try:
        with open(_OPSEC_PROFILES, encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return {}

def _apply_opsec_profile(ws):
    """Isolates the case with its own network identity: applies the workspace's
    OPSEC profile (persona, proxies, anonymous, hygiene, jitter)."""
    SESSION.cookies.clear()   # cada caso con su identidad: sin cookies del caso anterior
    perfiles = _read_profiles()
    if ws not in perfiles:
        # sin perfil propio se conserva la red actual: resetear apagaba Tor en silencio
        _OPSEC['requiere_anon'] = False
        return {}
    p = _perfil_valido(perfiles[ws]) or {}
    _OPSEC_HIGIENE['on'] = bool(p.get('higiene'))
    _OPSEC_JITTER['min'] = float(p.get('jitter_min', 0) or 0)
    _OPSEC_JITTER['max'] = float(p.get('jitter_max', 0) or 0)
    _PROXIES['pool'] = list(p.get('proxies', []) or [])
    _PROXIES['i'] = 0
    _set_anonimo(bool(p.get('anonimo')) and _tor_disponible())
    # fail-closed: el perfil pide anonimato y Tor no esta -> _opsec_guard bloquea (antes salia directo)
    _OPSEC['requiere_anon'] = bool(p.get('anonimo') or p.get('proxies'))
    if _PROXIES['pool']:
        _rotate_proxy()   # el pool ya aplica a recon/monitor/CLI, no solo a /run
    _OPSEC['person'] = p.get('person')
    return p


def _perfil_valido(p):
    """Perfil OPSEC normalizado, o None si es invalido. Antes se guardaba cualquier cosa:
    proxies como texto -> pool de caracteres; jitter Infinity -> cada transform 500."""
    import math
    if not isinstance(p, dict):
        return None
    proxies = p.get('proxies') or []
    if not isinstance(proxies, list) or not all(
            isinstance(x, str) and re.match(r'^(https?|socks5h?)://[^\s/]+$', x) for x in proxies):
        return None
    out = dict(p, proxies=proxies)
    for k in ('jitter_min', 'jitter_max'):
        v = p.get(k, 0) or 0
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or not 0 <= v <= 120:
            return None
        out[k] = float(v)
    if out['jitter_min'] > out['jitter_max']:
        return None
    if p.get('person') is not None and not isinstance(p.get('person'), str):
        return None
    return out

@app.route('/api/v2/opsec/profile', methods=['GET', 'POST'])
def api_v2_opsec_perfil():
    """OPSEC profile (network identity) associated with a workspace (F13 step 157)."""
    if request.method == 'POST':
        d = request.json or {}
        ws = _case_slug(d.get('workspace', '') or '')
        if not ws:
            return _error('missing workspace', 400)
        perfil = _perfil_valido(d.get('perfil', {}) or {})
        if perfil is None:
            return _error('invalid OPSEC profile (proxies: list of scheme://host:port; jitter 0-120 s)', 400)
        perfiles = _read_profiles()
        perfiles[ws] = perfil
        try:
            os.makedirs(os.path.dirname(_OPSEC_PROFILES), exist_ok=True)
            with open(_OPSEC_PROFILES, 'w', encoding='utf-8') as f:
                json.dump(perfiles, f, indent=2, ensure_ascii=False)
        except Exception as e:
            return _error(f'could not save: {e}', 500)
        with _red_lock:
            if ws == _red['ws'] or ws == _ws():
                if _red['casos']:
                    return _error('profile saved, but the network is in use -- reopen the case when it finishes to apply it', 409)
                _apply_opsec_profile(ws)
                _red['ws'] = ws
        return jsonify({'ok': True})
    return jsonify({'perfil': _read_profiles().get(_ws(), {}), 'active': _ws(),
                    'estado': {'anonimo': _OPSEC['anonimo'], 'higiene': _OPSEC_HIGIENE['on'],
                               'proxies': len(_PROXIES['pool']), 'person': _OPSEC.get('person')}})

# ── Playbooks (1-click recon chains) + bulk import ───────────────────────────
_PLAYBOOKS_FILE = os.path.join(CONFIG_DIR, 'playbooks.yaml')

def _load_user_playbooks():
    try:
        if os.path.exists(_PLAYBOOKS_FILE):
            with open(_PLAYBOOKS_FILE, encoding='utf-8') as f:
                log.info("user playbooks loaded: %d", playbooks.cargar(f.read()))
    except Exception as _e:
        log.warning("could not load playbooks.yaml: %s", _e)

@app.route('/api/v2/playbooks')
def api_v2_playbooks():
    return jsonify({'playbooks': [{'name': p['name'], 'input': p['input'], 'user': p['user'],
                                   'description': p['description'], 'steps': len(p['steps']),
                                   'active_steps': playbooks.activos(p)}
                                  for p in playbooks.todos()]})

@app.route('/api/v2/playbooks/yaml', methods=['GET', 'POST'])
def api_v2_playbooks_yaml():
    """User playbooks file: GET the text, POST {yaml} to validate + save (never overwrites
    a good file with one where nothing is valid)."""
    if request.method == 'GET':
        texto = ''
        if os.path.exists(_PLAYBOOKS_FILE):
            with open(_PLAYBOOKS_FILE, encoding='utf-8') as f:
                texto = f.read()
        return jsonify({'yaml': texto, 'user': [p['name'] for p in playbooks._USUARIO]})
    text = (request.json or {}).get('yaml', '')
    if not isinstance(text, str) or len(text) > 200_000:
        return _error('yaml must be text (max 200 KB)', 400)
    validos, errores = playbooks.parse(text)
    if text.strip() and not validos and errores:
        return jsonify({'ok': False, 'cargados': 0, 'errores': errores}), 400
    playbooks.cargar(text)
    try:
        with open(_PLAYBOOKS_FILE, 'w', encoding='utf-8') as f:
            f.write(text)
    except OSError as _e:
        log.warning("could not save playbooks.yaml: %s", _e)
    return jsonify({'ok': True, 'cargados': len(validos), 'errores': errores})

@app.route('/api/v2/playbook', methods=['POST'])
def api_v2_playbook():
    """Runs a curated chain of transforms (a Machine) that cascades from the seed."""
    d = request.json or {}
    pb = playbooks.buscar(d.get('playbook'))
    if not pb:
        return _error('unknown playbook', 404)
    value = (d.get('value') or '').strip()
    try:
        seed = Entity(pb['input'], value)
        if not seed.well_formed() or value.startswith('-'):
            return _error(f'malformed {pb["input"]}: {value}', 400)
        _opsec_guard()
    except ValueError as e:
        return _error(str(e), 400)
    from core.transforms import Machine, Runner
    machine = Machine(name=pb['name'], steps=tuple(pb['steps']))
    fuera = []   # pasos que el alcance del caso no dejo correr
    _request_hygiene()
    if _PROXIES['pool']:
        _rotate_proxy()
    _record_footprint(f"playbook:{pb['name']}", pb['input'], value)
    # red fuera del lock (Store aislado), igual que _run_transform_internal
    try:
        with _red_de(_ws()):
            store, ws, produced = _correr_aislado(seed, lambda loc, sd: (Runner(loc).run_machine(machine, sd), fuera.extend(loc.bloqueados))[0],
                                                  f"playbook {pb['name']} · {value[:60]}")
    except ValueError as e:   # otro caso usa la red con otro perfil OPSEC
        return _error(str(e), 409)
    if ws:
        with _almacen_lock:
            try:
                _gestor.save(ws, store)
                _gestor.record(ws, f"playbook:{pb['name']}", value, len(produced))
            except Exception as _e:
                log.warning("autosave failed: %s", _e)
    return jsonify({'playbook': pb['name'], 'produced': len(produced), 'blocked': fuera,
                    'total_entities': len(store), 'workspace': ws})

def _guess_type(v):
    v = v.strip()
    if re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', v):
        return 'ip'
    if '@' in v and re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', v):
        return 'email'
    if v.startswith(('http://', 'https://')):
        return 'url'
    if re.fullmatch(r'[a-zA-Z0-9-]+\.[a-zA-Z0-9.-]+', v):
        return 'domain'
    return 'user'

@app.route('/api/v2/import', methods=['POST'])
def api_v2_import():
    """Bulk-seed the graph from a pasted list (auto-detects type per line, or forces `type`)."""
    d = request.json or {}
    forced = d.get('type')
    added = 0
    with _almacen_lock:
        for raw in (d.get('text') or '').replace(',', '\n').split('\n'):
            v = raw.strip()
            if not v:
                continue
            t = forced or _guess_type(v)
            if not valid_type(t):
                continue
            try:
                e = Entity(t, v)
                if e.well_formed():
                    _st().sembrar(e.type, e.value)
                    added += 1
            except ValueError:
                continue
        _autosave()
    return jsonify({'added': added, 'total_entities': len(_st())})

_IMPORT_MAX = 25 * 1024 * 1024

@app.route('/api/v2/import/file', methods=['POST'])
def api_v2_import_file():
    """Import a Maltego (.mtgx/.graphml) or SpiderFoot (CSV/JSON) export into the
    active case: entities, relations and provenance 'import:<tool>'."""
    from core.importar import importar
    f = request.files.get('file')
    if f is None:
        return _error('no file (field "file")', 400)
    data = f.stream.read(_IMPORT_MAX + 1)
    if len(data) > _IMPORT_MAX:
        return _error('file too large (25 MB max)', 413)
    try:
        nuevo, st = importar(f.filename or '', data)
    except ET.ParseError as e:
        return _error(f'invalid XML: {e}', 400)
    except Exception as e:   # archivo hostil/corrupto (zlib, recursion, tipos raros): 400, nunca 500
        return _error(f'import failed: {e.__class__.__name__}: {str(e)[:200]}', 400)
    with _almacen_lock:
        with _deshacer.paso(_st(), f'import {(f.filename or "file")[:60]}', [e.id for e in nuevo.entities]):
            for e in nuevo.entities:
                _st().add(e)
            for r in nuevo.relations:
                _st().relate(r.source, r.target, r.label)
        _autosave()
        st['total_entities'] = len(_st())
    return jsonify(st)

# ── Extreme OPSEC: kill-switch, paranoid mode, shield status, Tor identity ────
_ANON_TTL = 120
_ANON_CACHE = {'ts': 0.0, 'exit_ip': None, 'real_ip': None, 'leak': None, 'anon': False}

def _anon_engaged():
    return bool(_OPSEC['anonimo'] or _PROXIES['pool'])

def _verify_anon(force=False):
    """Cached proof that traffic really exits via Tor/proxy (exit IP != real IP).
    Re-checks at most every _ANON_TTL seconds so it doesn't hammer the network."""
    now = time.time()
    if not force and _ANON_CACHE['exit_ip'] and (now - _ANON_CACHE['ts'] < _ANON_TTL):
        return _ANON_CACHE
    anon = _anon_engaged()
    exit_ip = real_ip = None
    try: exit_ip = SESSION.get('https://api.ipify.org', timeout=8).text.strip()
    except Exception: pass
    try: real_ip = requests.get('https://api.ipify.org', timeout=8).text.strip()
    except Exception: pass
    _ANON_CACHE.update({'ts': now, 'exit_ip': exit_ip, 'real_ip': real_ip,
                        'leak': _evaluate_leak(anon, exit_ip, real_ip), 'anon': anon})
    return _ANON_CACHE

# rutas que salen a la red y no pasan por _run_transform: el kill-switch se aplica
# aqui, en un solo lugar, para que ninguna se le escape (recon corria sin guardia)
_OPSEC_ENDPOINTS = {'api_v2_recon', 'api_v2_recon_async', 'api_v2_keys_probar'}


@app.before_request
def _opsec_endpoint_guard():
    if request.method != 'POST' or request.endpoint not in _OPSEC_ENDPOINTS:
        return
    try:
        _opsec_guard()
    except ValueError as e:
        return _error(str(e), 403)


# SESSION (proxies/Tor) es UNA para todo el proceso, pero cada caso puede exigir su propia
# identidad de red. Mientras un caso la usa, otro con distinto perfil no puede cambiarla.
_red_lock = threading.RLock()
_red = {'ws': None, 'casos': {}}   # ws del perfil aplicado; usos en curso por caso

def _red_asegurar(ws, forzar=False):
    """Aplica el perfil OPSEC de `ws` si hace falta. ValueError si otro caso esta usando la
    red con una identidad distinta (cambiarla a mitad sacaria su trafico por otra IP)."""
    with _red_lock:
        if _red['ws'] == ws and not forzar:
            return
        perfiles = _read_profiles()
        distinto = _red['ws'] != ws and (ws in perfiles or _red['ws'] in perfiles)
        if (distinto or forzar) and _red['casos']:
            if not distinto:
                return
            raise ValueError(f'OPSEC: case "{_red["ws"] or "ephemeral"}" is using the network with a different '
                             'profile -- wait for it to finish')
        if distinto or forzar:
            _apply_opsec_profile(ws)
        _red['ws'] = ws

def _red_tomar(ws):
    """Reserva la red para `ws` hasta _red_soltar(ws)."""
    with _red_lock:
        _red_asegurar(ws)
        _red['casos'][ws] = _red['casos'].get(ws, 0) + 1

def _red_soltar(ws):
    with _red_lock:
        n = _red['casos'].get(ws, 0) - 1
        if n > 0:
            _red['casos'][ws] = n
        else:
            _red['casos'].pop(ws, None)

@contextlib.contextmanager
def _red_de(ws):
    _red_tomar(ws)
    try:
        yield
    finally:
        _red_soltar(ws)


def _opsec_guard():
    """Kill-switch (fail-CLOSED): refuse to run a transform unless traffic is provably
    anonymized. Prevents leaking your real IP to a target because Tor/proxy silently
    dropped. No-op when the kill-switch is off. Primero pone la red con el perfil del caso."""
    _red_asegurar(_ws())
    if _OPSEC.get('requiere_anon') and not _anon_engaged():
        raise ValueError('OPSEC: the case profile requires anonymity and Tor/proxy is not active -- blocked')
    if not _OPSEC.get('killswitch'):
        return
    if not _anon_engaged():
        raise ValueError('OPSEC kill-switch ON but anonymity is OFF — blocked to avoid exposing your real IP')
    c = _verify_anon()
    if c['leak']:
        raise ValueError('OPSEC kill-switch: IP LEAK detected — transform blocked')
    if c['exit_ip'] is None:
        raise ValueError('OPSEC kill-switch: could not verify anonymity — blocked (fail closed)')

_HARDEN_HEADERS = {'DNT': '1', 'Sec-GPC': '1', 'Accept-Language': 'en-US,en;q=0.5',
                   'Upgrade-Insecure-Requests': '1'}

def _harden_headers(on):
    if on:
        SESSION.headers.update(_HARDEN_HEADERS)
        SESSION.headers.pop('Referer', None)

def _tor_newnym():
    """Ask Tor for a new circuit (fresh exit IP) via the control port. Degrades quietly
    if the control port (9051) isn't open/authed."""
    import socket as _sock
    for auth in (b'AUTHENTICATE ""\r\n', b'AUTHENTICATE\r\n'):
        try:
            with _sock.create_connection(('127.0.0.1', 9051), timeout=5) as c:
                c.sendall(auth)
                if b'250' not in c.recv(256):
                    continue
                c.sendall(b'SIGNAL NEWNYM\r\n')
                if b'250' in c.recv(256):
                    _ANON_CACHE['ts'] = 0.0   # force re-verify (exit IP changed)
                    return True
        except Exception:
            continue
    return False

def _paranoid(on):
    """One switch: Tor + UA hygiene + jitter + kill-switch + hardened headers."""
    on = bool(on)
    _OPSEC['paranoid'] = on
    _OPSEC['killswitch'] = on
    _OPSEC_HIGIENE['on'] = on
    _OPSEC_JITTER['min'], _OPSEC_JITTER['max'] = (1.0, 4.0) if on else (0.0, 0.0)
    if on and _tor_disponible():
        _set_anonimo(True)
    if not on:
        _set_anonimo(False)
    _harden_headers(on)
    return on

def _geo_ip_country(ip):
    """Best-effort country of the exit IP (over the current, possibly anonymized session)."""
    if not ip:
        return None
    try:
        r = SESSION.get(f'https://ipapi.co/{ip}/country_name/', timeout=6)
        t = (r.text or '').strip()
        return t if r.ok and t and len(t) < 60 else None
    except Exception:
        return None

@app.route('/api/v2/opsec/killswitch', methods=['GET', 'POST'])
def api_v2_opsec_killswitch():
    """Fail-closed kill-switch: block every transform unless anonymity is verified."""
    if request.method == 'POST':
        _OPSEC['killswitch'] = bool((request.json or {}).get('on'))
    return jsonify({'killswitch': bool(_OPSEC.get('killswitch'))})

@app.route('/api/v2/opsec/paranoid', methods=['GET', 'POST'])
def api_v2_opsec_paranoid():
    """PARANOID MODE — one toggle turns on Tor + UA hygiene + jitter + kill-switch +
    hardened headers. Full lockdown."""
    if request.method == 'POST':
        on = bool((request.json or {}).get('on'))
        _paranoid(on)
        if on and not _tor_disponible():
            return jsonify({'paranoid': True, 'tor': False,
                            'warning': 'Tor unavailable — kill-switch will block transforms until anonymity is up'})
    return jsonify({'paranoid': bool(_OPSEC.get('paranoid')), 'tor': _tor_disponible()})

@app.route('/api/v2/opsec/identity', methods=['POST'])
def api_v2_opsec_identity():
    """Rotate the Tor exit node — new public IP for the next requests."""
    if not _tor_disponible():
        return _error('Tor unavailable', 503)
    ok = _tor_newnym()
    return jsonify({'rotated': ok,
                    'nota': 'new Tor circuit requested' if ok
                    else 'control port 9051 not open/authed (add ControlPort 9051 + CookieAuthentication)'})

@app.route('/api/v2/opsec/status')
def api_v2_opsec_status():
    """Consolidated OPSEC shield — everything the panel shows, in one call.
    Add ?verify=1 to force a fresh exit-IP check."""
    c = _verify_anon(force=request.args.get('verify') == '1')
    exposed = sum(1 for h in _FOOTPRINT if not h['anonimo'])
    engaged = _anon_engaged()
    return jsonify({
        'shield': 'engaged' if (engaged and not c['leak']) else 'down',
        'paranoid': bool(_OPSEC.get('paranoid')),
        'killswitch': bool(_OPSEC.get('killswitch')),
        'tor_available': _tor_disponible(),
        'anonymous': _OPSEC['anonimo'],
        'proxies': len(_PROXIES['pool']),
        'hygiene': _OPSEC_HIGIENE['on'],
        'jitter': dict(_OPSEC_JITTER),
        'exit_ip': c['exit_ip'],
        'exit_country': _geo_ip_country(c['exit_ip']) if (engaged and c['exit_ip']) else None,
        'leak': c['leak'],
        'user_agent': SESSION.headers.get('User-Agent'),
        'footprint_total': len(_FOOTPRINT),
        'footprint_exposed': exposed,
    })

# ── Interactive terminal (web shell) ─────────────────────────────────────────
# Runs real shell commands on the HOST. This is the one deliberate shell=True in the
# codebase, and it is gated: only when OBSIDIAN is bound to loopback (so a LAN/Tailscale-
# exposed instance never becomes remote RCE), unless the operator explicitly opts in.
_CABECERAS_PROXY = ('X-Forwarded-For', 'X-Forwarded-Host', 'Forwarded', 'X-Real-IP')

def _terminal_allowed():
    """Terminal/PTY/msf = ejecucion de comandos: solo desde ESTA maquina. Antes se miraba
    OBSIDIAN_HOST (la config), no la conexion: detras de un proxy a 127.0.0.1 (tailscale
    serve, nginx, gunicorn) quedaba expuesta. Ahora: el bind declarado es loopback Y la
    peticion llega de loopback Y sin cabeceras de proxy."""
    if os.environ.get('OBSIDIAN_TERMINAL_EXPOSED') == '1':
        return True
    host = os.environ.get('OBSIDIAN_HOST', '127.0.0.1')
    if host not in ('127.0.0.1', '::1', 'localhost', ''):
        return False
    try:
        if not ipaddress.ip_address(request.remote_addr or '').is_loopback:
            return False
    except ValueError:
        return False
    return not any(request.headers.get(h) for h in _CABECERAS_PROXY)

# ── Interactive PTY terminal over WebSocket (full TUI: vim/top/colors) ────────
if sock is not None:
    @sock.route('/ws/terminal')
    def ws_terminal(ws):
        """A real pseudo-terminal streamed over WebSocket (xterm.js frontend). Same
        loopback gate + session auth as the command terminal. Input is raw keystrokes;
        a JSON {"resize":[rows,cols]} message resizes the PTY."""
        if not session.get('auth') or not _terminal_allowed() or not _ws_origin_ok():
            try: ws.close()
            except Exception: pass
            return
        import pty, struct, fcntl, termios, select as _sel, signal
        shell = os.environ.get('SHELL', '/bin/bash')
        pid, fd = pty.fork()
        if pid == 0:  # child -> exec the shell
            os.environ['TERM'] = 'xterm-256color'
            try: os.execvp(shell, [shell])
            except Exception: os._exit(1)
        # parent: relay pty <-> websocket
        def _reader():
            try:
                while True:
                    r, _, _ = _sel.select([fd], [], [], 0.2)
                    if fd in r:
                        data = os.read(fd, 4096)
                        if not data:
                            break
                        ws.send(data.decode('utf-8', 'replace'))
            except Exception:
                pass
            finally:
                try: ws.close()
                except Exception: pass
        t = threading.Thread(target=_reader, daemon=True); t.start()
        try:
            while True:
                msg = ws.receive()
                if msg is None:
                    break
                if msg.startswith('{') and 'resize' in msg:
                    try:
                        rc = json.loads(msg)['resize']
                        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', rc[0], rc[1], 0, 0))
                        continue
                    except Exception:
                        pass
                os.write(fd, msg.encode('utf-8', 'replace'))
        except Exception:
            pass
        finally:
            try: os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0)
            except Exception: pass

@app.route('/api/v2/terminal/pty')
def api_v2_terminal_pty():
    """Whether the interactive PTY terminal is available (flask-sock present + allowed)."""
    return jsonify({'available': sock is not None and _terminal_allowed()})

# Metasploit console GUI (msfrpcd RPC) moved to blueprints/msf.py.

@app.route('/api/v2/terminal', methods=['GET', 'POST'])
def api_v2_terminal():
    """A working shell on the host (git clone, pip, ls, ... — anything). Command/response
    model, not a full PTY, so interactive TUIs (vim/top) don't apply. Loopback-gated."""
    if not _terminal_allowed():
        return _error('Terminal disabled: OBSIDIAN is bound to a non-local address. It would '
                      'expose full command execution. Set OBSIDIAN_TERMINAL_EXPOSED=1 only if '
                      'you understand this is remote RCE.', 403)
    home = os.path.expanduser('~')
    if request.method == 'GET':
        return jsonify({'enabled': True, 'cwd': home})
    d = request.json or {}
    cmd = (d.get('cmd') or '').strip()
    cwd = d.get('cwd') or home
    if not os.path.isdir(cwd):
        cwd = home
    if not cmd:
        return jsonify({'output': '', 'cwd': cwd})
    # persist directory changes for a bare `cd` (each command is otherwise its own shell)
    if cmd == 'cd' or cmd.startswith('cd ') and '&&' not in cmd and '|' not in cmd and ';' not in cmd:
        target = os.path.expanduser(cmd[2:].strip() or home)
        newcwd = target if os.path.isabs(target) else os.path.normpath(os.path.join(cwd, target))
        if os.path.isdir(newcwd):
            return jsonify({'output': '', 'cwd': newcwd})
        return jsonify({'output': f'cd: no such file or directory: {target}\n', 'cwd': cwd})
    try:
        r = subprocess.run(cmd, shell=True, cwd=cwd, capture_output=True, text=True, timeout=180)
        out = (r.stdout or '') + (r.stderr or '')
        if r.returncode != 0 and not out:
            out = f'(exit {r.returncode})\n'
    except subprocess.TimeoutExpired:
        out = '⏱ command timed out (180s)\n'
    except Exception as e:
        out = f'error: {e}\n'
    return jsonify({'output': out[:200000], 'cwd': cwd})

# ── Webhook trigger (external automation: POST a target -> run a playbook) ────
def _webhook_token():
    return os.environ.get('OBSIDIAN_WEBHOOK_TOKEN') or _boveda.get('webhook_token')

_webhook_hits = {}
_WEBHOOK_MAX = 30          # llamadas permitidas por ventana e IP
_WEBHOOK_WINDOW = 60       # segundos

_webhook_lock = threading.Lock()

def _webhook_rate_ok(ip, now):
    """Rate-limit simple por IP (el webhook no tiene sesion que lo frene)."""
    with _webhook_lock:   # sin lock, llamadas concurrentes se saltaban el limite
        return _webhook_rate_ok_sin_lock(ip, now)

def _webhook_rate_ok_sin_lock(ip, now):
    hits = [t for t in _webhook_hits.get(ip, []) if now - t < _WEBHOOK_WINDOW]
    if len(hits) >= _WEBHOOK_MAX:
        _webhook_hits[ip] = hits
        return False
    hits.append(now)
    _webhook_hits[ip] = hits
    if len(_webhook_hits) > 4096:   # poda para no crecer sin limite
        for k in [k for k, v in _webhook_hits.items()
                  if all(now - t >= _WEBHOOK_WINDOW for t in v)]:
            _webhook_hits.pop(k, None)
    return True

@app.route('/api/v2/webhook', methods=['GET', 'POST'])
def api_v2_webhook_admin():
    """Authed: (re)generate the webhook token (POST, devuelto UNA vez) o ver si hay
    uno configurado (GET). El GET ya NO devuelve el token en claro."""
    if request.method == 'POST':
        tok = ((request.json or {}).get('token') or '').strip() or secrets.token_urlsafe(24)
        if len(tok) < 16:   # un token de 1 caracter abria el webhook a fuerza bruta
            return _error('webhook token must be at least 16 characters', 400)
        _boveda.save('webhook_token', tok)
        return jsonify({'token': tok})   # unica vez que se muestra
    return jsonify({'configured': bool(_webhook_token())})

def _webhook_execute(token):
    """Logica compartida: valida token + rate-limit y corre el playbook. El token NO
    va en la URL (se filtra a logs/historial/proxies): preferir la cabecera."""
    now = time.time()
    if not _webhook_rate_ok(request.remote_addr, now):
        return _error('rate limit — too many webhook calls', 429)
    cfg = _webhook_token()
    if not cfg:
        return _error('webhook disabled — set a token first', 403)
    if not token or not secrets.compare_digest(str(token), str(cfg)):
        return _error('bad token', 403)
    d = request.json or {}
    pb = playbooks.buscar(d.get('playbook'))
    if not pb:
        return _error('unknown playbook', 404)
    value = (d.get('value') or d.get('target') or '').strip()
    try:
        seed = Entity(pb['input'], value)
        if not seed.well_formed() or value.startswith('-'):
            return _error(f'malformed {pb["input"]}: {value}', 400)
        _opsec_guard()
    except ValueError as e:
        return _error(str(e), 400)
    if playbooks.activos(pb) and not d.get('activo'):
        return _error(f'playbook {pb["name"]} has ACTIVE steps (scans the target) -- send "activo": true '
                      'only for authorized targets', 400)
    # misma higiene de red que /run: antes el webhook salia sin rotar proxy ni jitter
    if _PROXIES['pool']:
        _rotate_proxy()
    _request_hygiene()
    _jitter()
    _record_footprint(f"webhook:{pb['name']}", pb['input'], value)
    from core.transforms import Machine, Runner
    machine = Machine(name=pb['name'], steps=tuple(pb['steps']))
    fuera = []   # pasos que el alcance del caso no dejo correr
    try:
        with _red_de(_ws()):
            store, ws, produced = _correr_aislado(seed, lambda loc, sd: (Runner(loc).run_machine(machine, sd), fuera.extend(loc.bloqueados))[0],
                                                  f"playbook {pb['name']} · {value[:60]}")
    except ValueError as e:   # otro caso usa la red con otro perfil OPSEC
        return _error(str(e), 409)
    if ws:
        with _almacen_lock:
            try:
                _gestor.save(ws, store)
                _gestor.record(ws, f"webhook:{pb['name']}", value, len(produced))
            except Exception as _e:
                log.warning("autosave failed: %s", _e)
    return jsonify({'ok': True, 'playbook': pb['name'], 'produced': len(produced), 'blocked': fuera,
                    'total_entities': len(store)})

@app.route('/api/v2/webhook/run', methods=['POST'])
def api_v2_webhook_run_hdr():
    """Preferido: token en la cabecera X-OBSIDIAN-Token (o Authorization: Bearer),
    NO en la URL. Para CI / SOAR / automation."""
    token = (request.headers.get('X-OBSIDIAN-Token')
             or request.headers.get('Authorization', '').removeprefix('Bearer ').strip()
             or (request.json or {}).get('token', ''))
    return _webhook_execute(token)

@app.route('/api/v2/webhook/<token>', methods=['POST'])
def api_v2_webhook_run(token):
    """RETIRADO (410): el token en la URL se filtra a logs de acceso, historial y
    proxies. Ni siquiera se valida (no da oraculo de token ni ejecuta nada).
    Usar /api/v2/webhook/run con cabecera X-OBSIDIAN-Token."""
    return jsonify({'error': 'gone: token-in-URL webhook removed (it leaks to logs). '
                             'POST /api/v2/webhook/run with header X-OBSIDIAN-Token'}), 410

# ── Map: geolocated case data (points + arcs) ────────────────────────────────
def _coords_of(e):
    return _mapa.coordenadas(e)

@app.route('/api/v2/map')
def api_v2_map():
    """The graph seen by place: sites with everything that hangs from them (a domain or a port
    inherits the place of its IP), how certain each place is, routes between sites and what has
    no place yet. No network."""
    with _almacen_lock:
        store = _st()
        _al_dia(_ws(), store)
        d = _mapa.proyectar(store, _espejo.espejo(store, REGISTRO), correlate(store))
        r = _mapa.resumen(store, d)
    return jsonify({**d, 'summary': {**r, 'dudosas': [x['id'] for x in r['dudosas']]}})

@app.route('/api/v2/map/near')
def api_v2_map_near():
    """Quakes, disasters and fires that reach an asset of the case. The feeds are downloaded whole and
    compared here: nobody is told where the assets are."""
    capas, caidas = {}, []
    for n in ('quakes', 'disasters', 'fires'):
        capas[n] = _layer_cached(n, _MAP_LAYERS[n])
        if capas[n].get('error'):
            caidas.append(n)
    ev = [{'que': 'quake', 'lat': q['lat'], 'lon': q['lon'], 'radio': _mapa.radio_sismo(q['mag']),
           'label': f"M{q['mag']} {q['label']}", 'when': q.get('when', '')}
          for q in capas['quakes'].get('points', []) if _mapa.radio_sismo(q.get('mag'))]
    ev += [{'que': z.get('kind') or 'disaster', 'lat': z['lat'], 'lon': z['lon'], 'radio': z['radius_km'],
            'label': z['label'], 'when': '', 'level': z['level']} for z in capas['disasters'].get('zones', [])]
    ev += [{'que': 'fire', 'lat': f['lat'], 'lon': f['lon'], 'radio': 50, 'label': f['label'], 'when': f.get('when', '')}
           for f in capas['fires'].get('points', [])]
    with _almacen_lock:
        d = _mapa.proyectar(_st())
    return jsonify({**_mapa.cerca(d, ev), 'down': caidas})

@app.route('/api/v2/map/sun')
def api_v2_map_sun():
    """Sun and shadows at ?lat&lon&t=2024-06-21T14:30&offset=-6. &ratio= shadow/height measured in the photo."""
    a = request.args
    try:
        donde = _mapa.par(float(a['lat']), float(a['lon']))
        largo = float(a['ratio']) if a.get('ratio') else None
        if not donde or (largo is not None and not 0.01 <= largo <= 100):
            raise ValueError
        return jsonify(_mapa.sombra(*donde, _mapa.momento(a['t'], a.get('offset', 0)), largo))
    except (KeyError, ValueError, OverflowError):
        return _error('sun: needs lat, lon, t (2024-06-21T14:30) and offset (hours from UTC)', 400)

_TILES = {'dark': 'Canvas/World_Dark_Gray_Base', 'sat': 'World_Imagery'}
_tiles_cache = collections.OrderedDict()   # las ultimas 400 (unos 6 MB)

@app.route('/api/v2/map/tile/<base>/<int:z>/<int:y>/<int:x>')
def api_v2_map_tile(base, z, y, x):
    """Basemap tile through this server: zooming in tells the tile provider WHERE you are looking, so
    it goes out through the case's Tor/proxy, not straight from the browser."""
    if base not in _TILES or z > 19 or x >= 2 ** z or y >= 2 ** z:
        return _error('no such tile', 404)
    k = (base, z, y, x)
    img = _tiles_cache.get(k)
    if img is None:
        try:
            with _red_de(_ws()):
                _opsec_guard()
                r = SESSION.get(f'https://server.arcgisonline.com/ArcGIS/rest/services/{_TILES[base]}/MapServer/tile/{z}/{y}/{x}', timeout=12)
        except ValueError as e:
            return _error(str(e), 403)
        except requests.RequestException as e:
            return _error(f'basemap: {type(e).__name__}', 502)
        if r.status_code != 200 or not r.headers.get('Content-Type', '').startswith('image/'):
            return _error(f'basemap HTTP {r.status_code}', 502)
        img = _tiles_cache[k] = (r.content, r.headers['Content-Type'])
        while len(_tiles_cache) > 400:
            with contextlib.suppress(KeyError):
                _tiles_cache.popitem(last=False)
    return Response(img[0], mimetype=img[1], headers={'Cache-Control': 'private, max-age=86400'})

_LAYER_CACHE = {}
_LAYER_TTL = 60

def _layer_cached(name, fetch):
    now = time.time()
    hit = _LAYER_CACHE.get(name)
    if hit and now - hit[0] < _LAYER_TTL:
        return hit[1]
    try:
        data = fetch()
    except Exception as _e:
        # no cachear ni disfrazar de "0 puntos": la capa muestra el error y reintenta
        log.debug("map layer %s: %s", name, _e)
        return {'points': [], 'error': f'{name}: {_e.__class__.__name__}'}
    _LAYER_CACHE[name] = (now, data)
    return data

def _layer_quakes():
    d = SESSION.get('https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/all_day.geojson',
                    timeout=15).json()
    pts = []
    for f in d.get('features', []):
        c = (f.get('geometry') or {}).get('coordinates') or []
        p = f.get('properties') or {}
        if len(c) >= 2:
            import datetime as _dt
            t = p.get('time')
            when = ''
            if isinstance(t, (int, float)):
                try: when = _dt.datetime.utcfromtimestamp(t/1000).strftime('%Y-%m-%d %H:%M UTC')
                except Exception: pass
            pts.append({'lat': c[1], 'lon': c[0], 'mag': p.get('mag'),
                        'label': p.get('place') or 'quake', 'w': p.get('mag') or 1,
                        'depth_km': round(c[2], 1) if len(c) > 2 and isinstance(c[2], (int, float)) else None,
                        'when': when, 'felt': p.get('felt'), 'tsunami': p.get('tsunami')})
    return {'points': pts}

def _layer_flights():
    d = SESSION.get('https://opensky-network.org/api/states/all', timeout=20).json()
    pts = []
    for s in (d.get('states') or [])[:4000]:
        lon, lat = s[5], s[6]
        if lat is None or lon is None:
            continue
        alt = s[7] if s[7] is not None else s[13]  # baro or geo altitude (m)
        vel = s[9]        # m/s
        heading = s[10]   # true track degrees
        pts.append({'lat': lat, 'lon': lon,
                    'label': (s[1] or '').strip() or s[0],
                    'callsign': (s[1] or '').strip(), 'icao24': s[0],
                    'country': s[2], 'on_ground': bool(s[8]),
                    'alt_m': round(alt) if isinstance(alt, (int, float)) else None,
                    'speed_kmh': round(vel * 3.6) if isinstance(vel, (int, float)) else None,
                    'heading': round(heading) if isinstance(heading, (int, float)) else 0})
    return {'points': pts}

def _layer_fires():
    # EONET marks wildfires "open" for a long time (many started months ago and were never
    # closed). To keep the layer HONEST — only fires with a data point in the last 14 days,
    # i.e. actually active recently — we filter by the latest geometry date.
    import datetime as _dt
    d = SESSION.get('https://eonet.gsfc.nasa.gov/api/v3/events?category=wildfires&status=open&limit=1000&days=20',
                    timeout=15).json()
    now = _dt.datetime.now(_dt.timezone.utc)
    pts = []
    for ev in d.get('events', []):
        geo = ev.get('geometry') or []
        if not geo:
            continue
        last = geo[-1]
        c = last.get('coordinates') or []
        if len(c) < 2:
            continue
        when = last.get('date', '')
        recent = False
        try:
            dt = _dt.datetime.fromisoformat(when.replace('Z', '+00:00'))
            recent = (now - dt).days <= 14
        except Exception:
            recent = True  # keep if date unparseable rather than hide
        if recent:
            pts.append({'lat': c[1], 'lon': c[0], 'label': ev.get('title') or 'fire',
                        'when': when.replace('T', ' ').replace('Z', ' UTC')})
    return {'points': pts}

_GDACS_RADIUS = {'green': 120, 'orange': 350, 'red': 700}   # km, by alert level (zone size)

def _layer_disasters():
    d = SESSION.get('https://www.gdacs.org/gdacsapi/api/events/geteventlist/MAP', timeout=15).json()
    zones = []
    for f in (d.get('features') or []):
        c = (f.get('geometry') or {}).get('coordinates') or []
        p = f.get('properties') or {}
        if len(c) < 2:
            continue
        level = (p.get('alertlevel') or 'green').lower()
        etype = p.get('eventtype') or ''
        kinds = {'EQ': 'earthquake', 'TC': 'cyclone', 'FL': 'flood', 'VO': 'volcano',
                 'DR': 'drought', 'WF': 'wildfire', 'TS': 'tsunami'}
        zones.append({'lat': c[1], 'lon': c[0],
                      'label': p.get('name') or p.get('htmldescription') or kinds.get(etype, 'event'),
                      'kind': kinds.get(etype, etype), 'level': level,
                      'radius_km': _GDACS_RADIUS.get(level, 150)})
    return {'points': [], 'zones': zones}

def _layer_webcams():
    """Real geolocated public webcams via the Windy Webcams API (BYOK: add a free 'windy'
    key in the vault). Keyless-first ethos: without a key the layer is empty with a note."""
    key = _rotating_key('windy') or os.environ.get('WINDY_API_KEY')
    if not key:
        return {'points': [], 'note': 'add a free Windy webcams key (vault: windy) to see public cameras'}
    r = SESSION.get('https://api.windy.com/webcams/api/v3/webcams',
                    params={'limit': 50, 'include': 'location,player,images'},
                    headers={'x-windy-api-key': key}, timeout=15)
    d = r.json()
    pts = []
    for w in (d.get('webcams') or []):
        loc = w.get('location') or {}
        lat, lon = loc.get('latitude'), loc.get('longitude')
        if not isinstance(lat, (int, float)) or not isinstance(lon, (int, float)):
            continue
        player = ((w.get('player') or {}).get('live') or (w.get('player') or {}).get('day') or {})
        pts.append({'lat': lat, 'lon': lon, 'label': w.get('title') or 'webcam',
                    'city': loc.get('city'), 'country': loc.get('country'),
                    'embed': player.get('embed') or ''})
    return {'points': pts}

_MAP_LAYERS = {'quakes': _layer_quakes, 'flights': _layer_flights,
               'fires': _layer_fires, 'disasters': _layer_disasters,
               'webcams': _layer_webcams}

_TLE_GROUPS = {'stations': 'stations', 'visual': 'visual', 'gps': 'gps-ops', 'starlink': 'starlink'}

@app.route('/api/v2/map/sats')
def api_v2_map_sats():
    """TLEs from CelesTrak (keyless) for the frontend to propagate with satellite.js (SGP4).
    Default group 'stations' (ISS + a few); ?group=visual|gps|starlink for more."""
    group = _TLE_GROUPS.get(request.args.get('group', 'stations'), 'stations')
    def fetch():
        txt = SESSION.get(f'https://celestrak.org/NORAD/elements/gp.php?GROUP={group}&FORMAT=tle',
                          timeout=15).text
        lines = [l.rstrip() for l in txt.splitlines() if l.strip()]
        sats = []
        for i in range(0, len(lines) - 2, 3):
            name, l1, l2 = lines[i], lines[i+1], lines[i+2]
            if l1.startswith('1 ') and l2.startswith('2 '):
                sats.append({'name': name.strip(), 'l1': l1, 'l2': l2})
        return {'sats': sats[:300]}  # cap for render
    return jsonify(_layer_cached('sats_' + group, fetch))

@app.route('/api/v2/map/weather')
def api_v2_map_weather():
    """RainViewer radar config (rain shown as colored ZONES via raster tiles, keyless).
    Frontend builds tiles as {host}{path}/256/{z}/{x}/{y}/2/1_1.png"""
    def fetch():
        d = SESSION.get('https://api.rainviewer.com/public/weather-maps.json', timeout=12).json()
        past = (d.get('radar') or {}).get('past') or []
        frame = past[-1] if past else None
        return {'host': d.get('host'), 'path': frame.get('path') if frame else None,
                'ts': frame.get('time') if frame else None}
    return jsonify(_layer_cached('weather', fetch))

@app.route('/api/v2/map/layer/<name>')
def api_v2_map_layer(name):
    """Live global data layer for the map (server-side fetch: no CORS, honors OPSEC).
    Sources: USGS quakes, OpenSky flights, NASA EONET fires, GDACS disasters — all keyless."""
    fetch = _MAP_LAYERS.get(name)
    if not fetch:
        return _error('unknown layer', 404)
    return jsonify(_layer_cached(name, fetch))

# ── News by country (GDELT) ──────────────────────────────────────────────────
# GDELT country codes (FIPS 10-4) for the picker. name -> code + centroid lat/lon
_NEWS_COUNTRIES = {
    'Mexico': ('MX', 23.6, -102.5), 'United States': ('US', 39.8, -98.6),
    'Canada': ('CA', 56.1, -106.3), 'United Kingdom': ('UK', 55.4, -3.4),
    'Spain': ('SP', 40.5, -3.7), 'France': ('FR', 46.2, 2.2), 'Germany': ('GM', 51.2, 10.4),
    'Russia': ('RS', 61.5, 105.3), 'China': ('CH', 35.9, 104.2), 'Japan': ('JA', 36.2, 138.3),
    'Brazil': ('BR', -14.2, -51.9), 'Argentina': ('AR', -38.4, -63.6),
    'Ukraine': ('UP', 48.4, 31.2), 'Israel': ('IS', 31.0, 34.9), 'India': ('IN', 20.6, 78.9),
    'Colombia': ('CO', 4.6, -74.3), 'Venezuela': ('VE', 6.4, -66.6),
    'Australia': ('AS', -25.3, 133.8), 'Italy': ('IT', 41.9, 12.6), 'South Korea': ('KS', 35.9, 127.8),
}
_NEWS_CACHE = {}
_NEWS_TTL = 600  # 10 min; GDELT asks for gentle polling
_GDELT_LOCK = threading.Lock()
_GDELT_LAST = [0.0]      # last GDELT hit (global) — GDELT asks for 1 request / 5s

def _fetch_news(code):
    now = time.time()
    hit = _NEWS_CACHE.get(code)
    # only trust a cached NON-empty result for the full TTL; empties expire fast so a
    # rate-limited/failed fetch doesn't hide news for 10 minutes.
    if hit and hit[1] and now - hit[0] < _NEWS_TTL:
        return hit[1]
    if hit and not hit[1] and now - hit[0] < 8:
        return hit[1]
    arts = []
    # serialize GDELT calls and keep >=5.2s between them (their published limit)
    with _GDELT_LOCK:
        wait = 5.2 - (time.time() - _GDELT_LAST[0])
        if wait > 0:
            time.sleep(min(wait, 5.2))
        _GDELT_LAST[0] = time.time()
    try:
        r = SESSION.get('https://api.gdeltproject.org/api/v2/doc/doc',
                        params={'query': f'sourcecountry:{code}', 'mode': 'artlist',
                                'maxrecords': 15, 'format': 'json', 'sort': 'datedesc'},
                        timeout=15)
        if r.status_code == 429:
            log.warning("gdelt news %s: rate-limited (429)", code)
        ct = r.headers.get('Content-Type', '')
        if 'json' in ct or r.text.strip().startswith('{'):
            for a in (r.json().get('articles') or []):
                arts.append({'title': a.get('title', ''), 'url': a.get('url', ''),
                             'domain': a.get('domain', ''), 'seendate': a.get('seendate', ''),
                             'language': a.get('language', ''), 'country': a.get('sourcecountry', '')})
    except Exception as _e:
        log.debug("gdelt news %s: %s", code, _e)
    _NEWS_CACHE[code] = (now, arts)
    return arts

@app.route('/api/v2/news/countries')
def api_v2_news_countries():
    """Countries available for the news picker (name + code)."""
    return jsonify({'countries': [{'name': n, 'code': c[0]} for n, c in _NEWS_COUNTRIES.items()]})

@app.route('/api/v2/news')
def api_v2_news():
    """Latest headlines for the requested countries (GDELT, keyless). ?countries=MX,US"""
    codes = [c.strip().upper() for c in (request.args.get('countries', '') or '').split(',') if c.strip()]
    valid = {c[0] for c in _NEWS_COUNTRIES.values()}
    out = {}
    for code in codes:
        if code in valid:
            out[code] = _fetch_news(code)
    return jsonify({'news': out})

@app.route('/api/v2/map/layer/news')
def api_v2_map_layer_news():
    """News as map points (plotted at each country's centroid). ?countries=MX,US"""
    codes = [c.strip().upper() for c in (request.args.get('countries', '') or '').split(',') if c.strip()]
    by_code = {c[0]: (c[1], c[2]) for c in _NEWS_COUNTRIES.values()}
    valid = set(by_code)
    pts = []
    for code in codes:
        if code not in valid:
            continue
        lat, lon = by_code[code]
        arts = _fetch_news(code)
        for i, a in enumerate(arts[:15]):
            # fan the dots slightly around the centroid so they don't fully overlap
            pts.append({'lat': lat + (i % 5) * 0.6 - 1.2, 'lon': lon + (i // 5) * 0.6 - 0.6,
                        'label': a['title'][:90], 'url': a['url'], 'domain': a['domain']})
    return jsonify({'points': pts})

# ── Daily world briefing (lightweight; AI is optional + on-demand) ────────────
_BRIEF_CACHE = {'ts': 0.0, 'data': None}
_BRIEF_TTL = 1800  # 30 min

def _build_briefing():
    """Compose the day's situation from the live feeds — PURE Python, no LLM, ~0 RAM,
    works on any machine. Reuses the cached map layers so it's cheap."""
    quakes = _layer_cached('quakes', _layer_quakes).get('points', [])
    top_q = sorted([q for q in quakes if isinstance(q.get('mag'), (int, float))],
                   key=lambda q: -q['mag'])[:5]
    fires = _layer_cached('fires', _layer_fires).get('points', [])
    dis = _layer_cached('disasters', _layer_disasters).get('zones', [])
    news = []
    for code in ('US', 'UK', 'MX'):
        got = _fetch_news(code)[:4]
        if not got:   # GDELT limitado/caido: los demas paises tambien -> no esperar ~13s c/u
            break
        news += got
    lines = [f"WORLD BRIEFING — {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%d %H:%M UTC}", ""]
    lines.append(f"Earthquakes (24h): {len(quakes)} total.")
    for q in top_q:
        lines.append(f"  • M{q['mag']} {q.get('label','')}")
    lines.append(f"Active wildfires (recent): {len(fires)}.")
    if dis:
        lines.append(f"Disaster alerts (GDACS): {len(dis)}.")
        for z in dis[:5]:
            lines.append(f"  • [{z.get('level','').upper()}] {z.get('kind','')}: {z.get('label','')}")
    else:
        lines.append("Disaster alerts (GDACS): none active.")
    if not news:
        lines.append("")
        lines.append("Top headlines: unavailable right now (GDELT rate-limited or down).")
    if news:
        lines.append("")
        lines.append("Top headlines:")
        for a in news[:10]:
            lines.append(f"  • [{a.get('country','')}] {a.get('title','')}")
    return "\n".join(lines)

@app.route('/api/v2/briefing')
def api_v2_briefing():
    """Daily world briefing. Base digest is template-only (no AI). Add ?ai=1 to also get a
    narrative from the LOCAL Ollama model — on demand only, never a background daemon; if
    Ollama isn't installed/available it degrades to the template with a clear note."""
    now = time.time()
    if _BRIEF_CACHE['data'] and now - _BRIEF_CACHE['ts'] < _BRIEF_TTL:
        digest = _BRIEF_CACHE['data']
    else:
        digest = _build_briefing()
        _BRIEF_CACHE.update({'ts': now, 'data': digest})
    out = {'digest': digest, 'ai': None, 'ai_available': ia.available()}
    if request.args.get('ai') == '1':
        if not out['ai_available']:
            out['ai_note'] = 'Local AI (Ollama) not available — showing the plain digest. AI is optional.'
        else:
            try:
                out['ai'] = ia.ask(
                    'Summarize this world situation briefing in 4-6 sentences for an analyst, '
                    'neutral tone, most important first:\n\n' + digest,
                    max_tokens=350, temp=0.4)
            except Exception as e:
                out['ai_note'] = f'AI summary failed: {e}'
    return jsonify(out)

# ── Investigation stats (the numbers) ────────────────────────────────────────
@app.route('/api/v2/stats')
def api_v2_stats():
    """Live numbers for the current case: risk score, entity counts by type, findings by
    severity, and headline metrics (open ports, CVEs incl. actively-exploited, exposed
    files/secrets, subdomains, located entities)."""
    ents = _st().entities
    by_type = {}
    for e in ents:
        by_type[e.type] = by_type.get(e.type, 0) + 1
    findings = correlate(_st())
    sev = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
    for h in findings:
        if h.severity in sev:
            sev[h.severity] += 1
    def _tagged(tag):
        return sum(1 for e in ents if tag in e.tags)
    located = sum(1 for e in ents if _coords_of(e))
    countries = sorted({(e.properties or {}).get('country') for e in ents
                        if (e.properties or {}).get('country')})
    headline = {
        'entities': len(ents),
        'risk_score': risk_score(findings),
        'findings': len(findings),
        'open_ports': by_type.get('port', 0),
        'subdomains': by_type.get('subdomain', 0),
        'ips': by_type.get('ip', 0),
        'cves': by_type.get('cve', 0),
        'cves_actively_exploited': _tagged('actively-exploited'),
        'cves_high_exploit_prob': _tagged('high-exploit-probability'),
        'exposed_files': _tagged('exposed-file'),
        'exposed_secrets': _tagged('exposed-secret'),
        'located_on_map': located,
    }
    return jsonify({'workspace': _ws(), 'headline': headline,
                    'severity': sev, 'by_type': by_type, 'countries': countries})

# ── Diff (compare two workspaces) ─────────────────────────────────────────────
@app.route('/api/v2/diff')
def api_v2_diff():
    """Compare two workspaces: what's only in A, only in B, and shared."""
    a = _case_slug(request.args.get('a', '') or '')
    b = _case_slug(request.args.get('b', '') or '')
    if not a or not b:
        return _error('need workspaces a and b', 400)
    try:
        sa, sb = _gestor.load(a), _gestor.load(b)
    except Exception as e:
        return _error(f'could not load: {e}', 404)
    ida = {e.id: e for e in sa.entities}
    idb = {e.id: e for e in sb.entities}
    ent = lambda e: {'type': e.type, 'value': e.value}
    only_a = sorted((ent(ida[i]) for i in (ida.keys() - idb.keys())), key=lambda x: (x['type'], x['value']))
    only_b = sorted((ent(idb[i]) for i in (idb.keys() - ida.keys())), key=lambda x: (x['type'], x['value']))
    return jsonify({'a': a, 'b': b, 'count_a': len(ida), 'count_b': len(idb),
                    'common': len(ida.keys() & idb.keys()),
                    'only_a': only_a[:500], 'only_b': only_b[:500]})

# ── Triage board (entity workflow via triage: tags) ──────────────────────────
_TRIAGE = ('new', 'investigating', 'confirmed', 'dismissed')

@app.route('/api/v2/triage', methods=['GET', 'POST'])
def api_v2_triage():
    if request.method == 'POST':
        d = request.json or {}
        status = d.get('status')
        if status not in _TRIAGE:
            return _error('bad status', 400)
        with _almacen_lock:
            e = _st().get(d.get('id'))
            if not e:
                return _error('entity not found', 404)
            with _deshacer.paso(_st(), f'triage {status} · {e.value[:60]}', [e.id]):
                for t in [t for t in e.tags if t.startswith('triage:')]:
                    e.untag(t)
                if status != 'new':
                    e.tag(f'triage:{status}')
            _autosave()
        return jsonify({'ok': True, 'id': d.get('id'), 'status': status})
    cols = {s: [] for s in _TRIAGE}
    for e in _st().entities:
        st = next((t.split(':', 1)[1] for t in e.tags if t.startswith('triage:')), 'new')
        if st not in cols:
            st = 'new'
        cols[st].append({'id': e.id, 'type': e.type, 'value': e.value})
    # 'new' can be huge (everything untouched) -> cap it, keep the workflow columns full
    counts = {s: len(cols[s]) for s in _TRIAGE}
    cols['new'] = cols['new'][:100]
    return jsonify({'columns': cols, 'counts': counts})

# ── HTTP Repeater (craft & send custom requests, see the raw response) ────────
@app.route('/api/v2/repeater', methods=['POST'])
def api_v2_repeater():
    """Send a hand-crafted HTTP request and return the raw response. Anti-SSRF (public
    URLs only), honors the OPSEC kill-switch, and does NOT auto-follow redirects (you
    see the real 3xx). Goes through the current session (Tor/proxy if OPSEC is on)."""
    d = request.json or {}
    method = (d.get('method') or 'GET').upper()
    if method not in ('GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'):
        return _error('unsupported method', 400)
    url = (d.get('url') or '').strip()
    if '://' not in url:
        url = 'https://' + url
    headers = {}
    raw_h = d.get('headers')
    if isinstance(raw_h, dict):
        headers = {str(k): str(v) for k, v in raw_h.items()}
    elif isinstance(raw_h, str):
        for line in raw_h.splitlines():
            if ':' in line:
                k, v = line.split(':', 1)
                if k.strip():
                    headers[k.strip()] = v.strip()
    try:
        _opsec_guard()
    except ValueError as e:
        return jsonify({'error': str(e)}), 200
    # con Tor/proxy el nombre lo resuelve el otro lado: preguntarlo aqui se lo decia al DNS de casa
    _ssrf_ip = None if SESSION.proxies else _public_ip(url)
    if not (_public_url_sin_dns(url) if SESSION.proxies else _ssrf_ip):
        return _error('URL blocked (SSRF): internal/private/loopback or disallowed scheme', 400)
    fila, err = _tocar(f'repeater {method}', url[:500], _alcance.objetivo('url', url), d)
    if err:
        return err
    t0 = time.time()
    _p = urlparse(url)
    _port = _p.port or (443 if _p.scheme == 'https' else 80)
    try:
        with pin_host(_p.hostname, _port, _ssrf_ip) if _ssrf_ip else contextlib.nullcontext():  # pin vs DNS rebinding (seg #4)
            r = SESSION.request(method, url, headers=headers or None,
                                data=(d.get('body') or None), timeout=20, allow_redirects=False)
        _alcance.cerrar(fila, f'HTTP {r.status_code}')
    except Exception as e:
        _alcance.cerrar(fila, 'error')
        return jsonify({'error': str(e)}), 200
    finally:
        _guardar_bitacora(_ws(), _st())
    try:
        body = r.text[:200000]
    except Exception:
        body = ''
    return jsonify({'status': r.status_code, 'reason': r.reason,
                    'elapsed_ms': int((time.time() - t0) * 1000),
                    'size': len(r.content or b''),
                    'headers': dict(r.headers), 'body': body})

_personas = PersonaManager(os.path.join(HOME, '.obsidian', 'personas.json'))

@app.route('/api/v2/persons', methods=['GET', 'POST', 'DELETE'])
def api_v2_persons():
    """Sock-puppet vault: non-attributable investigation identities (F13 step 152)."""
    if request.method == 'GET':
        name = request.args.get('name')
        if name:
            return jsonify({'person': _personas.get(name)})
        return jsonify({'personas': _personas.list_ws()})
    d = request.json or {}
    name = (d.get('name', '') or '').strip()
    if not name:
        return _error('missing persona name', 400)
    if request.method == 'POST':
        _personas.create(name, d.get('data', {}))
        return jsonify({'ok': True, 'personas': _personas.list_ws()})
    _personas.delete(name)
    return jsonify({'ok': True, 'personas': _personas.list_ws()})

@app.route('/api/v2/keys', methods=['GET', 'POST', 'DELETE'])
def api_v2_keys():
    """Encrypted API-key vault (F3 step 51). GET lists only service NAMES (never
    values). POST saves; DELETE removes."""
    if request.method == 'GET':
        return jsonify({'servicios': _boveda.servicios()})
    d = request.json or {}
    service = (d.get('service', '') or '').strip().lower()
    if not service:
        return _error('missing service', 400)
    if request.method == 'POST':
        value = d.get('value', '')
        if not value:
            return _error('missing key value', 400)
        _boveda.save(service, value)
        return jsonify({'ok': True, 'servicios': _boveda.servicios()})
    _boveda.delete(service)
    return jsonify({'ok': True, 'servicios': _boveda.servicios()})

_TEST_SERVICE = {
    'shodan': ('shodan', 'ip', '8.8.8.8'), 'censys': ('censys', 'ip', '8.8.8.8'),
    'zoomeye': ('zoomeye', 'ip', '8.8.8.8'), 'fofa': ('fofa', 'ip', '8.8.8.8'),
    'quake': ('quake', 'ip', '8.8.8.8'), 'hunter': ('hunter', 'ip', '8.8.8.8'),
    'netlas': ('netlas', 'ip', '8.8.8.8'), 'criminalip': ('criminalip', 'ip', '8.8.8.8'),
    'binaryedge': ('binaryedge', 'ip', '8.8.8.8'),
    'virustotal': ('passivedns', 'domain', 'google.com'),
    'abuseipdb': ('abuseipdb', 'ip', '8.8.8.8'),
    'github': ('github_user', 'user', 'torvalds'),
    'viewdns': ('reverse_whois', 'domain', 'google.com'),
    'hibp': ('email_breaches', 'email', 'test@example.com'),
    'abusech': ('threatfox', 'ip', '8.8.8.8'),
    'emailrep': ('emailrep', 'email', 'test@example.com'),
}

@app.route('/api/v2/keys/test', methods=['POST'])
def api_v2_keys_probar():
    """Verifies a REAL key: runs its transform on a known target and reports whether
    the parser produced data (this confirms each engine against its real API)."""
    service = ((request.json or {}).get('service', '') or '').strip().lower()
    mapeo = _TEST_SERVICE.get(service)
    if not mapeo:
        return _error('service has no defined test', 400)
    name, type, value = mapeo
    tiene = bool(_boveda.get(service))
    store = Store()
    try:
        n = len(run_by_name(name, store.create(type, value), store))
    except Exception as e:
        return jsonify({'service': service, 'ok': False, 'nota': f'error: {e}'})
    if n > 0:
        return jsonify({'service': service, 'ok': True, 'entities': n,
                        'nota': f'✓ worked -- {n} real entity(ies)'})
    if not tiene:
        return jsonify({'service': service, 'ok': False, 'nota': 'no key configured'})
    return jsonify({'service': service, 'ok': False, 'entities': 0,
                    'nota': 'key present but 0 results (invalid, out of quota, or different schema?)'})

_ACTIVE_TYPES = ('domain', 'subdomain', 'ip', 'port', 'tech', 'url', 'cve', 'bucket', 'org')

@app.route('/api/v2/inventory')
def api_v2_inventario():
    """Inventory of the target's internet-facing assets, in one place (F12 step 144)."""
    inv = {}
    for t in _ACTIVE_TYPES:
        ents = _st().of_type(t)
        if ents:
            inv[t] = [{'value': e.value, 'tags': sorted(e.tags),
                       'props': {k: e.properties[k] for k in list(e.properties)[:4]}}
                      for e in sorted(ents, key=lambda x: x.value)]
    return jsonify({'target': _target_of_store(),
                    'total_activos': sum(len(v) for v in inv.values()),
                    'inventario': inv})

@app.route('/api/v2/diff_history')
def api_v2_diff_historico():
    """How the target's surface changed vs an earlier snapshot (F12 step 151).
    Without ?snapshot it returns the list of available snapshots."""
    if not _ws():
        return _error('no active workspace', 400)
    sid = request.args.get('snapshot')
    if not sid:
        return jsonify({'snapshots': _gestor.list_snapshots(_ws())})
    try:
        viejo = _gestor.load_snapshot(_ws(), sid)
    except KeyError:
        return _error('snapshot not found', 404)
    ids_v = {e.id: e for e in viejo.entities}
    ids_n = {e.id: e for e in _st().entities}
    agregados = [{'type': e.type, 'value': e.value} for i, e in ids_n.items() if i not in ids_v]
    removidos = [{'type': e.type, 'value': e.value} for i, e in ids_v.items() if i not in ids_n]
    return jsonify({'snapshot': sid, 'agregados': agregados, 'removidos': removidos,
                    'total_antes': len(viejo), 'total_ahora': len(_st())})

@app.route('/api/v2/exposure')
def api_v2_exposicion():
    """Target exposure score: surface size + risk (F12 step 149)."""
    counts = {t: len(_st().of_type(t)) for t in _ACTIVE_TYPES}
    h = correlate(_st())
    risk = risk_score(h)
    return jsonify({'exposicion': exposure_score(counts, risk), 'risk': risk,
                    'surface': counts, 'findings': len(h)})

@app.route('/api/v2/findings')
def api_v2_findings():
    """Runs the correlation engine on the active case (F4 steps 62, 64)."""
    h = correlate(_st())
    return jsonify({'findings': [x.to_dict() for x in h], 'score': risk_score(h)})

@app.route('/api/v2/attack_paths')
def api_v2_attack_paths():
    """Findings chained into MITRE ATT&CK attack paths (core.ataque)."""
    return jsonify({'paths': rutas_ataque(correlate(_st()))})

def _target_of_store():
    """Best 'target' candidate of the case for the report header. Prefers the SEED
    (entity with no provenance = added by hand, not derived by a transform), so the
    report shows the real target and not a child datum."""
    ents = _st().entities
    if not ents:
        return None
    obj = _st().of_type('target')
    if obj:
        return sorted(obj, key=lambda e: e.value)[0].value
    orden = {'domain': 0, 'ip': 1, 'email': 2, 'user': 3, 'url': 4, 'wallet': 5}
    semillas = [e for e in ents if not e.provenance or any(p.get('transform') == 'analyst' for p in e.provenance)]
    cand = [e for e in (semillas or ents) if e.type in orden] or (semillas or ents)
    return sorted(cand, key=lambda e: (orden.get(e.type, 9), e.value))[0].value

def _tierra():
    """Costas para el mapa del informe (None si no se han descargado: sale sin contornos)."""
    try:
        with open(os.path.join(STATIC_DIR, 'land-110m.geojson'), encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return None

@app.route('/api/v2/report')
@app.route('/v2/report')
def api_v2_report():
    """Self-contained HTML report of the active case (F7 step 93): risk summary,
    findings, entity inventory and embedded graph. ?grafo=0 omits it (lighter)."""
    h = correlate(_st())
    vis_js = None
    if request.args.get('grafo', '1') != '0':
        ruta_vis = os.path.join(STATIC_DIR, _VIS)
        if os.path.exists(ruta_vis):
            with open(ruta_vis, encoding='utf-8') as f:
                vis_js = f.read()
    html_doc = generate_report(
        _st(), findings=h, score=risk_score(h),
        meta={'workspace': _ws(), 'target': _target_of_store()},
        vis_js=vis_js, contactos=_gestor.contactos(_ws()) if _ws() else [], tierra=_tierra())
    return Response(html_doc, mimetype='text/html')

# The case-export endpoints (/api/v2/export/{json,csv,obsidian}) now live in
# blueprints/export.py (registered at the bottom of this file). First step of the
# obsidian_web.py -> blueprints split.

_monitor = None
_monitor_tareas = []

_monitor_caso = None   # Caso que vigila; None (CLI) = el caso por defecto

def _monitor_snapshot():
    with _almacen_lock, _en_caso(_monitor_caso):
        return _snap_estado(_st())

def _monitor_refrescar():
    caso = _monitor_caso
    with _en_caso(caso):
        for t in list(_monitor_tareas):
            if _monitor_caso is not caso or (_monitor is not None and not _monitor.active):
                log.info("monitor: paro o cambio de caso a mitad de ciclo -- se corta")
                return
            try:   # deshacible=False: lo que entra solo no debe tapar los pasos del analista
                _run_transform_internal(t['type'], t['value'], t['transform'], deshacible=False)
            except Exception as e:
                log.debug("monitor: transform %s failed: %s", t.get('transform'), e)

def _ntfy_topic():
    """ntfy topic: env OBSIDIAN_NTFY or the vault (key 'ntfy_topic')."""
    t = os.environ.get('OBSIDIAN_NTFY')
    if t:
        return t
    try:
        return _boveda.get('ntfy_topic')
    except Exception:
        return None

def _clave_hallazgo(h):
    return (h.rule, tuple(sorted(h.entities)))

def _hallazgos_graves():
    with _almacen_lock:
        return {_clave_hallazgo(h): h for h in correlate(_st()) if h.severity in ('critical', 'high')}

_monitor_vistos = set()

def _monitor_alerta(changes):
    """Monitor alert hook (step 95): notifies the phone via ntfy (step 96). New
    high/critical findings go first and raise the priority: '3 new entities' is noise,
    'subdomain now vulnerable to takeover' is the reason to watch."""
    with _en_caso(_monitor_caso):
        graves = _hallazgos_graves()
    nuevos = [h for k, h in graves.items() if k not in _monitor_vistos]
    _monitor_vistos.update(graves)
    texto = changes.summary()
    if nuevos:
        texto = ' | '.join(f'[{h.severity.upper()}] {h.message}' for h in nuevos[:3]) + ' || ' + texto
    log.info("MONITOR: %s", texto)
    if _monitor and _monitor.alerts:
        _monitor.alerts[0]['findings'] = [h.to_dict() for h in nuevos]
    topic = _ntfy_topic()
    if topic:
        send_ntfy(topic, texto[:900], titulo='OBSIDIAN · ' + ('NEW FINDING' if nuevos else 'change detected'),
                    prioridad='urgent' if any(h.severity == 'critical' for h in nuevos) else 'high',
                    tags='satellite,warning')

_MONITOR_FILE = os.path.join(CONFIG_DIR, 'monitor.json')

def _monitor_guardar(cfg):
    """cfg=None borra: un monitor parado a proposito no revive al reiniciar."""
    try:
        if cfg is None:
            if os.path.exists(_MONITOR_FILE):
                os.remove(_MONITOR_FILE)
            return
        tmp = _MONITOR_FILE + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(cfg, f)
        os.replace(tmp, _MONITOR_FILE)
    except OSError as e:
        log.warning("monitor: no se pudo guardar la config: %s", e)

def _monitor_arrancar(interval, tareas):
    global _monitor, _monitor_tareas, _monitor_caso
    if _monitor and _monitor.active:
        _monitor.stop()
    _monitor_tareas = tareas
    _monitor_caso = Caso(_st(), _ws())
    _monitor_vistos.clear()
    _monitor_vistos.update(_hallazgos_graves())   # solo avisa de lo que aparezca DESPUES
    _monitor = Monitor(_monitor_snapshot, _monitor_refrescar,
                       on_alerta=_monitor_alerta, interval=interval)
    _monitor.start()

def _monitor_reanudar():
    """Al arrancar el server: si habia un monitor activo, abre su caso y lo retoma."""
    try:
        with open(_MONITOR_FILE, encoding='utf-8') as f:
            cfg = json.load(f)
        ws, interval, tareas = cfg['workspace'], max(30, int(cfg['interval'])), list(cfg['tasks'])
    except FileNotFoundError:
        return False
    except Exception as e:
        log.warning("monitor: config ilegible, no se reanuda: %s", e)
        return False
    if not ws or not _gestor.exists(ws) or not tareas:
        log.warning("monitor: el caso %r ya no existe, no se reanuda", ws)
        _monitor_guardar(None)
        return False
    _activar(_gestor.load(ws), ws)
    _monitor_arrancar(interval, tareas)
    log.info("monitor reanudado sobre %s cada %ss (%d tareas)", ws, interval, len(tareas))
    return True

def _tareas_monitor_default():
    """Re-runs, on the seed, the transforms that already built the graph."""
    seed_valor = _target_of_store()
    if not seed_valor:
        return []
    seed = next((e for e in _st().entities if e.value == seed_valor), None)
    if not seed:
        return []
    usados = set()
    for e in _st().entities:
        usados |= set(e.sources)
    applicable = {t.name for t in REGISTRO.applicable(seed.type)}
    return [{'type': seed.type, 'value': seed.value, 'transform': n}
            for n in sorted(usados & applicable)]

@app.route('/api/v2/monitor', methods=['GET'])
def api_v2_monitor():
    """Monitor status + alert history."""
    return jsonify({
        'active': bool(_monitor and _monitor.active),
        'interval': _monitor.interval if _monitor else None,
        'last_cycle': _monitor.last_cycle if _monitor else None,
        'tasks': _monitor_tareas,
        'workspace': _monitor_caso.ws if _monitor_caso else None,
        'ntfy': bool(_ntfy_topic()),
        'persistent': os.path.exists(_MONITOR_FILE),
        'alerts': _monitor.alerts if _monitor else []})

@app.route('/api/v2/monitor/ntfy', methods=['POST'])
def api_v2_monitor_ntfy():
    """Configures the ntfy topic (vault) and sends a test notification."""
    d = request.json or {}
    topic = (d.get('topic', '') or '').strip()
    if not topic:
        return _error('empty topic', 400)
    try:
        _boveda.save('ntfy_topic', topic)
    except Exception as e:
        return _error(f'could not save: {e}', 500)
    ok = send_ntfy(topic, 'OBSIDIAN notifications enabled ✓',
                     titulo='OBSIDIAN', prioridad='default')
    return jsonify({'ok': True, 'prueba_enviada': ok})

@app.route('/api/v2/monitor/start', methods=['POST'])
def api_v2_monitor_start():
    d = request.json or {}
    try:
        interval = max(30, int(d.get('interval', 300)))
    except (TypeError, ValueError):
        return _error('interval must be seconds', 400)
    tareas = d.get('tasks') or _tareas_monitor_default()
    if not isinstance(tareas, list) or not all(
            isinstance(t, dict) and isinstance(t.get('type'), str) and isinstance(t.get('value'), str)
            and REGISTRO.by_name(t.get('transform') or '') for t in tareas):
        return _error('tasks: list of {type, value, transform} with registered transforms', 400)
    if not tareas:
        return _error('nothing to monitor: add a target and run transforms first', 400)
    _monitor_arrancar(interval, tareas[:100])
    persistente = bool(_ws())
    _monitor_guardar({'workspace': _ws(), 'interval': interval, 'tasks': _monitor_tareas}
                     if persistente else None)
    return jsonify({'active': True, 'interval': interval, 'tasks': _monitor_tareas,
                    'persistent': persistente})

@app.route('/api/v2/monitor/stop', methods=['POST'])
def api_v2_monitor_stop():
    if _monitor:
        _monitor.stop()
    _monitor_guardar(None)
    return jsonify({'active': False})

_AI_PROMPTS = {
    'escenario': ('OSINT collected on "{target}". Generate an ETHICAL pentesting scenario:\n'
                  '1. ENTRY VECTORS (with evidence from the data)\n'
                  '2. Probable KILL CHAIN step by step\n'
                  '3. Relevant MITRE ATT&CK TECHNIQUES (with IDs)\n'
                  '4. TOP 3 most critical vulnerabilities\n'
                  '5. COUNTERMEASURES per vector\n\nData:\n{data}'),
    'surface': ('Attack surface map of "{target}":\n'
                   '1. EXPOSED ASSETS (IPs, domains, services, technologies)\n'
                   '2. LEAKED DATA found\n3. TECHNOLOGIES with known CVEs\n'
                   '4. WEAK CONFIGURATIONS\n5. RISK SCORE 0-10 with justification\n'
                   '6. HARDENING RECOMMENDATIONS\n\nData:\n{data}'),
    'analizar': ('Analyze the WHOLE OSINT case of "{target}" and correlate: what story the data tells '
                 'together, non-obvious findings, and the next 3 investigation steps.\n\nData:\n{data}'),
    'summary': ('Summarize the OSINT case of "{target}" in ONE clear paragraph understandable to a '
                'non-technical person: what was found and what it means.\n\nData:\n{data}'),
    'siguiente': ('You are an OSINT analyst. Given the case of "{target}", suggest the NEXT 3-5 '
                  'concrete investigation steps (what to run and why), prioritized.\n\nData:\n{data}'),
    'narrativa': ('Write a readable REPORT (prose narrative) of the case of "{target}" from the data: '
                  'context, findings and conclusion. Professional tone.\n\nData:\n{data}'),
    'clasificar': ('Rank the findings of the case of "{target}" by real RELEVANCE to an attacker '
                   '(not just severity), and briefly explain the order.\n\nData:\n{data}'),
    'geoloc': ('Geolocate the target/photo of "{target}" from ALL the textual clues in the case '
               '(EXIF/GPS, OCR, languages, domains, titles): give 3-5 location CANDIDATES '
               '(country/city/area) with the reasoning and what to verify. Note: with no vision, reason '
               'over textual clues.\n\nData:\n{data}'),
}

_FUENTE_POR_IDIOMA = {'ru': 'Yandex / VK', 'zh': 'Baidu / Weibo', 'ar': 'Google (Arabic)',
                      'ja': 'Yahoo Japan', 'ko': 'Naver', 'es_en': 'Google'}

@app.route('/api/v2/time_zone', methods=['POST'])
def api_v2_time_zone():
    """Time zone and local time of a country, for chrono-location (F15 step 178)."""
    return jsonify(_ml.time_zone((request.json or {}).get('country', '')))

@app.route('/api/v2/normalize_phone', methods=['POST'])
def api_v2_normalize_phone():
    """Normalizes a phone to +E.164 based on the country (F15 step 177)."""
    d = request.json or {}
    return jsonify({'e164': _ml.normalize_phone(d.get('numero', ''), d.get('country', 'US'))})

@app.route('/api/v2/language', methods=['POST'])
def api_v2_language():
    """Detects the text language and suggests the right source/engine (F15 step 175)."""
    idioma = _ml.detect_language((request.json or {}).get('text', ''))
    return jsonify({'idioma': idioma, 'fuente_sugerida': _FUENTE_POR_IDIOMA.get(idioma, 'Google')})

@app.route('/api/v2/extract_text', methods=['POST'])
def api_v2_extraer_texto():
    """Paste text -> typed entities into the graph (F14 step 161, deterministic regex)."""
    text = (request.json or {}).get('text', '')
    agregadas = []
    with _almacen_lock:
        for type, value in extract_entities(text):
            try:
                e = _st().create(type, value)
                agregadas.append({'type': e.type, 'value': e.value})
            except Exception:
                pass
        if _ws():
            try:
                _gestor.save(_ws(), _st())
            except Exception as _e:
                log.warning("autosave extraer_texto: %s", _e)
    return jsonify({'agregadas': agregadas, 'total': len(agregadas)})

@app.route('/api/v2/chat', methods=['POST'])
def api_v2_chat():
    """Chat about the case: ask the AI using the graph data (F14 step 170)."""
    if not ia.available():
        return _error('AI (Ollama) unavailable', 503)
    pregunta = ((request.json or {}).get('pregunta', '') or '').strip()
    if not pregunta:
        return _error('empty question', 400)
    contexto = json.dumps(_st().to_dict(), default=str)[:3500]
    prompt = (f'You are an analyst with access to this OSINT case. Answer the question using ONLY this '
              f'data; if the answer is not in it, say so clearly.\n\nData:\n{contexto}\n\n'
              f'Question: {pregunta}')
    try:
        resp = ia.ask(prompt, max_tokens=500, temp=0.3)
    except Exception as e:
        return _error(f'AI failed: {e}', 502)
    return jsonify({'pregunta': pregunta, 'respuesta': resp})

@app.route('/api/v2/ai_detection', methods=['POST'])
def api_v2_deteccion_ia():
    """A hint (NOT proof) of AI-generated text (F14 step 169). For images, use the
    'ela' transform (126). No reliable keyless method exists -- it is indicative only."""
    if not ia.available():
        return _error('AI (Ollama) unavailable', 503)
    text = ((request.json or {}).get('text', '') or '')[:3000]
    if not text.strip():
        return _error('empty text', 400)
    try:
        resp = ia.ask('Does this text look AI-generated? Give concrete SIGNALS (uniformity, '
                            'generic phrasing, lack of specific detail) and a tentative verdict. '
                            f'Do not invent certainty.\n\n{text}', max_tokens=400, temp=0.3)
    except Exception as e:
        return _error(f'AI failed: {e}', 502)
    return jsonify({'evaluacion': resp,
                    'aviso': 'A HINT, not proof. There is no reliable keyless AI/deepfake detection; '
                             'for images use the ela transform (Error Level Analysis).'})

@app.route('/api/v2/query', methods=['POST'])
def api_v2_consulta():
    """Natural-language query -> transform plan (F14 step 165)."""
    if not ia.available():
        return _error('AI (Ollama) unavailable', 503)
    pregunta = ((request.json or {}).get('pregunta', '') or '').strip()
    if not pregunta:
        return _error('empty question', 400)
    disponibles = sorted({t.name for tp in TYPES for t in REGISTRO.applicable(tp)})
    prompt = (f'You are OBSIDIAN, an OSINT engine. Available transforms: {", ".join(disponibles)}.\n'
              f'The user asks: "{pregunta}". Return a concrete PLAN: which transforms to run, '
              f'on which entity and in what order. Be specific.')
    try:
        resp = ia.ask(prompt, max_tokens=600, temp=0.3)
    except Exception as e:
        return _error(f'AI failed: {e}', 502)
    return jsonify({'pregunta': pregunta, 'plan': resp})

@app.route('/api/v2/translate', methods=['POST'])
def api_v2_traducir():
    """Translates foreign text (Chinese/Russian/Arabic...) to English with Ollama (F14 step 162)."""
    if not ia.available():
        return _error('AI (Ollama) unavailable', 503)
    text = ((request.json or {}).get('text', '') or '')[:4000]
    if not text.strip():
        return _error('empty text', 400)
    try:
        resp = ia.ask(f'Translate to English. Return ONLY the translation, no notes '
                            f'or quotes:\n\n{text}', max_tokens=800, temp=0.2)
    except Exception as e:
        return _error(f'AI failed: {e}', 502)
    return jsonify({'traduccion': resp})

@app.route('/api/v2/ia/<modo>', methods=['POST'])
def api_v2_ia_modo(modo):
    """Case-level AI (step 34 backfill): MITRE scenario / surface / analyze."""
    if modo not in _AI_PROMPTS:
        return _error('invalid mode', 404)
    if not ia.available():
        return _error('AI (Ollama) unavailable', 503)
    contexto = json.dumps(_st().to_dict(), default=str)[:3500]
    prompt = _AI_PROMPTS[modo].format(target=_target_of_store() or 'the target', data=contexto)
    try:
        resp = ia.ask(prompt, max_tokens=700, temp=0.4)
    except Exception as e:
        return _error(f'AI failed: {e}', 502)
    return jsonify({'modo': modo, 'result': resp})

@app.route('/api/v2/findings/ia', methods=['POST'])
def api_v2_findings_ai():
    """AI-assisted correlation (F4 step 65): Ollama summarizes the risk and
    suggests the next step from the case findings."""
    h = correlate(_st())
    if not h:
        return jsonify({'summary': 'No findings to analyze yet. Run more transforms.'})
    counts = {}
    for e in _st().entities:
        counts[e.type] = counts.get(e.type, 0) + 1
    ents = ', '.join(f'{n} {t}' for t, n in counts.items())
    lista = '\n'.join(f'- [{x.severity}] {x.message}' for x in h)
    prompt = (
        f"You are a cybersecurity analyst. In an OSINT investigation on a target "
        f"(entities: {ents}) these findings were detected:\n\n{lista}\n\n"
        f"Risk score: {risk_score(h)}/100.\n\n"
        f"In 3-4 sentences: summarize the main risk and suggest the next concrete "
        f"investigation step. Direct, no filler.")
    try:
        text = ia.ask(prompt, max_tokens=300)
        return jsonify({'summary': text or 'The AI returned no text.'})
    except Exception as e:
        log.warning("AI correlation failed: %s", e)
        return _error('Ollama unavailable (is it running on :11434?)', 503)

@app.route('/api/v2/findings/verify', methods=['POST'])
def api_v2_verificar():
    """SECOND SHIELD: the AI reviews each finding with the real EVIDENCE, explains
    why it is (or is not) dangerous and flags likely false positives. It SUGGESTS,
    it does not delete -- the human confirms (LLM-as-verifier)."""
    h = correlate(_st())
    if not h:
        return jsonify({'revisiones': []})
    idmap = {e.id: e for e in _st().entities}
    revisiones = []
    for hall in h[:6]:
        ev = []
        for eid in hall.entities:
            e = idmap.get(eid)
            if e:
                ev.append(f"{e.type} {e.value} | props: {e.properties} | tags: {sorted(e.tags)} | fuentes: {sorted(e.sources)}")
        prompt = (
            "You are a security analyst reviewing an AUTOMATIC alert. Be VERY skeptical "
            "of single-source signals: they can be false positives (CDNs like Cloudflare, "
            "TOR nodes, shared hosting are not malicious on their own).\n\n"
            f"ALERT [{hall.severity}]: {hall.message}\n"
            "REAL EVIDENCE collected:\n" + ("\n".join(ev) or "(no extra evidence)") + "\n\n"
            "In 2-3 sentences: real risk or likely false positive? WHY (based on the "
            "evidence)? What should the user verify?")
        try:
            reason = ia.ask(prompt, max_tokens=220, temp=0.3)
        except Exception as e:
            log.warning("verify AI failed: %s", e)
            reason = 'AI unavailable (is Ollama on :11434?)'
        revisiones.append({'hallazgo': hall.message, 'severity': hall.severity, 'reason': reason})
    return jsonify({'revisiones': revisiones})

@app.route('/v2')
def v2_page():
    """v2 engine demo page: run transforms and view the typed graph.
    Protected by the auth guard (not in _PUBLIC_PATHS)."""
    return Response(_load_web('v2.html'),
                    headers={'Cache-Control': 'no-cache, no-store, must-revalidate'})








@app.route('/api/kali/tools')
def api_kali_tools():
    return jsonify(KALI_TOOLS)


@app.route('/api/parrot/tools')
def api_parrot_tools():
    return jsonify(PARROT_TOOLS)


@app.route('/api/remnux/tools')
def api_remnux_tools():
    return jsonify(REMNUX_TOOLS)


@app.route('/api/blackarch/tools')
def api_blackarch_tools():
    return jsonify(BLACKARCH_TOOLS)


def _guardar_key_legacy(servicio):
    """Las rutas legacy respondian ok pero dejaban la key en una variable que ningun
    transform leia: ahora va a la boveda, que es de donde la lee _rotating_key."""
    global SHODAN_KEY, NETLAS_KEY
    key = str((request.json or {}).get('key') or '').strip()
    if not key:
        return _error('missing key', 400)
    _boveda.save(servicio, key)
    if servicio == 'shodan':
        SHODAN_KEY = key
    else:
        NETLAS_KEY = key
    return jsonify({'ok': True, 'saved_in': 'vault'})

@app.route('/api/shodan/key', methods=['POST'])
def api_shodan_key():
    return _guardar_key_legacy('shodan')

@app.route('/api/netlas/key', methods=['POST'])
def api_netlas_key():
    return _guardar_key_legacy('netlas')






from core.transforms import set_limite as _set_limite
_LIMITE_API = int(os.environ.get('OBSIDIAN_LIMITE_API', '2'))
for _rl_nombre in ('crtsh', 'ct_certspotter', 'shodan', 'censys', 'zoomeye', 'fofa',
                   'quake', 'hunter', 'netlas', 'criminalip', 'binaryedge', 'passivedns',
                   'github_sec', 'reverse_whois', 'abuseipdb', 'greynoise'):
    _set_limite(_rl_nombre, _LIMITE_API)

# ── Blueprints (incremental split of this monolith) ──────────────────────────
# Imported here, after the shared state and helpers above are defined, so the
# blueprint modules can read them at request time without a circular-import trap.
from blueprints.export import bp as _export_bp
app.register_blueprint(_export_bp)
from blueprints.msf import bp as _msf_bp
app.register_blueprint(_msf_bp)
from blueprints.busqueda import bp as _busqueda_bp
app.register_blueprint(_busqueda_bp)

if __name__ == '__main__':
    _auth()   # al arrancar el server: genera/imprime la password si es la primera vez
    _load_user_rules()
    _load_user_playbooks()
    _monitor_reanudar()
    if os.environ.get('OBSIDIAN_ANONIMO') and _tor_disponible():
        _set_anonimo(True)
    host = os.environ.get('OBSIDIAN_HOST', '127.0.0.1')
    ts = _tailscale_ip()
    lineas = [f"   This machine: http://localhost:{PORT}"]
    if host in ('0.0.0.0', '::'):
        lineas.append(f"   LAN:         http://{_get_local_ip()}:{PORT}  (⚠ exposed to the whole local network)")
    else:
        lineas.append("   LAN:         off (local bind). To expose: OBSIDIAN_HOST=0.0.0.0")
    if ts and host in ('0.0.0.0', '::', ts):
        lineas.append(f"   Tailscale:   http://{ts}:{PORT}  (secure remote ✓)")
    elif ts:   # antes se anunciaba esta URL aunque el bind local no la escuchara
        lineas.append(f"   Tailscale:   up ({ts}) but not listening there -- OBSIDIAN_HOST={ts} to use it")
    else:
        lineas.append("   Tailscale:   not detected — recommended for remote access without opening the LAN")
    print("\n⬛ OBSIDIAN Web — starting...\n" + "\n".join(lineas) + "\n")
    app.run(host=host, port=PORT, debug=False, threaded=True)
