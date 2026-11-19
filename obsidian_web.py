"""OBSIDIAN Web — Local OSINT & Security Framework"""
import subprocess, requests, json, os, re, sys, threading, time, datetime, html, socket, hashlib, secrets, ssl
import shutil, tempfile, glob, base64, sqlite3, ipaddress, io, zipfile
from urllib.parse import urlparse, urljoin
from flask import Flask, request, jsonify, Response, stream_with_context, send_from_directory, session, redirect
from werkzeug.exceptions import HTTPException

from core.config import HOME, HOME_INIT, CASES_DIR, STATIC_DIR, CASES_DB, PORT, WORKSPACES_DIR, VIS_FILE as _VIS
from core.validacion import (_SHELL_DANGEROUS, _MODULE_TYPE, _is_ip, _validate,
                             _safe_target, _tool_arg_ok, _case_slug, _safe_case_path, _public_url,
                             _public_ip, pin_host)
from core.registro import get_logger
from core.modelo import Store, Entity, valid_type, TYPES
from core.transforms import transform, REGISTRO, run_by_name, run_with_status, run_batch
from core.migracion import migrate_case
from core.workspaces import Manager
from core.boveda import Vault
from core.correlacion import correlate, risk_score, load_yaml_rules, exposure_score
from core.reporte import generate_report
from core.exportar import export_json, export_csv, export_obsidian_vault
from core.monitor import Monitor, snapshot as _snap_estado
from core.notificar import send_ntfy, build_ntfy
from core.estado import render_estado
from core.motores import traducir as _motor_query, traducir_todos, MOTORES
from core.tasks import TaskManager
from core.personas import PersonaManager
from core.extraccion import extract_entities
from core import multiidioma as _ml
from core.imagen import (reverse_links, facial_links, parse_gps,
                         chronolocation_links, satellite_links, landmark_links,
                         phash as _phash, ela as _ela)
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
    if request.path.startswith('/api/'):
        return _error('Internal server error', 500)
    return 'Internal server error', 500

def _db_init():
    con = sqlite3.connect(CASES_DB)
    con.execute("""CREATE TABLE IF NOT EXISTS casos (
        name TEXT PRIMARY KEY, target TEXT, started TEXT,
        actualizado TEXT, datos_json TEXT
    )""")
    con.commit()
    con.close()

_db_init()

def _db_save_case(caso_dict):
    """Mirror of the case in SQLite -- does not replace the JSON, only makes it searchable."""
    try:
        con = sqlite3.connect(CASES_DB)
        con.execute(
            "INSERT INTO casos (name, target, started, actualizado, datos_json) VALUES (?,?,?,?,?) "
            "ON CONFLICT(name) DO UPDATE SET target=excluded.target, actualizado=excluded.actualizado, datos_json=excluded.datos_json",
            (caso_dict.get('name'), caso_dict.get('target'), caso_dict.get('started'),
             datetime.datetime.now().isoformat(), json.dumps(caso_dict.get('data', {}), default=str))
        )
        con.commit()
        con.close()
    except Exception as e:
        log.error("error saving SQLite mirror: %s", e)

def _db_find(termino):
    """Searches a term (email, domain, username...) across all saved cases."""
    con = sqlite3.connect(CASES_DB)
    con.row_factory = sqlite3.Row
    rows = con.execute(
        "SELECT name, target, actualizado, datos_json FROM casos WHERE datos_json LIKE ? OR target LIKE ?",
        (f'%{termino}%', f'%{termino}%')
    ).fetchall()
    con.close()
    results = []
    for fila in rows:
        try:
            data = json.loads(fila['datos_json'])
        except Exception:
            data = {}
        modulos_con_match = [key for key, value in data.items()
                              if termino.lower() in json.dumps(value, default=str).lower()]
        results.append({
            'caso': fila['name'], 'target': fila['target'],
            'actualizado': fila['actualizado'], 'modulos_con_match': modulos_con_match
        })
    return results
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
    'maplibre-gl.min.js': 'https://cdn.jsdelivr.net/npm/maplibre-gl@5.24.0/dist/maplibre-gl.js',
    'maplibre-gl.css': 'https://cdn.jsdelivr.net/npm/maplibre-gl@5.24.0/dist/maplibre-gl.css',
    'submarine-cables.geojson': 'https://raw.githubusercontent.com/lintaojlu/submarine_cable_information/master/web/public/api/v3/cable/cable-geo.json',
    'satellite.min.js': 'https://cdn.jsdelivr.net/npm/satellite.js@5.0.0/dist/satellite.min.js',
    'xterm.js': 'https://cdn.jsdelivr.net/npm/xterm@5.3.0/lib/xterm.js',
    'xterm.css': 'https://cdn.jsdelivr.net/npm/xterm@5.3.0/css/xterm.css',
    'xterm-addon-fit.js': 'https://cdn.jsdelivr.net/npm/xterm-addon-fit@0.8.0/lib/xterm-addon-fit.js',
}
for _fn, _url in _MAPLIBRE.items():
    _dst = os.path.join(STATIC_DIR, _fn)
    if not os.path.exists(_dst):
        try:
            import urllib.request
            urllib.request.urlretrieve(_url, _dst)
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
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Strict',
    SESSION_COOKIE_SECURE=(os.environ.get('OBSIDIAN_HTTPS') == '1'),
)
_AUTH = _load_or_create_auth()
_login_attempts = {}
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

@app.before_request
def _require_auth():
    if request.path in _PUBLIC_PATHS or request.path.startswith(_PUBLIC_PREFIXES):
        return
    if session.get('auth'):
        return
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Not authenticated'}), 401
    session['next'] = request.path
    return redirect('/login')

# CSP permite inline a proposito: la UI (v2.html) usa <script> inline,
# style="" y onclick= por todas partes; quitarlos seria un refactor grande, no un
# arreglo contenido. Aun asi este CSP bloquea lo que de verdad convierte un XSS en
# algo grave: cargar scripts EXTERNOS, enmarcar la pagina (clickjacking), <object>/
# <embed> y secuestro de <base>. Defensa en profundidad junto al escape de v2.html.
# Allowlist CERRADA de lo que la UI carga de fuera (verificado en Chromium real: con
# connect-src 'self' a secas el mapa salia negro -- tiles y worker bloqueados -- y
# Live TV / webcams no podian embeberse). Nada de comodin https: en connect/frame.
_CSP_TILES  = "https://server.arcgisonline.com https://tilecache.rainviewer.com"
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
    for ip in [ip for ip, (_i, hasta) in _login_attempts.items()
               if now >= hasta and now - hasta > _LOCK_SECONDS]:
        _login_attempts.pop(ip, None)
    if len(_login_attempts) > 2048:
        for ip in [ip for ip, (_i, hasta) in _login_attempts.items() if now >= hasta]:
            _login_attempts.pop(ip, None)

@app.route('/login', methods=['GET', 'POST'])
def login():
    ip = request.remote_addr
    now = time.time()
    _prune_login_attempts(now)
    intentos, bloqueado_hasta = _login_attempts.get(ip, [0, 0])
    if now < bloqueado_hasta:
        err = f'<div class="err">Too many attempts. Wait {int(bloqueado_hasta - now)}s.</div>'
        return _LOGIN_HTML.format(error_html=err), 429
    if request.method == 'POST':
        pw = request.form.get('password', '')
        salt = bytes.fromhex(_AUTH['salt'])
        if secrets.compare_digest(_hash_password(pw, salt), _AUTH['hash']):
            dest = session.get('next', '/')
            session.clear()
            session['auth'] = True
            session.permanent = True
            _login_attempts.pop(ip, None)
            if not dest.startswith('/') or dest.startswith('//'):
                dest = '/'
            return redirect(dest)
        intentos += 1
        bloqueado_hasta = now + _LOCK_SECONDS if intentos >= _LOCK_THRESHOLD else 0
        _login_attempts[ip] = [intentos, bloqueado_hasta]
        return _LOGIN_HTML.format(error_html='<div class="err">Incorrect password</div>'), 401
    return _LOGIN_HTML.format(error_html='')

@app.route('/logout')
def logout():
    session.clear()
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
    _RETRY = Retry(total=3, connect=2, read=2, backoff_factor=0.6,
                   status_forcelist=(429, 500, 502, 503, 504),
                   respect_retry_after_header=True, raise_on_status=False)
    _RETRY_ADAPTER = HTTPAdapter(max_retries=_RETRY)
    SESSION.mount('http://', _RETRY_ADAPTER)
    SESSION.mount('https://', _RETRY_ADAPTER)
except Exception as _e:
    log.warning("no se pudo montar backoff/retry en SESSION: %s", _e)

case = {'name': None, 'target': None, 'data': {}, 'history': [], 'started': None}
case_lock = threading.Lock()

_store = Store()

_gestor = Manager(WORKSPACES_DIR)
_ws_activo = None

_boveda = Vault(os.path.join(HOME, '.obsidian'))

SYSTEM = """You are OBSIDIAN AI, an OSINT intelligence analysis engine.
ROLE: Expert analyst. Correlate data, find patterns, generate actionable conclusions.
RULES: NEVER fabricate data. Be direct and technical. Use [!] critical, [+] positive, [-] negative.
Always respond in English."""


def run_tool(argv, timeout=25, stdin=None, discard_stderr=False):
    """Runs a tool WITHOUT a shell: argv is a list, not a string. Closes
    metacharacter injection (;, |, `, $()...) because it never passes through a
    shell interpreter. To ALSO close argument injection (a value starting with
    '-' is read as a flag), validate the target by type with _validate() BEFORE
    calling here.

    This is the ONLY way the app runs external commands -- there is no shell=True
    anywhere. A few pentest tools are shell pipelines by design (echo | tool,
    tool | head): those pass the pipeline as an explicit run_tool(['bash','-c',
    pipeline]) with an arg already checked by _safe_target(), so the shell is
    localized and auditable, not a blanket helper.

    discard_stderr=True mirrors the old `2>/dev/null`: stderr is dropped and only
    stdout is returned (for tools like dig/whois that are noisy on stderr).
    """
    try:
        stderr = subprocess.DEVNULL if discard_stderr else subprocess.STDOUT
        r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=stderr, text=True,
                           timeout=timeout, cwd=HOME, env={**os.environ, 'HOME': HOME},
                           input=stdin)
        return (r.stdout or '').strip() or '(no output)'
    except subprocess.TimeoutExpired:
        return f'[Timeout {timeout}s]'
    except FileNotFoundError:
        return f'[Error: {argv[0] if argv else "?"} not found]'
    except Exception as e:
        return f'[Error: {e}]'

def _fetch_seguro(url, timeout=10, stream=False, max_redirs=3, verify=True):
    """GET that closes SSRF: validates that EVERY hop points to a public IP. It
    follows redirects manually and revalidates each one (a public site can
    redirect to 169.254.169.254). Raises ValueError if any destination is internal.

    Also closes DNS rebinding (seg #4): each hop is resolved + validated ONCE and
    the connection is PINNED to that public IP, so DNS can't swap in a private IP
    between the check and the socket connect (TOCTOU). The URL is unchanged, so TLS
    SNI and certificate verification still use the real hostname."""
    if '://' not in url:
        url = 'https://' + url
    for _ in range(max_redirs + 1):
        ip = _public_ip(url)
        if ip is None:
            raise ValueError('URL blocked (SSRF): internal/private network or disallowed scheme')
        p = urlparse(url)
        port = p.port or (443 if p.scheme == 'https' else 80)
        with pin_host(p.hostname, port, ip):
            r = SESSION.get(url, timeout=timeout, stream=stream, allow_redirects=False, verify=verify)
        if r.status_code in (301, 302, 303, 307, 308) and r.headers.get('Location'):
            url = urljoin(url, r.headers['Location'])
            continue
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

def _save_datum(key, value):
    with case_lock:
        case['data'][key] = value
        case['history'].append({'ts': time.time(), 'key': key, 'summary': str(value)[:100]})

def _ai_stream(prompt):
    try:
        r = SESSION.post(f'{OLLAMA}/api/chat', json={
            'model': MODEL,
            'messages': [{'role':'system','content':SYSTEM},{'role':'user','content':prompt}],
            'stream': True,
            'options': {'num_ctx':2048,'num_predict':600,'temperature':0.4,'num_thread':4}
        }, timeout=(10,120), stream=True)
        for line in r.iter_lines():
            if line:
                try:
                    chunk = json.loads(line)
                    tok = chunk.get('message',{}).get('content','')
                    if tok: yield tok
                    if chunk.get('done'): break
                except Exception: continue
    except Exception as e:
        yield f'[AI error: {e}]'

def _ai(prompt):
    return ''.join(_ai_stream(prompt))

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


def _osint_person(name):
    data = {'type':'person','target':name,'results':{}}
    try:
        r = SESSION.get(f"https://api.duckduckgo.com/?q={requests.utils.quote(name)}&format=json&no_html=1", timeout=8)
        d = r.json()
        if d.get('AbstractText'):
            data['results']['summary'] = d['AbstractText'][:400]
        topics = [t['Text'][:200] for t in d.get('RelatedTopics',[])[:5] if isinstance(t,dict) and t.get('Text')]
        if topics: data['results']['temas'] = topics
    except Exception as _e: log.debug("source unavailable: %s", _e)
    data['results']['dorks'] = [
        f'"{name}" site:linkedin.com',
        f'"{name}" site:twitter.com OR site:x.com',
        f'"{name}" email OR phone OR address',
        f'"{name}" filetype:pdf',
        f'"{name}" site:github.com',
        f'"{name}" "date of birth" OR "birthday"',
        f'"{name}" site:facebook.com',
    ]
    try:
        r = SESSION.get(f"https://haveibeenpwned.com/unifiedsearch/{requests.utils.quote(name)}",
                       timeout=6, headers={'User-Agent':'OSINT-Research'})
        data['results']['hibp'] = 'Possible presence in HIBP' if r.status_code==200 else 'Not found in HIBP'
    except Exception as _e: log.debug("source unavailable: %s", _e)
    _save_datum(f'persona_{name}', data)
    return data

def _osint_user(username):
    data = {'type':'user','target':username,'results':{}}
    plataformas = {
        'GitHub':    f'https://github.com/{username}',
        'Twitter/X': f'https://x.com/{username}',
        'Instagram': f'https://instagram.com/{username}',
        'Reddit':    f'https://reddit.com/user/{username}',
        'TikTok':    f'https://tiktok.com/@{username}',
        'Telegram':  f'https://t.me/{username}',
        'GitLab':    f'https://gitlab.com/{username}',
        'HackerNews':f'https://news.ycombinator.com/user?id={username}',
        'Medium':    f'https://medium.com/@{username}',
        'Dev.to':    f'https://dev.to/{username}',
    }
    found_list = []
    def _check(plat, url):
        try:
            r = SESSION.get(url, timeout=5, allow_redirects=True)
            if r.status_code == 200 and 'not found' not in r.text.lower()[:300]:
                found_list.append({'platform':plat,'url':url})
        except Exception as _e: log.debug("source unavailable: %s", _e)
    ths = [threading.Thread(target=_check, args=(p,u)) for p,u in plataformas.items()]
    for t in ths: t.start()
    for t in ths: t.join(timeout=8)
    data['results']['plataformas'] = found_list
    try:
        gh = SESSION.get(f'https://api.github.com/users/{username}', timeout=8).json()
        if gh.get('login'):
            data['results']['github'] = {
                'name': gh.get('name','?'), 'bio': gh.get('bio','?'),
                'repos': gh.get('public_repos',0), 'seguidores': gh.get('followers',0),
                'ubicacion': gh.get('location','?'), 'email': gh.get('email','hidden'),
                'web': gh.get('blog','?'), 'created': gh.get('created_at','?')
            }
            repos_r = SESSION.get(f'https://api.github.com/users/{username}/repos?per_page=10&sort=updated', timeout=8)
            if repos_r.status_code == 200:
                repos = [{'name':r['name'],'url':r['html_url'],'stars':r['stargazers_count'],
                          'lenguaje':r.get('language','?')} for r in repos_r.json()]
                data['results']['github_repos'] = repos
    except Exception as _e: log.debug("source unavailable: %s", _e)
    if _which('sherlock'):
        out = run_tool(['sherlock', username, '--timeout', '5', '--print-found'], timeout=60, discard_stderr=True)
        encontrados_sh = [l.strip() for l in out.splitlines() if '[+]' in l]
        data['results']['sherlock'] = encontrados_sh
    if _which('maigret'):
        with tempfile.TemporaryDirectory() as tmpdir:
            run_tool(['maigret', username, '--timeout', '8', '-J', 'ndjson', '-fo', tmpdir], timeout=90, discard_stderr=True)
            encontrados_mg = []
            for fpath in glob.glob(os.path.join(tmpdir, '*.ndjson')):
                try:
                    with open(fpath, encoding='utf-8', errors='ignore') as f:
                        for line in f:
                            line = line.strip()
                            if not line: continue
                            try: rec = json.loads(line)
                            except Exception: continue
                            estado = str(rec.get('status', '')).lower()
                            if 'claim' not in estado: continue
                            sitio = rec.get('sitename') or rec.get('site_name') or rec.get('name') or '?'
                            url   = rec.get('url_user') or rec.get('url') or ''
                            encontrados_mg.append({'platform': sitio, 'url': url})
                except Exception as _e: log.debug("maigret parse: %s", _e)
            if encontrados_mg:
                data['results']['maigret'] = encontrados_mg
    _save_datum(f'usuario_{username}', data)
    return data

def _osint_domain(domain):
    domain = domain.replace('https://','').replace('http://','').split('/')[0]
    data = {'type':'domain','target':domain,'results':{}}
    whois_raw = run_tool(['whois', domain], discard_stderr=True)
    whois_lines = [l.strip() for l in whois_raw.splitlines()
                   if any(k in l.lower() for k in ['registr','creat','expir','name server','email','org','status'])]
    data['results']['whois'] = whois_lines[:20]
    dns = {}
    for rtype in ['A','AAAA','MX','NS','TXT','CNAME']:
        out = run_tool(['dig', domain, rtype, '+short'], discard_stderr=True)
        if out.strip() and 'error' not in out.lower():
            dns[rtype] = out.strip()
    data['results']['dns'] = dns
    try:
        r = SESSION.get(f'https://crt.sh/?q=%.{domain}&output=json', timeout=12)
        subs = set()
        for cert in r.json():
            for s in cert.get('name_value','').split('\n'):
                s = s.strip().lstrip('*.')
                if s.endswith(domain) and s != domain: subs.add(s)
        data['results']['subdominios'] = sorted(list(subs))[:30]
    except Exception as _e: log.debug("source unavailable: %s", _e)
    try:
        import urllib3; urllib3.disable_warnings()
        r = _fetch_seguro(f'https://{domain}', timeout=8, verify=False)
        h = r.headers
        tech = {k:h[k] for k in ['Server','X-Powered-By','X-Generator','X-Framework'] if k in h}
        missing_sec = [k for k in ['Strict-Transport-Security','Content-Security-Policy',
                                    'X-Frame-Options','X-Content-Type-Options'] if k not in h]
        data['results']['tecnologias'] = tech
        data['results']['headers_faltantes'] = missing_sec
    except Exception as _e: log.debug("source unavailable: %s", _e)
    if _which('theHarvester'):
        out = run_tool(['theHarvester', '-d', domain, '-b', 'duckduckgo', '-l', '50'], timeout=45, discard_stderr=True)
        emails = list(set(re.findall(r'[\w\.-]+@[\w\.-]+', out)))
        hosts  = list(set(re.findall(r'[\w\.-]+\.'+re.escape(domain), out)))
        data['results']['emails']  = emails[:15]
        data['results']['hosts']   = hosts[:15]
    try:
        r = SESSION.get(f'http://archive.org/wayback/available?url={domain}', timeout=8)
        snap = r.json().get('archived_snapshots',{}).get('closest',{})
        if snap.get('url'): data['results']['wayback'] = snap
    except Exception as _e: log.debug("source unavailable: %s", _e)
    _save_datum(f'dominio_{domain}', data)
    return data

def _osint_ip(ip):
    data = {'type':'ip','target':ip,'results':{}}
    try:
        d = _ipapi_get(ip)   # caché TTL compartida (trans #3)
        if d.get('status') == 'success': data['results']['geo'] = d
    except Exception as _e: log.debug("source unavailable: %s", _e)
    if _which('nmap'):
        out = run_tool(['nmap','-T4','--top-ports','20','-sV','--open',ip], timeout=60)
        ports = [l.strip() for l in out.splitlines() if '/tcp' in l or '/udp' in l]
        data['results']['ports'] = ports
    ptr = run_tool(['dig', '-x', ip, '+short'], discard_stderr=True).strip()
    if ptr: data['results']['ptr'] = ptr
    try:
        r = SESSION.get(f'https://api.hackertarget.com/aslookup/?q={ip}', timeout=8)
        data['results']['asn'] = r.text.strip()
    except Exception as _e: log.debug("source unavailable: %s", _e)
    _save_datum(f'ip_{ip}', data)
    return data

def _osint_email(email):
    data = {'type':'email','target':email,'results':{}}
    domain = email.split('@')[1] if '@' in email else ''
    try:
        r = SESSION.get(f'https://breachdirectory.p.rapidapi.com/?func=auto&term={email}',
                       timeout=8, headers={'X-RapidAPI-Key':'demo','X-RapidAPI-Host':'breachdirectory.p.rapidapi.com'})
        if r.status_code == 200:
            data['results']['breach'] = r.json()
    except Exception as _e: log.debug("source unavailable: %s", _e)
    # HIBP es de pago desde 2019: el placeholder con la key literal "free" siempre
    # daba 401 (codigo muerto). Usamos la key real si esta configurada (vault/env);
    # si no, ni disparamos el request -- dejamos constancia de que falta la key.
    hibp_key = _rotating_key('hibp') or os.environ.get('HIBP_API_KEY', '')
    if hibp_key:
        try:
            r = SESSION.get(f'https://haveibeenpwned.com/api/v3/breachedaccount/{requests.utils.quote(email)}',
                           timeout=8, headers={'hibp-api-key': hibp_key, 'User-Agent': 'OBSIDIAN-OSINT'})
            if r.status_code == 200:
                data['results']['hibp_breaches'] = [b.get('Name', '?') for b in r.json()]
            elif r.status_code == 404:
                data['results']['hibp_breaches'] = []
        except Exception as _e: log.debug("source unavailable: %s", _e)
    else:
        data['results']['hibp_breaches'] = 'needs HIBP_API_KEY'
    if domain:
        try:
            r = _spoof_eval(domain)
            try:
                dkim = ' '.join(_dig_txt(f'default._domainkey.{domain}'))[:200] or 'NOT CONFIGURED'
            except Exception:
                dkim = 'lookup failed'
            data['results']['email_sec'] = {
                'spf': r['spf'], 'dmarc': r['dmarc'], 'dkim': dkim,
                'spoofable': bool(r['reasons']), 'spoofable_reasons': r['reasons'],
            }
        except Exception as _e:   # dig fallo: NO se comprobo -> decirlo, no inventar
            data['results']['email_sec'] = {'error': f'DNS lookup failed, not checked: {_e}'}
    _save_datum(f'email_{email}', data)
    return data

def _osint_phone(numero):
    data = {'type':'phone','target':numero,'results':{}}
    numero_limpio = re.sub(r'[^\d+]','',numero)
    try:
        r = SESSION.get(f'https://api.hackertarget.com/ipgeo/?q={numero_limpio}', timeout=8)
        data['results']['raw'] = r.text.strip()
    except Exception as _e: log.debug("source unavailable: %s", _e)
    try:
        r = SESSION.get(f'http://apilayer.net/api/validate?number={numero_limpio}', timeout=8)
        if r.status_code == 200:
            d = r.json()
            data['results']['info'] = {
                'valid': d.get('valid', False),
                'country': d.get('country_name','?'),
                'carrier': d.get('carrier','?'),
                'type': d.get('line_type','?')
            }
    except Exception as _e: log.debug("source unavailable: %s", _e)
    data['results']['busquedas'] = [
        f'"{numero}" site:truecaller.com',
        f'"{numero}" site:whitepages.com',
        f'"{numero_limpio}"',
        f'"{numero}" whatsapp OR telegram',
    ]
    _save_datum(f'telefono_{numero}', data)
    return data

def _recon_github_secrets(username_or_org):
    data = {'type':'github_secrets','target':username_or_org,'results':{}}
    patrones = [
        ('API Key',      r'api[_-]?key\s*[=:]\s*["\']?([a-zA-Z0-9_\-]{20,})'),
        ('Secret',       r'secret\s*[=:]\s*["\']?([a-zA-Z0-9_\-]{20,})'),
        ('Password',     r'password\s*[=:]\s*["\']?([^\s"\']{8,})'),
        ('Token',        r'token\s*[=:]\s*["\']?([a-zA-Z0-9_\-\.]{20,})'),
        ('AWS Key',      r'AKIA[0-9A-Z]{16}'),
        ('Private Key',  r'-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----'),
    ]
    try:
        repos_r = SESSION.get(f'https://api.github.com/users/{username_or_org}/repos?per_page=20', timeout=8)
        if repos_r.status_code != 200:
            repos_r = SESSION.get(f'https://api.github.com/orgs/{username_or_org}/repos?per_page=20', timeout=8)
        repos = repos_r.json()
        findings = []
        for repo in repos[:10]:
            repo_name = repo.get('full_name','')
            commits_r = SESSION.get(f'https://api.github.com/repos/{repo_name}/commits?per_page=5', timeout=8)
            if commits_r.status_code != 200: continue
            for commit in commits_r.json()[:3]:
                sha = commit.get('sha','')
                diff_r = SESSION.get(f'https://api.github.com/repos/{repo_name}/commits/{sha}', timeout=8)
                if diff_r.status_code != 200: continue
                files = diff_r.json().get('files',[])
                for f in files[:5]:
                    patch = f.get('patch','')
                    for nombre_pat, patron in patrones:
                        matches = re.findall(patron, patch, re.IGNORECASE)
                        for m in matches:
                            findings.append({
                                'repo': repo_name, 'type': nombre_pat,
                                'value': m[:50]+'...' if len(m)>50 else m,
                                'commit': sha[:8], 'file': f.get('filename','?')
                            })
        data['results']['findings'] = findings
        data['results']['repos_analizados'] = len(repos[:10])
    except Exception as e:
        data['results']['error'] = str(e)
    _save_datum(f'github_secrets_{username_or_org}', data)
    return data

def _recon_ssl(domain):
    data = {'type':'ssl','target':domain,'results':{}}
    domain = domain.replace('https://','').replace('http://','').split('/')[0]
    # openssl needs an empty stdin (was `echo | ...`) so s_client returns instead of hanging.
    handshake = run_tool(['openssl', 's_client', '-connect', f'{domain}:443',
                          '-servername', domain], stdin='', discard_stderr=True)
    cert_info = run_tool(['openssl', 'x509', '-noout', '-subject', '-issuer',
                          '-dates', '-fingerprint'], stdin=handshake, discard_stderr=True)
    data['results']['certificado'] = cert_info
    for cipher, vuln in [('RC4','OBSOLETE'),('DES','VULNERABLE'),('NULL','CRITICAL'),('EXPORT','CRITICAL')]:
        out = '\n'.join(run_tool(['openssl', 's_client', '-connect', f'{domain}:443',
                                  '-cipher', cipher], stdin='', discard_stderr=True).splitlines()[:3])
        if 'Cipher' in out and 'NONE' not in out:
            data['results'][f'cipher_{cipher}'] = f'VULNERABLE -- {vuln}'
    try:
        import urllib3; urllib3.disable_warnings()
        r = _fetch_seguro(f'https://{domain}', timeout=8, verify=False)
        data['results']['hsts'] = r.headers.get('Strict-Transport-Security','NOT CONFIGURED')
        data['results']['ocsp'] = 'Verify manually'
    except Exception as _e: log.debug("source unavailable: %s", _e)
    _save_datum(f'ssl_{domain}', data)
    return data

def _recon_favicon(domain):
    """mmh3 hash of the favicon (Shodan algorithm) -- pivots to related infrastructure."""
    data = {'type':'favicon','target':domain,'results':{}}
    domain = domain.replace('https://','').replace('http://','').split('/')[0]
    try:
        import mmh3
    except ImportError:
        data['results']['error'] = "Missing the mmh3 library -- install with: pip install mmh3"
        _save_datum(f'favicon_{domain}', data)
        return data
    favicon_bytes = None
    for esquema in ('https', 'http'):
        try:
            r = _fetch_seguro(f'{esquema}://{domain}/favicon.ico', timeout=8, verify=False)
            if r.status_code == 200 and r.content:
                favicon_bytes = r.content
                break
        except Exception as _e: log.debug("source unavailable: %s", _e)
    if not favicon_bytes:
        data['results']['error'] = 'favicon.ico not found on the target (try another path manually)'
        _save_datum(f'favicon_{domain}', data)
        return data
    favicon_b64 = base64.encodebytes(favicon_bytes)
    hash_mmh3 = mmh3.hash(favicon_b64)
    data['results']['hash'] = hash_mmh3
    data['results']['tamano_bytes'] = len(favicon_bytes)
    if SHODAN_KEY:
        try:
            r = SESSION.get(f'https://api.shodan.io/shodan/host/search?key={SHODAN_KEY}&query=http.favicon.hash:{hash_mmh3}', timeout=10)
            d = r.json()
            data['results']['total_relacionados'] = d.get('total', 0)
            data['results']['relacionados'] = [{
                'ip': m.get('ip_str'), 'port': m.get('port'),
                'org': m.get('org'), 'country': m.get('location',{}).get('country_name'),
                'hostnames': m.get('hostnames', [])
            } for m in d.get('matches', [])[:15]]
        except Exception as e:
            data['results']['error_shodan'] = str(e)
    else:
        data['results']['nota'] = f'Computed hash: {hash_mmh3}. Add a Shodan API key (free at shodan.io) to search related infrastructure, or paste the hash manually into shodan.io/search?query=http.favicon.hash:{hash_mmh3}'
    _save_datum(f'favicon_{domain}', data)
    return data

def _recon_typosquatting(domain):
    data = {'type':'typosquatting','target':domain,'results':{}}
    name, ext = domain.rsplit('.',1) if '.' in domain else (domain,'com')
    variants = set()
    subs = {'a':'4','e':'3','i':'1','o':'0','s':'5','l':'1'}
    for i, c in enumerate(name):
        if c in subs:
            v = name[:i]+subs[c]+name[i+1:]
            variants.add(f'{v}.{ext}')
    teclado = {'q':'w','w':'e','e':'r','r':'t','t':'y','a':'s','s':'d','d':'f',
               'f':'g','g':'h','z':'x','x':'c','c':'v','v':'b'}
    for i, c in enumerate(name.lower()):
        if c in teclado:
            v = name[:i]+teclado[c]+name[i+1:]
            variants.add(f'{v}.{ext}')
    for i in range(len(name)):
        variants.add(f'{name[:i]+name[i+1:]}.{ext}')
        variants.add(f'{name[:i]+name[i]*2+name[i:]}.{ext}')
    registered = []
    def _check_domain(v):
        out = run_tool(['dig', v, 'A', '+short'], timeout=3, discard_stderr=True)
        if out.strip() and not 'error' in out.lower():
            registered.append({'domain':v,'ip':out.strip()})
    ths = [threading.Thread(target=_check_domain, args=(v,)) for v in list(variants)[:25]]
    for t in ths: t.start()
    for t in ths: t.join(timeout=10)
    data['results']['variantes_totales'] = len(variants)
    data['results']['registered'] = registered
    _save_datum(f'typosquatting_{domain}', data)
    return data

def _recon_buckets(empresa):
    data = {'type':'buckets','target':empresa,'results':{}}
    name = empresa.lower().replace(' ','-').replace('_','-')
    variants = [name, f'{name}-backup', f'{name}-dev', f'{name}-prod',
                 f'{name}-staging', f'{name}-assets', f'{name}-media',
                 f'backup-{name}', f'dev-{name}', f'assets-{name}']
    found_list = []
    def _check(bucket):
        urls = [
            f'https://{bucket}.s3.amazonaws.com',
            f'https://storage.googleapis.com/{bucket}',
            f'https://{bucket}.blob.core.windows.net',
        ]
        for url in urls:
            try:
                r = SESSION.get(url, timeout=5)
                if r.status_code in [200, 403]:
                    found_list.append({
                        'bucket': bucket, 'url': url,
                        'status': r.status_code,
                        'public': r.status_code == 200
                    })
            except Exception as _e: log.debug("source unavailable: %s", _e)
    ths = [threading.Thread(target=_check, args=(b,)) for b in variants]
    for t in ths: t.start()
    for t in ths: t.join(timeout=15)
    data['results']['buckets'] = found_list
    data['results']['variantes_probadas'] = variants
    _save_datum(f'buckets_{empresa}', data)
    return data

def _recon_subdomain_takeover(domain):
    data = {'type':'subdomain_takeover','target':domain,'results':{}}
    try:
        r = SESSION.get(f'https://crt.sh/?q=%.{domain}&output=json', timeout=12)
        subs = set()
        for cert in r.json():
            for s in cert.get('name_value','').split('\n'):
                s = s.strip().lstrip('*.')
                if s.endswith(domain) and s != domain: subs.add(s)
    except Exception:
        subs = set()
    FINGERPRINTS = {
        'github.io':          'There isn\'t a GitHub Pages site here',
        'herokuapp.com':      'No such app',
        'amazonaws.com':      'NoSuchBucket',
        'azurewebsites.net':  '404 Web Site not found',
        'netlify.app':        'Not Found',
        'surge.sh':           'project not found',
        'readme.io':          'Project doesnt exist',
        'zendesk.com':        'Help Center Closed',
        'shopify.com':        "Sorry, this shop is currently unavailable",
    }
    vulnerables = []
    def _check_sub(sub):
        cname = run_tool(['dig', sub, 'CNAME', '+short'], discard_stderr=True).strip()
        if not cname: return
        for service, fp in FINGERPRINTS.items():
            if service in cname:
                try:
                    r = _fetch_seguro(f'http://{sub}', timeout=5)
                    if fp.lower() in r.text.lower():
                        vulnerables.append({'subdomain':sub,'cname':cname,'service':service,'status':'VULNERABLE'})
                except Exception:
                    vulnerables.append({'subdomain':sub,'cname':cname,'service':service,'status':'POSSIBLE'})
    ths = [threading.Thread(target=_check_sub, args=(s,)) for s in list(subs)[:20]]
    for t in ths: t.start()
    for t in ths: t.join(timeout=20)
    data['results']['subdominios_analizados'] = len(list(subs)[:20])
    data['results']['vulnerables'] = vulnerables
    _save_datum(f'takeover_{domain}', data)
    return data

def _recon_passivedns(domain):
    """History of IPs the domain has resolved to, via VirusTotal (reuses the Analyze key)."""
    data = {'type':'passivedns','target':domain,'results':{}}
    domain = domain.replace('https://','').replace('http://','').split('/')[0]
    vt_key = os.environ.get('VT_API_KEY','')
    if not vt_key:
        data['results']['nota'] = 'Add a VirusTotal API key (free, Analyze tab) to see the IP history'
        _save_datum(f'passivedns_{domain}', data)
        return data
    try:
        r = SESSION.get(f'https://www.virustotal.com/api/v3/domains/{domain}/resolutions',
                       headers={'x-apikey': vt_key}, params={'limit': 20}, timeout=12)
        d = r.json()
        history = []
        for item in d.get('data', []):
            attr = item.get('attributes', {})
            date = attr.get('date')
            history.append({
                'ip': attr.get('ip_address', '?'),
                'date': datetime.datetime.utcfromtimestamp(date).strftime('%Y-%m-%d') if date else '?'
            })
        data['results']['history'] = history
        data['results']['total'] = len(history)
    except Exception as e:
        data['results']['error'] = str(e)
    _save_datum(f'passivedns_{domain}', data)
    return data

def _recon_metadata(url):
    if '://' not in url:
        url = 'https://' + url
    data = {'type':'metadata','target':url,'results':{}}
    try:
        r = _fetch_seguro(url, timeout=10, stream=True)
        content_type = r.headers.get('Content-Type','')
        if 'image' in content_type:
            import tempfile
            with tempfile.NamedTemporaryFile(delete=False, suffix='.jpg') as f:
                for chunk in r.iter_content(8192):
                    f.write(chunk)
                    if f.tell() > 5_000_000: break
                fname = f.name
            if _which('exiftool'):
                exif = run_tool(['exiftool', fname], discard_stderr=True)
                data['results']['exif'] = exif[:2000]
                gps = re.findall(r'GPS.*?:\s*(.+)', exif)
                if gps: data['results']['gps'] = gps
            os.unlink(fname)
        else:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(r.text[:50000], 'html.parser')
            metas = {}
            for tag in soup.find_all('meta'):
                name = tag.get('name') or tag.get('property','')
                content = tag.get('content','')
                if name and content: metas[name] = content[:200]
            data['results']['meta_tags'] = metas
            data['results']['titulo'] = soup.title.string if soup.title else '?'
    except Exception as e:
        data['results']['error'] = str(e)
    _save_datum(f'metadata_{url[:50]}', data)
    return data

def _recon_render_js(url):
    """Renders the page with a headless browser -- sees what loads via JS, screenshot included."""
    data = {'type':'render_js','target':url,'results':{}}
    if not url.startswith(('http://','https://')):
        url = 'https://' + url
    if not _public_url(url):  # SSRF: chromium resolveria por su cuenta, validar IP publica antes
        data['results']['error'] = 'URL blocked (SSRF): internal/private network or disallowed scheme'
        _save_datum(f'render_{url[:50]}', data)
        return data
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        data['results']['error'] = 'Missing playwright -- install with: pip install playwright && playwright install chromium'
        _save_datum(f'render_{url[:50]}', data)
        return data
    shots_dir = os.path.join(STATIC_DIR, 'screenshots')
    os.makedirs(shots_dir, exist_ok=True)
    nombre_img = f"{hashlib.md5(url.encode()).hexdigest()[:10]}.png"
    ruta_img = os.path.join(shots_dir, nombre_img)
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page(viewport={'width':1280,'height':900})
            page.goto(url, timeout=20000, wait_until='networkidle')
            data['results']['titulo'] = page.title()
            html_render = page.content()
            page.screenshot(path=ruta_img, full_page=False)
            browser.close()
        data['results']['screenshot'] = f'/static/screenshots/{nombre_img}'
        data['results']['emails_en_render'] = list(set(re.findall(
            r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', html_render)))[:15]
        data['results']['tamano_html_render'] = len(html_render)
    except Exception as e:
        data['results']['error'] = f'Render error: {e}'
    _save_datum(f'render_{url[:50]}', data)
    return data

def _recon_yara_bulk(folder):
    """Scans every file in a folder with yara-rules -- only makes sense on a full PC."""
    data = {'type':'yara_bulk','target':folder,'results':{}}
    if not os.path.isdir(folder):
        data['results']['error'] = f'Not a valid folder: {folder}'
        _save_datum(f'yara_bulk_{folder}', data)
        return data
    if not _which('yara-rules'):
        data['results']['error'] = 'yara-rules is not installed'
        _save_datum(f'yara_bulk_{folder}', data)
        return data
    archivos = []
    for root, _dirs, files in os.walk(folder):
        for f in files:
            archivos.append(os.path.join(root, f))
            if len(archivos) >= 200: break
        if len(archivos) >= 200: break
    findings = []
    for archivo in archivos:
        try:
            if os.path.getsize(archivo) > 50_000_000: continue
        except OSError:
            continue
        try:
            r = subprocess.run(['yara-rules', '/etc/yara/', archivo],
                              capture_output=True, text=True, timeout=15)
            salida = (r.stdout + r.stderr).strip()
        except subprocess.TimeoutExpired:
            continue
        except Exception as _e:
            log.warning("yara error: %s", _e)
            continue
        if salida and 'no rules matched' not in salida.lower():
            findings.append({'file': archivo, 'result': salida[:500]})
            if len(findings) >= 50: break
    data['results']['total_escaneados'] = len(archivos)
    data['results']['con_coincidencias'] = findings
    _save_datum(f'yara_bulk_{folder}', data)
    return data

def _gen_wordlist(target):
    data = {'type':'wordlist','target':target,'results':{}}
    datos_osint = json.dumps(case['data'], default=str)[:3000]
    prompt = f"""Based on the OSINT data collected about "{target}", generate a likely password wordlist.
Include variations of:
- Proper names found
- Important dates
- Company/organization
- Terms related to the target
- Common combinations (name+year, name+123, etc.)
- Leet speak of key terms

Available OSINT data:
{datos_osint}

Generate 30-50 entries. One per line. Only the passwords, no explanation."""
    wordlist = _ai(prompt).strip().split('\n')
    wordlist = [w.strip() for w in wordlist if w.strip() and len(w.strip()) >= 6]
    data['results']['wordlist'] = wordlist
    data['results']['total'] = len(wordlist)
    path = os.path.join(CASES_DIR, f'wordlist_{re.sub(r"[^a-z0-9]","_",target.lower())}.txt')
    with open(path,'w') as f:
        f.write('\n'.join(wordlist))
    data['results']['file'] = path
    _save_datum(f'wordlist_{target}', data)
    return data

def _sim_scenario(target):
    datos_osint = json.dumps(case['data'], default=str)[:3500]
    prompt = f"""OSINT collected on "{target}". Generate ethical pentesting scenario:

1. ENTRY VECTORS identified (with evidence from data)
2. PROBABLE KILL CHAIN step by step
3. RELEVANT MITRE ATT&CK TECHNIQUES (with IDs)
4. TOP 3 MOST CRITICAL VULNERABILITIES found
5. SPECIFIC COUNTERMEASURES for each vector
6. NEXT ACTIVE RECONNAISSANCE STEPS

Data: {datos_osint}"""
    return _ai(prompt)

def _sim_surface(target):
    datos_osint = json.dumps(case['data'], default=str)[:3500]
    prompt = f"""Attack surface map for "{target}":

1. EXPOSED ASSETS (IPs, domains, services, technologies)
2. LEAKED DATA found
3. TECHNOLOGIES with known CVEs (check versions in data)
4. WEAK CONFIGURATIONS detected
5. RISK SCORE 0-10 with justification
6. HARDENING RECOMMENDATIONS

Data: {datos_osint}"""
    return _ai(prompt)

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
        {'id':'john',         'name':'john',         'desc':'Crack hash with rockyou',               'cmd':'echo {arg} > /tmp/hash.txt && john /tmp/hash.txt --wordlist=/usr/share/wordlists/rockyou.txt', 'placeholder':'paste hash here'},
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
        {'id':'speakeasy',      'name':'speakeasy',      'desc':'Emulate malware without running',  'cmd':'speakeasy -t {arg} -o /tmp/speakeasy_out.json && cat /tmp/speakeasy_out.json', 'placeholder':'malware.exe (in ~/obsidian-samples)'},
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


def _distrobox_run(distro, tool_dict, tool_id, arg):
    """Runs a tool inside a distrobox container"""
    if not _distro_exists(distro):
        return {'error': f'The "{distro}" distrobox container is not created yet',
                'needs_distro': distro}
    tool = None
    for cat in tool_dict.values():
        for t in cat:
            if t['id'] == tool_id:
                tool = t
                break
    if not tool:
        return {'error': f'Unknown tool: {tool_id}'}
    if not _safe_target(arg):
        return {'error': 'Invalid argument: contains disallowed characters'}
    ok, motivo, arg = _tool_arg_ok(arg)   # distrobox monta $HOME: misma regla de rutas que el host
    if not ok:
        return {'error': f'Invalid argument: {motivo}'}
    cmd = tool['cmd'].replace('{arg}', arg)
    # The tool template is a shell pipeline, so bash -c is needed INSIDE the
    # container -- but distro/cmd go as separate argv, no host shell (arg was
    # already checked by _safe_target above).
    result = run_tool(['distrobox', 'enter', distro, '--', 'bash', '-c', cmd], timeout=90)
    return {'tool': tool['name'], 'cmd': cmd, 'output': result}

def _kali_run(tool_id, arg):
    """Runs a Kali tool inside the distrobox container"""
    if not _distro_exists('kali'):
        return {'error': 'The "kali" distrobox container is not created yet',
                'needs_distro': 'kali'}
    tool = None
    for cat in KALI_TOOLS.values():
        for t in cat:
            if t['id'] == tool_id:
                tool = t
                break

    if not tool:
        return {'error': f'Unknown tool: {tool_id}'}

    cmd_template = tool['cmd']
    if not _safe_target(arg):
        return {'error': 'Invalid argument: contains disallowed characters'}
    ok, motivo, arg = _tool_arg_ok(arg)
    if not ok:
        return {'error': f'Invalid argument: {motivo}'}
    cmd = cmd_template.replace('{arg}', arg)

    # bash -c runs the tool pipeline inside the container; argv keeps the host shell out.
    result = run_tool(['distrobox', 'enter', 'kali', '--', 'bash', '-c', cmd], timeout=60)
    return {
        'tool': tool['name'],
        'cmd': cmd,
        'output': result
    }

def _check_url(url):
    """Analyzes a URL with VirusTotal (if a key exists) or local heuristics"""
    data = {'type': 'url_check', 'url': url, 'results': {}}
    score = 0
    flags = []

    u = url.lower()
    dominios_legitimos = ['paypal','amazon','google','facebook','microsoft','apple','netflix','bancomer','banamex','bbva','santander']
    for marca in dominios_legitimos:
        if marca in u and marca + '.com' not in u:
            flags.append(f'Possible phishing of {marca} (brand in URL but different domain)')
            score += 30

    suspicious = ['login','secure','verify','account','update','confirm','signin','banking','wallet','password']
    for kw in suspicious:
        if kw in u:
            flags.append(f'Suspicious keyword: {kw}')
            score += 10

    if u.count('.') > 4:
        flags.append(f'Many subdomains ({u.count(".")} dots)')
        score += 15

    if any(x in u for x in ['-paypal','-amazon','-google','-apple','-microsoft']):
        flags.append('Hyphen with a known brand -- probable phishing')
        score += 40

    if re.search(r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}', u):
        flags.append('URL with a direct IP (not a domain)')
        score += 25

    if len(url) > 100:
        flags.append(f'Very long URL ({len(url)} characters)')
        score += 10

    tlds_raros = ['.xyz','.top','.gq','.ml','.cf','.tk','.pw','.cc']
    for tld in tlds_raros:
        if tld in u:
            flags.append(f'Suspicious TLD: {tld}')
            score += 20

    vt_key = os.environ.get('VT_API_KEY','')
    if vt_key:
        try:
            import base64
            url_b64 = base64.urlsafe_b64encode(url.encode()).decode().rstrip('=')
            r = SESSION.get(f'https://www.virustotal.com/api/v3/urls/{url_b64}',
                          headers={'x-apikey': vt_key}, timeout=10)
            if r.status_code == 200:
                stats = r.json().get('data',{}).get('attributes',{}).get('last_analysis_stats',{})
                malicious = stats.get('malicious', 0)
                suspicious = stats.get('suspicious', 0)
                data['results']['virustotal'] = {
                    'malicious': malicious, 'suspicious': suspicious,
                    'limpio': stats.get('undetected', 0)
                }
                if malicious > 0:
                    flags.append(f'VirusTotal: {malicious} engines flag it as MALICIOUS')
                    score += 50
        except Exception as _e: log.debug("source unavailable: %s", _e)

    try:
        domain = re.sub(r'^https?://', '', url).split('/')[0].split(':')[0]
        ip_check = socket.gethostbyname(domain)
        abuse_key = os.environ.get('ABUSEIPDB_KEY','')
        if abuse_key:
            r = SESSION.get('https://api.abuseipdb.com/api/v2/check',
                          headers={'Key': abuse_key, 'Accept': 'application/json'},
                          params={'ipAddress': ip_check, 'maxAgeInDays': 90}, timeout=8)
            if r.status_code == 200:
                d2 = r.json().get('data', {})
                ab_score = d2.get('abuseConfidenceScore', 0)
                data['results']['abuseipdb'] = {'ip': ip_check, 'abuse_score': ab_score, 'reportes': d2.get('totalReports',0)}
                if ab_score > 50:
                    flags.append(f'AbuseIPDB: IP with {ab_score}% abuse confidence')
                    score += 30
        else:
            data['results']['ip_dominio'] = ip_check
    except Exception as _e: log.debug("source unavailable: %s", _e)

    score = min(score, 100)
    nivel = 'CRITICAL' if score >= 70 else 'HIGH' if score >= 40 else 'MEDIUM' if score >= 20 else 'LOW'
    data['results']['score_phishing'] = score
    data['results']['nivel_riesgo'] = nivel
    data['results']['flags'] = flags
    _save_datum(f'url_check_{url[:50]}', data)
    return data

def _analizar_password(password):
    """Analyze password strength locally without sending it to any server"""
    data = {'type': 'password', 'results': {}}
    score = 0
    problemas = []
    puntos_fuertes = []

    long = len(password)
    if long < 8:
        problemas.append(f'Too short ({long} chars — minimum 8)')
    elif long < 12:
        puntos_fuertes.append(f'Acceptable length ({long} chars)')
        score += 10
    else:
        puntos_fuertes.append(f'Good length ({long} chars)')
        score += 20

    if re.search(r'[a-z]', password): score += 10; puntos_fuertes.append('Lowercase letters')
    else: problemas.append('No lowercase letters')
    if re.search(r'[A-Z]', password): score += 15; puntos_fuertes.append('Uppercase letters')
    else: problemas.append('No uppercase letters')
    if re.search(r'[0-9]', password): score += 10; puntos_fuertes.append('Numbers')
    else: problemas.append('No numbers')
    if re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~`]', password): score += 20; puntos_fuertes.append('Special symbols')
    else: problemas.append('No special symbols')

    comunes = ['123456','password','qwerty','abc123','111111','letmein','admin','welcome','monkey','dragon']
    if password.lower() in comunes:
        problemas.append('Password found in most common passwords list')
        score = max(0, score - 40)

    if re.search(r'(.)\1{2,}', password):
        problemas.append('Repeated characters (aaa, 111)')
        score = max(0, score - 10)

    if re.search(r'(012|123|234|345|456|567|678|789|890|abc|bcd|cde|def)', password.lower()):
        problemas.append('Obvious sequence (123, abc)')
        score = max(0, score - 10)

    charset = 0
    if re.search(r'[a-z]', password): charset += 26
    if re.search(r'[A-Z]', password): charset += 26
    if re.search(r'[0-9]', password): charset += 10
    if re.search(r'[^a-zA-Z0-9]', password): charset += 32
    import math
    entropia = round(long * math.log2(charset), 1) if charset > 0 else 0

    combinaciones = charset ** long if charset > 0 else 1
    segundos = combinaciones / 20000
    if segundos < 60: tiempo = f'{int(segundos)}s'
    elif segundos < 3600: tiempo = f'{int(segundos/60)}min'
    elif segundos < 86400: tiempo = f'{int(segundos/3600)}h'
    elif segundos < 31536000: tiempo = f'{int(segundos/86400)} days'
    else: tiempo = f'{int(segundos/31536000)} years'

    score = min(score, 100)
    nivel = 'VERY STRONG' if score >= 75 else 'STRONG' if score >= 55 else 'MEDIUM' if score >= 35 else 'WEAK'

    data['results'] = {
        'score': score, 'nivel': nivel, 'longitud': long,
        'entropia_bits': entropia, 'tiempo_crackeo': tiempo,
        'puntos_fuertes': puntos_fuertes, 'problemas': problemas
    }
    return data

def _cve_correlation(tecnologias):
    prompt = f"""For the following technologies found in OSINT, list the most critical known CVEs:
{tecnologias}

For each technology:
- CVE ID
- Severity (CVSS)
- Brief description
- Whether it is remotely exploitable

Only real, documented CVEs."""
    return _ai(prompt)

def _analizar_todo():
    if not case['data']:
        return 'No data collected yet.'
    datos_str = json.dumps(case['data'], default=str)[:4500]
    prompt = f"""Full OSINT intelligence analysis on "{case.get('target','?')}":

1. EXECUTIVE SUMMARY (3 lines max)
2. CRITICAL FINDINGS [!]
3. CONNECTIONS AND PATTERNS in the data
4. COMPLETE TARGET PROFILE
5. SECURITY RISKS identified and prioritized
6. RECOMMENDED NEXT STEPS

Data: {datos_str}"""
    return _ai(prompt)

def _build_graph():
    """Converts case['data'] into nodes and edges for vis.js"""
    nodes = {}
    edges = []
    eid   = [0]

    COLORES = {
        'target':   '#d99a4e',
        'domain':    '#5b9bd5',
        'subdomain': '#7fb8d9',
        'ip':         '#d9564b',
        'email':      '#6fae7c',
        'user':    '#cc9a3c',
        'platform': '#c17a52',
        'org':        '#b07a9e',
        'country':       '#7a85b0',
        'bucket':     '#d9564b',
        'repo':       '#d99a4e',
        'cve':        '#d9564b',
        'subdominio_vuln': '#d9564b',
        'tech':       '#5fa8a0',
    }

    def nid(val):
        return hashlib.md5(str(val).encode()).hexdigest()[:10]

    def add_node(id_, label, grupo, title='', size=20):
        label = str(label) if label is not None else '?'
        if id_ not in nodes:
            nodes[id_] = {
                'id': id_, 'label': label[:30], 'title': title or label,
                'group': grupo, 'color': COLORES.get(grupo,'#8b8b98'),
                'size': size, 'font': {'color':'#e8e8ee','size':11}
            }

    def add_edge(src, dst, label=''):
        eid[0] += 1
        edges.append({'id': eid[0], 'from': src, 'to': dst,
                      'label': label, 'color': '#3a3a46',
                      'font': {'color':'#8b8b98','size':9}})

    obj = case.get('target') or '?'
    obj_id = nid(obj)
    add_node(obj_id, obj, 'target', f'Target: {obj}', size=35)

    for key, value in case['data'].items():
        if not isinstance(value, dict): continue
        res = value.get('results', {})
        type = value.get('type', '')

        if type == 'domain':
            dom = value.get('target','')
            dom_id = nid('dom_'+dom)
            add_node(dom_id, dom, 'domain', f'Domain: {dom}', size=28)
            add_edge(obj_id, dom_id, 'domain')

            for ip in re.findall(r'\d+\.\d+\.\d+\.\d+', str(res.get('dns',{}).get('A',''))):
                iid = nid('ip_'+ip)
                add_node(iid, ip, 'ip', f'IP: {ip}')
                add_edge(dom_id, iid, 'A')

            for sub in res.get('subdominios',[])[:15]:
                sid = nid('sub_'+sub)
                add_node(sid, sub, 'subdomain', f'Subdomain: {sub}')
                add_edge(dom_id, sid, 'subdomain')

            for email in res.get('emails',[])[:10]:
                eid2 = nid('mail_'+email)
                add_node(eid2, email, 'email', f'Email: {email}')
                add_edge(dom_id, eid2, 'email')

            for h, v2 in res.get('tecnologias',{}).items():
                tid = nid('tech_'+v2)
                add_node(tid, v2[:20], 'tech', f'{h}: {v2}')
                add_edge(dom_id, tid, h.lower())

        elif type == 'passivedns':
            dom = value.get('target','')
            dom_id = nid('dom_'+dom)
            add_node(dom_id, dom, 'domain', f'Domain: {dom}', size=28)
            for h in res.get('history', [])[:15]:
                ip_h = h.get('ip')
                if not ip_h: continue
                iid3 = nid('ip_'+ip_h)
                add_node(iid3, ip_h, 'ip', f'historical IP ({h.get("date","?")})')
                add_edge(dom_id, iid3, f'resolved {h.get("date","?")}')

        elif type == 'ip':
            ip = value.get('target','')
            iid = nid('ip_'+ip)
            add_node(iid, ip, 'ip', f'IP: {ip}', size=25)
            add_edge(obj_id, iid, 'ip')
            geo = res.get('geo',{})
            if geo.get('country'):
                cid = nid('pais_'+geo['country'])
                add_node(cid, geo['country'], 'country', f"Country: {geo['country']}")
                add_edge(iid, cid, 'location')
            if geo.get('org'):
                oid2 = nid('org_'+geo['org'])
                add_node(oid2, geo['org'][:25], 'org', f"Org: {geo['org']}")
                add_edge(iid, oid2, 'org')
            if res.get('ptr'):
                pid = nid('ptr_'+res['ptr'])
                add_node(pid, res['ptr'][:25], 'domain', f"PTR: {res['ptr']}")
                add_edge(iid, pid, 'PTR')

        elif type == 'favicon':
            dom = value.get('target','')
            for m in res.get('relacionados', [])[:15]:
                ip_f = m.get('ip')
                if not ip_f: continue
                iid2 = nid('favinfra_'+ip_f)
                org = m.get('org') or '?'
                add_node(iid2, ip_f, 'ip', f"Same favicon as {dom} -- {org}", size=22)
                add_edge(obj_id, iid2, 'shared favicon')

        elif type == 'user':
            user = value.get('target','')
            uid = nid('user_'+user)
            add_node(uid, '@'+user, 'user', f'User: {user}', size=28)
            add_edge(obj_id, uid, 'user')
            for p in res.get('plataformas',[]) + res.get('maigret',[]):
                plat = p.get('platform','?')
                pid2 = nid('plat_'+plat+user)
                add_node(pid2, plat, 'platform', p.get('url',''))
                add_edge(uid, pid2, 'profile')
            gh = res.get('github',{})
            if gh.get('email') and gh['email'] != 'hidden':
                eid3 = nid('mail_'+gh['email'])
                add_node(eid3, gh['email'], 'email', f"GitHub email: {gh['email']}")
                add_edge(uid, eid3, 'email')
            for repo in res.get('github_repos',[])[:5]:
                rid = nid('repo_'+repo['name'])
                add_node(rid, repo['name'][:20], 'repo', f"⭐{repo['stars']} {repo['lenguaje']}")
                add_edge(uid, rid, 'repo')

        elif type == 'email':
            email = value.get('target','')
            eid4 = nid('mail_'+email)
            add_node(eid4, email, 'email', f'Email: {email}', size=25)
            add_edge(obj_id, eid4, 'email')
            sec = res.get('email_sec',{})
            if sec.get('spoofable'):
                sid2 = nid('spoof_'+email)
                add_node(sid2, '⚠ Spoofable', 'cve', 'Domain vulnerable to spoofing')
                add_edge(eid4, sid2, 'risk')
            for breach in res.get('hibp_breaches',[])[:5]:
                bid = nid('breach_'+breach)
                add_node(bid, breach, 'cve', f'Breach: {breach}')
                add_edge(eid4, bid, 'leaked in')

        elif type == 'buckets':
            for bucket in res.get('buckets',[]):
                bid2 = nid('bucket_'+bucket['bucket'])
                label = ('🔓 ' if bucket['public'] else '🔒 ') + bucket['bucket']
                add_node(bid2, label, 'bucket', bucket['url'])
                add_edge(obj_id, bid2, 'bucket')

        elif type == 'subdomain_takeover':
            for v2 in res.get('vulnerables',[]):
                vid = nid('vuln_'+v2['subdomain'])
                add_node(vid, '💀 '+v2['subdomain'][:20], 'subdominio_vuln',
                         f"Takeover via {v2['service']}: {v2['status']}")
                add_edge(obj_id, vid, 'takeover')

        elif type == 'typosquatting':
            for dom2 in res.get('registered',[]):
                tid2 = nid('typo_'+dom2['domain'])
                add_node(tid2, '🎭 '+dom2['domain'], 'subdomain',
                         f"IP: {dom2['ip']}")
                add_edge(obj_id, tid2, 'typosquat')

        elif type == 'github_secrets':
            for h in res.get('findings',[])[:8]:
                hid = nid('secret_'+h['repo']+h['type'])
                add_node(hid, f"🔑 {h['type']}", 'cve',
                         f"{h['repo']} @{h['commit']}: {h['value']}")
                add_edge(obj_id, hid, 'exposed secret')

    return {
        'nodes': list(nodes.values()),
        'edges': edges,
        'stats': {
            'nodos': len(nodes),
            'conexiones': len(edges),
            'target': obj
        }
    }



def _darkweb_search(query):
    data = {'type': 'darkweb', 'target': query, 'results': {}}

    try:
        r = SESSION.get(f'https://ahmia.fi/search/?q={requests.utils.quote(query)}', timeout=12)
        results = []
        for match in re.finditer(r'<h4[^>]*><a href="([^"]+)"[^>]*>([^<]+)</a></h4>.*?<p[^>]*>([^<]*)</p>',
                                  r.text, re.DOTALL):
            results.append({'url': match.group(1), 'titulo': match.group(2).strip(),
                               'description': match.group(3).strip()[:200]})
        data['results']['ahmia'] = results[:15]
    except Exception as e:
        data['results']['ahmia_error'] = str(e)

    try:
        r = SESSION.get(f'https://psbdmp.ws/api/v3/search/{requests.utils.quote(query)}', timeout=8)
        if r.status_code == 200:
            pastes = r.json().get('data', [])[:10]
            data['results']['pastes'] = [{'id': p.get('id'), 'title': p.get('title','?'),
                                               'url': f"https://pastebin.com/{p.get('id')}"} for p in pastes]
    except Exception as _e: log.debug("source unavailable: %s", _e)

    try:
        r = SESSION.post('https://2.intelx.io/intelligent/search',
            json={'term': query, 'maxresults': 10, 'media': 0, 'sort': 2, 'terminate': []},
            headers={'x-key': 'PUBLIC'}, timeout=10)
        if r.status_code == 200:
            data['results']['intelx_id'] = r.json().get('id','')
    except Exception as _e: log.debug("source unavailable: %s", _e)

    _save_datum(f'darkweb_{query}', data)
    return data


NETLAS_KEY = os.environ.get('NETLAS_API_KEY', '')

def _netlas_search(query):
    data = {'type': 'netlas', 'target': query, 'results': {}}
    if not NETLAS_KEY:
        data['results']['nota'] = 'Add a free Netlas API key (50 searches/day at netlas.io) for infrastructure search'
        _save_datum(f'netlas_{query}', data)
        return data
    try:
        r = SESSION.get('https://app.netlas.io/api/responses/',
                       params={'q': query, 'fields': 'ip,host,port,protocol,geo,whois'},
                       headers={'Authorization': f'Bearer {NETLAS_KEY}'}, timeout=15)
        d = r.json()
        items = d.get('items', [])
        data['results']['total'] = len(items)
        data['results']['matches'] = [{
            'ip': it.get('data',{}).get('ip'),
            'host': it.get('data',{}).get('host'),
            'port': it.get('data',{}).get('port'),
            'protocolo': it.get('data',{}).get('protocol'),
            'country': (it.get('data',{}).get('geo') or {}).get('country_name'),
            'org': (it.get('data',{}).get('whois') or {}).get('org'),
        } for it in items[:10]]
    except Exception as e:
        data['results']['error'] = str(e)
    _save_datum(f'netlas_{query}', data)
    return data


SHODAN_KEY = os.environ.get('SHODAN_API_KEY', '')

def _shodan_search(query):
    data = {'type': 'shodan', 'target': query, 'results': {}}
    if not SHODAN_KEY:
        try:
            r = SESSION.get(f'https://search.censys.io/api/v1/search/ipv4?q={requests.utils.quote(query)}&fields=ip,ports,autonomous_system.name,location.country',
                          timeout=10)
            if r.status_code == 200:
                d = r.json()
                data['results']['censys'] = d.get('results', [])[:10]
            else:
                r2 = SESSION.get(f'https://internetdb.shodan.io/{query}', timeout=8)
                if r2.status_code == 200:
                    data['results']['internetdb'] = r2.json()
                else:
                    data['results']['nota'] = 'Add a Shodan API key (free at shodan.io) for full search results'
        except Exception as e:
            try:
                r2 = SESSION.get(f'https://internetdb.shodan.io/{query}', timeout=8)
                if r2.status_code == 200:
                    data['results']['internetdb'] = r2.json()
                else:
                    data['results']['nota'] = 'Add Shodan API key for full search results'
            except Exception as e2:
                data['results']['error'] = f'Shodan unavailable: {e2}. (With a free API key at shodan.io you get full search.)'
        ips = []
        for module in case['data'].values():
            if isinstance(module, dict):
                res = module.get('results', {})
                for k, v in res.items():
                    if 'dns' in k.lower() or 'ip' in k.lower():
                        encontradas = re.findall(r'\d+\.\d+\.\d+\.\d+', str(v))
                        ips.extend(encontradas)
        ips = list(set(ips))[:5]
        banners = {}
        for ip in ips:
            # nc -v writes the banner to stderr, so keep it merged (no discard).
            out = '\n'.join(run_tool(['nc', '-w2', '-z', '-v', ip, port], timeout=4)
                            for port in ('80', '443', '22'))
            banners[ip] = out[:300]
        data['results']['banners'] = banners
    else:
        try:
            r = SESSION.get(f'https://api.shodan.io/shodan/host/search?key={SHODAN_KEY}&query={requests.utils.quote(query)}', timeout=10)
            d = r.json()
            data['results']['total'] = d.get('total', 0)
            data['results']['matches'] = [{
                'ip': m.get('ip_str'), 'port': m.get('port'),
                'org': m.get('org'), 'country': m.get('location',{}).get('country_name'),
                'banner': m.get('data','')[:200]
            } for m in d.get('matches', [])[:10]]
        except Exception as e:
            data['results']['error'] = str(e)
    _save_datum(f'shodan_{query}', data)
    return data

def _shodan_ip(ip):
    data = {'type': 'shodan_ip', 'target': ip, 'results': {}}
    if not SHODAN_KEY:
        out = run_tool(['nmap','-sV','-T4','--top-ports','50',ip], timeout=60)
        data['results']['nmap_full'] = out
    else:
        try:
            r = SESSION.get(f'https://api.shodan.io/shodan/host/{ip}?key={SHODAN_KEY}', timeout=10)
            d = r.json()
            data['results'] = {
                'org': d.get('org'), 'country': d.get('country_name'),
                'ports': d.get('ports', []),
                'vulns': list(d.get('vulns', {}).keys()),
                'servicios': [{'port': s.get('port'), 'banner': s.get('data','')[:150]}
                              for s in d.get('data', [])[:10]]
            }
        except Exception as e:
            data['results']['error'] = str(e)
    _save_datum(f'shodan_ip_{ip}', data)
    return data


def _build_timeline():
    eventos = []
    DATE_PATTERNS = [
        r'(\d{4}-\d{2}-\d{2})',
        r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2})',
        r'(\d{2}/\d{2}/\d{4})',
        r'(\d{4}\d{2}\d{2})',
    ]
    for key, value in case['data'].items():
        text = json.dumps(value, default=str)
        type  = value.get('type', key) if isinstance(value, dict) else key
        target = value.get('target', '') if isinstance(value, dict) else ''
        for pat in DATE_PATTERNS:
            for date in re.findall(pat, text):
                try:
                    if len(date) == 8:
                        fecha_fmt = f"{date[:4]}-{date[4:6]}-{date[6:]}"
                    else:
                        fecha_fmt = date[:10]
                    dt = datetime.datetime.strptime(fecha_fmt[:10], '%Y-%m-%d')
                    eventos.append({
                        'date': fecha_fmt[:10], 'timestamp': dt.timestamp(),
                        'module': type, 'target': target,
                        'description': f'{type}: {target or key}'
                    })
                except Exception as _e: log.debug("source unavailable: %s", _e)
    for h in case.get('history', []):
        ts = h.get('ts', 0)
        eventos.append({
            'date': datetime.datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M'),
            'timestamp': ts, 'module': 'ejecucion',
            'target': h.get('key',''), 'description': f"Module run: {h.get('key','')}"
        })
    seen = set()
    unicos = []
    for e in eventos:
        k = e['date'] + e['description']
        if k not in seen:
            seen.add(k)
            unicos.append(e)
    return sorted(unicos, key=lambda x: x['timestamp'])


monitor_state = {'active': False, 'thread': None, 'alerts': [], 'target': None, 'interval': 3600}

def _monitor_loop():
    while monitor_state['active']:
        target = monitor_state['target']
        if not target:
            time.sleep(60); continue
        try:
            type = 'domain' if re.match(r'^[\w\.-]+\.[a-z]{2,}$', target) else 'person'
            if type == 'domain':
                new = _osint_domain(target)
                viejo = case['data'].get(f'dominio_{target}', {})
                if str(new) != str(viejo):
                    monitor_state['alerts'].append({
                        'ts': datetime.datetime.now().isoformat(),
                        'type': 'cambio_dominio',
                        'message': f'Change detected on {target}',
                        'new': new
                    })
        except Exception as _e: log.debug("source unavailable: %s", _e)
        time.sleep(monitor_state['interval'])

def _monitor_start(target, interval=3600):
    if monitor_state['active']: return False
    monitor_state.update({'active': True, 'target': target,
                          'interval': interval, 'alerts': []})
    t = threading.Thread(target=_monitor_loop, daemon=True)
    monitor_state['thread'] = t
    t.start()
    return True

def _monitor_stop():
    monitor_state['active'] = False

def _generate_html_report():
    name = case['name'] or f'reporte_{int(time.time())}'
    path = _safe_case_path(name, '_reporte.html') or os.path.join(CASES_DIR, f'reporte_{int(time.time())}_reporte.html')
    ts = datetime.datetime.now().strftime('%Y-%m-%d %H:%M')
    secciones = ''
    for key, value in case['data'].items():
        v = json.dumps(value, ensure_ascii=False, indent=2, default=str) if isinstance(value,(dict,list)) else str(value)
        secciones += f'<div class="section"><h2>{html.escape(key.replace("_"," ").upper())}</h2><pre>{html.escape(v[:3000])}</pre></div>'
    contenido = f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>OBSIDIAN — {html.escape(str(case.get('target','?')))}</title>
<style>body{{background:#0d0d1a;color:#cdd6f4;font-family:monospace;padding:40px}}
h1{{color:#cba6f7;letter-spacing:.2em;border-bottom:2px solid #313244;padding-bottom:12px}}
h2{{color:#89b4fa;font-size:.9rem;margin:20px 0 6px}}.meta{{color:#6c7086;margin-bottom:28px;font-size:.82rem}}
.section{{background:#1e1e2e;border:1px solid #313244;border-radius:8px;padding:14px;margin:10px 0}}
pre{{color:#a6e3a1;font-size:.78rem;white-space:pre-wrap;word-break:break-all}}
.badge{{background:#f38ba822;color:#f38ba8;padding:3px 10px;border-radius:20px;font-size:.72rem;font-weight:700}}</style>
</head><body><h1>⬛ OBSIDIAN REPORT <span class="badge">CONFIDENTIAL</span></h1>
<div class="meta"><b>Target:</b> {html.escape(str(case.get('target','?')))} | <b>Case:</b> {html.escape(name)} | <b>Generated:</b> {ts}</div>
{secciones}</body></html>"""
    with open(path,'w') as f: f.write(contenido)
    return path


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
    sz = int(size.replace('x','').split('.')[0]) if size[0].isdigit() else 192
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
    with case_lock:
        return jsonify({'caso': case['name'], 'target': case['target'],
                       'modulos': len(case['data']), 'ok': True})

@app.route('/api/case', methods=['GET','POST','DELETE'])
def api_case():
    if request.method == 'GET':
        archivos = [f[:-5] for f in os.listdir(CASES_DIR) if f.endswith('.json')]
        return jsonify({'casos': archivos, 'actual': case['name']})
    d = request.json or {}
    if request.method == 'POST':
        slug = _case_slug(d.get('name','caso1'))
        if not slug:
            return jsonify({'error':'Invalid case name'}), 400
        with case_lock:
            case.update({'name':slug, 'target':d.get('target',''),
                         'data':{}, 'history':[], 'started':datetime.datetime.now().isoformat()})
        return jsonify({'ok':True})
    if request.method == 'DELETE':
        with case_lock:
            case.update({'name':None,'target':None,'data':{},'history':[]})
        return jsonify({'ok':True})

@app.route('/api/case/save', methods=['POST'])
def api_save():
    if not case['name']: return jsonify({'error':'No active case'}), 400
    path = _safe_case_path(case['name'])
    if not path: return jsonify({'error':'Invalid case name'}), 400
    with open(path,'w') as f: json.dump(case, f, ensure_ascii=False, indent=2, default=str)
    _db_save_case(case)
    return jsonify({'ok':True, 'path':path})

@app.route('/api/find')
def api_find():
    termino = request.args.get('q','').strip()
    if not termino: return jsonify({'error':'No search term'}), 400
    return jsonify({'results': _db_find(termino)})

@app.route('/api/case/load', methods=['POST'])
def api_load():
    name = (request.json or {}).get('name','')
    path = _safe_case_path(name)
    if not path: return jsonify({'error':'Invalid case name'}), 400
    if not os.path.exists(path): return jsonify({'error':'Not found'}), 404
    with open(path) as f: data = json.load(f)
    with case_lock: case.update(data)
    return jsonify({'ok':True, 'modulos':len(case['data'])})



@app.route('/api/run', methods=['POST'])
def api_run():
    d    = request.json or {}
    mod  = d.get('module','')
    arg  = d.get('argument','').strip()
    stream = d.get('stream', False)

    MODULOS = {
        'person':    lambda: _osint_person(arg),
        'user':    lambda: _osint_user(arg),
        'domain':    lambda: _osint_domain(arg),
        'ip':         lambda: _osint_ip(arg),
        'email':      lambda: _osint_email(arg),
        'phone':   lambda: _osint_phone(arg),
        'github_sec': lambda: _recon_github_secrets(arg),
        'ssl':        lambda: _recon_ssl(arg),
        'favicon':    lambda: _recon_favicon(arg),
        'typosquatting': lambda: _recon_typosquatting(arg),
        'buckets':    lambda: _recon_buckets(arg),
        'takeover':   lambda: _recon_subdomain_takeover(arg),
        'metadata':   lambda: _recon_metadata(arg),
        'passivedns': lambda: _recon_passivedns(arg),
        'wordlist':   lambda: _gen_wordlist(arg or case.get('target','')),
        'yara_bulk':  lambda: _recon_yara_bulk(arg),
        'render_js':  lambda: _recon_render_js(arg),
        'cve':        lambda: {'type':'cve','results':{'analisis':_cve_correlation(arg)}},
        'escenario':  lambda: {'type':'escenario','results':{'analisis':_sim_scenario(arg or case.get('target',''))}},
        'surface': lambda: {'type':'surface','results':{'analisis':_sim_surface(arg or case.get('target',''))}},
        'analizar':   lambda: {'type':'analisis','results':{'analisis':_analizar_todo()}},
        'darkweb':    lambda: _darkweb_search(arg),
        'shodan':     lambda: _shodan_search(arg),
        'netlas':     lambda: _netlas_search(arg),
        'url_check':  lambda: _check_url(arg),
        'password':   lambda: _analizar_password(arg),
    }

    if mod not in MODULOS:
        return jsonify({'error': f'Unknown module: {mod}'}), 400
    if not arg and mod not in ('wordlist','escenario','surface','analizar'):
        return jsonify({'error': 'Argument required'}), 400
    if mod in _MODULE_TYPE and not _validate(arg, _MODULE_TYPE[mod]):
        return jsonify({'error': f'Invalid target: not shaped like {_MODULE_TYPE[mod]}'}), 400
    # Los modulos tipados (user/domain/ip/email/ssl/...) que van a subprocess ya se
    # validan arriba con _validate. Los freeform (person/phone/darkweb/password/...)
    # NO pasan por shell -- usan requests+quote y su salida se guarda y se renderiza
    # (ese sink XSS ya se escapa en v2.html). Lo unico que nunca es
    # legitimo en NINGUN arg y puede corromper el JSON del caso / los logs son los
    # caracteres de control: los rechazamos para todos.
    if arg and any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in arg):
        return jsonify({'error': 'Invalid target: control characters not allowed'}), 400

    def _run_stream():
        yield f"data: {json.dumps({'status':'starting','module':mod})}\n\n"
        try:
            result = MODULOS[mod]()
            yield f"data: {json.dumps({'status':'completed','result':result})}\n\n"
        except Exception as e:
            yield f"data: {json.dumps({'status':'error','message':str(e)})}\n\n"

    return Response(stream_with_context(_run_stream()),
                   mimetype='text/event-stream',
                   headers={'Cache-Control':'no-cache','X-Accel-Buffering':'no'})


@transform(input='domain', outputs=('ip',), name='dns_a',
           description='A records of the domain (dig)')
def _t_dns_a(entity, ctx):
    out = run_tool(['dig', entity.value, 'A', '+short'], timeout=10)
    for linea in out.splitlines():
        linea = linea.strip()
        if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', linea):
            ctx.emit('ip', linea, label='A')

@transform(input='ip', outputs=('domain',), name='ptr',
           description='PTR / reverse DNS (dig -x)')
def _t_ptr(entity, ctx):
    out = run_tool(['dig', '-x', entity.value, '+short'], timeout=10)
    for linea in out.splitlines():
        linea = linea.strip().rstrip('.')
        if linea and not linea.startswith(';'):
            ctx.emit('domain', linea, label='PTR')

@transform(input='url', outputs=('tech', 'person', 'url'), name='metadata',
           description='EXIF metadata as pivotable entities: GPS, device, software, author (F9)')
def _t_metadata(entity, ctx):
    if not _which('exiftool'):
        return
    try:
        r = _fetch_seguro(entity.value, timeout=10, stream=True)
    except Exception:
        return
    with tempfile.NamedTemporaryFile(delete=False, suffix='.bin') as f:
        for chunk in r.iter_content(8192):
            f.write(chunk)
            if f.tell() > 15_000_000:
                break
        fname = f.name
    try:
        out = run_tool(['exiftool', fname], timeout=20)
        interesantes = {}
        for linea in out.splitlines():
            if ':' not in linea:
                continue
            k, v = (x.strip() for x in linea.split(':', 1))
            if any(t in k.lower() for t in ('gps', 'author', 'creator', 'software',
                                            'camera', 'make', 'model', 'artist')):
                interesantes[k] = v[:100]
        if interesantes:
            entity.properties['metadata'] = interesantes
            from urllib.parse import quote as _q
            disp = (f"{interesantes.get('Make', '')} "
                    f"{interesantes.get('Camera Model Name') or interesantes.get('Model', '')}").strip()
            if disp:
                ctx.emit('tech', disp, label='device')
            if interesantes.get('Software'):
                ctx.emit('tech', interesantes['Software'], label='software')
            for kk in ('Author', 'Creator', 'Artist'):
                if interesantes.get(kk):
                    ctx.emit('person', interesantes[kk], label=kk.lower())
            gps = interesantes.get('GPS Position') or interesantes.get('GPS Latitude')
            if gps:
                entity.tag('has-gps')
                ctx.emit('url', f'https://www.google.com/maps/search/?api=1&query={_q(gps)}',
                           label='gps', gps=gps)
    finally:
        try:
            os.unlink(fname)
        except OSError:
            pass

@transform(input='domain', outputs=(), name='dorks',
           description='Generates useful Google dorks for the domain (files, panels, indexes, backups)')
def _t_dorks(entity, ctx):
    from urllib.parse import quote_plus
    d = entity.value
    plantillas = [
        ('Exposed files', f'site:{d} (filetype:pdf OR filetype:xls OR filetype:doc)'),
        ('Directory indexes', f'site:{d} intitle:"index of"'),
        ('Login/admin panels', f'site:{d} (inurl:login OR inurl:admin)'),
        ('Config/backups/secrets', f'site:{d} (ext:env OR ext:sql OR ext:bak OR ext:log)'),
        ('Subdomains', f'site:*.{d}'),
        ('Error messages', f'site:{d} ("stack trace" OR "sql syntax" OR "warning")'),
    ]
    entity.properties['dorks'] = [
        {'que': q, 'url': f'https://www.google.com/search?q={quote_plus(query)}'}
        for q, query in plantillas]

@transform(input='wallet', outputs=(), name='wallet_balance',
           description='Balance and activity of a BTC wallet (blockchain.info, keyless)')
def _t_wallet_balance(entity, ctx):
    if not re.fullmatch(r'[a-zA-Z0-9]{20,90}', entity.value):
        return
    try:
        d = SESSION.get(f'https://blockchain.info/rawaddr/{entity.value}?limit=0', timeout=10).json()
        entity.properties['btc_balance'] = round(d.get('final_balance', 0) / 1e8, 8)
        entity.properties['btc_tx'] = d.get('n_tx', 0)
        entity.properties['btc_recibido'] = round(d.get('total_received', 0) / 1e8, 8)
        if d.get('n_tx'):
            entity.tag('active-wallet')
    except Exception as _e:
        log.debug("wallet_balance unavailable: %s", _e)

@transform(input='domain', outputs=('hash',), name='favicon_hash',
           description='mmh3 hash of the favicon -- pivotable node for Shodan/FOFA (F8)')
def _t_favicon_hash(entity, ctx):
    try:
        import mmh3
        import codecs
    except ImportError:
        return
    try:
        r = _fetch_seguro(f'https://{entity.value}/favicon.ico', timeout=8, stream=False)
        if r.status_code != 200 or not r.content:
            return
        h = mmh3.hash(codecs.encode(r.content, 'base64'))
        entity.properties['favicon_hash'] = h
        ctx.emit('hash', str(h), label='favicon', hash_type='favicon')
    except Exception as _e:
        log.debug("favicon_hash unavailable: %s", _e)

def _pivot_ips(campos):
    """Searches FOFA + Shodan by unified `campos` and returns the set of matching
    IPs. Basis of the pivots (favicon, cert). Free cross-engine dedup (set)."""
    ips = set()
    cred = _rotating_key('fofa') or os.environ.get('FOFA_KEY', '')
    if cred and ':' in cred:
        email, key = cred.split(':', 1)
        try:
            qb = base64.b64encode(_motor_query('fofa', campos).encode()).decode()
            r = SESSION.get('https://fofa.info/api/v1/search/all',
                            params={'email': email, 'key': key, 'qbase64': qb,
                                    'fields': 'ip', 'size': 100}, timeout=12)
            d = r.json() or {}
            if not d.get('error'):
                for row in d.get('results', []):
                    ips.add(row[0] if isinstance(row, list) else row)
        except Exception as _e:
            log.debug("pivote fofa: %s", _e)
    skey = _rotating_key('shodan') or os.environ.get('SHODAN_API_KEY', '')
    if skey:
        try:
            r = SESSION.get('https://api.shodan.io/shodan/host/search',
                            params={'key': skey, 'query': _motor_query('shodan', campos)}, timeout=12)
            for m in (r.json() or {}).get('matches', []):
                if m.get('ip_str'):
                    ips.add(m['ip_str'])
        except Exception as _e:
            log.debug("pivote shodan: %s", _e)
    return ips

# A default framework favicon (nginx/Apache/WordPress welcome page) is served by
# thousands of unrelated hosts, so pivoting on it floods the graph with noise (trans
# #11). We don't ship a hash denylist (couldn't verify one offline without fabricating
# it); instead we use the signal we CAN compute -- the breadth of the result: a pivot
# that matches more than this many hosts is almost certainly a non-distinctive icon.
_FAVICON_PIVOT_MAX = 50

@transform(input='hash', outputs=('ip',), name='favicon_pivot', requires_key=True,
           description='Enumerates IPs serving this favicon (FOFA/Shodan) -- without touching the target (F8)')
def _t_favicon_pivot(entity, ctx):
    if entity.properties.get('hash_type') != 'favicon':
        return
    ips = _pivot_ips({'favicon': entity.value})
    if len(ips) > _FAVICON_PIVOT_MAX:
        # too common to be a reliable pivot: flag it instead of flooding the graph
        entity.tag('common-favicon')
        entity.properties['pivot_skipped'] = (
            f'{len(ips)} hosts -- favicon too common (likely a default framework icon), '
            'not a reliable pivot')
        return
    for ip in ips:
        ctx.emit('ip', ip, label='same-favicon')

@transform(input='domain', outputs=('subdomain',), name='wayback',
           description='Historical snapshot + old subdomains of the domain (Wayback Machine)')
def _t_wayback(entity, ctx):
    try:
        snap = ((SESSION.get(f'http://archive.org/wayback/available?url={entity.value}', timeout=8).json()
                 .get('archived_snapshots', {}) or {}).get('closest', {}))
        if snap.get('available'):
            entity.properties['wayback_since'] = (snap.get('timestamp', '') or '')[:8]
            entity.properties['wayback_url'] = snap.get('url')
            entity.tag('archived')
    except Exception as _e:
        log.debug("wayback available: %s", _e)
    try:
        rows = SESSION.get('http://web.archive.org/cdx/search/cdx',
                            params={'url': f'*.{entity.value}', 'output': 'json', 'limit': 300,
                                    'collapse': 'urlkey', 'fl': 'original'}, timeout=15).json()
        seen = set()
        for fila in (rows[1:] if isinstance(rows, list) else []):
            host = (urlparse(fila[0] if isinstance(fila, list) else fila).hostname or '').lstrip('*.')
            if host.endswith(entity.value) and host != entity.value and host not in seen:
                seen.add(host)
                ctx.emit('subdomain', host, label='historical (wayback)')
    except Exception as _e:
        log.debug("wayback cdx: %s", _e)

@transform(input='domain', outputs=('subdomain', 'ip'), name='subdomains_ht',
           description='Subdomains (+ their IP) via HackerTarget hostsearch (keyless)')
def _t_subdomains_ht(entity, ctx):
    # Fallo de red / HTTP malo -> propaga -> runner marca 'error'. La quota keyless
    # agotada ('API count exceeded') es un fallo de la fuente, NO 'objetivo limpio':
    # tambien se eleva para que la UI no lo pinte como 0 resultados autoritativos.
    r = SESSION.get(f'https://api.hackertarget.com/hostsearch/?q={entity.value}', timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'HackerTarget HTTP {r.status_code}')
    text = r.text
    if 'API count exceeded' in text:
        raise RuntimeError('HackerTarget: quota keyless agotada (API count exceeded)')
    if 'error' in text.lower():
        return   # host invalido / sin registros -> genuinamente vacio
    for linea in text.splitlines()[:150]:
        if ',' not in linea:
            continue
        sub, ip = (x.strip() for x in linea.split(',', 1))
        if not sub.endswith(entity.value) or sub == entity.value:
            continue
        sub_ent = ctx.emit('subdomain', sub, label='subdomain')
        if sub_ent and re.fullmatch(r'\d+\.\d+\.\d+\.\d+', ip):
            ip_ent = ctx.store.create('ip', ip, sources={'subdomains_ht'})
            ip_ent.note_provenance('subdomains_ht', input_id=sub_ent.id)
            ctx.store.relate(sub_ent, ip_ent, 'A')

@transform(input='domain', outputs=('subdomain',), name='crtsh',
           description='Subdomains from crt.sh (Certificate Transparency)')
def _t_crtsh(entity, ctx):
    # NO atrapamos el fallo de la fuente: si crt.sh esta baneado/caido (429, 5xx,
    # pagina de error HTML), dejamos propagar la excepcion para que el runner lo
    # marque status='error' ("la fuente fallo") y no como 'empty' ("objetivo
    # limpio"). Un 200 con JSON vacio SI es objetivo limpio (0 emits -> 'empty').
    r = SESSION.get(f'https://crt.sh/?q=%.{entity.value}&output=json', timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'crt.sh HTTP {r.status_code} (posible rate-limit/baneo)')
    if 'json' not in r.headers.get('Content-Type', '').lower():
        raise RuntimeError('crt.sh no respondio JSON (pagina de error/mantenimiento)')
    seen = set()
    for cert in r.json():   # JSON invalido -> ValueError -> runner lo marca 'error'
        for s in cert.get('name_value', '').split('\n'):
            s = s.strip().lstrip('*.')
            if s.endswith(entity.value) and s != entity.value and s not in seen:
                seen.add(s)
                ctx.emit('subdomain', s, label='subdomain')

@transform(input='domain', outputs=('subdomain',), name='ct_certspotter',
           description='Subdomains from Certificate Transparency (certspotter, keyless)')
def _t_ct_certspotter(entity, ctx):
    try:
        data = SESSION.get('https://api.certspotter.com/v1/issuances',
                           params={'domain': entity.value, 'include_subdomains': 'true',
                                   'expand': 'dns_names'}, timeout=12).json()
        if not isinstance(data, list):
            return
        seen = set()
        for cert in data:
            for name in cert.get('dns_names', []):
                name = name.lstrip('*.')
                if name.endswith(entity.value) and name != entity.value and name not in seen:
                    seen.add(name)
                    ctx.emit('subdomain', name, label='subdomain')
    except Exception as _e:
        log.debug("certspotter unavailable: %s", _e)

@transform(input='domain', outputs=('subdomain', 'ip'), name='rapiddns',
           description='Subdomains (+ their IP) from RapidDNS.io passive DNS (keyless)')
def _t_rapiddns(entity, ctx):
    # Fallo de red / HTTP malo propaga -> runner lo marca 'error' en vez de pintar
    # 0 subdominios como objetivo limpio. Un 200 sin filas SI es vacio.
    r = SESSION.get(f'https://rapiddns.io/subdomain/{entity.value}?full=1', timeout=15)
    if r.status_code != 200:
        raise RuntimeError(f'RapidDNS HTTP {r.status_code}')
    html_txt = r.text
    seen = set()
    for row in html_txt.split('<tr')[1:]:
        cells = re.findall(r'<td[^>]*>(.*?)</td>', row, re.S)
        if len(cells) < 2:
            continue
        sub = re.sub(r'<[^>]+>', '', cells[0]).strip().lower().lstrip('*.')
        ip = re.sub(r'<[^>]+>', '', cells[1]).strip()
        if not sub.endswith(entity.value) or sub == entity.value or sub in seen:
            continue
        seen.add(sub)
        sub_ent = ctx.emit('subdomain', sub, label='subdomain (rapiddns)')
        if sub_ent and re.fullmatch(r'\d+\.\d+\.\d+\.\d+', ip):
            ip_ent = ctx.store.create('ip', ip, sources={'rapiddns'})
            ip_ent.note_provenance('rapiddns', input_id=sub_ent.id)
            ctx.store.relate(sub_ent, ip_ent, 'A')
        if len(seen) >= 200:
            break

@transform(input='domain', outputs=('url',), name='wayback_urls',
           description='Historical URLs/endpoints of the domain (Wayback CDX) — old paths, panels, params')
def _t_wayback_urls(entity, ctx):
    try:
        rows = SESSION.get('http://web.archive.org/cdx/search/cdx',
                           params={'url': f'{entity.value}/*', 'output': 'json', 'fl': 'original',
                                   'collapse': 'urlkey', 'limit': 400}, timeout=20).json()
    except Exception as _e:
        log.debug("wayback_urls unavailable: %s", _e)
        return
    seen = set()
    for fila in (rows[1:] if isinstance(rows, list) else []):
        u = (fila[0] if isinstance(fila, list) else fila) or ''
        if not u or u in seen:
            continue
        seen.add(u)
        ctx.emit('url', u, label='historical URL')
        if len(seen) >= 300:
            break

@transform(input='asn', outputs=('netblock',), name='asn_netblocks',
           description="All IP prefixes announced by an ASN (RIPEstat) — maps an org's whole netblock")
def _t_asn_netblocks(entity, ctx):
    m = re.search(r'(?:AS)?(\d{1,10})', entity.value)
    if not m:
        return
    try:
        data = SESSION.get('https://stat.ripe.net/data/announced-prefixes/data.json',
                           params={'resource': f'AS{m.group(1)}'}, timeout=15).json()
    except Exception as _e:
        log.debug("asn_netblocks unavailable: %s", _e)
        return
    prefixes = (((data or {}).get('data') or {}).get('prefixes') or [])
    seen = set()
    for p in prefixes:
        cidr = p.get('prefix') if isinstance(p, dict) else None
        if not cidr or cidr in seen:
            continue
        seen.add(cidr)
        ctx.emit('netblock', cidr, label='announced')
        if len(seen) >= 500:
            break

@transform(input='ip', outputs=('domain',), name='reverse_ip',
           description='Other domains sharing this IP — co-hosted neighbors (reverse IP lookup, keyless)')
def _t_reverse_ip(entity, ctx):
    r = SESSION.get(f'https://api.hackertarget.com/reverseiplookup/?q={entity.value}', timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'HackerTarget HTTP {r.status_code}')
    text = r.text
    if 'API count exceeded' in text:
        raise RuntimeError('HackerTarget: quota keyless agotada (API count exceeded)')
    if 'error' in text.lower():
        return   # sin vecinos / entrada invalida -> genuinamente vacio
    seen = set()
    for line in text.splitlines():
        host = line.strip().lower().rstrip('.')
        if not host or host in seen or not re.fullmatch(r'[a-z0-9.-]+\.[a-z]{2,}', host):
            continue
        seen.add(host)
        ctx.emit('domain', host, label='co-hosted (same IP)')
        if len(seen) >= 200:
            break

@transform(input='domain', outputs=('ip',), name='otx_passivedns',
           description='Passive DNS: IPs this domain resolved to over time (AlienVault OTX, keyless)')
def _t_otx_passivedns(entity, ctx):
    try:
        data = SESSION.get(
            f'https://otx.alienvault.com/api/v1/indicators/domain/{entity.value}/passive_dns',
            timeout=15).json()
    except Exception as _e:
        log.debug("otx_passivedns unavailable: %s", _e)
        return
    seen = set()
    for rec in ((data.get('passive_dns') or []) if isinstance(data, dict) else []):
        ip = str(rec.get('address') or '').strip()
        if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', ip) and ip not in seen:
            seen.add(ip)
            ctx.emit('ip', ip, label='passive DNS (historical A)')
            if len(seen) >= 200:
                break

@transform(input='domain', outputs=('subdomain',), name='anubis_subdomains',
           description='Subdomains from the Anubis DB (jldc.me, keyless)')
def _t_anubis_subdomains(entity, ctx):
    try:
        data = SESSION.get(f'https://jldc.me/anubis/subdomains/{entity.value}', timeout=12).json()
    except Exception as _e:
        log.debug("anubis unavailable: %s", _e)
        return
    seen = set()
    for s in (data if isinstance(data, list) else []):
        s = str(s).strip().lower().lstrip('*.')
        if s.endswith(entity.value) and s != entity.value and s not in seen:
            seen.add(s)
            ctx.emit('subdomain', s, label='subdomain (anubis)')
            if len(seen) >= 300:
                break

@transform(input='ip', outputs=('country', 'org', 'asn'), name='geo_ip',
           description='Geolocation and network info of the IP, incl. lat/lon for the map (ip-api.com)')
def _t_geo_ip(entity, ctx):
    d = _ipapi_get(entity.value)   # caché TTL; un fallo de fuente se propaga (trans #3)
    if d.get('status') != 'success':
        return  # la fuente respondió pero el IP no tiene geo (reservado/privado): vacío real
    # store real coordinates on the IP itself so the map can plot it precisely
    if isinstance(d.get('lat'), (int, float)) and isinstance(d.get('lon'), (int, float)):
        entity.properties['lat'] = d['lat']
        entity.properties['lon'] = d['lon']
    if d.get('city'):
        entity.properties['city'] = d['city']
    if d.get('country'):
        entity.properties['country'] = d['country']
        ctx.emit('country', d['country'], label='location')
    org = d.get('org') or d.get('isp')
    if org:
        ctx.emit('org', org, label='org')
    if d.get('as'):
        ctx.emit('asn', d['as'], label='asn')

@transform(input='user', outputs=('platform',), name='sherlock',
           description='User accounts across 400+ platforms (Sherlock)')
def _t_sherlock(entity, ctx):
    if not _which('sherlock'):
        return
    out = run_tool(['sherlock', entity.value, '--timeout', '5', '--print-found', '--no-color'], timeout=150)
    for linea in out.splitlines():
        m = re.match(r'\[\+\]\s*(.+?):\s*(https?://\S+)', linea.strip())
        if m:
            ctx.emit('platform', m.group(1).strip(), label='profile', url=m.group(2).strip())

@transform(input='user', outputs=('email', 'repo'), name='github_user',
           description='User email and public repos on GitHub')
def _t_github(entity, ctx):
    try:
        gh = SESSION.get(f'https://api.github.com/users/{entity.value}', timeout=8).json()
        if not gh.get('login'):
            return
        if gh.get('email') and gh['email'] != 'hidden':
            ctx.emit('email', gh['email'], label='github email')
        repos = SESSION.get(f'https://api.github.com/users/{entity.value}/repos'
                            '?per_page=10&sort=updated', timeout=8)
        if repos.status_code == 200:
            for repo in repos.json():
                if repo.get('name'):
                    ctx.emit('repo', repo['name'], label='repo',
                               lenguaje=repo.get('language'), stars=repo.get('stargazers_count'))
    except Exception as _e:
        log.debug("github_usuario unavailable: %s", _e)

@transform(input='ip', outputs=('port',), name='ports',
           description='Open ports and services (nmap top-20)')
def _t_ports(entity, ctx):
    if not _which('nmap'):
        return
    out = run_tool(['nmap', '-T4', '--top-ports', '20', '-sV', '--open', entity.value], timeout=60)
    for linea in out.splitlines():
        if '/tcp' not in linea and '/udp' not in linea:
            continue
        parts = linea.split()
        num = parts[0].split('/')[0] if parts else ''
        if not num.isdigit():
            continue
        service = parts[2] if len(parts) > 2 else '?'
        ctx.emit('port', f'{entity.value}:{num}', label='open', service=service)

@transform(input='ip', outputs=('port', 'tech'), name='deep_scan',
           description='Deep nmap: top-1000 ports + service/version + default NSE scripts (-sV -sC). '
                       'Emits detected services as tech (pivots to CVEs). Aim ONLY at hosts you are authorized to scan')
def _t_deep_scan(entity, ctx):
    if not _which('nmap'):
        return
    out = run_tool(['nmap', '-T4', '-sV', '-sC', '--top-ports', '1000', '--open', entity.value], timeout=300)
    for line in out.splitlines():
        if '/tcp' not in line and '/udp' not in line:
            continue
        parts = line.split()
        num = parts[0].split('/')[0] if parts else ''
        if not num.isdigit():
            continue
        service = parts[2] if len(parts) > 2 else '?'
        version = ' '.join(parts[3:]).strip() if len(parts) > 3 else ''
        ctx.emit('port', f'{entity.value}:{num}', label='open', service=service, version=version)
        if len(parts) > 3 and re.match(r'^[A-Za-z]', parts[3]):
            ctx.emit('tech', parts[3], label='service')

@transform(input='ip', outputs=('port', 'cve', 'domain', 'subdomain', 'tech'), name='internetdb',
           description='Passive exposure from Shodan InternetDB: open ports, CVEs and hostnames -- no packets sent, keyless (mass-scan data for free)')
def _t_internetdb(entity, ctx):
    ip = entity.value
    # H4: 404 = sin datos para la IP (empty legitimo); 429/5xx = fallo -> error.
    r = SESSION.get(f'https://internetdb.shodan.io/{ip}', timeout=10)
    if r.status_code == 404:
        return
    if r.status_code != 200:
        raise RuntimeError(f'InternetDB HTTP {r.status_code} -- no pudimos comprobar')
    d = r.json() or {}
    if not isinstance(d, dict) or d.get('detail'):
        return
    for p in d.get('ports') or []:
        ctx.emit('port', f'{ip}:{p}', label='internetdb')
    for v in d.get('vulns') or []:
        ctx.emit('cve', str(v), label='internetdb')
    for h in d.get('hostnames') or []:
        ctx.emit('subdomain' if str(h).count('.') >= 2 else 'domain', str(h), label='ptr')
    for c in d.get('cpes') or []:
        seg = [x for x in str(c).replace('cpe:/', '').replace('cpe:2.3:', '').split(':') if x and len(x) > 1]
        if seg and seg[0] in ('a', 'o', 'h'):
            seg = seg[1:]
        name = ' '.join(dict.fromkeys(seg[:2])) if seg else ''
        if name:
            ctx.emit('tech', name, label='cpe')
    for t in d.get('tags') or []:
        entity.tags.add(str(t))


@transform(input='ip', outputs=('ip', 'port'), name='range_scan',
           description='Active scan of the /24 the IP belongs to: live hosts + open ports (nmap top-20). Aim ONLY at ranges you are authorized to scan')
def _t_range_scan(entity, ctx):
    if not _which('nmap'):
        return
    oct_ = entity.value.split('.')
    if len(oct_) != 4 or not all(o.isdigit() for o in oct_):
        return
    cidr = f'{oct_[0]}.{oct_[1]}.{oct_[2]}.0/24'
    out = run_tool(['nmap', '-T4', '--top-ports', '20', '--open', '-oG', '-', cidr], timeout=300)
    for linea in out.splitlines():
        if not linea.startswith('Host:') or 'Ports:' not in linea:
            continue
        m = re.match(r'Host:\s+(\S+)', linea)
        if not m:
            continue
        host_ip = m.group(1)
        host = ctx.emit('ip', host_ip, label='subnet-host')
        if host is None:
            continue
        for chunk in linea.split('Ports:')[1].split(','):
            fld = chunk.strip().split('/')
            if len(fld) >= 2 and fld[1] == 'open' and fld[0].isdigit():
                svc = fld[4] if len(fld) > 4 and fld[4] else '?'
                p = ctx.store.create('port', f'{host_ip}:{fld[0]}', properties={'service': svc})
                ctx.store.relate(host, p, 'open-port')


@transform(input='email', outputs=('platform',), name='holehe',
           description='Sites where the email is registered -- ~120 services (holehe, keyless)')
def _t_holehe(entity, ctx):
    if not _which('holehe'):
        return
    out = run_tool(['holehe', '--only-used', '--no-color', entity.value], timeout=150)
    sites = set()
    for line in out.splitlines():
        m = re.match(r'\s*\[\+\]\s+([a-zA-Z0-9.-]+\.[a-z]{2,})\s*$', line)
        if m:
            sites.add(m.group(1).lower())
    for site in sorted(sites):
        ctx.emit('platform', site, label='registered')
    if sites:
        entity.tags.add('has-accounts')


@transform(input='user', outputs=('url',), name='maigret',
           description='Profiles across 500+ sites for a username -- deeper than sherlock (maigret, keyless)')
def _t_maigret(entity, ctx):
    if not _which('maigret'):
        return
    out = run_tool(['maigret', entity.value, '--no-color', '--timeout', '10',
                    '--top-sites', '150', '-n', '30'], timeout=200)
    seen = set()
    for line in out.splitlines():
        m = re.search(r'\[\+\]\s+[^:]+:\s+(https?://\S+)', line)
        if m and m.group(1) not in seen:
            seen.add(m.group(1))
            ctx.emit('url', m.group(1), label='maigret')


@transform(input='domain', outputs=('email', 'subdomain'), name='theharvester',
           description='Emails and subdomains from public sources (theHarvester, keyless)')
def _t_theharvester(entity, ctx):
    if not _which('theHarvester'):
        return
    dom = entity.value.lower()
    out = run_tool(['theHarvester', '-d', dom, '-b', 'crtsh,duckduckgo,anubis', '-l', '100'], timeout=120)
    for em in set(re.findall(r'[\w.+-]+@[\w.-]+', out)):
        if em.lower().endswith('@' + dom) or em.lower().endswith('.' + dom):
            ctx.emit('email', em.lower(), label='harvester')
    from core.modelo import normalize as _norm
    for h in set(re.findall(r'[a-zA-Z0-9.-]+\.' + re.escape(dom), out)):
        hl = h.lower()
        if hl.endswith(dom) and _norm('subdomain', hl) != dom:
            ctx.emit('subdomain', hl, label='harvester')


@transform(input='hash', outputs=(), name='malwarebazaar', requires_key=True,
           description='Malware sample intel for a hash: family, type, tags (MalwareBazaar/abuse.ch, free key)')
def _t_malwarebazaar(entity, ctx):
    # H4: sin key o fallo de fuente -> error. query_status 'hash_not_found'/'no_results'
    # = el hash no esta catalogado (empty legitimo); otro estado != 'ok' = fallo.
    key = _rotating_key('abusech') or os.environ.get('ABUSECH_KEY', '')
    if not key:
        raise RuntimeError('MalwareBazaar requiere ABUSECH_KEY (free) -- el hash NO se comprobo')
    r = SESSION.post('https://mb-api.abuse.ch/api/v1/',
                     data={'query': 'get_info', 'hash': entity.value},
                     headers={'Auth-Key': key}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'MalwareBazaar HTTP {r.status_code}')
    d = r.json() or {}
    qs = d.get('query_status')
    if qs in ('hash_not_found', 'no_results', 'no_result'):
        return   # no catalogado -> empty legitimo
    if qs != 'ok':
        raise RuntimeError(f'MalwareBazaar query_status={qs}')
    info = (d.get('data') or [{}])[0]
    if info.get('signature'):
        entity.properties['malware'] = info['signature']
        entity.tags.add('malware')
    if info.get('file_type'):
        entity.properties['file_type'] = info['file_type']
    for t in info.get('tags') or []:
        entity.tags.add(str(t))


@transform(input='ip', outputs=(), name='threatfox', requires_key=True,
           description='Malware IOC intel for an IP: linked malware/threats (ThreatFox/abuse.ch, free key)')
def _t_threatfox(entity, ctx):
    # H4: sin key o fallo de fuente -> error. query_status 'no_result' = IOC no
    # encontrado (empty legitimo); otro estado != 'ok' = fallo.
    key = _rotating_key('abusech') or os.environ.get('ABUSECH_KEY', '')
    if not key:
        raise RuntimeError('ThreatFox requiere ABUSECH_KEY (free) -- la IP NO se comprobo')
    r = SESSION.post('https://threatfox-api.abuse.ch/api/v1/',
                     json={'query': 'search_ioc', 'search_term': entity.value},
                     headers={'Auth-Key': key}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'ThreatFox HTTP {r.status_code}')
    d = r.json() or {}
    qs = d.get('query_status')
    if qs != 'ok':
        if 'no_result' in (qs or ''):
            return   # IOC no encontrado -> empty legitimo
        raise RuntimeError(f'ThreatFox query_status={qs}')
    threats = []
    for ioc in d.get('data') or []:
        mw = ioc.get('malware_printable') or ioc.get('malware')
        if mw:
            threats.append(mw)
    if threats:
        entity.properties['threats'] = sorted(set(threats))
        entity.tags.add('malicious')


@transform(input='email', outputs=(), name='emailrep', requires_key=True,
           description='Email reputation and risk signals: breaches, malicious activity (EmailRep.io, free key)')
def _t_emailrep(entity, ctx):
    # H4: sin key o no-200 (401/429) -> error, no "reputacion desconocida" silenciosa.
    key = _rotating_key('emailrep') or os.environ.get('EMAILREP_KEY', '')
    if not key:
        raise RuntimeError('EmailRep requiere EMAILREP_KEY (free) -- el email NO se comprobo')
    r = SESSION.get(f'https://emailrep.io/{entity.value}',
                    headers={'Key': key, 'User-Agent': 'obsidian'}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'EmailRep HTTP {r.status_code} -- no pudimos comprobar')
    d = r.json() or {}
    if 'reputation' not in d:
        raise RuntimeError('EmailRep: respuesta 200 sin campo reputation')
    entity.properties['reputation'] = d.get('reputation')
    if d.get('suspicious'):
        entity.tags.add('suspicious')
    det = d.get('details') or {}
    if det.get('credentials_leaked') or det.get('data_breach'):
        entity.tags.add('leaked')
    if det.get('malicious_activity'):
        entity.tags.add('malicious')


@transform(input='domain', outputs=('ip', 'url'), name='urlscan',
           description='Public scans of the domain: resolved IPs + scanned URLs (urlscan.io, keyless)')
def _t_urlscan(entity, ctx):
    # H4: no-200 (429 rate-limit) -> error, no "sin escaneos" silencioso. Un 200 con
    # results vacio SI es vacio legitimo (dominio sin escaneos publicos).
    r = SESSION.get('https://urlscan.io/api/v1/search/',
                    params={'q': f'domain:{entity.value}', 'size': 20}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'urlscan HTTP {r.status_code} -- no pudimos comprobar')
    d = r.json() or {}
    for res in d.get('results') or []:
        page = res.get('page') or {}
        if page.get('ip'):
            ctx.emit('ip', page['ip'], label='urlscan')
        if page.get('url'):
            ctx.emit('url', page['url'], label='urlscan-scan')


@transform(input='domain', outputs=('domain',), name='dns_mx',
           description='Mail servers of the domain (MX)')
def _t_dns_mx(entity, ctx):
    out = run_tool(['dig', entity.value, 'MX', '+short'], timeout=10)
    for linea in out.splitlines():
        linea = linea.strip().rstrip('.')
        if not linea:
            continue
        host = linea.split()[-1]
        if host:
            ctx.emit('domain', host, label='MX')

@transform(input='domain', outputs=('domain',), name='dns_ns',
           description='Name servers of the domain (NS)')
def _t_dns_ns(entity, ctx):
    out = run_tool(['dig', entity.value, 'NS', '+short'], timeout=10)
    for linea in out.splitlines():
        host = linea.strip().rstrip('.')
        if host:
            ctx.emit('domain', host, label='NS')

@transform(input='email', outputs=('org',), name='email_breaches',
           description='Breaches the email appeared in (HIBP; requires a real HIBP_API_KEY)')
def _t_email_breaches(entity, ctx):
    # Sin try/except que trague: un fallo de fuente sube como 'error' (H4). En HIBP
    # un 404 = email NO comprometido (limpio legitimo); 401/429/5xx = no pudimos
    # comprobar -> jamas se pinta como "sin filtraciones".
    hibp_key = _rotating_key('hibp') or os.environ.get('HIBP_API_KEY', '')
    if not hibp_key:
        raise RuntimeError('HIBP requiere API key (configura HIBP_API_KEY) -- sin ella NO se comprobo')
    r = SESSION.get(
        f'https://haveibeenpwned.com/api/v3/breachedaccount/{requests.utils.quote(entity.value)}',
        timeout=8,
        headers={'hibp-api-key': hibp_key, 'User-Agent': 'OBSIDIAN-OSINT'})
    if r.status_code == 404:
        return   # no aparece en ninguna filtracion -> vacio legitimo
    if r.status_code != 200:
        raise RuntimeError(f'HIBP HTTP {r.status_code} -- no pudimos comprobar, NO "sin filtraciones"')
    for b in r.json():
        name = b.get('Name')
        if name:
            ctx.emit('org', name, label='leaked in')
    entity.tag('leaked')

def _pastes_github(entity):
    """Target mentions + secret indicators in public GitHub code (where credentials
    really leak). psbdmp is dead; this is the real path, but it needs a free
    GitHub token (in the vault)."""
    token = _rotating_key('github') or os.environ.get('GITHUB_TOKEN', '')
    if not token:
        return
    try:
        d = SESSION.get('https://api.github.com/search/code',
                        params={'q': f'"{entity.value}" (password OR secret OR api_key OR token)', 'per_page': 10},
                        headers={'Authorization': f'Bearer {token}', 'Accept': 'application/vnd.github+json'},
                        timeout=12).json()
        n = d.get('total_count')
        if n:
            entity.properties['github_mentions'] = n
            entity.tag('github-mentioned')
    except Exception as _e:
        log.debug("pastes_github unavailable: %s", _e)

@transform(input='domain', outputs=(), name='pastes_github',
           description='Domain mentions + secrets on GitHub (free token in the vault)')
def _t_pastes_github_dom(entity, ctx):
    _pastes_github(entity)

@transform(input='email', outputs=(), name='pastes_github_email',
           description='Email mentions in public GitHub code (free token in the vault)')
def _t_pastes_github_email(entity, ctx):
    _pastes_github(entity)

@transform(input='email', outputs=('org',), name='breaches_xon',
           description='Breaches the email appeared in (XposedOrNot, keyless)')
def _t_breaches_xon(entity, ctx):
    # H4: 404 = email no encontrado en filtraciones (limpio legitimo); otro no-200
    # = fallo de fuente -> 'error', nunca "sin filtraciones" silencioso.
    r = SESSION.get(f'https://api.xposedornot.com/v1/check-email/{requests.utils.quote(entity.value)}',
                    timeout=10)
    if r.status_code == 404:
        return
    if r.status_code != 200:
        raise RuntimeError(f'XposedOrNot HTTP {r.status_code} -- no pudimos comprobar')
    breaches = r.json().get('breaches') or []
    lista = breaches[0] if breaches and isinstance(breaches[0], list) else breaches
    for name in (lista or [])[:30]:
        if name:
            ctx.emit('org', str(name), label='leaked in')
    if lista:
        entity.tag('leaked')

@transform(input='email', outputs=(), name='stealer_hudsonrock',
           description='Did the email come from an infostealer-infected machine? (HudsonRock, keyless)')
def _t_stealer(entity, ctx):
    # H4: HudsonRock responde 200 con un mensaje "infected"/"not infected". Un no-200
    # es fallo de fuente -> 'error', no "no infectado" silencioso (falso negativo).
    r = SESSION.get('https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email',
                    params={'email': entity.value}, timeout=10)
    if r.status_code != 200:
        raise RuntimeError(f'HudsonRock HTTP {r.status_code} -- no pudimos comprobar')
    msg = (r.json() or {}).get('message', '')
    if 'infected by an info-stealer' in msg:
        entity.tag('stealer-infected')
        entity.properties['stealer'] = 'yes (HudsonRock)'

@transform(input='email', outputs=('org',), name='breaches',
           description='Breach aggregator: XposedOrNot + LeakCheck (keyless) + HIBP (if key), unified (F10 step 135)')
def _t_breaches(entity, ctx):
    # Agregador multi-fuente: toleramos que UNA fuente caiga (seguimos con las demas),
    # pero si NINGUNA respondio no se puede afirmar "sin filtraciones" -> 'error' (H4).
    # ok cuenta fuentes que respondieron de verdad (incluye "no encontrado" legitimo).
    email = entity.value
    fuentes = set()
    ok = 0
    try:   # XposedOrNot (keyless): 404 = sin filtraciones, 200 = con datos
        r = SESSION.get(f'https://api.xposedornot.com/v1/check-email/{email}', timeout=10)
        if r.status_code in (200, 404):
            ok += 1
            if r.status_code == 200:
                br = (r.json() or {}).get('breaches')
                if isinstance(br, list) and br and isinstance(br[0], list):
                    fuentes.update(b for b in br[0] if b)
    except Exception as _e:
        log.debug("breaches xon: %s", _e)
    try:   # LeakCheck public (keyless)
        r = SESSION.get('https://leakcheck.io/api/public', params={'check': email}, timeout=10)
        if r.status_code == 200:
            d = r.json() or {}
            if 'success' in d and 'error' not in d:   # respuesta valida (no error/rate-limit)
                ok += 1
                if d.get('success'):
                    for s in d.get('sources', []):
                        name = s.get('name') if isinstance(s, dict) else s
                        if name:
                            fuentes.add(name)
    except Exception as _e:
        log.debug("breaches leakcheck: %s", _e)
    hibp = _rotating_key('hibp') or os.environ.get('HIBP_API_KEY', '')
    if hibp:
        try:   # HIBP (con key): 404 = limpio, 200 = con datos
            r = SESSION.get(f'https://haveibeenpwned.com/api/v3/breachedaccount/{email}',
                            headers={'hibp-api-key': hibp, 'User-Agent': 'OBSIDIAN'}, timeout=10)
            if r.status_code in (200, 404):
                ok += 1
                if r.status_code == 200:
                    fuentes.update(b['Name'] for b in (r.json() or []) if b.get('Name'))
        except Exception as _e:
            log.debug("breaches hibp: %s", _e)
    if ok == 0:
        raise RuntimeError('ninguna fuente de breaches respondio (XON/LeakCheck/HIBP) -- '
                           'no pudimos comprobar, NO "sin filtraciones"')
    if fuentes:
        entity.tag('leaked')
        entity.properties['breaches'] = sorted(fuentes)
        for f in sorted(fuentes)[:30]:
            ctx.emit('org', f, label='breach')

@transform(input='email', outputs=('url',), name='intelx', requires_key=True,
           description='Historical leak search by selector (Intelligence X, key in vault) (F10 step 134)')
def _t_intelx(entity, ctx):
    key = _rotating_key('intelx') or os.environ.get('INTELX_KEY', '')
    if not key:
        raise RuntimeError('Intelligence X requiere INTELX_KEY -- el selector NO se comprobo')
    rs = SESSION.post('https://2.intelx.io/intelligent/search',
                      headers={'x-key': key, 'Content-Type': 'application/json'},
                      json={'term': entity.value, 'maxresults': 20, 'media': 0,
                            'sort': 2, 'terminate': []}, timeout=12)
    if rs.status_code != 200:
        raise RuntimeError(f'Intelligence X HTTP {rs.status_code} (search) -- no pudimos comprobar')
    sid = (rs.json() or {}).get('id')
    if not sid:
        return   # sin id de busqueda -> nada que recuperar (empty legitimo)
    rr = SESSION.get('https://2.intelx.io/intelligent/search/result',
                     headers={'x-key': key}, params={'id': sid}, timeout=12)
    if rr.status_code != 200:
        raise RuntimeError(f'Intelligence X HTTP {rr.status_code} (result) -- no pudimos comprobar')
    for rec in ((rr.json() or {}).get('records', []))[:20]:
        sysid = rec.get('systemid')
        if sysid:
            ctx.emit('url', f'https://intelx.io/?did={sysid}', label='intelx',
                       name=(rec.get('name') or '')[:120], bucket=rec.get('bucket', ''))

@transform(input='email', outputs=('url',), name='pastes',
           description='Paste monitoring: psbdmp + dorks to Pastebin/Ghostbin/etc (keyless) (F10 step 133)')
def _t_pastes(entity, ctx):
    from urllib.parse import quote as _q
    q = entity.value
    try:
        d = SESSION.get(f'https://psbdmp.ws/api/v3/search/{_q(q)}', timeout=8).json() or {}
        for p in (d.get('data') or [])[:10]:
            pid = p.get('id')
            if pid:
                ctx.emit('url', f'https://pastebin.com/{pid}', label='paste', source='psbdmp')
    except Exception as _e:
        log.debug("psbdmp unavailable: %s", _e)
    entity.properties['paste_searches'] = [
        f'https://www.google.com/search?q={_q(f"{q} site:{sitio}")}'
        for sitio in ('pastebin.com', 'ghostbin.com', 'rentry.co', 'justpaste.it')]

@transform(input='domain', outputs=(), name='stealer_domain',
           description='Domain exposure in stealer logs (infected employees/users, HudsonRock keyless) (F10 step 132)')
def _t_stealer_domain(entity, ctx):
    # H4: un no-200 de HudsonRock es fallo de fuente -> 'error', no "0 infectados".
    r = SESSION.get('https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain',
                    params={'domain': entity.value}, timeout=10)
    if r.status_code != 200:
        raise RuntimeError(f'HudsonRock HTTP {r.status_code} -- no pudimos comprobar')
    d = r.json() or {}
    data = d.get('data', d) or {}
    emp = data.get('employees') or data.get('total_employees') or 0
    usr = data.get('users') or data.get('total_users') or 0
    if isinstance(emp, dict):
        emp = emp.get('total', 0)
    if isinstance(usr, dict):
        usr = usr.get('total', 0)
    if emp or usr:
        entity.properties['stealer_employees'] = emp
        entity.properties['stealer_users'] = usr
        entity.tag('stealer-exposed')

def _dig_txt(name):
    """Registros TXT de `name` via dig. [] = NO hay registros (respuesta valida).
    Si dig no esta, hace timeout o no llega a ningun DNS (';; connection timed out')
    LANZA: "no pude preguntar" no es lo mismo que "no hay registro" -- confundirlos
    pintaba 'spoofable' o guardaba el texto de error como si fuera un TXT."""
    # '_' es legal en nombres DNS de servicio (_dmarc, default._domainkey): se valida
    # la forma con '_'->'x' (sigue rechazando '-' inicial / metacaracteres / espacios)
    if not _validate(name.replace('_', 'x'), 'domain'):
        raise ValueError(f'invalid domain: {name!r}')
    out = run_tool(['dig', name, 'TXT', '+short'], timeout=10)
    if out.startswith('[Timeout') or out.startswith('[Error:'):
        raise RuntimeError(f'dig TXT {name}: {out.strip("[]")}')
    if out == '(no output)':
        return []
    lineas = [l.strip() for l in out.splitlines() if l.strip()]
    if any(l.startswith(';;') for l in lineas):
        raise RuntimeError(f'dig TXT {name}: DNS no respondio')
    # cada TXT puede venir partido en varios "trozos" entre comillas -> unir
    return [''.join(re.findall(r'"((?:[^"\\]|\\.)*)"', l)) or l.strip('"') for l in lineas]


@transform(input='email', outputs=(), name='email_spoofable',
           description='Spoofing risk of the email domain: SPF policy + DMARC enforcement')
def _t_email_spoofable(entity, ctx):
    """Spoofable = un tercero puede mandar correo con From: @dominio y llegar.
    SPF solo valida el remitente de sobre; lo que protege el From: visible es DMARC
    con p=quarantine|reject. Asi que: SPF ausente/debil (+all, ?all) O DMARC
    ausente/p=none -> 'spoofable'. Si dig falla -> el runner marca error (no se
    comprobo; antes eso SOBRE-reportaba 'spoofable')."""
    domain = entity.value.split('@')[-1]
    if not domain:
        return
    r = _spoof_eval(domain)
    entity.properties['spf'] = r['spf']
    entity.properties['dmarc'] = r['dmarc']
    entity.properties['dmarc_policy'] = r['dmarc_policy']
    if r['reasons']:
        entity.properties['spoofable_reasons'] = r['reasons']
        entity.tag('spoofable')


def _spoof_eval(domain):
    """Evaluacion unica de spoofing (la usan el transform y la ruta legacy). Lanza
    si dig falla: el llamador decide (transform -> 'error'; legacy -> lo anota)."""
    spf = next((t for t in _dig_txt(domain) if t.lower().startswith('v=spf1')), '')
    dmarc = next((t for t in _dig_txt(f'_dmarc.{domain}') if t.lower().startswith('v=dmarc1')), '')
    m = re.search(r'(?:^|;)\s*p\s*=\s*(\w+)', dmarc, re.I)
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

def _screenshot(entity):
    """Web capture with a headless browser (step 68). Does not capture internal
    hosts (_public_url). Saves the PNG in static and leaves the URL as a prop."""
    if not _public_url('https://' + entity.value):
        return
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        log.debug("screenshot: playwright missing")
        return
    shots = os.path.join(STATIC_DIR, 'screenshots')
    os.makedirs(shots, exist_ok=True)
    archivo = hashlib.md5(entity.value.encode()).hexdigest()[:12] + '.png'
    try:
        with sync_playwright() as p:
            navegador = p.chromium.launch(headless=True)
            pagina = navegador.new_page(viewport={'width': 1280, 'height': 800})
            pagina.goto('https://' + entity.value, timeout=15000, wait_until='domcontentloaded')
            pagina.screenshot(path=os.path.join(shots, archivo))
            navegador.close()
        entity.properties['screenshot'] = '/static/screenshots/' + archivo
        entity.tag('has-screenshot')
    except Exception as _e:
        log.debug("screenshot failed: %s", _e)

@transform(input='domain', outputs=(), name='screenshot',
           description='Screenshot of the site (headless browser)')
def _t_screenshot_dom(entity, ctx):
    _screenshot(entity)

@transform(input='subdomain', outputs=(), name='screenshot_sub',
           description='Screenshot of the subdomain (headless)')
def _t_screenshot_sub(entity, ctx):
    _screenshot(entity)

def _nuclei(entity):
    """Vulnerability scan with nuclei templates (step 69). Public hosts only.
    Runs via run_tool (argv, no shell); medium+ severity so it does not drag on."""
    if not _public_url('https://' + entity.value):
        return   # host interno: guard SSRF, no se escanea (vacio intencional)
    if not _which('nuclei'):
        raise RuntimeError('nuclei no instalado -- NO se escaneo, no es "sin vulnerabilidades"')
    out = run_tool(['nuclei', '-u', 'https://' + entity.value, '-jsonl', '-silent',
                    '-severity', 'medium,high,critical', '-timeout', '5'], timeout=150)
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

@transform(input='domain', outputs=(), name='nuclei',
           description='Template-based vulnerability scan (nuclei)')
def _t_nuclei_dom(entity, ctx):
    _nuclei(entity)

@transform(input='subdomain', outputs=(), name='nuclei_sub',
           description='Subdomain vulnerability scan (nuclei)')
def _t_nuclei_sub(entity, ctx):
    _nuclei(entity)

def _http_probe(entity):
    """Probes a host over HTTP and enriches the entity. Uses _fetch_seguro:
    does not probe internal IPs (SSRF) and revalidates redirects."""
    try:
        r = _fetch_seguro(entity.value, timeout=8, stream=False)
    except Exception:
        return
    entity.properties['http_status'] = r.status_code
    entity.properties['http_server'] = r.headers.get('Server', '?')
    powered = r.headers.get('X-Powered-By')
    if powered:
        entity.properties['http_tech'] = powered
    try:
        m = re.search(r'<title[^>]*>(.*?)</title>', r.text[:8000], re.I | re.S)
        if m:
            entity.properties['http_title'] = re.sub(r'\s+', ' ', m.group(1)).strip()[:120]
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
    powered-by, meta generator, common hints). Not Wappalyzer, but it works."""
    try:
        r = _fetch_seguro(entity.value, timeout=8, stream=False)
    except Exception:
        return set()
    techs = set()
    for cab in ('Server', 'X-Powered-By'):
        v = r.headers.get(cab)
        if v:
            techs.add(v.split('/')[0].strip())
    try:
        m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', r.text[:10000], re.I)
        if m:
            techs.add(m.group(1).split()[0])
    except Exception:
        pass
    cuerpo = r.text[:20000].lower()
    for pista, name in [('wp-content', 'WordPress'), ('/_next/', 'Next.js'), ('drupal', 'Drupal'),
                          ('joomla', 'Joomla'), ('cf-ray', 'Cloudflare'), ('x-shopify', 'Shopify')]:
        if pista in cuerpo:
            techs.add(name)
    return {t for t in techs if t and len(t) < 40}

@transform(input='domain', outputs=('tech',), name='tech',
           description='Technologies the site uses (HTTP fingerprint)')
def _t_tech_dom(entity, ctx):
    for t in _tech_detect(entity):
        ctx.emit('tech', t, label='uses')

@transform(input='subdomain', outputs=('tech',), name='tech_sub',
           description='Subdomain technologies (HTTP fingerprint)')
def _t_tech_sub(entity, ctx):
    for t in _tech_detect(entity):
        ctx.emit('tech', t, label='uses')

def _cvss_severity(cve):
    """baseSeverity de un CVE del NVD (CVSS v3.1/v3.0/v2), en mayusculas o ''."""
    m = cve.get('metrics', {}) or {}
    for key in ('cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
        arr = m.get(key) or []
        if arr:
            data = arr[0].get('cvssData', {}) or {}
            sev = data.get('baseSeverity') or arr[0].get('baseSeverity')
            if sev:
                return sev.upper()
    return ''

_NVD_CACHE: dict = {}      # keyword -> (ts, vulnerabilities list)
_NVD_TTL = 3600
_nvd_lock = threading.Lock()

def _nvd_cves(keyword):
    """NVD keyword search with a 1h TTL cache (trans #8): several `tech` entities (or
    a re-run) reuse results instead of each hitting NVD's keyless 5-req/30s limit,
    which was silently emptying results. A source failure (rate-limited / non-200)
    raises -> the runner marks it 'error', not 'clean'. Only successes are cached."""
    now = time.time()
    with _nvd_lock:
        hit = _NVD_CACHE.get(keyword)
        if hit and now - hit[0] < _NVD_TTL:
            return hit[1]
    r = SESSION.get('https://services.nvd.nist.gov/rest/json/cves/2.0',
                    params={'keywordSearch': keyword, 'resultsPerPage': 20}, timeout=15)
    if r.status_code != 200:
        raise RuntimeError(f'NVD HTTP {r.status_code}')
    vulns = r.json().get('vulnerabilities', [])
    with _nvd_lock:
        _NVD_CACHE[keyword] = (now, vulns)
    return vulns

def _cpe_matches(configurations, kw):
    """True if `kw` is the vendor or product of any CPE in the config (trans #8).
    Parses the CPE structure (cpe:2.3:part:vendor:product:version:...) and matches
    those two fields exactly, instead of substring-searching a json.dumps blob --
    which also matched version fields and JSON keys (false positives). Never raises."""
    kw = (kw or '').lower()
    for conf in configurations or []:
        for node in (conf.get('nodes') or []):
            for m in (node.get('cpeMatch') or []):
                parts = (m.get('criteria') or '').lower().split(':')
                if len(parts) > 4 and kw in (parts[3], parts[4]):
                    return True
    return False

@transform(input='tech', outputs=('cve',), name='cve_lookup',
           description='High/Critical CVEs associated with the technology (NVD). NO version -> verify applicability')
def _t_cve_lookup(entity, ctx):
    kw = entity.value
    # Una sola request SIN filtro de severidad y filtramos HIGH+CRITICAL del lado
    # cliente (antes solo CRITICAL -> se perdian los HIGH), con cache TTL para no
    # agotar el limite keyless (5/30s) entre varias techs o al re-correr.
    for v in _nvd_cves(kw)[:30]:
        cve = v.get('cve', {}) or {}
        cid = cve.get('id')
        if not cid:
            continue
        sev = _cvss_severity(cve)
        if sev not in ('HIGH', 'CRITICAL'):
            continue
        if _cpe_matches(cve.get('configurations', []), kw):
            e = ctx.emit('cve', cid, label=f'{sev.lower()} CVE', severity=sev)
            if e:
                e.tag('version-unverified')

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
        raise RuntimeError(f'CISA KEV HTTP {r.status_code} -- no pudimos comprobar explotacion activa')
    data = r.json()
    s = {v.get('cveID') for v in (data.get('vulnerabilities') or []) if v.get('cveID')}
    _KEV_CACHE.update({'ts': now, 'set': s})
    return s

@transform(input='cve', outputs=(), name='cve_intel',
           description='CVE threat intel: EPSS exploit-probability + CISA Known-Exploited '
                       '(is it actively exploited in the wild?). Keyless')
def _t_cve_intel(entity, ctx):
    cid = entity.value.upper()
    # EPSS (probabilidad) es secundario -> best-effort. CISA KEV (explotado activamente)
    # es la senal critica: _cisa_kev_set() lanza si el feed cae (H4), no marcamos
    # "no explotado" en falso.
    try:
        rows = (SESSION.get('https://api.first.org/data/v1/epss', params={'cve': cid}, timeout=12)
                .json().get('data') or [])
        if rows and rows[0].get('epss') is not None:
            entity.properties['epss'] = rows[0]['epss']
            entity.properties['epss_percentile'] = rows[0].get('percentile')
            try:
                if float(rows[0]['epss']) >= 0.5:
                    entity.tag('high-exploit-probability')
            except (TypeError, ValueError):
                pass
    except Exception as _e:
        log.debug("epss unavailable: %s", _e)
    if cid in _cisa_kev_set():
        entity.properties['cisa_kev'] = True
        entity.tag('actively-exploited')

@transform(input='tech', outputs=(), name='eol',
           description='End-of-life status of the technology (endoflife.date, keyless) (F16 step 179)')
def _t_eol(entity, ctx):
    """Is this software past its support window? EOL = no security patches = risk.
    Flags 'eol' only when a known version falls in an EOL cycle, or when even the
    newest release is already EOL -- honest, no false positives."""
    slug = re.sub(r'[^a-z0-9.+-]', '', (entity.value or '').lower().split(' ')[0])
    if not slug:
        return
    # H4: 404 = software no rastreado por endoflife.date (empty legitimo); otro
    # no-200 = fallo de fuente -> error, no "no esta EOL" en falso.
    r = SESSION.get(f'https://endoflife.date/api/{slug}.json', timeout=10)
    if r.status_code == 404:
        return
    if r.status_code != 200:
        raise RuntimeError(f'endoflife.date HTTP {r.status_code} -- no pudimos comprobar EOL')
    cycles = r.json()
    if not isinstance(cycles, list) or not cycles:
        return
    entity.properties['eol_tracked'] = True
    today = datetime.date.today().isoformat()
    def _es_eol(c):
        e = c.get('eol')
        return e is True or (isinstance(e, str) and e < today)
    ver = str(entity.properties.get('version', '')).strip()
    if ver:
        for c in cycles:
            if ver.startswith(str(c.get('cycle', '\0'))):
                if _es_eol(c):
                    entity.tag('eol')
                    entity.properties['eol_since'] = c.get('eol')
                return
    if _es_eol(cycles[0]):
        entity.tag('eol')
        entity.properties['eol_since'] = cycles[0].get('eol')

@transform(input='email', outputs=(), name='comb',
           description='Email in the COMB compilation -- breach count (ProxyNova, keyless) (F16 step 180)')
def _t_comb(entity, ctx):
    """Does the email appear in the COMB (Compilation of Many Breaches)? Stores only
    the COUNT and tags 'leaked' -- deliberately NOT the plaintext passwords."""
    # H4: breach detector -> un no-200 no puede quedar como "no filtrado" en falso.
    r = SESSION.get('https://api.proxynova.com/comb',
                    params={'query': entity.value, 'limit': 25}, timeout=10)
    if r.status_code != 200:
        raise RuntimeError(f'COMB/ProxyNova HTTP {r.status_code} -- no pudimos comprobar')
    d = r.json() or {}
    lines = d.get('lines') or []
    hits = [l for l in lines if str(l).lower().startswith(entity.value.lower() + ':')]
    if hits:
        entity.tag('leaked')
        entity.properties['comb_count'] = d.get('count', len(hits))

@transform(input='email', outputs=('person', 'url'), name='gravatar',
           description='Public Gravatar profile of the email: name + linked accounts (keyless) (F16 step 181)')
def _t_gravatar(entity, ctx):
    """If the email has a public Gravatar profile, pull the name and linked social
    accounts -- a strong identity pivot. 404 = no profile = clean no-op."""
    h = hashlib.md5(entity.value.strip().lower().encode()).hexdigest()
    try:
        r = SESSION.get(f'https://gravatar.com/{h}.json', timeout=8, headers={'User-Agent': 'OBSIDIAN'})
        if r.status_code != 200:
            return
        prof = ((r.json() or {}).get('entry') or [{}])[0]
    except Exception as _e:
        log.debug("gravatar unavailable: %s", _e)
        return
    name = (prof.get('displayName') or (prof.get('name') or {}).get('formatted') or '').strip()
    if name:
        ctx.emit('person', name, label='gravatar')
        entity.tag('has-gravatar')
    for acc in prof.get('accounts', [])[:15]:
        if acc.get('url'):
            ctx.emit('url', acc['url'], label='account:' + (acc.get('shortname') or acc.get('domain') or '?'))
    for u in prof.get('urls', [])[:10]:
        if u.get('value'):
            ctx.emit('url', u['value'], label='link')

@transform(input='ip', outputs=('org',), name='ip_rdap',
           description='Network owner + abuse contact of the IP (RDAP, keyless) (F16 step 182)')
def _t_ip_rdap(entity, ctx):
    try:
        r = SESSION.get(f'https://rdap.org/ip/{entity.value}', timeout=12,
                        headers={'Accept': 'application/rdap+json'})
        if r.status_code != 200:
            return
        d = r.json() or {}
    except Exception as _e:
        log.debug("ip_rdap unavailable: %s", _e)
        return
    if d.get('name'):
        entity.properties['net_name'] = d['name']
    if d.get('startAddress') and d.get('endAddress'):
        entity.properties['net_range'] = f"{d['startAddress']}-{d['endAddress']}"
    for ent in d.get('entities', []):
        roles = ent.get('roles') or []
        fn, vc = None, ent.get('vcardArray')
        if vc and len(vc) > 1:
            for campo in vc[1]:
                if campo and campo[0] == 'fn':
                    fn = campo[3]
        if fn and 'registrant' in roles:
            ctx.emit('org', fn, label='net owner')
        if fn and 'abuse' in roles:
            entity.properties['abuse_contact'] = fn

@transform(input='ip', outputs=('asn',), name='ripe_netinfo',
           description='Announcing ASN + prefix of the IP (RIPEstat, keyless) (F16 step 183)')
def _t_ripe_netinfo(entity, ctx):
    try:
        d = (SESSION.get('https://stat.ripe.net/data/network-info/data.json',
                         params={'resource': entity.value}, timeout=12).json() or {}).get('data', {})
    except Exception as _e:
        log.debug("ripestat unavailable: %s", _e)
        return
    if d.get('prefix'):
        entity.properties['prefix'] = d['prefix']
    for asn in (d.get('asns') or [])[:5]:
        ctx.emit('asn', f'AS{asn}', label='announces')

@transform(input='domain', outputs=('domain',), name='dnstwister',
           description='Registered typosquats via DNSTwister permutations (keyless) (F16 step 184)')
def _t_dnstwister(entity, ctx):
    hexdom = entity.value.encode().hex()
    try:
        d = SESSION.get(f'https://dnstwister.report/api/fuzz/{hexdom}', timeout=12).json() or {}
    except Exception as _e:
        log.debug("dnstwister unavailable: %s", _e)
        return
    perms = [f['domain'] for f in d.get('fuzzy_domains', [])
             if f.get('domain') and f['domain'] != entity.value][:40]
    registered, lock = {}, threading.Lock()
    def _chk(dom):
        out = run_tool(['dig', dom, 'A', '+short'], timeout=4)
        ip = next((l.strip() for l in out.splitlines()
                   if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', l.strip())), None)
        if ip:
            with lock:
                registered[dom] = ip
    ths = [threading.Thread(target=_chk, args=(p,)) for p in perms]
    for t in ths: t.start()
    for t in ths: t.join(timeout=8)
    for dom, ip in registered.items():
        e = ctx.emit('domain', dom, label='typosquat', resolves=ip)
        if e:
            e.tag('typosquat')

@transform(input='domain', outputs=(), name='http_probe',
           description='HTTP probe: status, title, server, redirect (httpx-style)')
def _t_http_probe_dom(entity, ctx):
    _http_probe(entity)

@transform(input='subdomain', outputs=(), name='http_probe_sub',
           description='HTTP probe of the subdomain (httpx-style)')
def _t_http_probe_sub(entity, ctx):
    _http_probe(entity)

@transform(input='domain', outputs=('domain',), name='reverse_whois',
           description='Other domains of the same registrant (ViewDNS, free key in the vault). The only F5 one without a keyless option.')
def _t_reverse_whois(entity, ctx):
    key = _rotating_key('viewdns') or os.environ.get('VIEWDNS_KEY', '')
    if not key:
        return
    try:
        d = SESSION.get('https://api.viewdns.info/reversewhois/',
                        params={'q': entity.value, 'apikey': key, 'output': 'json'}, timeout=12).json()
        for reg in (d.get('response', {}) or {}).get('matches', [])[:50]:
            dom = reg.get('domain')
            if dom and dom != entity.value:
                ctx.emit('domain', dom, label='same registrant')
    except Exception as _e:
        log.debug("reverse_whois unavailable: %s", _e)

@transform(input='domain', outputs=('domain', 'org'), name='rdap',
           description='Modern WHOIS (RDAP, no key): registrar, name servers, dates')
def _t_rdap(entity, ctx):
    try:
        r = SESSION.get(f'https://rdap.org/domain/{entity.value}', timeout=12,
                        headers={'Accept': 'application/rdap+json'})
        if r.status_code != 200:
            return
        d = r.json()
        for ent in d.get('entities', []):
            if 'registrar' in (ent.get('roles') or []):
                name, vc = None, ent.get('vcardArray')
                if vc and len(vc) > 1:
                    for campo in vc[1]:
                        if campo and campo[0] == 'fn':
                            name = campo[3]
                if name:
                    ctx.emit('org', name, label='registrar')
        for ns in d.get('nameservers', []):
            if ns.get('ldhName'):
                ctx.emit('domain', ns['ldhName'], label='NS')
        fechas = {e.get('eventAction'): (e.get('eventDate') or '')[:10] for e in d.get('events', [])}
        if fechas.get('registration'):
            entity.properties['created'] = fechas['registration']
        if fechas.get('expiration'):
            entity.properties['expira'] = fechas['expiration']
        if d.get('status'):
            entity.properties['status'] = d['status']
    except Exception as _e:
        log.debug("rdap unavailable: %s", _e)

@transform(input='ip', outputs=(), name='ip_reputation',
           description='IP reputation: proxy/VPN, hosting/datacenter, mobile (ip-api, keyless)')
def _t_ip_reputation(entity, ctx):
    d = _ipapi_get(entity.value)   # comparte la misma llamada/caché que geo_ip (trans #3)
    if d.get('status') != 'success':
        return
    if d.get('proxy'):
        entity.tag('proxy-vpn')
    if d.get('hosting'):
        entity.tag('hosting')
    if d.get('mobile'):
        entity.tag('mobile')
    entity.properties['proxy'] = bool(d.get('proxy'))
    entity.properties['hosting'] = bool(d.get('hosting'))

@transform(input='ip', outputs=(), name='abuseipdb',
           description='Abuse score of the IP (AbuseIPDB, free key in the vault)')
def _t_abuseipdb(entity, ctx):
    # H4: sin key o no-200 (401 key mala / 429 rate-limit) -> error, nunca
    # "IP sin reportes de abuso" silencioso.
    key = _rotating_key('abuseipdb') or os.environ.get('ABUSEIPDB_KEY', '')
    if not key:
        raise RuntimeError('AbuseIPDB requiere ABUSEIPDB_KEY (free) -- la IP NO se comprobo')
    r = SESSION.get('https://api.abuseipdb.com/api/v2/check',
                    params={'ipAddress': entity.value, 'maxAgeInDays': 90},
                    headers={'Key': key, 'Accept': 'application/json'}, timeout=8)
    if r.status_code != 200:
        raise RuntimeError(f'AbuseIPDB HTTP {r.status_code} -- no pudimos comprobar')
    d = (r.json() or {}).get('data', {}) or {}
    score = d.get('abuseConfidenceScore')
    if score is not None:
        entity.properties['abuse_score'] = score
        if score >= 50:
            entity.tag('abusive')

@transform(input='ip', outputs=('port', 'org', 'tech'), name='shodan',
           requires_key=True,
           description='Ports/services/org of the IP (Shodan, key in the vault)')
def _t_shodan(entity, ctx):
    key = _rotating_key('shodan') or os.environ.get('SHODAN_API_KEY', '')
    if not key:
        raise RuntimeError('Shodan requiere SHODAN_API_KEY -- la IP NO se comprobo')
    r = SESSION.get(f'https://api.shodan.io/shodan/host/{entity.value}',
                    params={'key': key}, timeout=12)
    if r.status_code == 404:
        return   # Shodan no tiene datos de esa IP -> empty legitimo
    if r.status_code != 200:
        raise RuntimeError(f'Shodan HTTP {r.status_code} -- no pudimos comprobar')
    d = r.json() or {}
    if d.get('org'):
        ctx.emit('org', d['org'], label='org')
    vistos_prod = set()
    for serv in d.get('data', []):
        port = serv.get('port')
        if port:
            ctx.emit('port', f'{entity.value}:{port}', label='shodan',
                       service=serv.get('_shodan', {}).get('module') or serv.get('product', ''))
        prod = serv.get('product')
        if prod and prod not in vistos_prod:
            vistos_prod.add(prod)
            ctx.emit('tech', prod, label='shodan')

@transform(input='ip', outputs=('port', 'org', 'tech', 'asn'), name='censys',
           requires_key=True,
           description='Services of the IP (Censys, key "id:secret" in the vault)')
def _t_censys(entity, ctx):
    cred = _rotating_key('censys') or os.environ.get('CENSYS_API', '')
    if not cred or ':' not in cred:
        raise RuntimeError('Censys requiere CENSYS_API ("id:secret") -- la IP NO se comprobo')
    cid, secret = cred.split(':', 1)
    r = SESSION.get(f'https://search.censys.io/api/v2/hosts/{entity.value}',
                    auth=(cid, secret), timeout=12)
    if r.status_code == 404:
        return   # Censys no tiene datos de esa IP -> empty legitimo
    if r.status_code != 200:
        raise RuntimeError(f'Censys HTTP {r.status_code} -- no pudimos comprobar')
    res = (r.json() or {}).get('result', {}) or {}
    aut = res.get('autonomous_system', {}) or {}
    if aut.get('name'):
        ctx.emit('org', aut['name'], label='censys')
    if aut.get('asn'):
        ctx.emit('asn', f"AS{aut['asn']}", label='censys')
    seen = set()
    for s in res.get('services', []):
        p = s.get('port')
        if p:
            ctx.emit('port', f"{entity.value}:{p}", label='censys',
                       service=s.get('service_name', ''))
        prod = s.get('service_name')
        if prod and prod not in seen:
            seen.add(prod)
            ctx.emit('tech', prod, label='censys')

@transform(input='ip', outputs=('port', 'tech'), name='zoomeye',
           requires_key=True,
           description='Services of the IP in ZoomEye (CN engine, key in the vault)')
def _t_zoomeye(entity, ctx):
    key = _rotating_key('zoomeye') or os.environ.get('ZOOMEYE_KEY', '')
    if not key:
        raise RuntimeError('ZoomEye requiere ZOOMEYE_KEY -- la IP NO se comprobo')
    r = SESSION.get('https://api.zoomeye.org/host/search',
                    params={'query': _motor_query('zoomeye', {'ip': entity.value})},
                    headers={'API-KEY': key}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'ZoomEye HTTP {r.status_code} -- no pudimos comprobar')
    for m in (r.json() or {}).get('matches', []):
        pi = m.get('portinfo', {}) or {}
        p = pi.get('port') or m.get('port')
        if p:
            ctx.emit('port', f"{entity.value}:{p}", label='zoomeye',
                       service=pi.get('service', ''))
        app = pi.get('app')
        if app:
            ctx.emit('tech', app, label='zoomeye')

@transform(input='ip', outputs=('port', 'domain'), name='fofa',
           requires_key=True,
           description='Hosts/domains in FOFA (CN engine, key "email:key" in the vault)')
def _t_fofa(entity, ctx):
    cred = _rotating_key('fofa') or os.environ.get('FOFA_KEY', '')
    if not cred or ':' not in cred:
        raise RuntimeError('FOFA requiere FOFA_KEY ("email:key") -- la IP NO se comprobo')
    email, key = cred.split(':', 1)
    q = _motor_query('fofa', {'ip': entity.value})
    qb = base64.b64encode(q.encode()).decode()
    r = SESSION.get('https://fofa.info/api/v1/search/all',
                    params={'email': email, 'key': key, 'qbase64': qb,
                            'fields': 'ip,port,domain', 'size': 100}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'FOFA HTTP {r.status_code} -- no pudimos comprobar')
    d = r.json() or {}
    if d.get('error'):
        raise RuntimeError(f"FOFA error: {d.get('errmsg') or 'desconocido'} -- no pudimos comprobar")
    for row in d.get('results', []):
        port = row[1] if len(row) > 1 else None
        dom = row[2] if len(row) > 2 else None
        if port:
            ctx.emit('port', f"{entity.value}:{port}", label='fofa')
        if dom:
            ctx.emit('domain', dom, label='fofa')

@transform(input='ip', outputs=('port', 'tech'), name='quake',
           requires_key=True,
           description='Services of the IP in Quake/360 (CN engine, key in the vault)')
def _t_quake(entity, ctx):
    key = _rotating_key('quake') or os.environ.get('QUAKE_KEY', '')
    if not key:
        raise RuntimeError('Quake requiere QUAKE_KEY -- la IP NO se comprobo')
    r = SESSION.post('https://quake.360.net/api/v3/search/quake_service',
                     headers={'X-QuakeToken': key, 'Content-Type': 'application/json'},
                     json={'query': _motor_query('quake', {'ip': entity.value}), 'size': 50},
                     timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'Quake HTTP {r.status_code} -- no pudimos comprobar')
    for m in (r.json() or {}).get('data', []):
        p = m.get('port')
        name = (m.get('service', {}) or {}).get('name')
        if p:
            ctx.emit('port', f"{entity.value}:{p}", label='quake', service=name or '')
        if name:
            ctx.emit('tech', name, label='quake')

@transform(input='ip', outputs=('port', 'domain'), name='hunter',
           requires_key=True,
           description='Hosts/domains in Hunter.how (CN engine, key in the vault)')
def _t_hunter(entity, ctx):
    key = _rotating_key('hunter') or os.environ.get('HUNTER_KEY', '')
    if not key:
        raise RuntimeError('Hunter.how requiere HUNTER_KEY -- la IP NO se comprobo')
    q = base64.urlsafe_b64encode(_motor_query('hunter', {'ip': entity.value}).encode()).decode()
    r = SESSION.get('https://api.hunter.how/search',
                    params={'api-key': key, 'query': q, 'page': 1, 'page_size': 20}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'Hunter.how HTTP {r.status_code} -- no pudimos comprobar')
    for m in ((r.json() or {}).get('data', {}) or {}).get('list', []):
        p, dom = m.get('port'), m.get('domain')
        if p:
            ctx.emit('port', f"{entity.value}:{p}", label='hunter')
        if dom:
            ctx.emit('domain', dom, label='hunter')

@transform(input='ip', outputs=('port',), name='netlas',
           requires_key=True,
           description='Responses of the IP in Netlas (key in the vault)')
def _t_netlas(entity, ctx):
    key = _rotating_key('netlas') or os.environ.get('NETLAS_KEY', '')
    if not key:
        raise RuntimeError('Netlas requiere NETLAS_KEY -- la IP NO se comprobo')
    r = SESSION.get('https://app.netlas.io/api/responses/',
                    params={'q': _motor_query('netlas', {'ip': entity.value})},
                    headers={'X-API-Key': key}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'Netlas HTTP {r.status_code} -- no pudimos comprobar')
    for it in (r.json() or {}).get('items', []):
        p = (it.get('data', {}) or {}).get('port')
        if p:
            ctx.emit('port', f"{entity.value}:{p}", label='netlas')

@transform(input='ip', outputs=('port',), name='criminalip',
           requires_key=True,
           description='Ports/exposure of the IP (Criminal IP, key in the vault)')
def _t_criminalip(entity, ctx):
    key = _rotating_key('criminalip') or os.environ.get('CRIMINALIP_KEY', '')
    if not key:
        raise RuntimeError('Criminal IP requiere CRIMINALIP_KEY -- la IP NO se comprobo')
    r = SESSION.get('https://api.criminalip.io/v1/asset/ip/report',
                    params={'ip': entity.value}, headers={'x-api-key': key}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'Criminal IP HTTP {r.status_code} -- no pudimos comprobar')
    for p in ((r.json() or {}).get('port', {}) or {}).get('data', []) or []:
        num = p.get('open_port_no') or p.get('port')
        if num:
            ctx.emit('port', f"{entity.value}:{num}", label='criminalip',
                       service=p.get('app_name', ''))

@transform(input='ip', outputs=('port',), name='binaryedge',
           requires_key=True,
           description='Exposed ports of the IP (BinaryEdge, key in the vault)')
def _t_binaryedge(entity, ctx):
    key = _rotating_key('binaryedge') or os.environ.get('BINARYEDGE_KEY', '')
    if not key:
        raise RuntimeError('BinaryEdge requiere BINARYEDGE_KEY -- la IP NO se comprobo')
    r = SESSION.get(f'https://api.binaryedge.io/v2/query/ip/{entity.value}',
                    headers={'X-Key': key}, timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'BinaryEdge HTTP {r.status_code} -- no pudimos comprobar')
    for ev in (r.json() or {}).get('events', []):
        p = ev.get('port')
        if p:
            ctx.emit('port', f"{entity.value}:{p}", label='binaryedge')

@transform(input='url', outputs=('url',), name='reverse_image',
           description='Reverse image search in Yandex/Google/TinEye/Bing (F9, keyless)')
def _t_reverse_image(entity, ctx):
    for motor, enlace in reverse_links(entity.value).items():
        ctx.emit('url', enlace, label=f'reverse:{motor}', engine=motor)

@transform(input='url', outputs=('url',), name='facial_search',
           description='Facial recognition: Yandex (by URL) + FaceCheck/PimEyes (manual upload) (F9)')
def _t_busqueda_facial(entity, ctx):
    for motor, info in facial_links(entity.value).items():
        ctx.emit('url', info['url'], label=f'facial:{motor}', engine=motor, mode=info['modo'])

@transform(input='phone', outputs=('country',), name='phone_dorks',
           description='Phone search dorks (Truecaller/messaging) + carrier if key (F2 step 33)')
def _t_phone_dorks(entity, ctx):
    from urllib.parse import quote as _q
    num = entity.value
    limpio = re.sub(r'[^\d+]', '', num)
    dorks = {
        'truecaller': f'{num} site:truecaller.com',
        'whitepages': f'{num} site:whitepages.com',
        'messaging': f'{num} whatsapp OR telegram',
        'general': limpio,
    }
    entity.properties['searches'] = {name: f'https://www.google.com/search?q={_q(q)}'
                                     for name, q in dorks.items()}
    key = _rotating_key('numverify') or os.environ.get('NUMVERIFY_KEY', '')
    if key:
        try:
            r = SESSION.get('http://apilayer.net/api/validate',
                            params={'access_key': key, 'number': limpio}, timeout=8)
            d = r.json() or {}
            if d.get('valid'):
                entity.properties['carrier'] = d.get('carrier', '')
                entity.properties['line_type'] = d.get('line_type', '')
                if d.get('country_name'):
                    ctx.emit('country', d['country_name'], label='country')
        except Exception as _e:
            log.debug("numverify unavailable: %s", _e)

@transform(input='domain', outputs=('domain',), name='typosquatting',
           description='Typosquat variants of the domain that ARE registered (F2 step 34)')
def _t_typosquatting(entity, ctx):
    dom = entity.value
    name, ext = dom.rsplit('.', 1) if '.' in dom else (dom, 'com')
    variants = set()
    subs = {'a': '4', 'e': '3', 'i': '1', 'o': '0', 's': '5', 'l': '1'}
    for i, c in enumerate(name):
        if c in subs:
            variants.add(f'{name[:i] + subs[c] + name[i+1:]}.{ext}')
    teclado = {'q': 'w', 'w': 'e', 'e': 'r', 'r': 't', 't': 'y', 'a': 's', 's': 'd',
               'd': 'f', 'f': 'g', 'g': 'h', 'z': 'x', 'x': 'c', 'c': 'v', 'v': 'b'}
    for i, c in enumerate(name.lower()):
        if c in teclado:
            variants.add(f'{name[:i] + teclado[c] + name[i+1:]}.{ext}')
    for i in range(len(name)):
        variants.add(f'{name[:i] + name[i+1:]}.{ext}')
        variants.add(f'{name[:i] + name[i]*2 + name[i:]}.{ext}')
    variants.discard(dom)
    registered, lock = {}, threading.Lock()
    def _chk(v):
        out = run_tool(['dig', v, 'A', '+short'], timeout=4)
        ip = next((l.strip() for l in out.splitlines()
                   if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', l.strip())), None)
        if ip:
            with lock:
                registered[v] = ip
    ths = [threading.Thread(target=_chk, args=(v,)) for v in list(variants)[:25]]
    for t in ths:
        t.start()
    for t in ths:
        t.join(timeout=12)
    for v, ip in registered.items():
        d = ctx.emit('domain', v, label='typosquat', resuelve=ip)
        if d:
            d.tag('typosquat')

@transform(input='org', outputs=('bucket',), name='buckets',
           description='Public S3/GCS/Azure buckets by organization name (F2 step 34)')
def _t_buckets(entity, ctx):
    base = re.sub(r'[^a-z0-9-]', '', entity.value.lower().replace(' ', '-').replace('_', '-'))
    if not base:
        return
    variants = [base, f'{base}-backup', f'{base}-dev', f'{base}-prod', f'{base}-staging',
                 f'{base}-assets', f'{base}-media', f'backup-{base}', f'dev-{base}', f'assets-{base}']
    found, lock = {}, threading.Lock()
    probes = {'ok': 0}   # H4: cuantas sondas obtuvieron respuesta (no excepcion)
    def _chk(bucket):
        for url in (f'https://{bucket}.s3.amazonaws.com',
                    f'https://storage.googleapis.com/{bucket}',
                    f'https://{bucket}.blob.core.windows.net'):
            try:
                r = SESSION.get(url, timeout=5)
            except Exception:
                continue
            with lock:
                probes['ok'] += 1
            # 200 = open/listable (public); 403 = exists but access denied
            # (private). A non-existent name returns 404 -> NOT recorded, so the
            # bucket graph isn't inflated with names that simply don't exist.
            if r.status_code in (200, 403):
                with lock:
                    found[bucket] = {'url': url, 'public': r.status_code == 200,
                                     'access': 'public' if r.status_code == 200 else 'private'}
                return
    ths = [threading.Thread(target=_chk, args=(b,)) for b in variants]
    for t in ths:
        t.start()
    for t in ths:
        t.join(timeout=15)
    if probes['ok'] == 0:
        raise RuntimeError('ningun proveedor de nube respondio -- no se pudo comprobar buckets')
    for bucket, info in found.items():
        b = ctx.emit('bucket', bucket, label=f"bucket ({info['access']})",
                     url=info['url'], publico=info['public'], access=info['access'])
        if b:
            b.tag('public' if info['public'] else 'private')

_TAKEOVER_FP = {
    'github.io': "There isn't a GitHub Pages site here", 'herokuapp.com': 'No such app',
    'amazonaws.com': 'NoSuchBucket', 'azurewebsites.net': '404 Web Site not found',
    'netlify.app': 'Not Found', 'surge.sh': 'project not found',
    'readme.io': "Project doesnt exist", 'zendesk.com': 'Help Center Closed',
    'shopify.com': 'Sorry, this shop is currently unavailable',
}

@transform(input='domain', outputs=('subdomain',), name='takeover',
           description='Orphaned subdomains vulnerable to takeover (CNAME to abandoned service) (F2 step 34)')
def _t_takeover(entity, ctx):
    dom = entity.value
    # H4: si crt.sh falla no podemos enumerar subdominios -> error, NUNCA "sin
    # takeover" (crt.sh rate-limitea seguido). Un 200 con 0 subdominios SI es vacio.
    r = SESSION.get(f'https://crt.sh/?q=%.{dom}&output=json', timeout=12)
    if r.status_code != 200:
        raise RuntimeError(f'crt.sh HTTP {r.status_code} -- no se enumeraron subdominios, no "sin takeover"')
    try:
        certs = r.json()
    except Exception:
        raise RuntimeError('crt.sh devolvio cuerpo no-JSON (posible rate-limit) -- no "sin takeover"')
    subs = {s.strip().lstrip('*.') for cert in certs
            for s in cert.get('name_value', '').split('\n')
            if s.strip().lstrip('*.').endswith(dom) and s.strip().lstrip('*.') != dom}
    vulnerables, lock = {}, threading.Lock()
    def _chk(sub):
        cname = run_tool(['dig', sub, 'CNAME', '+short'], timeout=4).strip()
        if not cname:
            return
        for service, fp in _TAKEOVER_FP.items():
            if service in cname:
                estado = 'POSSIBLE'
                try:
                    if fp.lower() in _fetch_seguro(f'http://{sub}', timeout=5).text.lower():
                        estado = 'VULNERABLE'
                except Exception:
                    pass
                with lock:
                    vulnerables[sub] = {'cname': cname, 'service': service, 'estado': estado}
                return
    ths = [threading.Thread(target=_chk, args=(s,)) for s in list(subs)[:20]]
    for t in ths:
        t.start()
    for t in ths:
        t.join(timeout=20)
    for sub, info in vulnerables.items():
        s = ctx.emit('subdomain', sub, label='takeover',
                       service=info['service'], cname=info['cname'], estado=info['estado'])
        if s:
            s.tag('takeover')

@transform(input='domain', outputs=('ip',), name='passivedns', requires_key=True,
           description='IP history of the domain (Passive DNS via VirusTotal, key in the vault) (F2 step 34)')
def _t_passivedns(entity, ctx):
    key = _rotating_key('virustotal') or os.environ.get('VT_API_KEY', '')
    if not key:
        return
    try:
        r = SESSION.get(f'https://www.virustotal.com/api/v3/domains/{entity.value}/resolutions',
                        headers={'x-apikey': key}, params={'limit': 20}, timeout=12)
        for item in (r.json() or {}).get('data', []):
            attr = item.get('attributes', {}) or {}
            ip = attr.get('ip_address')
            if ip:
                date = attr.get('date')
                visto = (datetime.datetime.fromtimestamp(date, datetime.timezone.utc)
                         .strftime('%Y-%m-%d')) if date else ''
                ctx.emit('ip', ip, label='pdns-historical', seen=visto)
    except Exception as _e:
        log.debug("passivedns unavailable: %s", _e)

_SECRET_PATTERNS = [
    ('API Key', r'api[_-]?key\s*[=:]\s*["\']?([a-zA-Z0-9_\-]{20,})'),
    ('Secret', r'secret\s*[=:]\s*["\']?([a-zA-Z0-9_\-]{20,})'),
    ('Password', r'password\s*[=:]\s*["\']?([^\s"\']{8,})'),
    ('Token', r'token\s*[=:]\s*["\']?([a-zA-Z0-9_\-\.]{20,})'),
    ('AWS Key', r'(AKIA[0-9A-Z]{16})'),
    ('Private Key', r'-----BEGIN (?:RSA|EC|OPENSSH) PRIVATE KEY-----'),
]

# Filtro de falsos positivos para github_sec. Reusa la logica del forge_scan.py de
# nadiee (entropia Shannon + allowlist de placeholders): sin esto, cualquier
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
        raise RuntimeError(f'GitHub rate limit agotado{contexto} -- resultado incompleto, NO "limpio"'
                           + ('' if con_token else ' (sin token: solo 60 req/h, exporta GITHUB_TOKEN)'))
    raise RuntimeError(f'GitHub HTTP {r.status_code}{contexto}')

@transform(input='user', outputs=('credential', 'repo'), name='github_sec',
           description='Hardcoded secrets in commits of the user public repos (F4 step 60)')
def _t_github_sec(entity, ctx):
    # NB: sin try/except que trague -- un fallo de fuente sube al runner como 'error'
    # (regla: nunca exito silencioso). Lo ya emitido antes del fallo se conserva.
    user = entity.value
    tok = _rotating_key('github') or os.environ.get('GITHUB_TOKEN', '')
    hdr = {'Authorization': f'token {tok}'} if tok else {}
    rr = SESSION.get(f'https://api.github.com/users/{user}/repos?per_page=20', headers=hdr, timeout=8)
    if rr.status_code == 404:   # no es usuario; prueba org antes de rendirse
        rr = SESSION.get(f'https://api.github.com/orgs/{user}/repos?per_page=20', headers=hdr, timeout=8)
    _gh_raise_si_falla(rr, f' (repos de {user})')
    if rr.status_code == 404:
        return   # ni usuario ni org en GitHub: nada que escanear -> vacio legitimo
    repos = rr.json()
    if not isinstance(repos, list):
        return
    # H5 (auditoria 2): antes eran ~30 GET secuenciales de hasta 8s -> el transform
    # agotaba el presupuesto de run_batch y moria como 'timeout' sin reportar nada.
    # Ahora las peticiones de cada nivel van en paralelo (pool chico, cortes de 6 para
    # no disparar el abuse-limit de GitHub) y el PROCESADO sigue en orden en este hilo
    # (ctx.emit no se llama desde workers). Un fallo de fuente se re-lanza en su turno:
    # lo emitido antes se conserva y el transform queda 'error', nunca "limpio".
    from concurrent.futures import ThreadPoolExecutor
    fulls = [r.get('full_name', '') for r in repos[:10] if r.get('full_name')]
    for full in fulls:
        ctx.emit('repo', full, label='repo')

    def _get(url):
        return SESSION.get(url, headers=hdr, timeout=8)

    with ThreadPoolExecutor(max_workers=6) as pool:
        listados = list(pool.map(
            lambda f: _get(f'https://api.github.com/repos/{f}/commits?per_page=5'), fulls))
        pares = []   # (repo, sha) en orden estable
        for full, cr in zip(fulls, listados):
            _gh_raise_si_falla(cr, f' (commits de {full})')
            if cr.status_code != 200:
                continue
            for commit in (cr.json() or [])[:3]:
                sha = commit.get('sha', '')
                if sha:
                    pares.append((full, sha))
        futs = [pool.submit(_get, f'https://api.github.com/repos/{full}/commits/{sha}')
                for full, sha in pares]
        for (full, sha), fut in zip(pares, futs):
            dr = fut.result()
            _gh_raise_si_falla(dr, f' (commit {sha[:8]})')
            if dr.status_code != 200:
                continue
            for f in (dr.json().get('files', []) or [])[:5]:
                patch = f.get('patch', '') or ''
                filename = f.get('filename', '?')
                for linea in patch.split('\n'):
                    if not linea.startswith('+'):   # solo lineas AGREGADAS en el commit
                        continue
                    for nombre_pat, patron in _SECRET_PATTERNS:
                        for m in re.findall(patron, linea, re.IGNORECASE):
                            val = (m if isinstance(m, str) else ':'.join(x for x in m if x)) or nombre_pat
                            if not _secreto_creible(nombre_pat, val, linea, filename):
                                continue   # ejemplo/test/baja entropia -> no es fuga
                            c = ctx.emit('credential', val[:60], label='secret',
                                           secret_type=nombre_pat, repo=full,
                                           commit=sha[:8], archivo=filename)
                            if c:
                                c.tag('github-secret')

@transform(input='person', outputs=(), name='person',
           description='OSINT on a person: summary (DuckDuckGo) + dorks (LinkedIn/X/GitHub...) (keyless)')
def _t_person(entity, ctx):
    from urllib.parse import quote as _q
    name = entity.value
    try:
        d = SESSION.get(f'https://api.duckduckgo.com/?q={_q(name)}&format=json&no_html=1', timeout=8).json()
        if d.get('AbstractText'):
            entity.properties['summary'] = d['AbstractText'][:400]
    except Exception as _e:
        log.debug("person ddg: %s", _e)
    dorks = {'linkedin': f'"{name}" site:linkedin.com',
             'x': f'"{name}" site:twitter.com OR site:x.com',
             'contact': f'"{name}" email OR phone OR address',
             'pdf': f'"{name}" filetype:pdf',
             'github': f'"{name}" site:github.com',
             'facebook': f'"{name}" site:facebook.com'}
    entity.properties['searches'] = {k: f'https://www.google.com/search?q={_q(q)}'
                                     for k, q in dorks.items()}

@transform(input='person', outputs=('url',), name='darkweb',
           description='Dark web search (Ahmia, clearnet .onion index, no Tor) (keyless)')
def _t_darkweb(entity, ctx):
    from urllib.parse import quote as _q
    try:
        r = SESSION.get(f'https://ahmia.fi/search/?q={_q(entity.value)}', timeout=12)
        n = 0
        for m in re.finditer(r'<h4[^>]*><a href="([^"]+)"[^>]*>([^<]+)</a>', r.text, re.DOTALL):
            ctx.emit('url', m.group(1), label='onion', titulo=m.group(2).strip()[:80])
            n += 1
            if n >= 15:
                break
    except Exception as _e:
        log.debug("darkweb ahmia: %s", _e)

@transform(input='url', outputs=(), name='url_check',
           description='URL reputation in URLhaus (abuse.ch, CC0, keyless)')
def _t_url_check(entity, ctx):
    try:
        d = SESSION.post('https://urlhaus-api.abuse.ch/v1/url/',
                         data={'url': entity.value}, timeout=8).json() or {}
        if d.get('query_status') == 'ok':
            entity.properties['urlhaus'] = d.get('threat', 'listed')
            entity.tag('malicious-url')
    except Exception as _e:
        log.debug("url_check urlhaus: %s", _e)

@transform(input='url', outputs=('email',), name='render_js',
           description='Renders the page with a headless browser (playwright): emails from the final DOM')
def _t_render_js(entity, ctx):
    url = entity.value
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    if not _public_url(url):
        return
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page(viewport={'width': 1280, 'height': 900})
            page.goto(url, timeout=20000, wait_until='networkidle')
            entity.properties['render_title'] = page.title()
            html_render = page.content()
            browser.close()
        for em in list(set(re.findall(
                r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', html_render)))[:15]:
            ctx.emit('email', em, label='in-render')
    except Exception as _e:
        log.debug("render_js: %s", _e)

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

@transform(input='domain', outputs=('url',), name='exposed_files',
           description='Probes for publicly exposed sensitive files (.env, .git, backups, keys, configs). '
                       'Plain HTTP GET on public URLs — no auth, no exploitation. Run ONLY against sites '
                       'you are authorized to test')
def _t_exposed_files(entity, ctx):
    base = f'https://{entity.value}'
    ok = 0   # H4: si NINGUNA ruta obtuvo respuesta, el host esta caido -> error,
             # no "sin archivos expuestos". Una ruta suelta que falla solo se salta.
    for path in _EXPOSED_PATHS:
        try:
            r = _fetch_seguro(base + path, timeout=8)
        except Exception:
            continue
        ok += 1
        if r.status_code != 200:
            continue
        body = (r.text or '')[:4000]
        sig = _EXPOSED_SIG.get(path)
        if sig:
            if not sig(body):
                continue
        elif 'text/html' in (r.headers.get('Content-Type', '') or '').lower():
            continue   # generic path returning an HTML page -> almost certainly a soft-404
        u = ctx.emit('url', base + path, label='EXPOSED file')
        if u:
            u.tag('exposed-file')
    if ok == 0:
        raise RuntimeError(f'{entity.value} no respondio en ninguna ruta -- host caido, no "sin archivos expuestos"')

_SECRET_RE = [
    ('AWS access key',  re.compile(r'AKIA[0-9A-Z]{16}')),
    ('Google API key',  re.compile(r'AIza[0-9A-Za-z_\-]{35}')),
    ('Stripe live key', re.compile(r'sk_live_[0-9A-Za-z]{24,}')),
    ('GitHub token',    re.compile(r'gh[pousr]_[0-9A-Za-z]{36,}')),
    ('Slack token',     re.compile(r'xox[baprs]-[0-9A-Za-z-]{10,}')),
    ('JWT',             re.compile(r'eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{6,}')),
    ('Private key',     re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----')),
]

@transform(input='url', outputs=('credential',), name='secret_scan',
           description='Fetches a page and its JavaScript and flags hardcoded secrets (API keys, tokens, '
                       'private keys). Public files only — no auth, no exploitation. Values are redacted in the graph')
def _t_secret_scan(entity, ctx):
    # H4: si la pagina principal no baja -> error, no "sin secretos" (no se escaneo).
    # Los .js sueltos que fallen se saltan (best-effort, ya tenemos el HTML).
    try:
        corpus = (_fetch_seguro(entity.value, timeout=10).text or '')[:500000]
    except Exception as _e:
        raise RuntimeError(f'no se pudo bajar {entity.value} -- no se escaneo, no "sin secretos": {_e}')
    for src in re.findall(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', corpus)[:8]:
        try:
            corpus += '\n' + (_fetch_seguro(urljoin(entity.value, src), timeout=8).text or '')[:300000]
        except Exception:
            continue
    seen = set()
    for label, rx in _SECRET_RE:
        for val in rx.findall(corpus):
            val = val if isinstance(val, str) else val[0]
            if (label, val) in seen:
                continue
            seen.add((label, val))
            red = (val[:6] + '…' + val[-4:]) if len(val) > 14 else val
            c = ctx.emit('credential', f'{label}: {red}', label='exposed secret')
            if c:
                c.tag('exposed-secret')
            if len(seen) >= 30:
                return

@transform(input='file', outputs=(), name='yara_bulk',
           description='Scans a folder with yara-rules (local only)')
def _t_yara_bulk(entity, ctx):
    folder = entity.value
    if not os.path.isdir(folder):
        return   # no es una carpeta escaneable (vacio legitimo)
    if not _which('yara-rules'):
        raise RuntimeError('yara-rules no instalado -- NO se escaneo, no es "sin malware"')
    archivos = []
    for root, _dirs, files in os.walk(folder):
        for f in files:
            archivos.append(os.path.join(root, f))
        if len(archivos) >= 200:
            break
    findings = []
    for archivo in archivos[:200]:
        try:
            if os.path.getsize(archivo) > 50_000_000:
                continue
            r = subprocess.run(['yara-rules', '/etc/yara/', archivo],
                               capture_output=True, text=True, timeout=15)
            salida = (r.stdout + r.stderr).strip()
        except Exception:
            continue
        if salida and 'no rules matched' not in salida.lower():
            findings.append({'file': archivo, 'result': salida[:300]})
            if len(findings) >= 50:
                break
    if findings:
        entity.properties['yara_hallazgos'] = findings[:20]
        entity.tag('yara-match')

@transform(input='person', outputs=(), name='wordlist',
           description='Likely password wordlist from the case via AI (Ollama)')
def _t_wordlist(entity, ctx):
    if not ia.available():
        return
    contexto = json.dumps(ctx.store.to_dict(), default=str)[:3000]
    prompt = (f'From the OSINT of the target "{entity.value}", generate a wordlist of '
              f'likely passwords: names, dates, organization, combinations (name+year, '
              f'name+123), leet speak. 30-50 entries, one per line, passwords only.\n\n'
              f'Data:\n{contexto}')
    try:
        resp = ia.ask(prompt, max_tokens=600, temp=0.6) or ''
    except Exception as _e:
        log.debug("wordlist ia: %s", _e)
        return
    words = [w.strip() for w in resp.split('\n') if len(w.strip()) >= 6][:50]
    if not words:
        return
    entity.properties['wordlist'] = words
    entity.properties['wordlist_total'] = len(words)
    try:
        slug = _case_slug(entity.value.lower()) or 'target'
        ruta = os.path.join(CASES_DIR, f'wordlist_{slug}.txt')
        with open(ruta, 'w', encoding='utf-8') as f:
            f.write('\n'.join(words))
        entity.properties['wordlist_file'] = ruta
    except Exception as _e:
        log.debug("wordlist save: %s", _e)

@transform(input='url', outputs=('url',), name='chronolocation',
           description='Chronolocation by shadows: SunCalc/ShadowMap (Bellingcat technique) (F9 step 121)')
def _t_chronolocation(entity, ctx):
    coords = parse_gps(entity.properties.get('gps', ''))
    enlaces = chronolocation_links(*(coords if coords else (None, None)))
    for herr, url in enlaces.items():
        ctx.emit('url', url, label=f'sun:{herr}', tool=herr)

@transform(input='url', outputs=('url',), name='satellite',
           description='Satellite cross-check of the location (Google Earth/Sentinel/Bing) -- requires GPS (F9 step 122)')
def _t_satellite(entity, ctx):
    coords = parse_gps(entity.properties.get('gps', ''))
    if not coords:
        return
    for herr, url in satellite_links(*coords).items():
        ctx.emit('url', url, label=f'satellite:{herr}', tool=herr)

@transform(input='url', outputs=('url',), name='landmarks',
           description='Landmark matching by image (Google Lens/Mapillary/Wikimapia) (F9 step 123)')
def _t_landmarks(entity, ctx):
    for herr, url in landmark_links(entity.value).items():
        ctx.emit('url', url, label=f'landmark:{herr}', tool=herr)

@transform(input='url', outputs=(), name='ocr',
           description='Cyrillic/Chinese/Latin OCR of the image (tesseract, langs rus+chi_sim+eng) (F9 step 125)')
def _t_ocr(entity, ctx):
    if not _which('tesseract'):
        return
    try:
        r = _fetch_seguro(entity.value, timeout=10, stream=True)
    except Exception:
        return
    with tempfile.NamedTemporaryFile(delete=False, suffix='.img') as f:
        for chunk in r.iter_content(8192):
            f.write(chunk)
            if f.tell() > 15_000_000:
                break
        fn = f.name
    try:
        out = run_tool(['tesseract', fn, 'stdout', '-l', 'rus+chi_sim+eng'], timeout=25)
        text = (out or '').strip()
        if not text:
            text = (run_tool(['tesseract', fn, 'stdout'], timeout=25) or '').strip()
        if text:
            entity.properties['ocr'] = text[:1000]
            entity.tag('has-text')
    finally:
        try:
            os.unlink(fn)
        except OSError:
            pass

TOR_PROXY = os.environ.get('OBSIDIAN_TOR', 'socks5h://127.0.0.1:9050')

def _tor_disponible():
    try:
        with socket.create_connection(('127.0.0.1', 9050), timeout=2):
            return True
    except Exception:
        return False

def _fetch_tor(url, timeout=25):
    """GET over Tor (socks5h resolves .onion through Tor itself)."""
    return SESSION.get(url, proxies={'http': TOR_PROXY, 'https': TOR_PROXY},
                       timeout=timeout, headers={'User-Agent': 'Mozilla/5.0'})

@transform(input='url', outputs=('email', 'url'), name='onion_fetch',
           description='Opens a .onion site via Tor and extracts title, emails and .onion links (F10 step 128)')
def _t_onion_fetch(entity, ctx):
    url = entity.value
    if '.onion' not in url:
        return
    if not url.startswith('http'):
        url = 'http://' + url
    if not _tor_disponible():
        entity.properties['tor'] = 'Tor unavailable (start the tor service)'
        return
    try:   # Tor esta activo: un fallo aqui es "no se pudo abrir el onion", no "vacio"
        r = _fetch_tor(url)
    except Exception as _e:
        raise RuntimeError(f'no se pudo abrir el onion via Tor: {_e}')
    m = re.search(r'<title[^>]*>(.*?)</title>', r.text[:8000], re.I | re.S)
    if m:
        entity.properties['onion_title'] = re.sub(r'\s+', ' ', m.group(1)).strip()[:120]
    for em in list(set(re.findall(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', r.text)))[:15]:
        ctx.emit('email', em, label='in-onion')
    for on in list(set(re.findall(r'[a-z2-7]{16,56}\.onion', r.text)))[:15]:
        ctx.emit('url', 'http://' + on, label='onion-link')
    entity.tag('onion-live')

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

@transform(input='user', outputs=('email', 'url'), name='telegram',
           requires_key=True,
           description='Mentions/links of the user or channel in Telegram (Telethon) (F10 step 130)')
def _t_telegram(entity, ctx):
    ok, res = _tg_mensajes(entity.value)
    if not ok:
        entity.properties['telegram'] = res
        return
    tid, textos = res
    entity.properties['telegram_id'] = tid
    text = '\n'.join(textos)
    for em in list(set(re.findall(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', text)))[:15]:
        ctx.emit('email', em, label='in-telegram')
    for u in list(set(re.findall(r'https?://[^\s"\'<>]+', text)))[:15]:
        ctx.emit('url', u[:200], label='in-telegram')

_LEAK_KW = ['leak', 'breach', 'database', 'combolist', 'stealer', 'ransomware',
            'dump', 'fullz', 'rdp access', 'initial access', 'base de data', 'filtracion']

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

@transform(input='user', outputs=('domain', 'email'), name='channel_leaks',
           requires_key=True,
           description='Watches a Telegram channel for mentions of leaks/breaches/ransomware (F10 step 131)')
def _t_channel_leaks(entity, ctx):
    ok, res = _tg_mensajes(entity.value, limite=100)
    if not ok:
        entity.properties['channel_leaks'] = res
        return
    _tid, textos = res
    hits = leak_matches(textos)
    if not hits:
        return
    entity.tag('leaks-channel')
    entity.properties['leaks_mentions'] = len(hits)
    entity.properties['leaks_sample'] = [h['text'] for h in hits[:5]]
    joined = '\n'.join(h['text'] for h in hits)
    for dom in list(set(re.findall(r'\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b', joined.lower())))[:15]:
        ctx.emit('domain', dom, label='mentioned-in-leaks')
    for em in list(set(re.findall(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', joined)))[:15]:
        ctx.emit('email', em, label='mentioned-in-leaks')

_HAYSTAK_ONION = ('http://haystak5njsmn2hqkewecpaxetahtwhsbsa64jom2k22z5afxhnpxfid.onion')

@transform(input='person', outputs=('url',), name='haystak',
           description='Dark web search in Haystak (via Tor) -- .onion links (F10 step 129)')
def _t_haystak(entity, ctx):
    if not _tor_disponible():
        entity.properties['haystak'] = 'requires Tor (start the tor service)'
        return
    from urllib.parse import quote as _q
    try:   # Tor activo: un fallo es "no se pudo buscar", no "sin resultados"
        r = _fetch_tor(f'{_HAYSTAK_ONION}/?q={_q(entity.value)}', timeout=30)
    except Exception as _e:
        raise RuntimeError(f'no se pudo buscar en Haystak via Tor: {_e}')
    for on in list(set(re.findall(r'[a-z2-7]{16,56}\.onion', r.text)))[:15]:
        ctx.emit('url', 'http://' + on, label='haystak')

def _download_image(url):
    """Downloads an image to a temp file (anti-SSRF). Returns the path or None."""
    try:
        r = _fetch_seguro(url, timeout=10, stream=True)
    except Exception:
        return None
    with tempfile.NamedTemporaryFile(delete=False, suffix='.img') as f:
        for chunk in r.iter_content(8192):
            f.write(chunk)
            if f.tell() > 15_000_000:
                break
        return f.name

@transform(input='url', outputs=(), name='ela', requires_key=False,
           description='Edit detection via Error Level Analysis (generates ELA image) (F9 step 126)')
def _t_ela(entity, ctx):
    fn = _download_image(entity.value)
    if not fn:
        return
    try:
        salida_dir = os.path.join(STATIC_DIR, 'ela')
        os.makedirs(salida_dir, exist_ok=True)
        nombre_img = f'{hashlib.md5(entity.value.encode()).hexdigest()[:10]}.png'
        max_diff = _ela(fn, os.path.join(salida_dir, nombre_img))
        if max_diff is not None:
            entity.properties['ela_img'] = f'/static/ela/{nombre_img}'
            entity.properties['ela_max_diff'] = max_diff
            entity.tag('ela-generated')
            if max_diff >= 50:
                entity.tag('review-edit')
    finally:
        try:
            os.unlink(fn)
        except OSError:
            pass

@transform(input='url', outputs=('hash',), name='phash',
           description='Perceptual hash (dHash): groups the same image reused across profiles (F9 step 127)')
def _t_phash(entity, ctx):
    fn = _download_image(entity.value)
    if not fn:
        return
    try:
        h = _phash(fn)
        if h:
            entity.properties['phash'] = h
            ctx.emit('hash', h, label='phash', hash_type='phash')
    finally:
        try:
            os.unlink(fn)
        except OSError:
            pass

_WALLET_RE = {
    'btc': re.compile(r'\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b'),
    'eth': re.compile(r'\b0x[a-fA-F0-9]{40}\b'),
}

_ES_BTC = re.compile(r'(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\Z')

@transform(input='wallet', outputs=('wallet',), name='tx_graph',
           description='Transaction counterparties of a BTC wallet (blockchain.info, keyless) (F11 step 138)')
def _t_tx_graph(entity, ctx):
    addr = entity.value
    if not _ES_BTC.match(addr):
        return
    try:
        d = SESSION.get(f'https://blockchain.info/rawaddr/{addr}',
                        params={'limit': 5}, timeout=12).json() or {}
    except Exception as _e:
        log.debug("tx_graph unavailable: %s", _e)
        return
    contrapartes = set()
    for tx in d.get('txs', [])[:5]:
        for inp in tx.get('inputs', []):
            a = (inp.get('prev_out') or {}).get('addr')
            if a and a != addr:
                contrapartes.add(a)
        for out in tx.get('out', []):
            a = out.get('addr')
            if a and a != addr:
                contrapartes.add(a)
    for c in list(contrapartes)[:30]:
        ctx.emit('wallet', c, label='tx', cadena='btc')

_ES_ETH = re.compile(r'0x[a-fA-F0-9]{40}\Z')

@transform(input='wallet', outputs=(), name='eth_balance',
           description='Balance of an Ethereum wallet (public RPC publicnode, keyless) (F11 step 142)')
def _t_eth_balance(entity, ctx):
    if not _ES_ETH.match(entity.value):
        return
    # cloudflare-eth.com fue deprecado (gateway publico legacy). publicnode es un
    # RPC publico keyless vigente.
    try:
        d = SESSION.post('https://ethereum-rpc.publicnode.com',
                         json={'jsonrpc': '2.0', 'method': 'eth_getBalance',
                               'params': [entity.value, 'latest'], 'id': 1}, timeout=10).json() or {}
        wei = int(d.get('result', '0x0'), 16)
        entity.properties['eth_balance'] = wei / 1e18
        entity.properties['cadena'] = 'eth'
    except Exception as _e:
        log.debug("eth_balance unavailable: %s", _e)

_RANSOM = {'addrs': None, 'ts': 0}

def _ransom_addrs():
    """Known ransomware addresses (Ransomwhere, CC0). 6h cache."""
    if _RANSOM['addrs'] is not None and time.time() - _RANSOM['ts'] < 21600:
        return _RANSOM['addrs']
    try:
        d = SESSION.get('https://api.ransomwhe.re/addresses', timeout=20).json() or {}
        _RANSOM['addrs'] = {x.get('address') for x in d.get('result', []) if x.get('address')}
        _RANSOM['ts'] = time.time()
    except Exception as _e:
        log.debug("ransomwhere unavailable: %s", _e)
    return _RANSOM['addrs'] or set()

@transform(input='wallet', outputs=(), name='wallet_risk',
           description='Address risk: linked to ransomware? (Ransomwhere, CC0, keyless) (F11 step 141)')
def _t_wallet_risk(entity, ctx):
    if entity.value in _ransom_addrs():
        entity.tag('ransomware')
        entity.properties['risk'] = 'linked to ransomware (Ransomwhere)'

@transform(input='wallet', outputs=('url',), name='exchange_attrib',
           description='Exchange attribution: links to Blockchair/WalletExplorer/Arkham/OXT (F11 step 140)')
def _t_exchange_attrib(entity, ctx):
    from urllib.parse import quote as _q
    a = _q(entity.value)
    enlaces = {'blockchair': f'https://blockchair.com/search?q={a}',
               'walletexplorer': f'https://www.walletexplorer.com/address/{a}',
               'arkham': f'https://intel.arkm.com/explorer/address/{a}',
               'oxt': f'https://oxt.me/address/{a}'}
    for herr, url in enlaces.items():
        ctx.emit('url', url, label=f'attrib:{herr}', tool=herr)

@transform(input='wallet', outputs=('wallet',), name='cluster_wallets',
           description='Clustering by co-inputs: addresses of the same owner (heuristic, blockchain.info) (F11 step 139)')
def _t_cluster_wallets(entity, ctx):
    addr = entity.value
    if not _ES_BTC.match(addr):
        return
    try:
        d = SESSION.get(f'https://blockchain.info/rawaddr/{addr}',
                        params={'limit': 20}, timeout=12).json() or {}
    except Exception as _e:
        log.debug("cluster_wallets unavailable: %s", _e)
        return
    mismo = set()
    for tx in d.get('txs', [])[:20]:
        inputs = [(i.get('prev_out') or {}).get('addr') for i in tx.get('inputs', [])]
        inputs = [a for a in inputs if a]
        if addr in inputs:
            mismo.update(a for a in inputs if a != addr)
    for a in list(mismo)[:30]:
        w = ctx.emit('wallet', a, label='same-owner', cadena='btc')
        if w:
            w.tag('same-owner')

@transform(input='url', outputs=('wallet',), name='extract_wallets',
           description='Extracts BTC/ETH addresses from a page (F11 step 137)')
def _t_extract_wallets(entity, ctx):
    try:
        r = _fetch_seguro(entity.value, timeout=10, stream=False)
    except Exception:
        return
    text = r.text[:200000]
    for cadena, rx in _WALLET_RE.items():
        for addr in list(set(rx.findall(text)))[:30]:
            ctx.emit('wallet', addr, label=cadena, cadena=cadena)

@transform(input='person', outputs=(), name='language_dorks',
           description='Dorks adapted to the name language (Cyrillic/Chinese/Latin) (F15 step 176)')
def _t_language_dorks(entity, ctx):
    from urllib.parse import quote as _q
    idioma = _ml.detect_language(entity.value)
    entity.properties['language_searches'] = [
        f'https://www.google.com/search?q={_q(d)}'
        for d in _ml.dorks_by_language(entity.value, idioma)]

@transform(input='person', outputs=('url',), name='local_engines',
           description='Search in local engines: Yandex, Baidu, Sogou (they index another internet) (F15 step 174)')
def _t_local_engines(entity, ctx):
    for motor, url in _ml.local_engines(entity.value).items():
        ctx.emit('url', url, label=f'motor:{motor}', engine=motor)

@transform(input='org', outputs=('url',), name='regional_registries',
           description='Company registries by region: QCC (China), RusProfile (Russia), OpenCorporates (F15 step 173)')
def _t_regional_registries(entity, ctx):
    for reg, url in _ml.regional_registries(entity.value).items():
        ctx.emit('url', url, label=f'registro:{reg}', registry=reg)

@transform(input='person', outputs=('person',), name='transliterate',
           description='Name variants in Cyrillic/Latin to search in each alphabet (F15 step 172)')
def _t_transliterate(entity, ctx):
    for alfabeto, variante in _ml.transliterate(entity.value).items():
        if variante and variante.lower() != entity.value.lower():
            ctx.emit('person', variante, label=f'translit:{alfabeto}')

@transform(input='user', outputs=('url',), name='regional_platforms',
           description='Profiles on regional platforms: VK, Weibo, Douyin, OK, Telegram (F15 step 171)')
def _t_plataformas_regionales(entity, ctx):
    for plat, url in _ml.regional_profiles(entity.value).items():
        ctx.emit('url', url, label=f'plataforma:{plat}', platform=plat)

_BLOCKLIST = {'nets': None, 'ts': 0}

_THREAT_FEEDS = [
    ('Feodo Tracker (botnet C2)', 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt'),
]

def _load_blocklist():
    if _BLOCKLIST['nets'] is not None and time.time() - _BLOCKLIST['ts'] < 21600:
        return _BLOCKLIST['nets']
    nets = []
    ok = 0
    for source, url in _THREAT_FEEDS:
        try:
            r = SESSION.get(url, timeout=15)
            if r.status_code != 200:
                raise RuntimeError(f'HTTP {r.status_code}')
            for linea in r.text.splitlines():
                linea = linea.strip()
                if not linea or linea.startswith('#'):
                    continue
                try:
                    nets.append((ipaddress.ip_network(linea, strict=False), source))
                except ValueError:
                    pass
            ok += 1
        except Exception as _e:
            log.debug("feed %s unavailable: %s", url, _e)
    # H4: si NINGUN feed cargo, no se puede afirmar "IP no listada". No cachear el
    # fallo (si lo cacheaba, toda IP salia "limpia" 6h) y propagar como error.
    if ok == 0:
        raise RuntimeError('no se pudo cargar ningun feed de amenazas -- la IP NO quedo "limpia"')
    _BLOCKLIST['nets'] = nets
    _BLOCKLIST['ts'] = time.time()
    return nets

@transform(input='ip', outputs=(), name='ip_blocklist',
           description='Is the IP in high-confidence CC0 threat feeds? (abuse.ch, keyless)')
def _t_ip_blocklist(entity, ctx):
    try:
        ip = ipaddress.ip_address(entity.value)
    except ValueError:
        return
    for red, source in _load_blocklist():
        if ip in red:
            entity.tag('threat-listed')
            entity.properties['threat_source'] = source
            return

@transform(input='ip', outputs=('org',), name='greynoise',
           description='Threat intel of the IP (GreyNoise Community, keyless but 25/day; 404=not observed)')
def _t_greynoise(entity, ctx):
    # H4: 404 = IP no observada (limpio legitimo, lo dice el docstring); 429 (cap
    # 25/dia) u otro no-200 = fallo de fuente -> error, no "sin amenazas".
    r = SESSION.get(f'https://api.greynoise.io/v3/community/{entity.value}', timeout=8)
    if r.status_code == 404:
        return
    if r.status_code != 200:
        raise RuntimeError(f'GreyNoise HTTP {r.status_code} (posible cap 25/dia)')
    d = r.json()
    if d.get('noise'):
        entity.tag('internet-scanning')
    if d.get('riot'):
        entity.tag('known-service')
        if d.get('name'):
            ctx.emit('org', d['name'], label='greynoise')
    clasif = d.get('classification')
    if clasif:
        entity.properties['greynoise'] = clasif
        if clasif == 'malicious':
            entity.tag('malicious')

@transform(input='domain', outputs=(), name='dns_txt',
           description='TXT records of the domain (SPF, verifications, etc.)')
def _t_dns_txt(entity, ctx):
    txt = _dig_txt(entity.value)   # fallo de dig -> error, ya no se guarda "[Error...]" como TXT
    if txt:
        entity.properties['txt'] = txt[:10]

@transform(input='domain', outputs=('org',), name='ssl',
           description='TLS certificate of the domain: issuer and validity')
def _t_ssl(entity, ctx):
    try:
        contexto = ssl.create_default_context()
        with socket.create_connection((entity.value, 443), timeout=8) as sock:
            with contexto.wrap_socket(sock, server_hostname=entity.value) as segura:
                cert = segura.getpeercert()
        issuer = dict(x[0] for x in cert.get('issuer', []))
        org = issuer.get('organizationName')
        if org:
            ctx.emit('org', org, label='cert issuer')
        cn = dict(x[0] for x in cert.get('subject', [])).get('commonName')
        if cn:
            entity.properties['cert_cn'] = cn
        entity.properties['cert_since'] = cert.get('notBefore')
        entity.properties['cert_expires'] = cert.get('notAfter')
    except Exception as _e:
        log.debug("ssl unavailable: %s", _e)

@transform(input='domain', outputs=('ip',), name='cert_pivot', requires_key=True,
           description='IPs with the same TLS cert (CN) across FOFA/Shodan -- same infra (F8)')
def _t_cert_pivot(entity, ctx):
    cn = entity.properties.get('cert_cn')
    if not cn:
        try:
            contexto = ssl.create_default_context()
            with socket.create_connection((entity.value, 443), timeout=8) as sock:
                with contexto.wrap_socket(sock, server_hostname=entity.value) as segura:
                    cert = segura.getpeercert()
            cn = dict(x[0] for x in cert.get('subject', [])).get('commonName')
        except Exception:
            cn = None
    if not cn:
        return
    for ip in _pivot_ips({'cert': cn}):
        ctx.emit('ip', ip, label='same-cert')


@app.route('/api/v2/transforms/<type>')
def api_v2_transforms(type):
    """Transforms that apply to an entity type (step 35)."""
    ts = [{'name': t.name, 'outputs': list(t.outputs),
           'requires_key': t.requires_key, 'description': t.description}
          for t in REGISTRO.applicable(type)]
    return jsonify({'type': type, 'transforms': ts})

_almacen_lock = threading.RLock()

def _run_transform_internal(type, value, name):
    """Runs a transform and persists (autosave). Shared by /run and the monitor.
    Raises ValueError/KeyError on bad input/unknown transform; a FAILURE of the
    source itself (timeout, ban, 500) does NOT raise -- it comes back as
    status='error' so the UI can tell 'source failed' from 'clean target'.
    Returns (produced, status, error), status = 'ok' | 'error' | 'empty'."""
    if not valid_type(type):
        raise ValueError('invalid entity type')
    seed = Entity(type, (value or '').strip())
    if not seed.well_formed():
        raise ValueError(f'malformed value for {type}')
    tr = REGISTRO.by_name(name)
    if tr is None:
        raise KeyError(f'transform not registered: {name}')
    _opsec_guard()   # kill-switch: fail CLOSED if anonymity can't be verified
    if _PROXIES['pool']:
        _rotate_proxy()
    _request_hygiene()
    _jitter()
    _record_footprint(name, type, value)
    with _almacen_lock:
        seed = _store.add(seed)
        produced, status, error = run_with_status(tr, seed, _store)
        if _ws_activo:
            try:
                _gestor.save(_ws_activo, _store)
                _gestor.record(_ws_activo, name, value, len(produced))
            except Exception as _e:
                log.warning("autosave failed: %s", _e)
    return produced, status, error

@app.route('/api/v2/run', methods=['POST'])
def api_v2_run():
    """Runs a transform on an entity {type, value} (step 36)."""
    d = request.json or {}
    try:
        produced, status, error = _run_transform_internal(
            d.get('type', ''), d.get('value', ''), d.get('transform', ''))
    except (KeyError, ValueError) as e:
        return _error(str(e), 400)
    return jsonify({'produced': [e.to_dict() for e in produced],
                    'status': status, 'error': error,
                    'total_entities': len(_store), 'workspace': _ws_activo})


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
    seed = Entity(tp, (d.get('value', '') or '').strip())
    if not seed.well_formed():
        return _error(f'malformed value for {tp}', 400)
    tmp = Store()
    seed = tmp.add(seed)
    try:
        _opsec_guard()   # kill-switch also guards ad-hoc Tools lookups
        produced = run_by_name(d.get('transform', ''), seed, tmp)
    except (KeyError, ValueError) as e:
        return _error(str(e), 400)
    return jsonify({'seed': seed.to_dict(),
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
    return jsonify(_host_tool_run(cat, d.get('tool', ''), d.get('arg', '')))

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
    try:
        import playwright
        pw = True
    except Exception:
        pw = False
    herramientas = {'dig': _existe('dig'), 'nmap': _existe('nmap'),
                    'whois': _existe('whois'), 'exiftool': _existe('exiftool'),
                    'nuclei': _existe('nuclei'), 'tailscale': _existe('tailscale'),
                    'playwright': pw}
    try:
        keys = _boveda.servicios()
    except Exception:
        keys = []
    return {
        'generado': datetime.datetime.now().strftime('%Y-%m-%d %H:%M'),
        'transforms': {'total': total, 'por_tipo': por_tipo, 'con_key': sorted(set(con_key))},
        'herramientas': herramientas,
        'keys': keys,
        'ia': {'available': ia.available(), 'modelo': ia.MODELO},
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
    if request.method == 'POST':
        text = (request.json or {}).get('yaml', '')
        n = load_yaml_rules(text)
        try:
            os.makedirs(os.path.dirname(_RULES_FILE), exist_ok=True)
            with open(_RULES_FILE, 'w', encoding='utf-8') as f:
                f.write(text)
        except Exception as _e:
            log.warning("could not save reglas.yaml: %s", _e)
        return jsonify({'ok': True, 'cargadas': n})
    from core.correlacion import _YAML_RULES
    return jsonify({'reglas': _YAML_RULES})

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

@app.route('/api/v2/recon', methods=['POST'])
def api_v2_recon():
    """Runs all transforms applicable to the seed in parallel (step 102)."""
    d = request.json or {}
    type = d.get('type', '')
    value = (d.get('value', '') or '').strip()
    if not valid_type(type):
        return _error('invalid entity type', 400)
    con_keys = bool(d.get('con_keys'))
    with _almacen_lock:
        _store.create(type, value)
    ts = [t for t in REGISTRO.applicable(type) if con_keys or not t.requires_key]
    tasks = [(type, value, t.name) for t in ts]
    res = run_batch(tasks, _store, lock=_almacen_lock)
    if _ws_activo:
        with _almacen_lock:
            try:
                _gestor.save(_ws_activo, _store)
            except Exception as _e:
                log.warning("autosave recon failed: %s", _e)
    return jsonify({'results': res, 'total_entities': len(_store), 'workspace': _ws_activo})

_tareas = TaskManager()

@app.route('/api/v2/recon_async', methods=['POST'])
def api_v2_recon_async():
    """Launches the recon in the background (step 37) and returns a job_id. Progress
    is listened to on /api/v2/task/<id>/stream (SSE). Does not block the request."""
    d = request.json or {}
    type = d.get('type', '')
    value = (d.get('value', '') or '').strip()
    if not valid_type(type):
        return _error('invalid entity type', 400)
    con_keys = bool(d.get('con_keys'))

    def trabajo(emit):
        with _almacen_lock:
            _store.create(type, value)
        ts = [t for t in REGISTRO.applicable(type) if con_keys or not t.requires_key]
        tasks = [(type, value, t.name) for t in ts]
        emit({'type': 'inicio', 'total': len(tasks)})

        def prog(name, n, hechas, total, status='ok', error=None):
            emit({'type': 'progreso', 'transform': name, 'nuevas': n,
                  'hechas': hechas, 'total': total, 'entities': len(_store),
                  'status': status, 'error': error})
        res = run_batch(tasks, _store, lock=_almacen_lock, on_progreso=prog)
        if _ws_activo:
            with _almacen_lock:
                try:
                    _gestor.save(_ws_activo, _store)
                except Exception as _e:
                    log.warning("autosave recon_async: %s", _e)
        return {'results': res, 'total_entities': len(_store)}

    return jsonify({'job_id': _tareas.create(trabajo)})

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
    ent = _store.add(ent)
    if _ws_activo:
        try:
            _gestor.save(_ws_activo, _store)
        except Exception as _e:
            log.warning("autosave failed: %s", _e)
    return jsonify({'ok': True, 'id': ent.id})

def _autosave():
    if _ws_activo:
        try:
            _gestor.save(_ws_activo, _store)
        except Exception as _e:
            log.warning("autosave failed: %s", _e)

@app.route('/api/v2/entity/note', methods=['POST'])
def api_v2_note():
    """Analyst note on an entity (F6 step 88)."""
    d = request.json or {}
    e = _store.get(d.get('id', ''))
    if not e:
        return _error('entity not found', 404)
    e.properties['nota'] = (d.get('nota', '') or '')[:1000]
    _autosave()
    return jsonify({'ok': True})

@app.route('/api/v2/entity/tag', methods=['POST'])
def api_v2_tag():
    """Toggle an analyst tag (interesante/descartado/falso-positivo)."""
    d = request.json or {}
    e = _store.get(d.get('id', ''))
    if not e:
        return _error('entity not found', 404)
    tag = (d.get('tag', '') or '').strip()[:30]
    if not tag:
        return _error('missing tag', 400)
    e.tags.discard(tag) if tag in e.tags else e.tags.add(tag)
    _autosave()
    return jsonify({'ok': True, 'tags': sorted(e.tags)})

@app.route('/api/v2/grafo')
def api_v2_graph():
    """Typed graph. ?migrar=1 converts the old case['data'] to the new model."""
    if request.args.get('migrar') == '1':
        return jsonify(migrate_case(case).to_dict())
    return jsonify(_store.to_dict())

@app.route('/api/v2/workspaces', methods=['GET', 'POST', 'DELETE'])
def api_v2_workspaces():
    """Workspace CRUD (F3 step 44). Each one is an isolated SQLite case."""
    global _store, _ws_activo
    if request.method == 'GET':
        return jsonify({'workspaces': _gestor.list_ws(), 'active': _ws_activo})
    name = (request.json or {}).get('name', '')
    if request.method == 'POST':
        try:
            _store = _gestor.create(name)
        except ValueError as e:
            return _error(str(e), 400)
        _ws_activo = _case_slug(name)
        return jsonify({'ok': True, 'active': _ws_activo})
    if request.method == 'DELETE':
        _gestor.delete(name)
        if _ws_activo == _case_slug(name):
            _store, _ws_activo = Store(), None
        return jsonify({'ok': True, 'active': _ws_activo})

@app.route('/api/v2/workspaces/open', methods=['POST'])
def api_v2_workspace_abrir():
    """Loads a workspace into memory and makes it the active one (F3 step 45)."""
    global _store, _ws_activo
    name = (request.json or {}).get('name', '')
    try:
        _store = _gestor.load(name)
    except KeyError:
        return _error('workspace not found', 404)
    _ws_activo = _case_slug(name)
    _apply_opsec_profile(_ws_activo)
    return jsonify({'ok': True, 'active': _ws_activo, 'total_entities': len(_store)})

@app.route('/api/v2/workspaces/history')
def api_v2_ws_historial():
    """Transform history of the active workspace (F3 step 48)."""
    return jsonify({'history': _gestor.history(_ws_activo) if _ws_activo else []})

@app.route('/api/v2/workspaces/snapshot', methods=['GET', 'POST'])
def api_v2_ws_snapshot():
    """Create (POST) or list (GET) snapshots of the active workspace (F3 step 49)."""
    if not _ws_activo:
        return _error('no active workspace', 400)
    if request.method == 'POST':
        try:
            sid = _gestor.snapshot(_ws_activo)
        except KeyError:
            return _error('workspace not found', 404)
        return jsonify({'ok': True, 'snapshot': sid})
    return jsonify({'snapshots': _gestor.list_snapshots(_ws_activo)})

_OPSEC = {'anonimo': False}

def _set_anonimo(on):
    _OPSEC['anonimo'] = bool(on)
    SESSION.proxies = {'http': TOR_PROXY, 'https': TOR_PROXY} if on else {}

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
    p = pool[_PROXIES['i'] % len(pool)]
    _PROXIES['i'] += 1
    SESSION.proxies = {'http': p, 'https': p}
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
    p = _read_profiles().get(ws, {})
    _OPSEC_HIGIENE['on'] = bool(p.get('higiene'))
    _OPSEC_JITTER['min'] = float(p.get('jitter_min', 0) or 0)
    _OPSEC_JITTER['max'] = float(p.get('jitter_max', 0) or 0)
    _PROXIES['pool'] = list(p.get('proxies', []) or [])
    _PROXIES['i'] = 0
    _set_anonimo(bool(p.get('anonimo')) and _tor_disponible())
    _OPSEC['person'] = p.get('person')
    return p

@app.route('/api/v2/opsec/profile', methods=['GET', 'POST'])
def api_v2_opsec_perfil():
    """OPSEC profile (network identity) associated with a workspace (F13 step 157)."""
    if request.method == 'POST':
        d = request.json or {}
        ws = _case_slug(d.get('workspace', '') or '')
        if not ws:
            return _error('missing workspace', 400)
        perfiles = _read_profiles()
        perfiles[ws] = d.get('perfil', {}) or {}
        try:
            os.makedirs(os.path.dirname(_OPSEC_PROFILES), exist_ok=True)
            with open(_OPSEC_PROFILES, 'w', encoding='utf-8') as f:
                json.dump(perfiles, f, indent=2, ensure_ascii=False)
        except Exception as e:
            return _error(f'could not save: {e}', 500)
        if ws == _ws_activo:
            _apply_opsec_profile(ws)
        return jsonify({'ok': True})
    return jsonify({'perfil': _read_profiles().get(_ws_activo, {}), 'active': _ws_activo,
                    'estado': {'anonimo': _OPSEC['anonimo'], 'higiene': _OPSEC_HIGIENE['on'],
                               'proxies': len(_PROXIES['pool']), 'person': _OPSEC.get('person')}})

# ── Playbooks (1-click recon chains) + bulk import ───────────────────────────
_PLAYBOOKS = [
    {'name': 'external_recon', 'input': 'domain',
     'description': 'Full external footprint: subdomains, DNS, IPs, tech, CVEs + exploit intel',
     'steps': ['crtsh', 'ct_certspotter', 'subdomains_ht', 'rapiddns', 'anubis_subdomains',
               'otx_passivedns', 'dns_a', 'dns_mx', 'dns_ns', 'rdap', 'http_probe', 'tech',
               'cve_lookup', 'cve_intel', 'geo_ip', 'reverse_ip', 'ports', 'ssl', 'takeover',
               'wayback_urls']},
    {'name': 'attack_surface', 'input': 'domain',
     'description': 'Offensive surface: subdomains, exposed files & secrets, ports, vulns',
     'steps': ['subdomains_ht', 'rapiddns', 'anubis_subdomains', 'http_probe', 'wayback_urls',
               'exposed_files', 'secret_scan', 'ports', 'deep_scan', 'nuclei', 'tech',
               'cve_lookup', 'cve_intel', 'takeover']},
    {'name': 'ip_recon', 'input': 'ip',
     'description': 'Everything about an IP: geo/ASN, neighbors, ports, reputation, passive exposure',
     'steps': ['geo_ip', 'reverse_ip', 'internetdb', 'ports', 'ip_reputation', 'greynoise',
               'ip_blocklist', 'asn_netblocks']},
    {'name': 'person', 'input': 'user',
     'description': 'Username footprint across platforms',
     'steps': ['sherlock', 'maigret', 'github_user']},
    {'name': 'email_recon', 'input': 'email',
     'description': 'Email exposure: breaches, infostealer logs, registered sites',
     'steps': ['breaches_xon', 'comb', 'stealer_hudsonrock', 'holehe', 'gravatar', 'email_spoofable']},
]

@app.route('/api/v2/playbooks')
def api_v2_playbooks():
    return jsonify({'playbooks': [{'name': p['name'], 'input': p['input'],
                                   'description': p['description'], 'steps': len(p['steps'])}
                                  for p in _PLAYBOOKS]})

@app.route('/api/v2/playbook', methods=['POST'])
def api_v2_playbook():
    """Runs a curated chain of transforms (a Machine) that cascades from the seed."""
    d = request.json or {}
    pb = next((p for p in _PLAYBOOKS if p['name'] == d.get('playbook')), None)
    if not pb:
        return _error('unknown playbook', 404)
    value = (d.get('value') or '').strip()
    try:
        seed = Entity(pb['input'], value)
        if not seed.well_formed():
            return _error(f'malformed {pb["input"]}: {value}', 400)
        _opsec_guard()
    except ValueError as e:
        return _error(str(e), 400)
    from core.transforms import Machine, Runner
    machine = Machine(name=pb['name'], steps=tuple(pb['steps']))
    with _almacen_lock:
        _request_hygiene()
        if _PROXIES['pool']:
            _rotate_proxy()
        seed = _store.add(seed)
        produced = Runner(_store).run_machine(machine, seed)
        _record_footprint(f"playbook:{pb['name']}", pb['input'], value)
        if _ws_activo:
            try:
                _gestor.save(_ws_activo, _store)
                _gestor.record(_ws_activo, f"playbook:{pb['name']}", value, len(produced))
            except Exception as _e:
                log.warning("autosave failed: %s", _e)
    return jsonify({'playbook': pb['name'], 'produced': len(produced),
                    'total_entities': len(_store), 'workspace': _ws_activo})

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
                    _store.add(e)
                    added += 1
            except ValueError:
                continue
        if _ws_activo and added:
            try:
                _gestor.save(_ws_activo, _store)
            except Exception as _e:
                log.warning("autosave failed: %s", _e)
    return jsonify({'added': added, 'total_entities': len(_store)})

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

def _opsec_guard():
    """Kill-switch (fail-CLOSED): refuse to run a transform unless traffic is provably
    anonymized. Prevents leaking your real IP to a target because Tor/proxy silently
    dropped. No-op when the kill-switch is off."""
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
def _terminal_allowed():
    host = os.environ.get('OBSIDIAN_HOST', '127.0.0.1')
    loopback = host in ('127.0.0.1', '::1', 'localhost', '')
    return loopback or os.environ.get('OBSIDIAN_TERMINAL_EXPOSED') == '1'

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

def _webhook_rate_ok(ip, now):
    """Rate-limit simple por IP (el webhook no tiene sesion que lo frene)."""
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
    pb = next((p for p in _PLAYBOOKS if p['name'] == d.get('playbook')), None)
    if not pb:
        return _error('unknown playbook', 404)
    value = (d.get('value') or d.get('target') or '').strip()
    try:
        seed = Entity(pb['input'], value)
        if not seed.well_formed():
            return _error(f'malformed {pb["input"]}: {value}', 400)
        _opsec_guard()
    except ValueError as e:
        return _error(str(e), 400)
    from core.transforms import Machine, Runner
    with _almacen_lock:
        seed = _store.add(seed)
        produced = Runner(_store).run_machine(Machine(name=pb['name'], steps=tuple(pb['steps'])), seed)
        if _ws_activo:
            try:
                _gestor.save(_ws_activo, _store)
                _gestor.record(_ws_activo, f"webhook:{pb['name']}", value, len(produced))
            except Exception as _e:
                log.warning("autosave failed: %s", _e)
    return jsonify({'ok': True, 'playbook': pb['name'], 'produced': len(produced),
                    'total_entities': len(_store)})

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
    """(lat, lon) of an entity if it carries real coordinates. IPs get them from
    geo_ip; images/urls from EXIF GPS (lat/lon or a 'gps' 'lat,lon' string)."""
    p = e.properties or {}
    for la, lo in (('lat', 'lon'), ('latitude', 'longitude')):
        if isinstance(p.get(la), (int, float)) and isinstance(p.get(lo), (int, float)):
            return float(p[la]), float(p[lo])
    gps = p.get('gps') or p.get('GPSPosition')
    if isinstance(gps, str) and ',' in gps:
        try:
            a, b = gps.split(',', 1)
            return float(a.strip()), float(b.strip())
        except ValueError:
            pass
    return None

@app.route('/api/v2/map')
def api_v2_map():
    """Geolocated points of the current case + arcs between related located entities.
    Feeds the live map. Coordinates are REAL (geo_ip lat/lon, EXIF GPS) — IP geo is
    city/datacenter-accurate, not household-accurate."""
    pts, by_id = [], {}
    for e in _store.entities:
        c = _coords_of(e)
        if not c:
            continue
        by_id[e.id] = c
        pts.append({'id': e.id, 'type': e.type, 'value': e.value,
                    'lat': c[0], 'lon': c[1],
                    'city': (e.properties or {}).get('city'),
                    'country': (e.properties or {}).get('country')})
    arcs = []
    for r in _store.relations:
        if r.source in by_id and r.target in by_id and r.source != r.target:
            s, t = by_id[r.source], by_id[r.target]
            arcs.append({'from': {'lat': s[0], 'lon': s[1]},
                         'to': {'lat': t[0], 'lon': t[1]}, 'label': r.label})
    return jsonify({'points': pts, 'arcs': arcs,
                    'located': len(pts), 'total': len(_store)})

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
        log.debug("map layer %s: %s", name, _e)
        data = {'points': []}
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
        news += _fetch_news(code)[:4]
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
    ents = _store.entities
    by_type = {}
    for e in ents:
        by_type[e.type] = by_type.get(e.type, 0) + 1
    findings = correlate(_store)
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
    return jsonify({'workspace': _ws_activo, 'headline': headline,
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
            e = _store.get(d.get('id'))
            if not e:
                return _error('entity not found', 404)
            for t in [t for t in e.tags if t.startswith('triage:')]:
                e.untag(t)
            if status != 'new':
                e.tag(f'triage:{status}')
            if _ws_activo:
                try:
                    _gestor.save(_ws_activo, _store)
                except Exception as _e:
                    log.warning("autosave failed: %s", _e)
        return jsonify({'ok': True, 'id': d.get('id'), 'status': status})
    cols = {s: [] for s in _TRIAGE}
    for e in _store.entities:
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
    _ssrf_ip = _public_ip(url)
    if _ssrf_ip is None:
        return _error('URL blocked (SSRF): internal/private/loopback or disallowed scheme', 400)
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
    t0 = time.time()
    _p = urlparse(url)
    _port = _p.port or (443 if _p.scheme == 'https' else 80)
    try:
        with pin_host(_p.hostname, _port, _ssrf_ip):  # pin vs DNS rebinding (seg #4)
            r = SESSION.request(method, url, headers=headers or None,
                                data=(d.get('body') or None), timeout=20, allow_redirects=False)
    except Exception as e:
        return jsonify({'error': str(e)}), 200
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
        ents = _store.of_type(t)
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
    if not _ws_activo:
        return _error('no active workspace', 400)
    sid = request.args.get('snapshot')
    if not sid:
        return jsonify({'snapshots': _gestor.list_snapshots(_ws_activo)})
    try:
        viejo = _gestor.load_snapshot(_ws_activo, sid)
    except KeyError:
        return _error('snapshot not found', 404)
    ids_v = {e.id: e for e in viejo.entities}
    ids_n = {e.id: e for e in _store.entities}
    agregados = [{'type': e.type, 'value': e.value} for i, e in ids_n.items() if i not in ids_v]
    removidos = [{'type': e.type, 'value': e.value} for i, e in ids_v.items() if i not in ids_n]
    return jsonify({'snapshot': sid, 'agregados': agregados, 'removidos': removidos,
                    'total_antes': len(viejo), 'total_ahora': len(_store)})

@app.route('/api/v2/exposure')
def api_v2_exposicion():
    """Target exposure score: surface size + risk (F12 step 149)."""
    counts = {t: len(_store.of_type(t)) for t in _ACTIVE_TYPES}
    h = correlate(_store)
    risk = risk_score(h)
    return jsonify({'exposicion': exposure_score(counts, risk), 'risk': risk,
                    'surface': counts, 'findings': len(h)})

@app.route('/api/v2/findings')
def api_v2_findings():
    """Runs the correlation engine on the active case (F4 steps 62, 64)."""
    h = correlate(_store)
    return jsonify({'findings': [x.to_dict() for x in h], 'score': risk_score(h)})

def _target_of_store():
    """Best 'target' candidate of the case for the report header. Prefers the SEED
    (entity with no provenance = added by hand, not derived by a transform), so the
    report shows the real target and not a child datum."""
    ents = _store.entities
    if not ents:
        return None
    obj = _store.of_type('target')
    if obj:
        return sorted(obj, key=lambda e: e.value)[0].value
    orden = {'domain': 0, 'ip': 1, 'email': 2, 'user': 3, 'url': 4, 'wallet': 5}
    semillas = [e for e in ents if not e.provenance]
    cand = [e for e in (semillas or ents) if e.type in orden] or (semillas or ents)
    return sorted(cand, key=lambda e: (orden.get(e.type, 9), e.value))[0].value

@app.route('/api/v2/report')
@app.route('/v2/report')
def api_v2_report():
    """Self-contained HTML report of the active case (F7 step 93): risk summary,
    findings, entity inventory and embedded graph. ?grafo=0 omits it (lighter)."""
    h = correlate(_store)
    vis_js = None
    if request.args.get('grafo', '1') != '0':
        ruta_vis = os.path.join(STATIC_DIR, _VIS)
        if os.path.exists(ruta_vis):
            with open(ruta_vis, encoding='utf-8') as f:
                vis_js = f.read()
    html_doc = generate_report(
        _store, findings=h, score=risk_score(h),
        meta={'workspace': _ws_activo, 'target': _target_of_store()},
        vis_js=vis_js)
    return Response(html_doc, mimetype='text/html')

# The case-export endpoints (/api/v2/export/{json,csv,obsidian}) now live in
# blueprints/export.py (registered at the bottom of this file). First step of the
# obsidian_web.py -> blueprints split.

_monitor = None
_monitor_tareas = []

def _monitor_snapshot():
    with _almacen_lock:
        return _snap_estado(_store)

def _monitor_refrescar():
    for t in _monitor_tareas:
        try:
            _run_transform_internal(t['type'], t['value'], t['transform'])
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

def _monitor_alerta(changes):
    """Monitor alert hook (step 95): notifies the phone via ntfy (step 96)."""
    log.info("MONITOR: %s", changes.summary())
    topic = _ntfy_topic()
    if topic:
        send_ntfy(topic, changes.summary(), titulo='OBSIDIAN · change detected',
                    prioridad='high', tags='satellite,warning')

def _tareas_monitor_default():
    """Re-runs, on the seed, the transforms that already built the graph."""
    seed_valor = _target_of_store()
    if not seed_valor:
        return []
    seed = next((e for e in _store.entities if e.value == seed_valor), None)
    if not seed:
        return []
    usados = set()
    for e in _store.entities:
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
        'ntfy': bool(_ntfy_topic()),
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
    global _monitor, _monitor_tareas
    d = request.json or {}
    interval = max(30, int(d.get('interval', 300)))
    _monitor_tareas = d.get('tasks') or _tareas_monitor_default()
    if not _monitor_tareas:
        return _error('nothing to monitor: add a target and run transforms first', 400)
    if _monitor and _monitor.active:
        _monitor.stop()
    _monitor = Monitor(_monitor_snapshot, _monitor_refrescar,
                       on_alerta=_monitor_alerta, interval=interval)
    _monitor.start()
    return jsonify({'active': True, 'interval': interval, 'tasks': _monitor_tareas})

@app.route('/api/v2/monitor/stop', methods=['POST'])
def api_v2_monitor_stop():
    if _monitor:
        _monitor.stop()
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
                e = _store.create(type, value)
                agregadas.append({'type': e.type, 'value': e.value})
            except Exception:
                pass
        if _ws_activo:
            try:
                _gestor.save(_ws_activo, _store)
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
    contexto = json.dumps(_store.to_dict(), default=str)[:3500]
    prompt = (f'You are an analyst with access to this OSINT case. Answer the question using ONLY this '
              f'data; if the answer is not in it, say so clearly.\n\nData:\n{contexto}\n\n'
              f'Question: {pregunta}')
    try:
        resp = ia.ask(prompt, max_tokens=500, temp=0.3)
    except Exception as e:
        return _error(f'AI failed: {e}', 500)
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
        return _error(f'AI failed: {e}', 500)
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
        return _error(f'AI failed: {e}', 500)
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
        return _error(f'AI failed: {e}', 500)
    return jsonify({'traduccion': resp})

@app.route('/api/v2/ia/<modo>', methods=['POST'])
def api_v2_ia_modo(modo):
    """Case-level AI (step 34 backfill): MITRE scenario / surface / analyze."""
    if modo not in _AI_PROMPTS:
        return _error('invalid mode', 404)
    if not ia.available():
        return _error('AI (Ollama) unavailable', 503)
    contexto = json.dumps(_store.to_dict(), default=str)[:3500]
    prompt = _AI_PROMPTS[modo].format(target=_target_of_store() or 'el target', data=contexto)
    try:
        resp = ia.ask(prompt, max_tokens=700, temp=0.4)
    except Exception as e:
        return _error(f'AI failed: {e}', 500)
    return jsonify({'modo': modo, 'result': resp})

@app.route('/api/v2/findings/ia', methods=['POST'])
def api_v2_findings_ai():
    """AI-assisted correlation (F4 step 65): Ollama summarizes the risk and
    suggests the next step from the case findings."""
    h = correlate(_store)
    if not h:
        return jsonify({'summary': 'No findings to analyze yet. Run more transforms.'})
    counts = {}
    for e in _store.entities:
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
    h = correlate(_store)
    if not h:
        return jsonify({'revisiones': []})
    idmap = {e.id: e for e in _store.entities}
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


@app.route('/api/report', methods=['POST'])
def api_report():
    if not case['data']: return jsonify({'error':'No data collected yet'}), 400
    path = _generate_html_report()
    return jsonify({'ok':True, 'path':path})

@app.route('/report_pdf')
def report_pdf():
    path = _generate_html_report()
    with open(path) as f: contenido = f.read()
    contenido = contenido.replace('</head>',
        '<style>@media print{body{background:#fff!important;color:#000!important}.section{border:1px solid #ccc!important;background:#f9f9f9!important}pre{color:#333!important}h1,h2{color:#333!important}}</style></head>')
    return contenido

@app.route('/api/darkweb', methods=['POST'])
def api_darkweb():
    q = (request.json or {}).get('query','')
    if not q: return jsonify({'error':'No query'}), 400
    return jsonify(_darkweb_search(q))

@app.route('/api/shodan', methods=['POST'])
def api_shodan():
    d = request.json or {}
    if d.get('ip'):
        if not _safe_target(d['ip']):
            return jsonify({'error': 'Invalid IP: disallowed characters'}), 400
        return jsonify(_shodan_ip(d['ip']))
    q = d.get('query','')
    if not q: return jsonify({'error':'No query'}), 400
    return jsonify(_shodan_search(q))

@app.route('/api/netlas', methods=['POST'])
def api_netlas():
    q = (request.json or {}).get('query','')
    if not q: return jsonify({'error':'No query'}), 400
    return jsonify(_netlas_search(q))

@app.route('/api/kali', methods=['POST'])
def api_kali():
    if not _terminal_allowed():
        return _error('distro tool execution is disabled on a non-loopback bind '
                      '(set OBSIDIAN_TERMINAL_EXPOSED=1 to opt in)', 403)
    d = request.json or {}
    tool_id = d.get('tool', '')
    arg = d.get('arg', '').strip()
    def _stream():
        yield f"data: {json.dumps({'status':'starting','tool':tool_id})}\n\n"
        try:
            result = _kali_run(tool_id, arg)
            yield f"data: {json.dumps({'status':'completed','result':result})}\n\n"
        except Exception as e:
            yield f"data: {json.dumps({'status':'error','message':str(e)})}\n\n"
    return Response(stream_with_context(_stream()),
                   mimetype='text/event-stream',
                   headers={'Cache-Control':'no-cache','X-Accel-Buffering':'no'})

@app.route('/api/kali/tools')
def api_kali_tools():
    return jsonify(KALI_TOOLS)

@app.route('/api/parrot', methods=['POST'])
def api_parrot():
    if not _terminal_allowed():
        return _error('distro tool execution is disabled on a non-loopback bind '
                      '(set OBSIDIAN_TERMINAL_EXPOSED=1 to opt in)', 403)
    d = request.json or {}
    tool_id = d.get('tool','')
    arg = d.get('arg','').strip()
    def _stream():
        yield f"data: {json.dumps({'status':'starting','tool':tool_id})}\n\n"
        try:
            result = _distrobox_run('parrot', PARROT_TOOLS, tool_id, arg)
            yield f"data: {json.dumps({'status':'completed','result':result})}\n\n"
        except Exception as e:
            yield f"data: {json.dumps({'status':'error','message':str(e)})}\n\n"
    return Response(stream_with_context(_stream()),
                   mimetype='text/event-stream',
                   headers={'Cache-Control':'no-cache','X-Accel-Buffering':'no'})

@app.route('/api/parrot/tools')
def api_parrot_tools():
    return jsonify(PARROT_TOOLS)

@app.route('/api/remnux', methods=['POST'])
def api_remnux():
    if not _terminal_allowed():
        return _error('distro tool execution is disabled on a non-loopback bind '
                      '(set OBSIDIAN_TERMINAL_EXPOSED=1 to opt in)', 403)
    d = request.json or {}
    tool_id = d.get('tool','')
    arg = d.get('arg','').strip()
    def _stream():
        yield f"data: {json.dumps({'status':'starting','tool':tool_id})}\n\n"
        try:
            result = _distrobox_run('remnux', REMNUX_TOOLS, tool_id, arg)
            yield f"data: {json.dumps({'status':'completed','result':result})}\n\n"
        except Exception as e:
            yield f"data: {json.dumps({'status':'error','message':str(e)})}\n\n"
    return Response(stream_with_context(_stream()),
                   mimetype='text/event-stream',
                   headers={'Cache-Control':'no-cache','X-Accel-Buffering':'no'})

@app.route('/api/remnux/tools')
def api_remnux_tools():
    return jsonify(REMNUX_TOOLS)

@app.route('/api/blackarch', methods=['POST'])
def api_blackarch():
    if not _terminal_allowed():
        return _error('distro tool execution is disabled on a non-loopback bind '
                      '(set OBSIDIAN_TERMINAL_EXPOSED=1 to opt in)', 403)
    d       = request.json or {}
    tool_id = d.get('tool','')
    arg     = d.get('arg','')
    try:
        result = _distrobox_run('blackarch', BLACKARCH_TOOLS, tool_id, arg)
        return jsonify({'ok': True, 'result': result})
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/api/blackarch/tools')
def api_blackarch_tools():
    return jsonify(BLACKARCH_TOOLS)

@app.route('/api/apikeys', methods=['POST'])
def api_keys():
    d = request.json or {}
    if 'vt_key' in d: os.environ['VT_API_KEY'] = d['vt_key']
    if 'abuse_key' in d: os.environ['ABUSEIPDB_KEY'] = d['abuse_key']
    return jsonify({'ok': True})

@app.route('/api/shodan/key', methods=['POST'])
def api_shodan_key():
    global SHODAN_KEY
    SHODAN_KEY = (request.json or {}).get('key','')
    return jsonify({'ok': True})

@app.route('/api/netlas/key', methods=['POST'])
def api_netlas_key():
    global NETLAS_KEY
    NETLAS_KEY = (request.json or {}).get('key','')
    return jsonify({'ok': True})

@app.route('/api/timeline')
def api_timeline():
    return jsonify({'eventos': _build_timeline()})

@app.route('/api/monitor', methods=['GET','POST','DELETE'])
def api_monitor():
    if request.method == 'GET':
        return jsonify({'active': monitor_state['active'],
                       'target': monitor_state['target'],
                       'alerts': monitor_state['alerts'][-20:],
                       'interval': monitor_state['interval']})
    if request.method == 'POST':
        d = request.json or {}
        ok = _monitor_start(d.get('target', case.get('target','')),
                            int(d.get('interval', 3600)))
        return jsonify({'ok': ok})
    if request.method == 'DELETE':
        _monitor_stop()
        return jsonify({'ok': True})

@app.route('/api/grafo')
def api_graph():
    return jsonify(_build_graph())

@app.route('/api/data')
def api_data():
    with case_lock:
        return jsonify({'data': case['data'], 'history': case['history'][-20:]})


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

if __name__ == '__main__':
    _load_user_rules()
    if os.environ.get('OBSIDIAN_ANONIMO') and _tor_disponible():
        _set_anonimo(True)
    host = os.environ.get('OBSIDIAN_HOST', '127.0.0.1')
    ts = _tailscale_ip()
    lineas = [f"   This machine: http://localhost:{PORT}"]
    if host in ('0.0.0.0', '::'):
        lineas.append(f"   LAN:         http://{_get_local_ip()}:{PORT}  (⚠ exposed to the whole local network)")
    else:
        lineas.append(f"   LAN:         off (local bind). To expose: OBSIDIAN_HOST=0.0.0.0")
    if ts:
        lineas.append(f"   Tailscale:   http://{ts}:{PORT}  (secure remote ✓)")
    else:
        lineas.append(f"   Tailscale:   not detected — recommended for remote access without opening the LAN")
    print("\n⬛ OBSIDIAN Web — starting...\n" + "\n".join(lineas) + "\n")
    app.run(host=host, port=PORT, debug=False, threaded=True)
