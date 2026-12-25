"""OBSIDIAN security validators and sanitizers -- step 8 (core/).

PURE functions: they don't touch `case`, `SESSION` or Flask. Their only
dependency is CASES_DIR (to contain case paths). They close command injection,
argument injection, path traversal and SSRF. Tested in test_seguridad.py.
"""
import os, re, socket, ipaddress, threading
from urllib.parse import urlparse

from core import config as _cfg

_SHELL_DANGEROUS = set(' \t\n\r;&|`$<>(){}[]!*?~"\'\\')

_RE_DOMAIN = re.compile(r'^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$')
_RE_USER = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,38}$')
_RE_EMAIL   = re.compile(r'^[A-Za-z0-9._%+-]{1,64}@(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})+$')


def _is_ip(v):
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _validate(arg, type):
    """True only if `arg` matches EXACTLY the expected shape of `type`.
    Allowlist: closes command injection AND argument injection at once."""
    arg = (arg or '').strip()
    if not arg or len(arg) > 253:
        return False
    if type == 'domain':  return bool(_RE_DOMAIN.match(arg))
    if type == 'ip':       return _is_ip(arg)
    if type == 'user':  return bool(_RE_USER.match(arg))
    if type == 'email':    return bool(_RE_EMAIL.match(arg))
    return _safe_target(arg)


def _safe_target(arg):
    """Generic check for targets with no fixed type (distrobox, shodan).
    Rejects empty, leading '-' (argument injection) and shell metacharacters."""
    arg = (arg or '').strip()
    if not arg or arg.startswith('-'):
        return False
    return not any(c in _SHELL_DANGEROUS for c in arg)


_RE_URL  = re.compile(r'^[A-Za-z][A-Za-z0-9+.-]*://[^/]+(/.*)?$')
_RE_CIDR = re.compile(r'^[0-9A-Fa-f:.]+/[0-9]{1,3}$')


def _tool_arg_ok(arg, base=None):
    """Guard de rutas para los runners de tools (host y distrobox). Devuelve
    (ok, motivo). Un target de recon (dominio/IP/URL/CIDR/hash) pasa tal cual.
    Si el arg PARECE una ruta (tiene '/', empieza por '.', o existe como archivo
    relativo al cwd/HOME) solo se acepta si, resuelta con realpath (sigue
    symlinks y '..'), cae DENTRO de SAMPLES_DIR. Asi `strings` no puede leer
    /home/<user>/.obsidian/vault.key ni `.obsidian/vault.key` relativo, y
    distrobox (que monta $HOME) tampoco.
    Devuelve (ok, motivo, arg_final): para rutas, arg_final es la ruta ABSOLUTA
    ya resuelta (lo que se valido es exactamente lo que la tool leera)."""
    a = (arg or '').strip()
    if not a:
        return False, 'empty argument', ''
    if _RE_URL.match(a) and '..' not in a:
        return True, '', a
    if _RE_CIDR.match(a):
        return True, '', a
    base = os.path.realpath(base or _cfg.SAMPLES_DIR)
    parece_ruta = ('/' in a or a.startswith('.') or os.path.exists(a) or
                   os.path.exists(os.path.join(_cfg.HOME, a)) or
                   os.path.exists(os.path.join(base, a)))   # 'mal.exe' -> samples/mal.exe
    if not parece_ruta:
        return True, '', a
    real = os.path.realpath(a if os.path.isabs(a) else os.path.join(base, a))
    if real.startswith(base + os.sep) and _safe_target(real):
        return True, '', real
    return False, ('file paths are only allowed inside the samples folder '
                   f'({base}); copy the file there first'), ''


def _case_slug(name):
    """Case name sanitized for use as a filename. Keeps only [A-Za-z0-9 _.-],
    no path separators or '..'. Returns '' if it ends up invalid -- so a name
    like '../../.bashrc' does not write/read outside CASES_DIR."""
    name = name.strip() if isinstance(name, str) else ''
    if '/' in name or '\\' in name or '..' in name:
        return ''
    limpio = re.sub(r'[^A-Za-z0-9 _.-]', '', name).strip()[:80]
    if not limpio or set(limpio) <= {'.'}:
        return ''
    return limpio


# ── DNS-rebinding defense (seg #4): pin a validated IP for a single request ───
# _public_ip() validates the host's resolution, then the caller connects INSIDE a
# pin_host() block so DNS can't swap in a private IP between the check and the
# socket connect (TOCTOU). We intercept socket.getaddrinfo so requests/urllib3
# (which resolves through it) returns ONLY the pinned IP. The pin is thread-local,
# so run_batch's parallel transforms never collide, and the URL/host is unchanged,
# so TLS SNI and certificate verification still use the real hostname.
_pin = threading.local()
_orig_getaddrinfo = socket.getaddrinfo


def _pinned_getaddrinfo(host, port, *args, **kwargs):
    mapping = getattr(_pin, 'map', None)
    if mapping:
        ip = mapping.get((host, port))
        if ip:
            fam = socket.AF_INET6 if ':' in ip else socket.AF_INET
            sockaddr = (ip, port, 0, 0) if fam == socket.AF_INET6 else (ip, port)
            return [(fam, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', sockaddr)]
    return _orig_getaddrinfo(host, port, *args, **kwargs)


# Install once (modules are cached, but guard against a test reload patching twice).
if socket.getaddrinfo is not _pinned_getaddrinfo:
    socket.getaddrinfo = _pinned_getaddrinfo


class pin_host:
    """Context manager: inside it, resolving `host:port` returns ONLY `ip` (in this
    thread). Use it around the actual fetch, after _public_ip() validated the IP."""

    def __init__(self, host, port, ip):
        self._key = (_ascii_host(host), port)   # requests resuelve el IDN en punycode
        self._ip = ip

    def __enter__(self):
        m = getattr(_pin, 'map', None)
        if m is None:
            m = _pin.map = {}
        self._prev = m.get(self._key)
        m[self._key] = self._ip
        return self

    def __exit__(self, *exc):
        m = getattr(_pin, 'map', {})
        if self._prev is None:
            m.pop(self._key, None)
        else:
            m[self._key] = self._prev
        return False


def _ascii_host(host):
    """IDN -> punycode, la forma que de verdad se resuelve (y la llave del pin)."""
    try:
        return host.encode('idna').decode('ascii') if not host.isascii() else host
    except UnicodeError:
        return host


def _public_ip(url):
    """If `url` is http/https to a host whose EVERY resolved IP is public, return
    the first such IP (str) to pin the connection to. Otherwise None. Blocks SSRF:
    localhost, LAN (10/172.16/192.168), link-local (169.254.x incl. cloud metadata),
    reserved and multicast. Resolution here is NOT pinned (no pin is active yet)."""
    # '\\', espacios o control: urlparse y urllib3 ven hosts distintos
    # ('http://127.0.0.1:80\\@8.8.8.8/' valida 8.8.8.8 y conecta a loopback)
    if not isinstance(url, str) or any(c == '\\' or ord(c) <= 0x20 or ord(c) == 0x7f for c in url):
        return None
    try:
        p = urlparse(url)
        from urllib3.util import parse_url
        if (parse_url(url).host or '').strip('[]').lower() != (p.hostname or ''):
            return None
    except Exception:
        return None
    if p.scheme not in ('http', 'https') or not p.hostname:
        return None
    try:
        port = p.port or (443 if p.scheme == 'https' else 80)
        infos = _orig_getaddrinfo(_ascii_host(p.hostname), port, proto=socket.IPPROTO_TCP)
    except Exception:
        return None
    if not infos:
        return None
    first = None
    for info in infos:
        try:
            addr = ipaddress.ip_address(info[4][0])
        except ValueError:
            return None
        # is_global tambien excluye 100.64/10 (CGNAT/Tailscale) y rangos de docs
        if not addr.is_global or addr.is_multicast:
            return None
        if first is None:
            first = info[4][0]
    return first


_NOMBRES_INTERNOS = ('.localhost', '.local', '.internal', '.lan', '.home.arpa', '.intranet', '.corp')


def _public_url_sin_dns(url):
    """Igual que _public_ip pero SIN resolver: para cuando el trafico sale por Tor/proxy.
    Resolver aqui con el DNS del sistema filtraba el objetivo al ISP (fuga DNS); el
    proxy (socks5h / HTTP) resuelve del otro lado. Una IP literal se valida igual;
    un nombre interno obvio se rechaza. True si se puede pedir por el proxy."""
    if not isinstance(url, str) or any(c == '\\' or ord(c) <= 0x20 or ord(c) == 0x7f for c in url):
        return False
    try:
        p = urlparse(url)
        from urllib3.util import parse_url
        if (parse_url(url).host or '').strip('[]').lower() != (p.hostname or ''):
            return False
    except Exception:
        return False
    if p.scheme not in ('http', 'https') or not p.hostname:
        return False
    h = p.hostname.rstrip('.').lower()
    try:
        addr = ipaddress.ip_address(h)
        return addr.is_global and not addr.is_multicast
    except ValueError:
        pass
    if '.' not in h or h == 'localhost' or h.endswith(_NOMBRES_INTERNOS):
        return False
    return True


def _public_url(url):
    """True only if `url` is http/https to a host that resolves to PUBLIC IP(s)."""
    return _public_ip(url) is not None
