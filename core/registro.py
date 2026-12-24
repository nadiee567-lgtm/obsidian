"""OBSIDIAN central logging -- roadmap step 10.

Replaces the print(..., file=sys.stderr) calls scattered through the code.
Everything goes to a file with levels (~/.obsidian/obsidian.log); only what
matters (WARNING+) reaches the console, so the terminal isn't cluttered by every
OSINT source that fails."""
import logging, os, re
from core.config import HOME

LOG_DIR  = os.path.join(HOME, '.obsidian')
LOG_FILE = os.path.join(LOG_DIR, 'obsidian.log')
os.makedirs(LOG_DIR, exist_ok=True)

_FMT = logging.Formatter('%(asctime)s %(levelname)-7s %(message)s', '%Y-%m-%d %H:%M:%S')

# ?key=..., &token=..., Bearer ...: las excepciones de requests traen la URL completa
# y con ella la API key -> terminaban en obsidian.log y en las respuestas de la API
_SECRETO = re.compile(
    r'(?i)((?:[?&;]|\b)(?:api[_-]?key|key|token|access[_-]?token|secret|password|passwd|'
    r'auth|appid|app_id|client_secret|x-api-key)=)[^&\s\'"]+|(bearer\s+)[a-z0-9._~+/=-]+')


def redactar(texto):
    """Tapa valores de credenciales en un texto (URL, mensaje de error)."""
    return _SECRETO.sub(lambda m: (m.group(1) or m.group(2)) + '***', str(texto))


class _Redactor(logging.Filter):
    def filter(self, record):
        record.msg = redactar(record.getMessage())
        record.args = ()
        return True


def get_logger(name='obsidian'):
    """Returns the OBSIDIAN logger, configured only once.
    File = DEBUG (everything, for diagnostics); console = WARNING (only serious)."""
    log = logging.getLogger(name)
    if not log.handlers:
        log.setLevel(logging.DEBUG)
        fh = logging.FileHandler(LOG_FILE, encoding='utf-8')
        try:
            os.chmod(LOG_FILE, 0o600)   # era 0640: legible por el grupo
        except OSError:
            pass
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(_FMT)
        log.addHandler(fh)
        sh = logging.StreamHandler()
        sh.setLevel(logging.WARNING)
        sh.setFormatter(_FMT)
        log.addHandler(sh)
        log.addFilter(_Redactor())
    return log
