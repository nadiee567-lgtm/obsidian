"""Alcance del encargo: que puedes tocar y que no, segun lo que te autorizaron.

Es OPCIONAL y por caso. Sin alcance no se bloquea nada. Con alcance, un transform que CONTACTA al
objetivo (activo o toca_objetivo) solo corre sobre lo autorizado; las fuentes de terceros nunca se
bloquean, porque no lo tocan. El analista puede saltarse un bloqueo dando un motivo.

Todo contacto queda en la bitacora del caso, con o sin alcance: que, a quien, cuando y si se permitio.

Reglas: lo excluido gana siempre. `acme.com` autoriza SOLO ese host y `*.acme.com` solo lo que cuelga
de el (la convencion de los programas de bug bounty); al EXCLUIR, un host arrastra lo que cuelga de el.
PURO: sin Flask; el DNS llega por `resolver`."""
from __future__ import annotations
import contextvars
import datetime
import hashlib
import ipaddress
import re
import uuid
from urllib.parse import urlsplit

from core.modelo import normalize, registrable

# host -> IPs. Lo pone obsidian_web (que sabe si hay Tor/proxy y no debe resolver aqui)
resolver = None
# el alcance que obliga a la peticion en curso: lo consultan los saltos de una redireccion
_vigente: contextvars.ContextVar = contextvars.ContextVar('alcance', default=None)
_HOST = re.compile(r'(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]+)')   # TLD sin digitos: '1.2.3.4-foo' no es un host


class FueraDeAlcance(ValueError):
    """Se iba a contactar algo que el alcance del caso no autoriza."""


def entrada(texto: str) -> str:
    """Una linea del alcance, normalizada. ValueError si no se entiende: una linea mal escrita que
    se ignora en silencio es justo como se termina escaneando lo que no era."""
    t = (texto or '').strip()
    if '://' in t:
        u = urlsplit(t)
        if u.path not in ('', '/') or u.query or u.fragment:
            raise ValueError(f'{t}: a scope covers whole hosts, not paths -- write only {u.hostname}')
        t = u.netloc.rpartition('@')[2]
    if re.fullmatch(r'[^:/]+:\d+', t):
        raise ValueError(f'{t}: a scope covers whole hosts, not ports -- write only {t.rpartition(":")[0]}')
    t = t.strip('[]').lower()
    if re.fullmatch(r'[\d.]+\s*-\s*[\d.]+', t) or (t.count('-') == 1 and t.count(':') >= 2):
        a, b = (x.strip() for x in t.split('-'))
        if b.isdigit() and '.' in a:   # 10.0.0.5-20
            b = a.rpartition('.')[0] + '.' + b
        try:
            list(ipaddress.summarize_address_range(ipaddress.ip_address(a), ipaddress.ip_address(b)))
        except (ValueError, TypeError) as e:
            raise ValueError(f'{t}: invalid IP range') from e
        return f'{a}-{b}'
    if re.fullmatch(r'[\d./]+', t) or t.count(':') >= 2:
        try:
            red = ipaddress.ip_network(t, strict=False)
        except ValueError as e:
            raise ValueError(f'{t}: invalid IP or network') from e
        if '/' in t and str(red.network_address) != t.split('/')[0]:
            raise ValueError(f'{t}: that is not where the network starts -- did you mean {red}?')
        return str(red.network_address) if red.num_addresses == 1 else str(red)
    comodin = t.startswith('*.')
    try:
        base = normalize('domain', t[2:] if comodin else t)
    except ValueError as e:
        raise ValueError(f'{texto!r}: not a host, *.host, IP, network or range') from e
    if not _HOST.fullmatch(base):
        raise ValueError(f'{texto!r}: not a host, *.host, IP, network or range')
    if registrable('x.' + base) == 'x.' + base:
        raise ValueError(f'{t}: that is a public suffix, it belongs to thousands of people')
    return ('*.' if comodin else '') + base


def crear(dentro=(), fuera=()) -> dict | None:
    """{'in': [...], 'out': [...]} validado, o None si no hay nada: sin alcance."""
    d = {'in': list(dict.fromkeys(entrada(x) for x in dentro if x.strip())),
         'out': list(dict.fromkeys(entrada(x) for x in fuera if x.strip()))}
    return d if d['in'] or d['out'] else None


def leer_texto(texto: str) -> tuple:
    """Archivo de alcance: una entrada por linea, `!` delante = excluida, `#` = comentario."""
    dentro, fuera = [], []
    for linea in texto.splitlines():
        linea = linea.split('#')[0].strip()
        if linea:
            (fuera if linea[0] == '!' else dentro).append(linea.lstrip('! '))
    return dentro, fuera


def _redes(x: str) -> list:
    """Las redes de una entrada; [] si es un nombre."""
    try:
        if '-' in x and re.fullmatch(r'[0-9a-f:.]+-[0-9a-f:.]+', x) and not _HOST.fullmatch(x):
            return list(ipaddress.summarize_address_range(*map(ipaddress.ip_address, x.split('-'))))
        return [ipaddress.ip_network(x)]
    except ValueError:
        return []


def _todas(lista) -> list:
    return [r for x in lista for r in _redes(x)]


def objetivo(type: str, value: str):
    """A quien se contacta al correr algo sobre esta entidad: host, red, o None si no se sabe."""
    if type == 'url':
        value = urlsplit(value).hostname or ''
    elif type == 'email':
        value = value.rpartition('@')[2]
    elif type == 'port':
        value = value.rpartition(':')[0].strip('[]')
    elif type not in ('ip', 'domain', 'subdomain'):
        return None
    try:
        return ipaddress.ip_network(value.strip('[]'))
    except ValueError:
        pass
    try:
        return normalize('domain', value).rstrip('.') or None
    except ValueError:
        return None


def decidir(alcance: dict | None, que, dns: bool = True) -> str:
    """'' si se puede contactar `que` (lo que devuelve objetivo()); si no, el motivo."""
    if not alcance:
        return ''
    if que is None:
        return 'cannot tell which host this contacts'
    if isinstance(que, str):
        for x in alcance['out']:
            base = x.removeprefix('*.')
            if que.endswith('.' + base) or que == x:
                return f'{que} is excluded by {x}'
        if dns and resolver and (prohibidas := _todas(alcance['out'])):
            for ip in resolver(que):
                if r := next((r for r in prohibidas if _cabe(ip, r)), None):
                    return f'{que} resolves to {ip}, excluded by {r}'
        # solo hay exclusiones: todo lo demas se permite
        if not alcance['in'] or any(que == x or (x.startswith('*.') and que.endswith(x[1:])) for x in alcance['in']):
            return ''
        return f'{que} is not in the scope (to allow it add {que} or *.{registrable(que)})'
    if que.version == 6 and que.prefixlen >= 96 and (v4 := que.network_address.ipv4_mapped):
        que = ipaddress.ip_network(f'{v4}/{que.prefixlen - 96}')   # ::ffff:1.2.3.4 ES 1.2.3.4
    if r := next((r for r in _todas(alcance['out']) if r.version == que.version and r.overlaps(que)), None):
        return f'{_corta(que)} is excluded by {r}'
    if not alcance['in']:
        return ''
    juntas = [r for v in (4, 6) for r in ipaddress.collapse_addresses(x for x in _todas(alcance['in']) if x.version == v)]
    if any(r.version == que.version and que.subnet_of(r) for r in juntas):
        return ''
    return f'{_corta(que)} is not in the scope'


def _cabe(ip, red) -> bool:
    try:
        ip = ipaddress.ip_address(ip)
        return (getattr(ip, 'ipv4_mapped', None) or ip) in red
    except ValueError:
        return False


def _corta(red) -> str:
    return str(red.network_address) if red.num_addresses == 1 else str(red)


def contacta(t) -> bool:
    return bool(t.activo or t.toca_objetivo)


def objetivo_de(t, type: str, value: str):
    """Como objetivo(), pero un transform que barre la subred (third_party) toca la /24 entera."""
    que = objetivo(type, value)
    if t.third_party and getattr(que, 'version', 0) == 4 and que.prefixlen > 24:
        return que.supernet(new_prefix=24)
    return que


def exigir_url(url: str) -> None:
    """Cada salto de una peticion en curso: un host autorizado puede redirigir a uno que no lo es."""
    if (a := _vigente.get()) and (motivo := decidir(a, objetivo('url', url))):
        raise FueraDeAlcance(f'out of scope: {motivo}')


def vigente() -> dict | None:
    return _vigente.get()


class rigiendo:
    """Dentro del bloque, exigir_url() obliga a este alcance (en este hilo)."""
    def __init__(self, alcance):
        self._a = alcance

    def __enter__(self):
        self._token = _vigente.set(self._a)

    def __exit__(self, *_):
        _vigente.reset(self._token)


def ahora() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')   # UTC: se ordena como texto y no dice donde estas


def anotar(store, herramienta: str, blanco: str, veredicto: str, nota: str = '') -> dict:
    """Fila de la bitacora. Se anota ANTES de contactar: si algo se cuelga, el intento ya quedo."""
    fila = {'id': uuid.uuid4().hex, 'ts': ahora(), 'tool': herramienta, 'target': blanco,
            'verdict': veredicto, 'note': nota, 'status': '', 'ended': ''}
    if veredicto == 'blocked':   # el monitor insiste cada ciclo: un bloqueo al dia basta
        fila['id'] = hashlib.sha256(f'{herramienta}|{blanco}|{fila["ts"][:10]}'.encode()).hexdigest()[:32]
        fila['status'], fila['ended'] = 'not run', fila['ts']
    store.contactos[fila['id']] = fila
    return fila


def cerrar(fila: dict, status: str) -> None:
    fila['ended'], fila['status'] = ahora(), status


def permiso(store, herramienta: str, blanco: str, que, dns: bool = True):
    """Decide y anota. Devuelve (fila, '') si se puede, o (None, motivo) si el alcance lo bloquea."""
    motivo = decidir(store.alcance, que, dns)
    if motivo and not store.saltar_alcance:
        anotar(store, herramienta, blanco, 'blocked', motivo)
        store.bloqueados.append({'tool': herramienta, 'target': blanco, 'reason': motivo})
        return None, motivo
    if motivo:
        return anotar(store, herramienta, blanco, 'override', f'{store.saltar_alcance} ({motivo})'), ''
    return anotar(store, herramienta, blanco, 'in scope' if store.alcance else 'no scope set'), ''


def revision(store, espejo: dict, contactos) -> dict:
    """Los activos del caso frente al alcance, cada uno con lo que el Espejo dice de su respaldo.
    El nivel mide que tan probado esta que el dato pertenece al caso; no es un titulo de propiedad."""
    from core.espejo import NIVELES
    tocados = {c['target'] for c in contactos if c['verdict'] not in ('blocked', 'scope')}
    r = {'in': [], 'excluded': [], 'unlisted': []}
    for e in store.entities:
        if e.type not in ('domain', 'subdomain', 'ip') or not (x := espejo['entidades'].get(e.id)):
            continue
        motivo = decidir(store.alcance, objetivo(e.type, e.value), dns=False)
        r['in' if not motivo else 'excluded' if 'excluded' in motivo else 'unlisted'].append(
            {'id': e.id, 'type': e.type, 'value': e.value, 'nivel': x['nivel'], 'touched': e.value in tocados})
    r['in'].sort(key=lambda x: (NIVELES.index(x['nivel']), x['value']))          # lo flojo primero: compruebalo
    r['unlisted'].sort(key=lambda x: (-NIVELES.index(x['nivel']), x['value']))   # lo firme primero: preguntalo
    return r
