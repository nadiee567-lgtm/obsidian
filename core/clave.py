"""Analizador de contrasenas: local, y opcionalmente contra Have I Been Pwned.

HIBP funciona por k-anonimato: solo salen los 5 primeros caracteres del SHA-1, y con
relleno, nunca la contrasena ni su hash. Nada de este modulo la guarda ni la registra."""
import hashlib
import math
import re

import requests

_COMUNES = frozenset("""123456 password qwerty abc123 111111 letmein admin welcome monkey dragon iloveyou
football baseball master sunshine princess shadow superman batman trustno1 passw0rd contrasena
hola teamo america mexico estrella secret login starwars whatever freedom""".split())
_LEET = str.maketrans('013457@$!', 'oieastasi')
_FILAS = ('abcdefghijklmnopqrstuvwxyz', '01234567890', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm')
_TEMPLE = 1e10   # intentos/s de una GPU contra un hash rapido (MD5/NTLM): el peor caso


def _tramos_obvios(p: str) -> int:
    """Caracteres que un atacante no tiene que adivinar: secuencias (abcd, 4321, qwer) y repetidos."""
    b, n, i = p.lower(), 0, 0
    while i < len(b):
        mejor = 1
        for fila in _FILAS:
            for f in (fila, fila[::-1]):
                k = 1
                while i + k < len(b) and b[i:i + k + 1] in f:
                    k += 1
                mejor = max(mejor, k)
        k = 1
        while i + k < len(b) and b[i + k] == b[i]:
            k += 1
        mejor = max(mejor, k)
        if mejor >= 3:
            n += mejor - 1
        i += mejor
    return n


def _tiempo(seg: float) -> str:
    for limite, div, u in ((1, 0, ''), (60, 1, 'seconds'), (3600, 60, 'minutes'), (86400, 3600, 'hours'),
                           (3.15e7, 86400, 'days'), (3.15e10, 3.15e7, 'years')):
        if seg < limite:
            return f'{seg / div:.0f} {u}' if div else 'instantly'
    return 'more than 1000 years'


def analizar(p: str) -> dict:
    """{score 0-100, bits, crack_time, problems}. `bits` es una cota SUPERIOR: supone que
    lo que no es un patron conocido se eligio al azar."""
    if not p:
        raise ValueError('empty password')
    problemas = []
    alfabeto = sum(n for pat, n in ((r'[a-z]', 26), (r'[A-Z]', 26), (r'\d', 10), (r'[^a-zA-Z0-9]', 33))
                   if re.search(pat, p))
    efectivos = len(p) - _tramos_obvios(p)
    if efectivos < len(p):
        problemas.append('sequence or repeated characters (abc, 123, aaa)')
    llano = p.lower().translate(_LEET)
    raiz = re.sub(r'^[\W\d_]+|[\W\d_]+$', '', p.lower()).translate(_LEET)   # "Password123!" -> password
    comun = next((c for c in (p.lower(), llano, raiz) if c in _COMUNES), None)
    if comun:
        problemas.append('based on one of the most common passwords')
        efectivos = max(1, len(p) - len(comun))
    tope = math.inf
    m = re.fullmatch(r'([A-Z]?[a-z]{3,10})((?:19|20)\d\d|\d{1,4})([!.*]?)', p)
    if m and not comun:
        problemas.append('word + number: the first pattern crackers try')
        # palabra de un diccionario de 1M (20 bits) + ano (7) o digitos (3.3 c/u) + simbolo final (2)
        tope = 20 + (7 if len(m[2]) == 4 and m[2][:2] in ('19', '20') else 3.3 * len(m[2])) + 2 * len(m[3])
    if re.search(r'(19|20)\d\d', p):
        problemas.append('contains a year')
    if len(p) < 12:
        problemas.append(f'short ({len(p)} characters; use 12 or more)')
    bits = min(tope, efectivos * math.log2(alfabeto))
    return {'length': len(p), 'bits': round(bits, 1), 'score': min(100, round(bits / 80 * 100)),
            'crack_time': _tiempo(2 ** min(bits - 1, 900) / _TEMPLE), 'problems': problemas, 'pwned': None}


def filtrada(session, p: str) -> int:
    """Veces que aparece en filtraciones conocidas (HIBP). Lanza si no se pudo comprobar."""
    h = hashlib.sha1(p.encode('utf-8')).hexdigest().upper()   # el protocolo de HIBP es SHA-1
    try:
        r = session.get(f'https://api.pwnedpasswords.com/range/{h[:5]}', timeout=12, headers={'Add-Padding': 'true'})
    except requests.RequestException as e:
        raise RuntimeError(f'HIBP: {e.__class__.__name__} -- breach check not done') from None
    if r.status_code != 200:
        raise RuntimeError(f'HIBP HTTP {r.status_code} -- breach check not done')
    for linea in r.text.splitlines():
        sufijo, _, n = linea.strip().partition(':')
        if sufijo == h[5:]:
            return int(n)
    return 0


def analizar_con_hibp(session, p: str) -> dict:
    d = analizar(p)
    d['pwned'] = filtrada(session, p)
    if d['pwned']:
        d['score'] = 0
        d['crack_time'] = 'instantly'
        d['problems'].insert(0, f"seen {d['pwned']} times in breaches: never use it")
    return d
