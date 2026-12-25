"""Consultas DNS en lote por UDP, sin un proceso `dig` por nombre.

Lanzar 1000 `dig` cuesta 1000 procesos; aqui un solo socket lleva hasta `ventana`
consultas en vuelo. Usa los resolvedores del sistema (nunca el servidor del objetivo).
Lo que no conteste, conteste con error (SERVFAIL) o venga truncado NO aparece en el
resultado: quien llama decide si reintenta con dig. Modulo PURO (sin Flask)."""
import ipaddress
import secrets
import select
import socket
import struct
import time

TIPOS = {'A': 1, 'NS': 2, 'CNAME': 5, 'AAAA': 28}


def resolvedores(ruta='/etc/resolv.conf') -> list:
    out = []
    try:
        with open(ruta, encoding='utf-8') as f:
            for linea in f:
                partes = linea.split()
                if len(partes) >= 2 and partes[0] == 'nameserver':
                    try:
                        ipaddress.ip_address(partes[1].split('%')[0])
                        out.append(partes[1])
                    except ValueError:
                        continue
    except OSError:
        pass
    return out


def _consulta(qid: int, nombre: str, qtype: int) -> bytes:
    q = b''
    for label in nombre.rstrip('.').split('.'):
        b = label.encode('ascii')
        if not 0 < len(b) < 64:
            raise ValueError(f'invalid DNS label in {nombre!r}')
        q += bytes([len(b)]) + b
    if len(q) > 254:
        raise ValueError(f'DNS name too long: {nombre!r}')
    return struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 0) + q + b'\0' + struct.pack('>HH', qtype, 1)


def _nombre(buf: bytes, pos: int):
    """Nombre (con compresion) en buf[pos:]. Devuelve (nombre, posicion siguiente)."""
    labels, fin, saltos = [], None, 0
    while True:
        n = buf[pos]
        if n & 0xC0 == 0xC0:
            if fin is None:
                fin = pos + 2
            pos = (n & 0x3F) << 8 | buf[pos + 1]
            saltos += 1
            if saltos > 32:   # puntero en bucle: respuesta hostil
                raise ValueError('compression loop')
            continue
        pos += 1
        if n == 0:
            return '.'.join(labels), fin if fin is not None else pos
        labels.append(buf[pos:pos + n].decode('ascii', 'replace'))
        pos += n


def _respuesta(buf: bytes, qtype: int):
    """(id, nombre preguntado, rdata) -- rdata None = sin veredicto (error o truncada)."""
    qid, flags, qd, an, _ns, _ar = struct.unpack('>HHHHHH', buf[:12])
    if not flags & 0x8000 or qd != 1:
        raise ValueError('not a DNS answer')
    nombre, pos = _nombre(buf, 12)
    if struct.unpack('>HH', buf[pos:pos + 4]) != (qtype, 1):
        raise ValueError('answer to another question')
    pos += 4
    if flags & 0x0200 or flags & 0x000F not in (0, 3):   # TC, o ni NOERROR ni NXDOMAIN
        return qid, nombre, None
    datos = []
    for _ in range(an):
        _, pos = _nombre(buf, pos)
        rtype, _cl, _ttl, largo = struct.unpack('>HHIH', buf[pos:pos + 10])
        pos += 10
        if rtype == qtype:
            if qtype in (1, 28):
                datos.append(str(ipaddress.ip_address(buf[pos:pos + largo])))
            else:
                datos.append(_nombre(buf, pos)[0] + '.')
        pos += largo
    return qid, nombre, datos


def resolver(nombres, rtype='A', servidores=None, ventana=200, espera=1.5, intentos=3) -> dict:
    """{nombre: [rdata]} de los que el DNS contesto; [] = contesto que no hay registro."""
    qtype = TIPOS[rtype]
    servidores = servidores if servidores is not None else resolvedores()
    pendientes = list(dict.fromkeys(nombres))
    out: dict = {}
    if not servidores:
        return out
    for intento in range(intentos):
        if not pendientes:
            break
        srv = servidores[intento % len(servidores)]
        host, puerto = srv if isinstance(srv, tuple) else (srv, 53)
        try:
            familia, _, _, _, destino = socket.getaddrinfo(host, puerto, type=socket.SOCK_DGRAM)[0]
            s = socket.socket(familia, socket.SOCK_DGRAM)
        except OSError:
            continue
        with s:
            try:
                s.connect(destino)   # el kernel descarta lo que no venga del resolvedor
            except OSError:
                continue
            s.setblocking(False)
            cola, vuelo, error_srv = pendientes[::-1], {}, set()
            while cola or vuelo:
                while cola and len(vuelo) < ventana:
                    n = cola.pop()
                    qid = secrets.randbelow(65536)
                    while qid in vuelo:
                        qid = secrets.randbelow(65536)
                    try:
                        s.send(_consulta(qid, n, qtype))
                    except BlockingIOError:   # buffer lleno: se drena antes de seguir
                        cola.append(n)
                        break
                    except (OSError, ValueError):
                        error_srv.add(n)
                        continue
                    vuelo[qid] = (n, time.monotonic() + espera)
                if select.select([s], [], [], 0.05)[0]:
                    while True:
                        try:
                            buf = s.recv(4096)
                        except OSError:   # BlockingIOError = drenado; refused = lo decide el timeout
                            break
                        try:
                            qid, preguntado, datos = _respuesta(buf, qtype)
                        except (ValueError, IndexError, struct.error):
                            continue
                        n = vuelo.get(qid, (None,))[0]
                        if n is None or n.rstrip('.').lower() != preguntado.lower():
                            continue   # id adivinado o tardio: no es respuesta a lo nuestro
                        del vuelo[qid]
                        if datos is None:
                            error_srv.add(n)
                        else:
                            out[n] = datos
                ahora = time.monotonic()
                for qid in [q for q, (_, lim) in vuelo.items() if lim < ahora]:
                    del vuelo[qid]
        pendientes = [n for n in pendientes if n not in out]
    return out
