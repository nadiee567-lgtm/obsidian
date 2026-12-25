"""Busqueda libre (Shodan/Netlas), busqueda entre casos, contrasenas y exposicion a phishing."""
from __future__ import annotations
import os

from flask import Blueprint, jsonify, request

from blueprints.export import _web
from core import buscador, clave, deshacer
from core.phishing import exposicion

bp = Blueprint('busqueda', __name__)

_ENV = {'shodan': ('SHODAN_API_KEY',), 'netlas': ('NETLAS_API_KEY', 'NETLAS_KEY')}


def key_de(W, motor):
    return W._rotating_key(motor) or next((os.environ[v] for v in _ENV[motor] if os.environ.get(v)), '')


@bp.route('/api/v2/search/cases')
def buscar_casos():
    """?q= in the value, properties, notes and tags of every saved case."""
    W = _web()
    q = (request.args.get('q') or '').strip()
    if len(q) < 2:
        return W._error('type at least 2 characters', 400)
    return jsonify(buscador.en_casos(W._gestor, q[:200]))


@bp.route('/api/v2/search/engine', methods=['POST'])
def buscar_motor():
    """{engine, query, page?, add?}: free-text query. add=true puts the hits in the case (undoable)."""
    W = _web()
    d = request.json or {}
    motor, q = d.get('engine'), str(d.get('query') or '').strip()
    if motor not in buscador.MOTORES:
        return W._error(f'engine must be one of: {", ".join(buscador.MOTORES)}', 400)
    if not q or len(q) > 500:
        return W._error('empty or too long query', 400)
    pag = d.get('page', 1)
    if not isinstance(pag, int) or isinstance(pag, bool) or not 1 <= pag <= 100:
        return W._error('page must be 1-100', 400)
    key = key_de(W, motor)
    if not key:
        return W._error(f'{motor} needs an API key (keys panel)', 400)
    ws, store = W._ws(), W._st()
    try:
        with W._red_de(ws):
            W._opsec_guard()
            W._request_hygiene()
            W._record_footprint(f'{motor}_search', 'query', q[:80])
            r = buscador.buscar(motor, W.SESSION, key, q, pag)
    except ValueError as e:      # OPSEC
        return W._error(str(e), 403)
    except RuntimeError as e:    # la fuente fallo: nunca "0 resultados"
        return W._error(str(e), 502)
    r['added'] = 0
    if d.get('add'):
        with W._almacen_lock:
            with deshacer.paso(store, f'{motor} · {q[:60]}'):
                r['added'] = buscador.agregar(store, motor, r['hits'])
            W._autosave()
    return jsonify(r)


@bp.route('/api/v2/password', methods=['POST'])
def analizar_password():
    """{password, online?}. Local; online=true also asks HIBP (k-anonymity: 5 hash chars leave)."""
    W = _web()
    d = request.json or {}
    p = d.get('password')
    if not isinstance(p, str) or not p or len(p) > 256:
        return W._error('password: 1 to 256 characters', 400)
    if not d.get('online'):
        return jsonify(clave.analizar(p))
    try:
        with W._red_de(W._ws()):
            W._opsec_guard()
            return jsonify(clave.analizar_con_hibp(W.SESSION, p))
    except ValueError as e:
        return W._error(str(e), 403)
    except RuntimeError as e:
        return jsonify({**clave.analizar(p), 'warning': str(e)})


@bp.route('/api/v2/phishing')
def phishing():
    """Phishing exposure of the case: what makes impersonation easy and how to close it."""
    return jsonify(exposicion(_web()._st()))
