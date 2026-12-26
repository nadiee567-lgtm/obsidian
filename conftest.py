"""Shared pytest fixtures."""
import os
import sys
import tempfile

# ANTES de importar la app: los tests nunca tocan el ~/.obsidian real (borraban el
# webhook_token de la boveda y escribian en obsidian.log del usuario)
os.environ['HOME'] = tempfile.mkdtemp(prefix='obsidian-test-')
os.environ.setdefault('OBSIDIAN_NO_FETCH', '1')   # sin descargas de assets en cada corrida

import pytest


@pytest.fixture(autouse=True)
def _clear_ipapi_cache():
    """The module-level TTL caches (ip-api trans #3, NVD trans #8) must not leak
    between tests: a test that caches a key would otherwise poison another that stubs
    a different response. Only clears when obsidian_web is already imported -- never
    forces the import on pure-core tests that don't need it."""
    def _clear():
        mod = sys.modules.get('obsidian_web')
        if mod is not None:
            mod._ipapi_cache.clear()
            mod._NVD_CACHE.clear()
    _clear()
    yield
    _clear()


@pytest.fixture(autouse=True)
def _sin_validacion_dns_real(request):
    """_validar_subdominios hace dig real sobre lo que emiten crtsh/theHarvester: en
    tests seria red de verdad (lento y fragil). Se apaga salvo en los tests que piden el
    fixture 'validacion_dns' (lo prueban con _dig_lote simulado)."""
    mod = sys.modules.get('obsidian_web')
    if mod is None or 'validacion_dns' in request.fixturenames:
        yield
        return
    original = mod._validar_subdominios
    mod._validar_subdominios = lambda *a, **k: None
    yield
    mod._validar_subdominios = original


@pytest.fixture(autouse=True)
def _sin_dns_nativo():
    """El lote UDP saldria a la red real: en tests _dig_lote cae a _dig, que se simula."""
    mod = sys.modules.get('obsidian_web')
    if mod is None:
        yield
        return
    original, doh = mod._dns_nativo, mod._doh
    mod._dns_nativo, mod._doh = lambda *a, **k: {}, lambda *a, **k: None
    yield
    mod._dns_nativo, mod._doh = original, doh


@pytest.fixture(autouse=True)
def _estado_global_limpio():
    """Red (OPSEC/proxies) y casos abiertos son globales del proceso: un test que dejaba el
    kill-switch puesto hacia fallar a otro segun el orden de ejecucion."""
    import copy
    mod = sys.modules.get('obsidian_web')
    if mod is None:
        yield
        return
    dicts = [mod._OPSEC, mod._PROXIES, mod._OPSEC_JITTER, mod._OPSEC_HIGIENE, mod._red]
    antes = [copy.deepcopy(d) for d in dicts]
    proxies, caso = dict(mod.SESSION.proxies), mod._monitor_caso
    mod._casos.clear()
    mod._caso_ctx.set(None)
    yield
    for d, a in zip(dicts, antes):
        d.clear()
        d.update(a)
    mod.SESSION.proxies, mod._monitor_caso = proxies, caso
    mod._casos.clear()


@pytest.fixture
def validacion_dns():
    """Pide este fixture para probar _validar_subdominios de verdad (con _dig_lote mockeado)."""
    return sys.modules['obsidian_web']._validar_subdominios
