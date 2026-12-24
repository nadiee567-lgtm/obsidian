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
