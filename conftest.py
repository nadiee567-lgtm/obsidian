"""Shared pytest fixtures."""
import sys

import pytest


@pytest.fixture(autouse=True)
def _clear_ipapi_cache():
    """ip-api's module-level TTL cache (trans #3) must not leak between tests: a test
    that caches an IP would otherwise poison another that stubs a different response.
    Only clears when obsidian_web is already imported -- never forces the import on
    pure-core tests that don't need it."""
    def _clear():
        mod = sys.modules.get('obsidian_web')
        if mod is not None:
            mod._ipapi_cache.clear()
    _clear()
    yield
    _clear()
