"""Tests for the parallel transform executor (F7 step 102).

Run:  ../.venv/bin/python -m pytest test_lote.py -q
"""
import threading

from core.modelo import Store
from core.transforms import transform, run_batch


@transform(input='domain', outputs=('ip',), name='_test_lote_a')
def _fake_a(entity, ctx):
    ctx.emit('ip', '10.0.0.1')
    ctx.emit('ip', '10.0.0.2')


@transform(input='domain', outputs=('subdomain',), name='_test_lote_b')
def _fake_b(entity, ctx):
    ctx.emit('subdomain', 'x.' + entity.value)


def test_batch_merges_results():
    store = Store()
    res = run_batch([('domain', 'ejemplo.com', '_test_lote_a'),
                         ('domain', 'ejemplo.com', '_test_lote_b')], store)
    assert dict(res) == {'_test_lote_a': 2, '_test_lote_b': 1}
    assert len(store) == 4
    assert {e.type for e in store.entities} == {'domain', 'ip', 'subdomain'}
    assert len(store.relations) == 3


def test_batch_with_lock():
    store = Store()
    run_batch([('domain', 'a.com', '_test_lote_a')], store, lock=threading.RLock())
    assert len(store.of_type('ip')) == 2


def test_batch_empty():
    assert run_batch([], Store()) == []


def test_batch_missing_transform_ok():
    store = Store()
    res = run_batch([('domain', 'a.com', 'no_existe_zzz')], store)
    assert res == [('no_existe_zzz', 0)]
    assert len(store) == 1


def test_batch_no_data_loss_parallel():
    """Many concurrent tasks: no output is lost in the merge."""
    store = Store()
    tasks = [('domain', f'sitio{i}.com', '_test_lote_a') for i in range(20)]
    run_batch(tasks, store, max_workers=8)
    assert len(store.of_type('domain')) == 20
    assert len(store.of_type('ip')) == 2


_ev_hung = threading.Event()


@transform(input='domain', outputs=('ip',), name='_test_lote_hung')
def _fake_hung(entity, ctx):
    _ev_hung.wait(10)   # simula un transform colgado (hasta 10s o hasta liberarlo)


def test_batch_timeout_no_bloquea_el_recon():
    """core #5: un transform colgado NO debe bloquear el batch entero. Con un
    task_timeout corto, el batch abandona al colgado y devuelve; el transform rapido
    del mismo lote si entrega resultados."""
    import time
    _ev_hung.clear()
    store = Store()
    t0 = time.monotonic()
    try:
        res = run_batch([('domain', 'a.com', '_test_lote_hung'),
                         ('domain', 'a.com', '_test_lote_a')],
                        store, task_timeout=1)
    finally:
        _ev_hung.set()   # libera el hilo colgado para no dejarlo vivo
    elapsed = time.monotonic() - t0
    d = dict(res)
    assert elapsed < 8                         # no esperamos los 10s del hang
    assert d.get('_test_lote_hung') == 0       # colgado -> abandonado
    assert d.get('_test_lote_a') == 2          # el rapido si corrio
