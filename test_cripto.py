"""Tests for F11 -- crypto and financial tracing.

Run:  OBSIDIAN_PASSWORD=x ../.venv/bin/python -m pytest test_cripto.py -q
"""
import obsidian_web as ob
from core.modelo import Store
from core.transforms import run_by_name


class _R:
    status_code = 200

    def __init__(self, text='', data=None):
        self.text = text
        self._data = data
    def json(self):
        return self._data


def _run_one(name, type, value):
    store = Store()
    e = store.create(type, value)
    return run_by_name(name, e, store), e, store


def test_extract_wallets(monkeypatch):
    eth = '0x' + 'a' * 40
    txt = f'donate to 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa or to {eth} thanks'
    monkeypatch.setattr(ob, '_fetch_seguro', lambda *a, **k: _R(text=txt))
    prod, _, _ = _run_one('extract_wallets', 'url', 'https://x.com')
    ws = {e.value for e in prod if e.type == 'wallet'}
    assert '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa' in ws and eth in ws


_GENESIS = '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'


def test_tx_graph(monkeypatch):
    tx_json = {'txs': [{'inputs': [{'prev_out': {'addr': 'inp111'}}],
                        'out': [{'addr': 'out222'}, {'addr': _GENESIS}]}]}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _R(data=tx_json))
    prod, _, _ = _run_one('tx_graph', 'wallet', _GENESIS)
    ws = {e.value for e in prod if e.type == 'wallet'}
    assert ws == {'inp111', 'out222'}


def test_tx_graph_ignores_non_btc():
    prod, _, _ = _run_one('tx_graph', 'wallet', '0x' + 'a' * 40)
    assert prod == []


def test_cluster_wallets(monkeypatch):
    tx_json = {'txs': [{'inputs': [{'prev_out': {'addr': _GENESIS}},
                                   {'prev_out': {'addr': 'hermana1'}}],
                        'out': [{'addr': 'target'}]}]}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _R(data=tx_json))
    prod, _, _ = _run_one('cluster_wallets', 'wallet', _GENESIS)
    hermanas = [e for e in prod if e.type == 'wallet']
    assert {e.value for e in hermanas} == {'hermana1'}
    assert 'same-owner' in hermanas[0].tags


def test_exchange_attrib():
    prod, _, _ = _run_one('exchange_attrib', 'wallet', _GENESIS)
    herrs = {e.properties.get('tool') for e in prod if e.type == 'url'}
    assert herrs == {'blockchair', 'walletexplorer', 'arkham', 'oxt'}


def test_wallet_risk_rule(monkeypatch):
    from core.correlacion import correlate
    monkeypatch.setattr(ob, '_ransom_addrs', lambda: {'1BadRansomAddr'})
    prod, e, store = _run_one('wallet_risk', 'wallet', '1BadRansomAddr')
    assert 'ransomware' in e.tags
    h = correlate(store)
    assert any(x.rule == 'wallet-ransomware' and x.severity == 'critical' for x in h)


def test_wallet_risk_clears(monkeypatch):
    monkeypatch.setattr(ob, '_ransom_addrs', lambda: {'1BadRansomAddr'})
    _, e, _ = _run_one('wallet_risk', 'wallet', _GENESIS)
    assert 'ransomware' not in e.tags


def test_eth_balance(monkeypatch):
    monkeypatch.setattr(ob.SESSION, 'post', lambda *a, **k: _R(data={'result': '0xDE0B6B3A7640000'}))
    _, e, _ = _run_one('eth_balance', 'wallet', '0x' + 'a' * 40)
    assert abs(e.properties.get('eth_balance') - 1.0) < 1e-9 and e.properties.get('cadena') == 'eth'


def test_eth_balance_ignores_btc():
    _, e, _ = _run_one('eth_balance', 'wallet', _GENESIS)
    assert 'eth_balance' not in e.properties


def test_eth_balance_usa_rpc_vigente(monkeypatch):
    """Regresion (trans #6/#11): cloudflare-eth.com fue deprecado; eth_balance debe
    pegarle a un RPC publico keyless vigente, no al gateway legacy."""
    llamado = {}
    def fake_post(url, *a, **k):
        llamado['url'] = url
        return _R(data={'result': '0x0'})
    monkeypatch.setattr(ob.SESSION, 'post', fake_post)
    _run_one('eth_balance', 'wallet', '0x' + 'b' * 40)
    assert 'cloudflare-eth.com' not in llamado.get('url', '')
    assert 'publicnode' in llamado.get('url', '')


def test_no_queda_placeholder_hibp_free():
    """Regresion (trans #11): el header muerto hibp-api-key:'free' (siempre 401
    desde que HIBP es de pago) no debe volver al codigo."""
    src = open('obsidian_web.py', encoding='utf-8').read().replace(' ', '')
    assert "'hibp-api-key':'free'" not in src


def test_monitor_detects_movement_wallet():
    """Watching a wallet = the monitor diffs its balance; a movement => alert."""
    from core.monitor import snapshot, diff
    store = Store()
    w = store.create('wallet', _GENESIS, properties={'btc_balance': 1.5, 'btc_tx': 10})
    before = snapshot(store)
    w.properties['btc_balance'] = 3.0
    w.properties['btc_tx'] = 11
    changes = diff(before, snapshot(store))
    campos = {c['field'] for c in changes.prop_changes}
    assert {'btc_balance', 'btc_tx'} <= campos and changes.has_changes()
