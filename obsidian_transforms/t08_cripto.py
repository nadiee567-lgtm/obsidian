"""OBSIDIAN transforms — wallets: balance, grafo de tx, riesgo, atribucion, clustering.

Partido del monolito obsidian_web.py (auditoria 2, H1). Se carga con
core.transforms.load_plugins desde obsidian_web, en orden de archivo (tNN_), asi
que el orden del REGISTRO es el de siempre.

`W` es el modulo obsidian_web EN VIVO: helpers y estado compartido (SESSION,
run_tool, _rotating_key, caches...) se leen en tiempo de llamada, igual que cuando
estos transforms vivian dentro del monolito (y los monkeypatch de los tests sobre
obsidian_web siguen aplicando)."""
import sys

from core.transforms import transform

W = sys.modules.get('obsidian_web') or sys.modules['__main__']


@transform(input='wallet', outputs=('wallet',), name='tx_graph',
           description='Transaction counterparties of a BTC wallet (blockchain.info, keyless) (F11 step 138)')
def _t_tx_graph(entity, ctx):
    addr = entity.value
    if not W._ES_BTC.match(addr):
        return
    try:
        d = W.SESSION.get(f'https://blockchain.info/rawaddr/{addr}',
                        params={'limit': 5}, timeout=12).json() or {}
    except Exception as _e:
        raise RuntimeError(f'tx_graph unavailable: {_e} -- no pudimos comprobar') from _e
    if 'txs' not in d:   # rate-limit: JSON de error, no "sin transacciones"
        raise RuntimeError(f"blockchain.info: {d.get('error') or 'respuesta sin txs'} -- no pudimos comprobar")
    contrapartes = set()
    for tx in d.get('txs', [])[:5]:
        for inp in tx.get('inputs', []):
            a = (inp.get('prev_out') or {}).get('addr')
            if a and a != addr:
                contrapartes.add(a)
        for out in tx.get('out', []):
            a = out.get('addr')
            if a and a != addr:
                contrapartes.add(a)
    for c in list(contrapartes)[:30]:
        ctx.emit('wallet', c, label='tx', cadena='btc')


@transform(input='wallet', outputs=(), name='eth_balance',
           description='Balance of an Ethereum wallet (public RPC publicnode, keyless) (F11 step 142)')
def _t_eth_balance(entity, ctx):
    if not W._ES_ETH.match(entity.value):
        return
    # cloudflare-eth.com fue deprecado (gateway publico legacy). publicnode es un
    # RPC publico keyless vigente.
    d = W.SESSION.post('https://ethereum-rpc.publicnode.com',
                     json={'jsonrpc': '2.0', 'method': 'eth_getBalance',
                           'params': [entity.value, 'latest'], 'id': 1}, timeout=10).json() or {}
    if not d.get('result'):   # {"error": ...} no es saldo 0
        raise RuntimeError(f"RPC Ethereum: {d.get('error') or 'respuesta sin result'} -- no pudimos comprobar")
    entity.properties['eth_balance'] = int(d['result'], 16) / 1e18
    entity.properties['cadena'] = 'eth'


@transform(input='wallet', outputs=(), name='wallet_risk',
           description='Address risk: linked to ransomware? (Ransomwhere, CC0, keyless) (F11 step 141)')
def _t_wallet_risk(entity, ctx):
    if entity.value in W._ransom_addrs():
        entity.tag('ransomware')
        entity.properties['risk'] = 'linked to ransomware (Ransomwhere)'


@transform(input='wallet', outputs=('url',), name='exchange_attrib',
           description='Exchange attribution: links to Blockchair/WalletExplorer/Arkham/OXT (F11 step 140)')
def _t_exchange_attrib(entity, ctx):
    from urllib.parse import quote as _q
    a = _q(entity.value)
    enlaces = {'blockchair': f'https://blockchair.com/search?q={a}',
               'walletexplorer': f'https://www.walletexplorer.com/address/{a}',
               'arkham': f'https://intel.arkm.com/explorer/address/{a}',
               'oxt': f'https://oxt.me/address/{a}'}
    for herr, url in enlaces.items():
        ctx.emit('url', url, label=f'attrib:{herr}', tool=herr)


@transform(input='wallet', outputs=('wallet',), name='cluster_wallets',
           description='Clustering by co-inputs: addresses of the same owner (heuristic, blockchain.info) (F11 step 139)')
def _t_cluster_wallets(entity, ctx):
    addr = entity.value
    if not W._ES_BTC.match(addr):
        return
    try:
        d = W.SESSION.get(f'https://blockchain.info/rawaddr/{addr}',
                        params={'limit': 20}, timeout=12).json() or {}
    except Exception as _e:
        raise RuntimeError(f'cluster_wallets unavailable: {_e} -- no pudimos comprobar') from _e
    if 'txs' not in d:   # rate-limit: JSON de error, no "sin transacciones"
        raise RuntimeError(f"blockchain.info: {d.get('error') or 'respuesta sin txs'} -- no pudimos comprobar")
    mismo = set()
    for tx in d.get('txs', [])[:20]:
        inputs = [(i.get('prev_out') or {}).get('addr') for i in tx.get('inputs', [])]
        inputs = [a for a in inputs if a]
        if addr in inputs:
            mismo.update(a for a in inputs if a != addr)
    for a in list(mismo)[:30]:
        w = ctx.emit('wallet', a, label='same-owner', cadena='btc')
        if w:
            w.tag('same-owner')


@transform(input='url', outputs=('wallet',), name='extract_wallets', toca_objetivo=True,
           description='Extracts BTC/ETH addresses from a page (F11 step 137)')
def _t_extract_wallets(entity, ctx):
    try:
        r = W._fetch_ok(entity.value, timeout=10, stream=False)
    except Exception as _e:
        raise RuntimeError(f'no se pudo descargar ({_e}) -- no es "sin wallets"')
    text = r.text[:200000]
    for cadena, rx in W._WALLET_RE.items():
        for addr in list(set(rx.findall(text)))[:30]:
            ctx.emit('wallet', addr, label=cadena, cadena=cadena)
