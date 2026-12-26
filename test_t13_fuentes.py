"""t13: fuentes independientes -- parsing y contrato H4 (caida != vacio), sin red."""
import pytest

import obsidian_web as ob
from core.modelo import Store
from core.transforms import REGISTRO, run_with_status


class _R:
    def __init__(self, js=None, status=200):
        self.status_code, self._js = status, js

    def json(self):
        if self._js is None:
            raise ValueError('no json')
        return self._js


def _red(monkeypatch, *pares):
    """pares: (trozo de la URL, respuesta). Una URL no prevista truena."""
    pedidas = []

    def get(url, **k):
        pedidas.append((url, k))
        for trozo, r in pares:
            if trozo in url:
                return r
        raise AssertionError(f'red no prevista: {url}')
    monkeypatch.setattr(ob.SESSION, 'get', get)
    return pedidas


def _corre(nombre, tipo, valor):
    s = Store()
    e = s.create(tipo, valor)
    ents, st, err = run_with_status(REGISTRO.by_name(nombre), e, s)
    return e, {(x.type, x.value) for x in ents}, st, s


CASOS = [('subdomain_center', 'domain', 'x.com'), ('mnemonic_pdns', 'domain', 'x.com'), ('mnemonic_ip', 'ip', '9.9.9.9'),
         ('dns_consensus', 'domain', 'x.com'), ('geo_ipwhois', 'ip', '9.9.9.9'), ('geo_maxmind', 'ip', '9.9.9.9'),
         ('asn_info', 'asn', 'AS1'), ('peeringdb_asn', 'asn', 'AS1'), ('netblock_info', 'netblock', '9.9.9.0/24'),
         ('gleif_org', 'org', 'X'), ('wikidata_org', 'org', 'X'), ('orcid_person', 'person', 'Ana Lopez'),
         ('crates_user', 'user', 'ana'), ('codeberg_user', 'user', 'ana'), ('devto_user', 'user', 'ana'),
         ('chesscom_user', 'user', 'ana'), ('codeforces_user', 'user', 'ana'), ('huggingface_user', 'user', 'ana'),
         ('minecraft_user', 'user', 'ana'), ('repo_info', 'repo', 'a/b'), ('cve_record', 'cve', 'CVE-2020-1'),
         ('mempool_balance', 'wallet', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa')]


@pytest.mark.parametrize('nombre,tipo,valor', CASOS)
@pytest.mark.parametrize('codigo', [429, 500])
def test_fuente_caida_es_error_no_vacio(monkeypatch, nombre, tipo, valor, codigo):
    _red(monkeypatch, ('', _R({}, codigo)))
    e, _, st, _ = _corre(nombre, tipo, valor)
    assert st == 'error' and e.properties['fallaron'] == [nombre]


def test_casos_cubren_todo_el_archivo():
    import ast
    import pathlib
    t = ast.parse((pathlib.Path(ob.__file__).parent / 'obsidian_transforms/t13_fuentes_independientes.py').read_text())
    n = sum(any(getattr(getattr(d, 'func', None), 'id', '') == 'transform' for d in f.decorator_list)
            for f in t.body if isinstance(f, ast.FunctionDef))
    assert n == len(CASOS) == 22
    assert not any(REGISTRO.by_name(c[0]).requires_key or REGISTRO.by_name(c[0]).toca_objetivo for c in CASOS)


@pytest.mark.parametrize('nombre', ['crates_user', 'codeberg_user', 'devto_user', 'chesscom_user', 'huggingface_user',
                                    'minecraft_user'])
def test_cuenta_que_no_existe(monkeypatch, nombre):
    _red(monkeypatch, ('', _R({'error': 'not found'}, 404)))
    assert _corre(nombre, 'user', 'ana')[1:3] == (set(), 'empty')


def test_cuentas(monkeypatch):
    _red(monkeypatch, ('dev.to', _R({'name': 'Ana Lopez', 'website_url': 'javascript:alert(1)', 'github_username': 'anal',
                                     'twitter_username': 'ana'})),
         ('chess.com', _R({'name': 'Ana', 'country': 'https://api.chess.com/pub/country/MX', 'joined': 1389043258})),
         ('huggingface', _R({'fullname': 'ANA', 'orgs': [{'name': 'lab'}], 'numModels': 3})))
    e, v, _, _ = _corre('devto_user', 'user', 'ana')
    assert v == {('url', 'https://dev.to/ana'), ('person', 'Ana Lopez'), ('user', 'anal')}
    e, v, _, _ = _corre('chesscom_user', 'user', 'ana')
    assert v == {('url', 'https://www.chess.com/member/ana')} and e.properties['chesscom_pais'] == 'MX'
    assert e.properties['chesscom_desde'] == '2014-01-06'
    assert _corre('huggingface_user', 'user', 'ana')[1] == {('url', 'https://huggingface.co/ana'), ('org', 'lab')}
    assert _corre('devto_user', 'user', 'a/../b')[2] == 'empty'      # ni se pregunta


def test_codeforces_distingue_no_existe_de_peticion_mala(monkeypatch):
    _red(monkeypatch, ('', _R({'status': 'FAILED', 'comment': 'handles: User with handle ana not found'}, 400)))
    assert _corre('codeforces_user', 'user', 'ana')[2] == 'empty'
    _red(monkeypatch, ('', _R({'status': 'FAILED', 'comment': 'Call limit exceeded'}, 400)))
    assert _corre('codeforces_user', 'user', 'ana')[2] == 'error'


def test_dns_consensus(monkeypatch):
    si = _R({'Status': 0, 'Answer': [{'type': 5, 'data': 'cdn.x.com.'}, {'type': 1, 'data': '9.9.9.9'}]})
    _red(monkeypatch, ('security.', _R({'Status': 0, 'Answer': [{'type': 1, 'data': '0.0.0.0'}]})), ('', si))
    e, v, _, _ = _corre('dns_consensus', 'domain', 'x.com')
    assert v == {('ip', '9.9.9.9')} and 'blocked-malware-dns' in e.tags
    _red(monkeypatch, ('security.', _R({'Status': 0})), ('', si))
    assert 'blocked-malware-dns' not in _corre('dns_consensus', 'domain', 'x.com')[0].tags   # falta != bloqueo
    _red(monkeypatch, ('', _R({'Status': 3})))
    assert _corre('dns_consensus', 'domain', 'x.com')[2] == 'empty'
    _red(monkeypatch, ('', _R({'Status': 2})))
    assert _corre('dns_consensus', 'domain', 'x.com')[2] == 'error'


def test_mnemonic_solo_lo_que_se_pregunto(monkeypatch):
    fila = lambda q, a, t='a': {'rrtype': t, 'query': q, 'answer': a, 'lastSeenTimestamp': 1798234752192}
    _red(monkeypatch, ('', _R({'responseCode': 200, 'data': [
        fila('x.com', '9.9.9.9'), fila('otro.com', '8.8.8.8'), fila('x.com', 'ns1.x.com', 'ns')]})))
    assert _corre('mnemonic_pdns', 'domain', 'x.com')[1] == {('ip', '9.9.9.9')}
    assert _corre('mnemonic_ip', 'ip', '8.8.8.8')[1] == {('domain', 'otro.com')}


def test_subdomain_center(monkeypatch):
    _red(monkeypatch, ('', _R(['a.x.com', 'evilx.com', 'x.com', 7] + [f'zz{i}.x.com' for i in range(400)])))
    e, v, _, _ = _corre('subdomain_center', 'domain', 'x.com')
    assert ('subdomain', 'a.x.com') in v and len(v) == 300 and e.properties['subdomain_center_total'] == 401


def test_red(monkeypatch):
    ripe = lambda d: _R({'status': 'ok', 'data': d})
    _red(monkeypatch, ('prefix-overview', ripe({'announced': True, 'asns': [{'asn': 1, 'holder': 'UNO'}]})),
         ('rpki', ripe({'status': 'invalid_asn'})), ('as-overview', ripe({'holder': 'UNO', 'announced': False})),
         ('maxmind', ripe({'located_resources': [{'locations': [{'country': 'US'}, {'country': '?'}]}]})),
         ('peeringdb', _R({'data': [{'name': 'Uno', 'website': '', 'info_type': 'NSP'}]})))
    e, v, _, _ = _corre('netblock_info', 'netblock', '9.9.9.0/24')
    assert v == {('asn', 'AS1'), ('org', 'UNO')} and 'rpki-invalid' in e.tags
    e, _, _, _ = _corre('asn_info', 'asn', 'AS1 Uno SA')          # casos viejos guardaban el nombre detras
    assert e.properties['anunciado'] is False
    assert _corre('geo_maxmind', 'ip', '9.9.9.9')[0].properties['pais_maxmind'] == 'US'
    assert _corre('peeringdb_asn', 'asn', 'AS1')[1] == {('org', 'Uno')}


def test_gleif_mismo_nombre_no_se_enlaza_consigo(monkeypatch):
    _red(monkeypatch, ('', _R({'data': [{'attributes': {'lei': 'L1', 'entity': {
        'legalName': {'name': 'Uno'}, 'legalAddress': {'country': 'MX'}, 'status': 'ACTIVE'}}}]})))
    e, _, _, s = _corre('gleif_org', 'org', 'Uno')
    assert e.properties['lei'] == 'L1' and not s.relations


def test_repo_cve_wallet(monkeypatch):
    _red(monkeypatch, ('api.github.com', _R({'owner': {'login': 'Ana'}, 'html_url': 'https://github.com/ana/b', 'fork': True,
                                             'homepage': '', 'language': 'C', 'parent': {'full_name': 'z/b'}})),
         ('cve.circl.lu', _R({'cveMetadata': {'datePublished': '2021-12-10T00:00:00Z'}, 'containers': {'cna': {
             'affected': [{'vendor': 'Apache', 'product': 'Log4j'}, {'vendor': 'n/a', 'product': 'n/a'}],
             'problemTypes': [{'descriptions': [{'cweId': 'CWE-502'}, {}]}]}}})),
         ('mempool.space', _R({'chain_stats': {'funded_txo_sum': 3 * 10**8, 'spent_txo_sum': 10**8},
                               'mempool_stats': {'funded_txo_sum': 0, 'spent_txo_sum': 5 * 10**7}})))
    e, v, _, _ = _corre('repo_info', 'repo', 'ana/b')
    assert ('user', 'ana') in v and 'fork' in e.tags and e.properties['copia_de'] == 'z/b'
    assert _corre('repo_info', 'repo', 'suelto')[2] == 'error'     # casos viejos: solo el nombre, no se puede preguntar
    e, v, _, _ = _corre('cve_record', 'cve', 'cve-2021-44228')
    assert v == {('tech', 'Apache Log4j')} and e.properties['cwe'] == ['CWE-502']
    e, *_ = _corre('mempool_balance', 'wallet', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa')
    assert e.properties['btc_saldo_mempool'] == 2 and e.properties['btc_sin_confirmar'] == -0.5


def test_parches_de_transforms_viejos(monkeypatch):
    """wayback_since era la captura mas reciente; el ASN llevaba el nombre pegado; el repo iba sin dueno."""
    _red(monkeypatch, ('available', _R({'archived_snapshots': {'closest': {'available': True, 'timestamp': '20261225172139',
                                                                           'url': 'http://w/x'}}})),
         ('cdx', _R([['timestamp'], ['20010727112808']])),
         ('ip-api', _R({'status': 'success', 'as': 'AS15169 Google LLC', 'country': 'United States', 'countryCode': 'US'})),
         ('/repos', _R([{'name': 'b', 'full_name': 'ana/b'}])), ('api.github.com', _R({'login': 'ana'})))
    assert _corre('wayback', 'domain', 'x.com')[0].properties['wayback_since'] == '20010727'
    e, v, _, _ = _corre('geo_ip', 'ip', '9.9.9.9')
    assert ('asn', 'AS15169') in v and e.properties['country_code'] == 'US'
    assert _corre('github_user', 'user', 'ana')[1] == {('repo', 'ana/b')}
