"""La version de un programa: se guarda al detectarlo y decide que CVE y que fin de soporte le tocan.

Antes 'nginx 1.18.0' salia "vacio" (= parecia limpio) en cve_lookup y en eol."""
import pytest
import obsidian_web as ob
from core import ia
from core.modelo import Store
from core.transforms import REGISTRO, run_with_status


class _R:
    def __init__(self, data=None, status_code=200):
        self._d, self.status_code, self.ok = data, status_code, status_code == 200

    def json(self):
        return self._d

    def raise_for_status(self):
        assert self.ok


def _corre(nombre, valor, **props):
    store = Store()
    e = store.create('tech', valor, properties=props)
    prod, status, err = run_with_status(REGISTRO.by_name(nombre), e, store)
    return {p.value for p in prod}, status, err, e


def _cve(cid, criterio, sev='HIGH', **rango):
    return {'cve': {'id': cid, 'metrics': {'cvssMetricV31': [{'cvssData': {'baseSeverity': sev}}]},
                    'configurations': [{'nodes': [{'cpeMatch': [
                        {'vulnerable': True, 'criteria': criterio, **rango}]}]}]}}


NGINX = [
    _cve('CVE-DENTRO', 'cpe:2.3:a:f5:nginx:*:*', versionStartIncluding='0.6.18', versionEndExcluding='1.20.1'),
    _cve('CVE-EXACTA', 'cpe:2.3:a:f5:nginx:1.18:*'),
    _cve('CVE-ARREGLADA', 'cpe:2.3:a:f5:nginx:*:*', versionEndExcluding='1.18.0'),
    _cve('CVE-POSTERIOR', 'cpe:2.3:a:f5:nginx:*:*', versionStartIncluding='1.19'),
    _cve('CVE-OTRO', 'cpe:2.3:a:f5:big-ip:*:*'),
]


@pytest.fixture
def nvd(monkeypatch):
    def pon(vulns):
        ob._NVD_TOTAL.clear()
        monkeypatch.setattr(ob, '_nvd_cves', lambda kw, filtro='': vulns if filtro == '' else [])
    return pon


@pytest.mark.parametrize('texto,esperado', [
    ('nginx/1.18.0', ('nginx', '1.18.0')), ('nginx 1.18.0', ('nginx', '1.18.0')),
    ('Apache/2.4.41 (Ubuntu)', ('Apache', '2.4.41')), ('OpenSSH 8.2p1 Ubuntu 4ubuntu0.5', ('OpenSSH', '8.2p1')),
    ('OpenSSL 1.1.1k', ('OpenSSL', '1.1.1k')), ('Apache httpd 2.4.41 ((Ubuntu))', ('Apache httpd', '2.4.41')),
    ('nginx', ('nginx', '')), ('Next.js', ('Next.js', '')), ('Canon EOS 5D', ('Canon EOS 5D', '')), ('', ('', '')),
])
def test_separa_nombre_y_version(texto, esperado):
    assert ob._tec_version(texto) == esperado


def test_orden_de_versiones():
    k = ob._clave_version
    assert k('1.9') < k('1.10') and k('1.18') == k('1.18.0') and k('1.1.1') < k('1.1.1k') < k('1.1.1l')
    assert k('8.2p1') == k('8.2')


@pytest.mark.parametrize('valor', ['nginx 1.18.0', 'nginx/1.18.0', 'f5 nginx 1.18.0'])
def test_cve_solo_los_que_tocan_a_esa_version(nvd, valor):
    nvd(NGINX)
    cves, status, _, e = _corre('cve_lookup', valor)
    assert cves == {'CVE-DENTRO', 'CVE-EXACTA'} and status == 'ok'
    assert '2 high/critical' in e.properties['cve_status']


def test_cve_con_version_mira_el_producto_no_la_marca(nvd):
    """'Apache 2.4.49' es el servidor http, no cualquier cosa de la fundacion Apache."""
    nvd([_cve('CVE-HTTPD', 'cpe:2.3:a:apache:http_server:2.4.49:*'), _cve('CVE-TOMCAT', 'cpe:2.3:a:apache:tomcat:*:*')])
    assert _corre('cve_lookup', 'Apache/2.4.49')[0] == {'CVE-HTTPD'}


def test_cve_vacio_dice_que_se_miro(nvd, monkeypatch):
    arreglada = NGINX[2:3]
    nvd(arreglada)
    assert _corre('cve_lookup', 'nginx 1.25')[3].properties['cve_status'].startswith('no high/critical CVE covers nginx 1.25')
    assert 'NOT the same as clean' in _corre('cve_lookup', 'inventado 1.0')[3].properties['cve_status']
    monkeypatch.setitem(ob._NVD_TOTAL, 'nginx', 9000)   # habia mas CVE de los que se bajaron
    _, status, err, _ = _corre('cve_lookup', 'nginx 1.25')
    assert status == 'error' and 'NOT checked' in err


def test_cve_producto_enorme_suma_el_filtro_por_version(monkeypatch):
    """php no cabe en una descarga: se pide ademas por fabricante y version, y se dice cuanto se miro."""
    pedidos = []
    def falso(kw, filtro='keywordSearch'):
        pedidos.append((kw, filtro))
        return ([_cve('CVE-NUEVA', 'cpe:2.3:a:php:php:8.5:*')] if filtro == 'keywordSearch'
                else [_cve('CVE-VIEJA', 'cpe:2.3:a:php:php:7.4.3:*'), _cve('CVE-NO', 'cpe:2.3:a:php:php:5.0:*')])
    monkeypatch.setattr(ob, '_nvd_cves', falso)
    monkeypatch.setitem(ob._NVD_TOTAL, 'PHP', 13602)
    cves, _, _, e = _corre('cve_lookup', 'PHP/7.4.3')
    assert cves == {'CVE-VIEJA'} and pedidos[-1] == ('cpe:2.3:a:php:php:7.4.3', 'virtualMatchString')
    assert '3 of the 13602' in e.properties['cve_status']


def test_cve_si_no_caben_primero_los_explotados(nvd, monkeypatch):
    nvd([_cve(f'CVE-N-{i}', 'cpe:2.3:a:f5:nginx:*:*') for i in range(40)]
        + [_cve('CVE-CRITICA', 'cpe:2.3:a:f5:nginx:*:*', 'CRITICAL'), _cve('CVE-EXPLOTADA', 'cpe:2.3:a:f5:nginx:*:*')])
    monkeypatch.setattr(ob, '_cisa_kev_set', lambda: {'CVE-EXPLOTADA'})
    cves, _, _, e = _corre('cve_lookup', 'nginx 1.18.0')
    assert len(cves) == 30 and {'CVE-EXPLOTADA', 'CVE-CRITICA', 'CVE-N-0'} <= cves
    assert e.properties['cve_status'].startswith('42 high/critical')


def _eol(monkeypatch, tabla):
    monkeypatch.setattr(ob.SESSION, 'get', lambda url, **k: next(
        (_R(v) for s, v in tabla.items() if url.endswith(f'/{s}.json')), _R(status_code=404)))


def test_eol_lee_la_version_del_valor(monkeypatch):
    _eol(monkeypatch, {'nginx': [{'cycle': '1.31', 'eol': False}, {'cycle': '1.3', 'eol': '2013-01-01'},
                                 {'cycle': '1.18', 'eol': '2021-04-20'}]})
    for valor in ('nginx 1.18.0', 'nginx/1.18.0', 'f5 nginx 1.18.0'):
        e = _corre('eol', valor)[3]
        assert 'eol' in e.tags and e.properties['eol_status'] == 'nginx 1.18: end of life since 2021-04-20'
    assert 'eol' not in _corre('eol', 'nginx 1.31.2')[3].tags
    assert 'eol' not in _corre('eol', 'nginx 1.35')[3].tags          # no es del ciclo 1.3
    assert 'no version known' in _corre('eol', 'nginx')[3].properties['eol_status']
    assert 'support unknown' in _corre('eol', 'inventado 1.0')[3].properties['eol_status']


def test_tech_guarda_la_version(monkeypatch):
    class _Web:
        headers = {'Server': 'nginx/1.18.0 (Ubuntu)', 'X-Powered-By': 'Express'}
        text = '<meta name="generator" content="WordPress 5.8.1"> wp-content'
    monkeypatch.setattr(ob, '_muerto', lambda e: False)
    monkeypatch.setattr(ob, '_fetch_seguro', lambda *a, **k: _Web())
    assert ob._tech_detect(Store().create('domain', 'acme.example')) == {'nginx 1.18.0', 'Express', 'WordPress 5.8.1'}


def test_ia_usa_un_modelo_que_exista(monkeypatch):
    hay = []
    monkeypatch.setattr(ia._S, 'get', lambda *a, **k: _R({'models': [{'name': n} for n in hay]}))
    monkeypatch.delenv('OBSIDIAN_MODELO_IA', raising=False)
    with pytest.raises(RuntimeError, match='ollama pull'):
        ia.installed_model('qwen2.5:7b')
    hay[:] = ['nomic-embed-text:latest', 'dolphin-llama3:latest', 'qwen2.5:1.5b']
    assert ia.installed_model('qwen2.5:7b') == 'qwen2.5:1.5b'
    assert ia.installed_model('dolphin-llama3') == 'dolphin-llama3'
    monkeypatch.setenv('OBSIDIAN_MODELO_IA', 'mi-modelo')
    assert ia.installed_model('mi-modelo') == 'mi-modelo'   # el elegido a mano no se cambia


def test_cli_run_ensena_lo_que_solo_se_anota(monkeypatch, capsys):
    """eol no crea entidades: '+0' a secas perdia la respuesta."""
    import obsidian_cli as cli
    _eol(monkeypatch, {'nginx': [{'cycle': '1.18', 'eol': '2021-04-20'}]})
    assert cli.main(['run', 'tech', 'nginx 1.18.0', 'eol']) == 0
    out = capsys.readouterr().out
    assert 'eol_status = nginx 1.18: end of life since 2021-04-20' in out and 'tags: eol' in out
    assert 'explorado' not in out


def test_shodan_conserva_la_version(monkeypatch):
    monkeypatch.setattr(ob, '_rotating_key', lambda s: 'k')
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _R({'data': [
        {'port': 22, 'product': 'OpenSSH', 'version': '8.2p1'}, {'port': 80, 'product': 'nginx'}, {'port': 1, 'version': '3'}]}))
    prod = {p.value for p in run_with_status(
        REGISTRO.by_name('shodan'), Store().create('ip', '1.2.3.4'), Store())[0] if p.type == 'tech'}
    assert prod == {'OpenSSH 8.2p1', 'nginx'}
