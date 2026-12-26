"""Tests for the exposure scanners: internetdb (passive, keyless) and range_scan (active nmap)."""
import obsidian_web as ob
from core.modelo import Store
from core.transforms import run_by_name, run_with_status, REGISTRO


def _run(name, type, value):
    store = Store()
    e = store.create(type, value)
    return run_by_name(name, e, store), e, store


def _status(name, type, value):
    store = Store()
    e = store.create(type, value)
    return run_with_status(REGISTRO.by_name(name), e, store)


class _Rj:
    def __init__(self, d, status_code=200):
        self._d = d
        self.status_code = status_code   # los transforms ahora miran el status (H4)
        self.headers = {}
    def json(self): return self._d


def test_internetdb_parses_exposure(monkeypatch):
    sample = {'ip': '1.2.3.4', 'ports': [22, 443, 3389], 'vulns': ['CVE-2021-1234'],
              'hostnames': ['mail.acme.example'], 'cpes': ['cpe:/a:nginx:nginx:1.24'],
              'tags': ['self-signed']}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Rj(sample))
    prod, e, _ = _run('internetdb', 'ip', '1.2.3.4')
    ports = {p.value for p in prod if p.type == 'port'}
    assert ports == {'1.2.3.4:22', '1.2.3.4:443', '1.2.3.4:3389'}
    assert any(p.type == 'cve' and p.value == 'CVE-2021-1234' for p in prod)
    assert any(p.type == 'tech' and 'nginx' in p.value for p in prod)
    assert any(p.type == 'subdomain' and p.value == 'mail.acme.example' for p in prod)
    assert 'self-signed' in e.tags


def test_internetdb_404_no_crash(monkeypatch):
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Rj({'detail': 'No information'}))
    prod, _, _ = _run('internetdb', 'ip', '8.8.8.8')
    assert prod == []


def test_range_scan_parses_hosts(monkeypatch):
    greppable = (
        "# Nmap scan\n"
        "Host: 203.0.113.10 ()\tPorts: 22/open/tcp//ssh///, 443/open/tcp//https///\n"
        "Host: 203.0.113.25 ()\tPorts: 3389/open/tcp//ms-wbt-server///\n"
        "# Nmap done\n"
    )
    monkeypatch.setattr(ob, '_which', lambda t: True)
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: greppable)
    prod, _, store = _run('range_scan', 'ip', '203.0.113.10')
    hosts = {p.value for p in prod if p.type == 'ip'}
    assert hosts == {'203.0.113.10', '203.0.113.25'}
    ports = {p.value for p in store.entities if p.type == 'port'}
    assert '203.0.113.10:22' in ports and '203.0.113.25:3389' in ports


def test_range_scan_no_nmap(monkeypatch):
    monkeypatch.setattr(ob, '_which', lambda t: False)
    prod, _, _ = _run('range_scan', 'ip', '10.0.0.1')
    assert prod == []


def test_both_applicable_to_ip():
    names = {t.name for t in ob.REGISTRO.applicable('ip')}
    assert {'internetdb', 'range_scan'} <= names


def test_holehe_parses_used_sites(monkeypatch):
    out = "Twitter : holehe\n[+] adobe.com\n[-] amazon.com\n[x] facebook.com\n[+] github.com\n"
    monkeypatch.setattr(ob, '_which', lambda t: True)
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: out)
    prod, e, _ = _run('holehe', 'email', 'a@b.com')
    plats = {p.value for p in prod if p.type == 'platform'}
    assert plats == {'adobe.com', 'github.com'}
    assert 'has-accounts' in e.tags


def test_maigret_parses_profiles(monkeypatch):
    out = ("on 3: [+] GitHub: https://github.com/nadiee\n"
           "[+] YouTube: https://www.youtube.com/@nadiee/about\n"
           "[+] Using sites database: /home/user/.maigret/data.json\n")
    monkeypatch.setattr(ob, '_which', lambda t: True)
    monkeypatch.setattr(ob, 'run_tool', lambda a, **k: '' if '--site' in a else out)   # el control no encuentra nada
    prod, _, _ = _run('maigret', 'user', 'nadiee')
    urls = {p.value for p in prod if p.type == 'url'}
    assert 'https://github.com/nadiee' in urls
    assert 'https://www.youtube.com/@nadiee/about' in urls
    assert not any('data.json' in u for u in urls)


def test_theharvester_filters_to_domain(monkeypatch):
    out = ("[*] Emails found:\nadmin@acme.com\nfoo@other.com\n"
           "[*] Hosts found:\nmail.acme.com\napi.acme.com\nevil.com\n")
    monkeypatch.setattr(ob, '_which', lambda t: True)
    monkeypatch.setattr(ob, 'run_tool', lambda *a, **k: out)
    prod, _, _ = _run('theharvester', 'domain', 'acme.com')
    emails = {p.value for p in prod if p.type == 'email'}
    subs = {p.value for p in prod if p.type == 'subdomain'}
    assert emails == {'admin@acme.com'}
    assert subs == {'mail.acme.com', 'api.acme.com'}


def test_cli_tools_no_binary(monkeypatch):
    monkeypatch.setattr(ob, '_which', lambda t: False)
    for name, typ, val in [('holehe', 'email', 'a@b.com'), ('maigret', 'user', 'x'),
                           ('theharvester', 'domain', 'a.com')]:
        prod, _, _ = _run(name, typ, val)
        assert prod == []


def _key(monkeypatch, val='fakekey'):
    monkeypatch.setattr(ob, '_rotating_key', lambda s: val)


def test_malwarebazaar(monkeypatch):
    _key(monkeypatch)
    resp = {'query_status': 'ok', 'data': [{'signature': 'Emotet', 'file_type': 'exe',
                                            'tags': ['banker', 'trojan']}]}
    monkeypatch.setattr(ob.SESSION, 'post', lambda *a, **k: _Rj(resp))
    _, e, _ = _run('malwarebazaar', 'hash', 'a' * 64)
    assert e.properties['malware'] == 'Emotet'
    assert e.properties['file_type'] == 'exe'
    assert {'malware', 'banker', 'trojan'} <= e.tags


def test_threatfox(monkeypatch):
    _key(monkeypatch)
    resp = {'query_status': 'ok', 'data': [{'malware_printable': 'Cobalt Strike'}]}
    monkeypatch.setattr(ob.SESSION, 'post', lambda *a, **k: _Rj(resp))
    _, e, _ = _run('threatfox', 'ip', '1.2.3.4')
    assert e.properties['threats'] == ['Cobalt Strike']
    assert 'malicious' in e.tags


def test_emailrep(monkeypatch):
    _key(monkeypatch)
    resp = {'reputation': 'low', 'suspicious': True,
            'details': {'credentials_leaked': True, 'malicious_activity': True}}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Rj(resp))
    _, e, _ = _run('emailrep', 'email', 'a@b.com')
    assert e.properties['reputation'] == 'low'
    assert {'suspicious', 'leaked', 'malicious'} <= e.tags


def test_urlscan_keyless(monkeypatch):
    resp = {'results': [{'page': {'ip': '9.9.9.9', 'url': 'https://acme.com/login'}},
                        {'page': {'ip': '9.9.9.9', 'url': 'https://acme.com/admin'}}]}
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Rj(resp))
    prod, _, _ = _run('urlscan', 'domain', 'acme.com')
    ips = {p.value for p in prod if p.type == 'ip'}
    urls = {p.value for p in prod if p.type == 'url'}
    assert ips == {'9.9.9.9'}
    assert urls == {'https://acme.com/login', 'https://acme.com/admin'}


# ── auditoria 2, H4: clase reputacion/amenazas -- un fallo de fuente o una key
# ausente NUNCA se pinta como "IP/email limpio". Regresiones. ──

def test_reputacion_sin_key_es_error(monkeypatch):
    """Un detector con key ausente no corrio -> 'error' accionable, no 'empty'."""
    monkeypatch.setattr(ob, '_rotating_key', lambda s: '')
    for env in ('ABUSEIPDB_KEY', 'ABUSECH_KEY', 'EMAILREP_KEY'):
        monkeypatch.delenv(env, raising=False)
    casos = [('abuseipdb', 'ip', '1.2.3.4'), ('malwarebazaar', 'hash', 'a' * 64),
             ('threatfox', 'ip', '1.2.3.4'), ('emailrep', 'email', 'a@b.com')]
    for name, t, v in casos:
        _, status, err = _status(name, t, v)
        assert status == 'error' and 'key' in err.lower(), name


def test_abuseipdb_rate_limit_es_error(monkeypatch):
    monkeypatch.setattr(ob, '_rotating_key', lambda s: 'fakekey')
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Rj({}, status_code=429))
    _, status, err = _status('abuseipdb', 'ip', '1.2.3.4')
    assert status == 'error' and '429' in err


def test_greynoise_404_es_vacio_pero_429_es_error(monkeypatch):
    """404 = IP no observada (empty legitimo); 429 = cap diario agotado (error)."""
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Rj({}, status_code=404))
    _, status, _ = _status('greynoise', 'ip', '1.2.3.4')
    assert status == 'empty'
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Rj({}, status_code=429))
    _, status, err = _status('greynoise', 'ip', '1.2.3.4')
    assert status == 'error' and '429' in err


def test_malwarebazaar_hash_no_catalogado_es_vacio(monkeypatch):
    monkeypatch.setattr(ob, '_rotating_key', lambda s: 'fakekey')
    monkeypatch.setattr(ob.SESSION, 'post',
                        lambda *a, **k: _Rj({'query_status': 'hash_not_found'}))
    _, status, _ = _status('malwarebazaar', 'hash', 'a' * 64)
    assert status == 'empty'


def test_urlscan_rate_limit_es_error(monkeypatch):
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Rj({}, status_code=429))
    _, status, err = _status('urlscan', 'domain', 'acme.com')
    assert status == 'error' and '429' in err


def test_ip_blocklist_feeds_caidos_es_error(monkeypatch):
    """Si NINGUN feed de amenazas carga, la IP NO queda 'limpia' -> error, y el
    fallo no se cachea (antes cacheaba vacio 6h = toda IP salia limpia)."""
    ob._BLOCKLIST['nets'] = None   # invalida cache
    ob._BLOCKLIST['ts'] = 0
    monkeypatch.setattr(ob.SESSION, 'get', lambda *a, **k: _Rj('', status_code=503))
    _, status, err = _status('ip_blocklist', 'ip', '1.2.3.4')
    assert status == 'error' and 'feed' in err.lower()
    assert ob._BLOCKLIST['nets'] is None   # no se cacheo el fallo


def test_keyed_no_key(monkeypatch):
    monkeypatch.setattr(ob, '_rotating_key', lambda s: '')
    monkeypatch.setattr(ob, 'os', ob.os)
    for name, typ, val in [('malwarebazaar', 'hash', 'a' * 64),
                           ('threatfox', 'ip', '1.2.3.4'), ('emailrep', 'email', 'a@b.com')]:
        _, e, _ = _run(name, typ, val)
        assert not e.tags and not e.properties.get('malware') and not e.properties.get('threats')


def test_host_tool_run(monkeypatch):
    monkeypatch.setattr(ob, '_which', lambda b: True)
    monkeypatch.setattr(ob, 'run_tool', lambda argv, timeout=90: 'scan output here')
    r = ob._host_tool_run(ob.KALI_TOOLS, 'nmap', '1.2.3.4')
    assert r['output'] == 'scan output here'
    assert 'nmap' in r['cmd'] and '1.2.3.4' in r['cmd']


def test_host_tool_not_installed(monkeypatch):
    monkeypatch.setattr(ob, '_which', lambda b: False)
    r = ob._host_tool_run(ob.KALI_TOOLS, 'nmap', '1.2.3.4')
    assert r.get('needs_install') == 'nmap'
    assert 'output' not in r


def test_host_tool_blackarch_registered():
    assert 'blackarch' in ob._TOOLSETS
    # masscan lives in the blackarch catalog
    ids = {t['id'] for grp in ob.BLACKARCH_TOOLS.values() for t in grp}
    assert 'masscan' in ids


def test_ip_blocklist_varios_feeds_y_confianza(monkeypatch):
    ob._BLOCKLIST['nets'] = None
    ob._BLOCKLIST['ts'] = 0
    feeds = {
        'feodotracker': '# c\n1.2.3.4\n',
        'spamhaus': '; Spamhaus DROP\n10.20.0.0/16 ; SBL1\n',
        'emergingthreats': '5.6.7.8\n',
        'cinsscore': '1.2.3.4\n9.9.9.9\n',
    }
    def get(url, **k):
        for clave, txt in feeds.items():
            if clave in url:
                r = _Rj(None); r.text = txt
                return r
        return _Rj('', status_code=503)          # blocklist.de caido
    monkeypatch.setattr(ob.SESSION, 'get', get)
    try:
        _, e, _ = _run('ip_blocklist', 'ip', '1.2.3.4')
        assert {'threat-listed', 'abusive'} <= e.tags and 'Feodo' in e.properties['threat_source']
        _, e, _ = _run('ip_blocklist', 'ip', '10.20.5.5')
        assert 'threat-listed' in e.tags and 'Spamhaus' in e.properties['threat_source']
        _, e, _ = _run('ip_blocklist', 'ip', '9.9.9.9')
        assert e.tags == {'abusive'}
        _, e, _ = _run('ip_blocklist', 'ip', '8.8.4.4')
        assert not e.tags and e.properties['blocklist_feeds_caidos'] == ['blocklist.de (attacking servers)']
    finally:
        ob._BLOCKLIST['nets'] = None
