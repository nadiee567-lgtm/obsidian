"""Tests for the correlation engine (F4).

Run:  ../.venv/bin/python -m pytest test_correlacion.py -q
"""
from core.modelo import Store
from core.correlacion import correlate, risk_score, Finding


def test_port_sensitive():
    store = Store()
    store.create('port', '1.2.3.4:3389', properties={'service': 'rdp'})
    store.create('port', '1.2.3.4:443')
    h = correlate(store)
    reglas = [x.rule for x in h]
    assert 'sensitive-port' in reglas
    assert sum(1 for x in h if x.rule == 'sensitive-port') == 1


def test_cert_expired():
    store = Store()
    store.create('domain', 'viejo.com', properties={'cert_expires': 'Jan 1 00:00:00 2020 GMT'})
    store.create('domain', 'nuevo.com', properties={'cert_expires': 'Jan 1 00:00:00 2099 GMT'})
    reglas = [x.rule for x in correlate(store)]
    assert reglas.count('cert-expired') == 1


def test_ip_malicious_is_critical():
    store = Store()
    ip = store.create('ip', '45.9.9.9')
    ip.tag('malicious')
    h = correlate(store)
    assert h[0].rule == 'ip-malicious' and h[0].severity == 'critical'


def test_email_filter_spoofable():
    store = Store()
    e = store.create('email', 'a@b.com')
    e.tag('leaked', 'spoofable')
    reglas = {x.rule for x in correlate(store)}
    assert {'email-leaked', 'email-spoofable'} <= reglas


def test_order_per_severity():
    store = Store()
    store.create('email', 'x@y.com').tag('spoofable')
    store.create('ip', '45.0.0.1').tag('malicious')
    store.create('port', '1.1.1.1:3306')
    sev = [x.severity for x in correlate(store)]
    assert sev == sorted(sev, key=lambda s: -{'critical':4,'high':3,'medium':2,'low':1}[s])
    assert sev[0] == 'critical'


def test_score_risk():
    assert risk_score([]) == 0
    h = [Finding('a', 'critical', 'x'), Finding('b', 'medium', 'y')]
    assert risk_score(h) == 48
    muchos = [Finding(f'r{i}', 'critical', 'm') for i in range(5)]
    assert risk_score(muchos) == 100
    # repetir la MISMA regla satura en 2x su peso: 28 typosquats medium no son 100/100
    assert risk_score([Finding('typosquat', 'medium', 'x') for _ in range(28)]) == 16
    assert risk_score([Finding('s', 'critical', 'x'), Finding('s', 'critical', 'y')]) == 50


def test_no_data_no_findings():
    assert correlate(Store()) == []


def test_feedback_suppresses_discarded():
    """If the analyst tags the entity as a false positive, its finding disappears."""
    store = Store()
    ip = store.create('ip', '45.9.9.9')
    ip.tag('malicious')
    assert len(correlate(store)) == 1
    ip.tag('false-positive')
    assert correlate(store) == []


def test_yaml_rules_arg_isolated():
    """Finding #4: correlate(store, yaml_rules=...) is deterministic from its args
    -- a rule given for one case does NOT leak into another store. And yaml_rules=[]
    runs with no user rules regardless of global state."""
    regla = [{'name': 'flagme', 'severity': 'high', 'when': {'type': 'domain', 'tag': 'x'}}]
    a = Store(); d = a.create('domain', 'a.com'); d.tag('x')
    b = Store(); b.create('domain', 'b.com')  # mismo tag ausente, otro caso
    # el caso A con SU regla dispara
    assert any(f.rule == 'flagme' for f in correlate(a, yaml_rules=regla))
    # el caso B, correlacionado sin esa regla, NO la ve (no se filtra)
    assert not any(f.rule == 'flagme' for f in correlate(b, yaml_rules=[]))
    # aunque B tuviera el tag, con yaml_rules=[] no hay regla que lo marque
    b2 = Store(); d2 = b2.create('domain', 'c.com'); d2.tag('x')
    assert not any(f.rule == 'flagme' for f in correlate(b2, yaml_rules=[]))


def test_malware_conocido_es_hallazgo_y_la_ip_dice_quien():
    from core.correlacion import correlate
    from core.modelo import Store
    s = Store()
    s.create('hash', 'a' * 64, properties={'malware_segun': 'malshare.com'}).tag('malicious')
    s.create('ip', '45.0.0.1', properties={'threats': ['Emotet']}).tag('malicious')
    s.create('hash', 'b' * 64).tag('known-file')
    d = {x.rule: x.message for x in correlate(s)}
    assert 'malshare.com' in d['malware-hash'] and '(ThreatFox)' in d['ip-malicious'] and 'GreyNoise' not in d['ip-malicious']
