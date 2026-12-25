"""Rutas de ataque: mapea cada hallazgo a tecnicas MITRE ATT&CK y encadena los
hallazgos del caso en rutas plausibles (lo que un atacante haria primero).

Una ruta = plantilla de etapas ordenadas; cada etapa se cumple si el caso tiene
al menos un hallazgo de esa etapa. Una ruta se reporta con 2+ etapas cumplidas
(una sola etapa ya es un hallazgo suelto, no una ruta). Todas las etapas =
'complete'. Es un razonamiento a nivel de caso: dice "estas piezas existen
juntas", no que un atacante ya las haya encadenado.

PURO: recibe hallazgos (Finding / dict), sin red."""
from __future__ import annotations

# id -> (nombre, tactica). Solo las que usamos; ids y nombres de attack.mitre.org (Enterprise).
TECNICAS = {
    'T1566': ('Phishing', 'initial-access'),
    'T1078': ('Valid Accounts', 'initial-access'),
    'T1190': ('Exploit Public-Facing Application', 'initial-access'),
    'T1133': ('External Remote Services', 'initial-access'),
    'T1110': ('Brute Force', 'credential-access'),
    'T1552.001': ('Unsecured Credentials: Credentials In Files', 'credential-access'),
    'T1557': ('Adversary-in-the-Middle', 'credential-access'),
    'T1185': ('Browser Session Hijacking', 'collection'),
    'T1530': ('Data from Cloud Storage', 'collection'),
    'T1589': ('Gather Victim Identity Information', 'reconnaissance'),
    'T1589.001': ('Gather Victim Identity Information: Credentials', 'reconnaissance'),
    'T1589.002': ('Gather Victim Identity Information: Email Addresses', 'reconnaissance'),
    'T1592.002': ('Gather Victim Host Information: Software', 'reconnaissance'),
    'T1593': ('Search Open Websites/Domains', 'reconnaissance'),
    'T1594': ('Search Victim-Owned Websites', 'reconnaissance'),
    'T1596': ('Search Open Technical Databases', 'reconnaissance'),
    'T1583.001': ('Acquire Infrastructure: Domains', 'resource-development'),
    'T1584.001': ('Compromise Infrastructure: Domains', 'resource-development'),
    'T1585.002': ('Establish Accounts: Email Accounts', 'resource-development'),
    'T1608': ('Stage Capabilities', 'resource-development'),
    'T1090.003': ('Proxy: Multi-hop Proxy', 'command-and-control'),
    'T1486': ('Data Encrypted for Impact', 'impact'),
    'T1491.002': ('Defacement: External Defacement', 'impact'),
}

# regla -> tecnicas. Reputacion pura (ip-listed, yara-match, onion-live...) no mapea:
# describe infraestructura de terceros, no una tecnica contra el objetivo.
POR_REGLA = {
    'phishing-hosted': ['T1608', 'T1566'], 'malicious-url': ['T1608'], 'hosted-on-bad-ip': ['T1608'],
    'domain-spoofable': ['T1566'], 'email-spoofable': ['T1566'], 'spoofable-with-leaks': ['T1566', 'T1589.002'],
    'spf-permerror': ['T1566'], 'typosquat': ['T1583.001', 'T1566'],
    'subdomain-takeover': ['T1584.001'], 'dangling-dns': ['T1596', 'T1584.001'],
    'email-leaked': ['T1589.001'], 'mass-leak': ['T1589.001'], 'stealer-infected': ['T1589.001'],
    'leak-login': ['T1078'], 'login-exposed': ['T1110', 'T1078'], 'login-weak-headers': ['T1110'],
    'wp-user-enum': ['T1589', 'T1110'], 'platform-pivot': ['T1593'],
    'github-secret': ['T1552.001'], 'exposed-secret': ['T1552.001'], 'exposed-file': ['T1552.001'],
    'shadow-it': ['T1530'], 'github-mentioned': ['T1593'], 'leaks-channel': ['T1593'],
    'sensitive-port': ['T1133'],
    'cve-actively-exploited': ['T1190'], 'cve-high-epss': ['T1190'], 'vuln-nuclei': ['T1190'],
    'software-eol': ['T1190'], 'risky-http-methods': ['T1190'], 'http-trace': ['T1190'],
    'version-leak': ['T1592.002'], 'dev-host-live': ['T1594'],
    'cert-expired': ['T1557'], 'invalid-cert': ['T1557'], 'weak-security-headers': ['T1557'],
    'cors-credentials': ['T1185'], 'cors-reflects-origin': ['T1185'],
    'shared-infra': ['T1596'], 'dns-hardening': ['T1596'],
    'disposable-email': ['T1585.002'], 'tor-exit': ['T1090.003'],
    'wallet-ransomware': ['T1486'], 'defaced': ['T1491.002'],
}

# (id, nombre, [(etapa, {reglas})])
RUTAS = (
    ('phishing-to-account', 'Phishing -> stolen credentials -> account access', [
        ('impersonate the organization', {'domain-spoofable', 'email-spoofable', 'spoofable-with-leaks',
                                          'spf-permerror', 'typosquat', 'subdomain-takeover', 'phishing-hosted'}),
        ('know who to target', {'email-leaked', 'mass-leak', 'stealer-infected', 'wp-user-enum',
                                'platform-pivot', 'spoofable-with-leaks'}),
        ('use the credentials', {'login-exposed', 'login-weak-headers', 'leak-login', 'sensitive-port'}),
    ]),
    ('leaked-creds', 'Leaked or hardcoded credentials -> valid account', [
        ('obtain credentials', {'email-leaked', 'mass-leak', 'stealer-infected', 'github-secret', 'exposed-secret'}),
        ('log in', {'login-exposed', 'leak-login', 'sensitive-port', 'login-weak-headers', 'wp-user-enum'}),
    ]),
    ('exploit-public', 'Fingerprint -> known vulnerability -> foothold', [
        ('fingerprint', {'version-leak', 'software-eol', 'dev-host-live', 'risky-http-methods', 'http-trace'}),
        ('exploitable flaw', {'cve-actively-exploited', 'cve-high-epss', 'vuln-nuclei', 'software-eol'}),
        ('reach / impact', {'sensitive-port', 'exposed-file', 'shadow-it', 'exposed-secret'}),
    ]),
    ('subdomain-takeover', 'Dangling DNS -> subdomain takeover -> trusted-origin abuse', [
        ('dangling records', {'dangling-dns', 'subdomain-takeover'}),
        ('abuse the trusted origin', {'cors-credentials', 'cors-reflects-origin', 'weak-security-headers',
                                      'login-exposed', 'domain-spoofable'}),
    ]),
    ('data-exposure', 'Exposed data -> sensitive access without credentials', [
        ('exposed data', {'exposed-file', 'shadow-it', 'exposed-secret', 'github-secret'}),
        ('pivot further', {'cors-credentials', 'login-exposed', 'sensitive-port', 'leak-login'}),
    ]),
)

_SEV = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}


def _campo(h, k, default=None):
    return h.get(k, default) if isinstance(h, dict) else getattr(h, k, default)


def tecnicas(regla: str, extra=None) -> list:
    """[{id, name, tactic, url}] de una regla (+ tecnicas declaradas en YAML)."""
    ids = list(dict.fromkeys(list(POR_REGLA.get(regla, [])) + [str(x) for x in (extra or [])]))
    out = []
    for t in ids:
        nombre, tactica = TECNICAS.get(t, (t, 'unknown'))
        out.append({'id': t, 'name': nombre, 'tactic': tactica,
                    'url': 'https://attack.mitre.org/techniques/' + t.replace('.', '/') + '/'})
    return out


def rutas(findings) -> list:
    """Rutas de ataque del caso, mas grave primero."""
    por_regla = {}
    for h in findings:
        por_regla.setdefault(_campo(h, 'rule'), []).append(h)
    out = []
    for rid, nombre, etapas in RUTAS:
        pasos, usados = [], set()
        for etapa, reglas in etapas:
            # un mismo hallazgo cuenta en UNA etapa: si no, una sola pieza armaria una "ruta"
            hs = [h for r in sorted(reglas) for h in por_regla.get(r, []) if id(h) not in usados]
            usados.update(id(h) for h in hs)
            if hs:
                hs.sort(key=lambda h: -_SEV.get(_campo(h, 'severity'), 0))
                tids = list(dict.fromkeys(t for h in hs for t in POR_REGLA.get(_campo(h, 'rule'), [])))
                pasos.append({'stage': etapa, 'techniques': [t['id'] + ' ' + t['name'] for t in tecnicas('', tids)],
                              'findings': [_campo(h, 'message') for h in hs[:4]],
                              'entities': list(dict.fromkeys(e for h in hs for e in _campo(h, 'entities', [])))[:20],
                              'max': max(_SEV.get(_campo(h, 'severity'), 0) for h in hs)})
        if len(pasos) < 2:
            continue
        completa = len(pasos) == len(etapas)
        alto = any(p['max'] >= 3 for p in pasos)
        medio = any(p['max'] >= 2 for p in pasos)
        # una cadena de puros 'low' sigue siendo low-impact aunque este completa
        sev = 'critical' if completa and alto else 'high' if alto or (completa and medio) else 'medium'
        for p in pasos:
            del p['max']
        out.append({'id': rid, 'name': nombre, 'severity': sev, 'complete': completa,
                    'stages_hit': len(pasos), 'stages_total': len(etapas), 'steps': pasos})
    out.sort(key=lambda r: (-_SEV[r['severity']], -r['stages_hit']))
    return out
