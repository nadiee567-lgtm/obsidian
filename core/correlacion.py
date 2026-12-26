"""OBSIDIAN correlation engine -- F4, steps 53-54, 57-62, 64.

Runs rules over the store and finds patterns no single transform sees (an exposed
sensitive port, an expired cert, an email in breaches...). Each rule produces
Hallazgos with severity; the engine sorts them and computes a score.

Design: rules as Python functions registered with @rule (robust and testable,
SpiderFoot-style). The user YAML rule loader is separate (step 63).
PURE module: takes a Store, no Flask, no network."""
from __future__ import annotations
import datetime
import logging
import os
import re
from dataclasses import dataclass, field, asdict

log = logging.getLogger("obsidian.correlacion")

SEVERITIES = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
_WEIGHT = {'critical': 40, 'high': 20, 'medium': 8, 'low': 3}


@dataclass
class Finding:
    """A detected risk pattern (step 54)."""
    rule: str
    severity: str
    message: str
    entities: list = field(default_factory=list)
    mitre: list = field(default_factory=list)   # ids ATT&CK (core.ataque), puesto por correlate()

    def to_dict(self):
        return asdict(self)


_RULES = []


def rule(fn):
    """Registers a rule function: receives the Store and yields Hallazgos."""
    _RULES.append(fn)
    return fn


_SUPPRESS = {'discarded', 'false-positive'}

_YAML_RULES = []
_PACK_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'reglas', 'default.yaml')
_PACK_RULES = []          # paquete que viene con OBSIDIAN; siempre activo, aparte de las del usuario

_OPS = ('eq', 'ne', 'contains', 'regex', 'exists', 'gte', 'lte')


def _as_list(v):
    return v if isinstance(v, list) else ([] if v is None else [v])


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _prop_ok(ent, cond) -> bool:
    """cond = {name, op?, value?}. op por defecto eq (compat con la forma vieja)."""
    name, op, want = cond.get('name'), cond.get('op', 'eq'), cond.get('value')
    have = ent.properties.get(name)
    if op == 'exists':
        return (have not in (None, '', [], {})) == (want is not False)
    if have is None:
        return op == 'ne'
    if op == 'eq':
        return str(have) == str(want)
    if op == 'ne':
        return str(have) != str(want)
    if op == 'contains':
        if isinstance(have, (list, tuple, set)):
            return str(want) in map(str, have)
        return str(want) in (have if isinstance(have, dict) else str(have))
    if op == 'regex':
        return re.search(str(want), str(have)) is not None
    a, b = _num(have if not isinstance(have, (list, dict)) else len(have)), _num(want)
    if a is None or b is None:
        return False
    return a >= b if op == 'gte' else a <= b


def _yaml_matches(ent, when, vecinos=None) -> bool:
    """Condiciones sobre UNA entidad. vecinos(e) -> [(label, Entity)] para 'related'."""
    types = _as_list(when.get('type'))
    if types and ent.type not in types:
        return False
    if 'tag' in when and when['tag'] not in ent.tags:
        return False
    if any(t not in ent.tags for t in _as_list(when.get('tags_all'))):
        return False
    anyt = _as_list(when.get('tags_any'))
    if anyt and not any(t in ent.tags for t in anyt):
        return False
    if any(t in ent.tags for t in _as_list(when.get('not_tags'))):
        return False
    if 'value_contains' in when and str(when['value_contains']) not in ent.value:
        return False
    if 'value_regex' in when and re.search(str(when['value_regex']), ent.value) is None:
        return False
    prop = when.get('property')
    if isinstance(prop, dict) and not _prop_ok(ent, prop):
        return False
    if not all(_prop_ok(ent, c) for c in _as_list(when.get('properties')) if isinstance(c, dict)):
        return False
    for rel in _as_list(when.get('related')):
        if not isinstance(rel, dict) or vecinos is None:
            return False
        label = rel.get('label')
        n = sum(1 for lab, v in vecinos(ent)
                if (label is None or lab == label) and not (_SUPPRESS & v.tags) and _yaml_matches(v, rel, None))
        if n < int(rel.get('min', 1)):
            return False
    return True


def _regex_peligrosa(pat: str) -> str:
    """Motivo si el patron puede tener backtracking exponencial (ReDoS), si no ''.
    El tope de 300 chars no bastaba: '^(a|aa)+$' con 41 chars tardaba 22 s y corre en
    cada correlate. Regla conservadora: un grupo cuantificado (+, *, {n,}) no puede
    llevar dentro otro cuantificador ni alternancia. Para eso usa clases: [ab]+."""
    pila, i, n = [], 0, len(pat)
    def _cuantif(j):
        return j < n and (pat[j] in '*+' or (pat[j] == '{' and re.match(r'\{\d*,\d*\}|\{\d+\}', pat[j:])))
    while i < n:
        c = pat[i]
        if c == '\\':
            i += 2
            continue
        if c == '[':
            j = i + 1
            if j < n and pat[j] == '^':
                j += 1
            if j < n and pat[j] == ']':
                j += 1
            while j < n and pat[j] != ']':
                j += 2 if pat[j] == '\\' else 1
            i = j + 1
            if pila and _cuantif(i):
                pila[-1] = True
            continue
        if c == '(':
            pila.append(False)
        elif c == ')' and pila:
            riesgo = pila.pop()
            if riesgo and _cuantif(i + 1):
                return 'nested quantifier/alternation inside a repeated group (ReDoS risk) -- use a character class, e.g. [ab]+'
            if pila and (riesgo or _cuantif(i + 1)):
                pila[-1] = True
        elif c == '|' and pila:
            pila[-1] = True
        elif pila and _cuantif(i) and c not in '{':
            pila[-1] = True
        elif pila and c == '{' and _cuantif(i):
            pila[-1] = True
        i += 1
    return ''


def _validar(s) -> str:
    """'' si la regla es usable, si no el motivo (para avisar en la UI)."""
    if not isinstance(s, dict) or not s.get('name'):
        return 'missing name'
    when = s.get('when') or {}
    if not isinstance(when, dict) or not isinstance(s.get('severity', ''), str):
        return "'when' must be a map and 'severity' text"
    conds = [when] + [r for r in _as_list(when.get('related')) if isinstance(r, dict)]
    for c in conds:
        for k in ('value_regex',):
            if k in c:
                if len(str(c[k])) > 300:
                    return f'{k} too long (max 300 chars)'
                try:
                    re.compile(str(c[k]))
                except re.error as e:
                    return f'{k} invalid: {e}'
                if _regex_peligrosa(str(c[k])):
                    return f'{k}: {_regex_peligrosa(str(c[k]))}'
        for pc in _as_list(c.get('properties')) + ([c['property']] if isinstance(c.get('property'), dict) else []):
            if not isinstance(pc, dict) or not pc.get('name'):
                return 'every property needs a name'
            if pc.get('op', 'eq') not in _OPS:
                return f"unknown op {pc.get('op')!r} (usa {', '.join(_OPS)})"
            if pc.get('op') == 'regex':
                if len(str(pc.get('value'))) > 300:
                    return 'regex too long (max 300 chars)'
                try:
                    re.compile(str(pc.get('value')))
                except re.error as e:
                    return f'regex invalid: {e}'
                if _regex_peligrosa(str(pc.get('value'))):
                    return f"regex: {_regex_peligrosa(str(pc.get('value')))}"
    if 'min_count' in s and _num(s['min_count']) is None:
        return 'min_count must be a number'
    return ''


def parse_yaml_rules(text: str):
    """Parsea texto YAML -> (reglas_validas, errores). No toca el estado global."""
    import yaml
    try:
        data = yaml.safe_load(text) or []
    except Exception as e:
        return [], [f'YAML ilegible: {e}']
    specs, errores = [], []
    for s in (data if isinstance(data, list) else []):
        motivo = _validar(s)
        if motivo:
            errores.append(f"{(s.get('name') if isinstance(s, dict) else None) or '?'!r}: {motivo}")
            log.warning("regla YAML omitida: %s", errores[-1])
            continue
        if s.get('severity', 'medium') not in SEVERITIES:
            s['severity'] = 'medium'
        specs.append(s)
    if not isinstance(data, list):
        errores.append('the file must be a list of rules (- name: ...)')
    return specs, errores


def load_yaml_rules(text: str) -> int:
    """Parses YAML rules (text) and activates them. Returns how many loaded.
    Ignores invalid entries (does not break correlation)."""
    specs, _ = parse_yaml_rules(text)
    _YAML_RULES[:] = specs
    return len(specs)


def _load_pack():
    try:
        with open(_PACK_FILE, encoding='utf-8') as f:
            _PACK_RULES[:] = parse_yaml_rules(f.read())[0]
    except OSError as e:
        log.warning("paquete de reglas no disponible: %s", e)


def _vecindario(store):
    idx = {e.id: e for e in store.entities}
    ady = {}
    for r in store.relations:
        if r.source in idx and r.target in idx:
            ady.setdefault(r.source, []).append((r.label, idx[r.target]))
            ady.setdefault(r.target, []).append((r.label, idx[r.source]))
    return lambda e: ady.get(e.id, ())


def _evaluate_yaml(store, reglas) -> list:
    out = []
    vecinos = None
    for spec in reglas:
        try:
            when = spec.get('when', {}) or {}
            if when.get('related') and vecinos is None:
                vecinos = _vecindario(store)
            types = _as_list(when.get('type'))
            ents = [e for t in types for e in store.of_type(t)] if types else store.entities
            hits = [e for e in ents if _yaml_matches(e, when, vecinos)]
            if spec.get('group_by') or 'min_count' in spec:
                # un falso positivo marcado por el analista no cuenta para llegar al minimo
                hits = [e for e in hits if not (_SUPPRESS & e.tags)]
            sev, plantilla = spec.get('severity', 'medium'), str(spec.get('message', spec['name']))
            gb = spec.get('group_by')
            if gb or 'min_count' in spec:
                grupos = {}
                for e in hits:
                    k = e.properties.get(gb) if gb else '*'
                    if k not in (None, '', [], {}):
                        grupos.setdefault(str(k), []).append(e)
                for k, g in grupos.items():
                    if len(g) >= int(_num(spec.get('min_count', 2))):
                        msg = (plantilla.replace('{value}', k).replace('{count}', str(len(g)))
                               .replace('{values}', ', '.join(e.value for e in g[:5])))
                        out.append(Finding(spec['name'], sev, msg, [e.id for e in g]))
                continue
            for e in hits:
                out.append(Finding(spec['name'], sev, plantilla.replace('{value}', e.value), [e.id]))
        except Exception as ex:   # una regla mala no apaga a las demas
            log.warning("regla YAML omitida (%s: %s): %r", ex.__class__.__name__, ex, spec)
    return out


def correlate(store, yaml_rules=None) -> list:
    """Runs all rules (built-in + user YAML) and returns the findings ordered by
    severity. Honors analyst feedback: if ALL entities of a finding are tagged
    'discarded'/'false-positive', the finding is suppressed (feedback loop --
    learns from human corrections).

    yaml_rules: the YAML rule specs to apply. Pass a list to correlate a case with
    ITS OWN rules (isolated, deterministic -- output depends only on the args, no
    hidden process state). Omit (None) to fall back to the installation-wide rules
    loaded via load_yaml_rules() -- the current single-file default. Pass [] to run
    with NO user rules regardless of what is loaded globally."""
    reglas = _YAML_RULES if yaml_rules is None else yaml_rules
    out = []
    for fn in _RULES:
        try:
            out.extend(fn(store) or [])
        except Exception as e:
            log.warning("rule %s failed: %s: %s", fn.__name__, e.__class__.__name__, e)
    out.extend(_evaluate_yaml(store, list(_PACK_RULES) + list(reglas)))
    idx = {e.id: e for e in store.entities}
    def suppressed(h):
        ids = [eid for eid in h.entities if eid in idx]
        return bool(ids) and all(_SUPPRESS & idx[eid].tags for eid in ids)
    out = [h for h in out if not suppressed(h)]
    from core.ataque import POR_REGLA
    yaml_mitre = {s['name']: [str(x) for x in _as_list(s.get('mitre'))]
                  for s in list(_PACK_RULES) + list(reglas) if isinstance(s, dict) and s.get('name')}
    for h in out:
        h.mitre = list(dict.fromkeys(POR_REGLA.get(h.rule, []) + yaml_mitre.get(h.rule, [])))
    out.sort(key=lambda h: -SEVERITIES.get(h.severity, 0))
    return out


def risk_score(findings) -> int:
    """Score 0-100 aggregating severities (step 64). Per rule: the first finding counts
    in full, each repeat adds a quarter, up to 2x the weight -- 28 look-alike domains are
    one kind of problem, not 28 (before they alone pushed example.com to 100/100)."""
    por_regla = {}
    for h in findings:
        por_regla.setdefault((h.rule, h.severity), []).append(h)
    total = 0.0
    for (_, sev), hs in por_regla.items():
        w = _WEIGHT.get(sev, 0)
        total += min(2 * w, w + (len(hs) - 1) * w / 4)
    return min(100, int(round(total)))


def exposure_score(counts: dict, risk: int) -> int:
    """Exposure score 0-100 (step 149): combines the SIZE of the surface (how many
    internet-facing assets) with the RISK (findings). More surface + more risk =
    more exposed."""
    surface = min(50, counts.get('subdomain', 0) * 1 + counts.get('ip', 0) * 2
                     + counts.get('port', 0) * 2 + counts.get('bucket', 0) * 5
                     + counts.get('url', 0))
    return min(100, surface + risk // 2)



_SENSITIVE_PORTS = {
    '21': 'FTP', '23': 'Telnet', '445': 'SMB', '1433': 'MSSQL', '3306': 'MySQL',
    '3389': 'RDP', '5432': 'PostgreSQL', '5900': 'VNC', '6379': 'Redis', '27017': 'MongoDB',
}

@rule
def r_sensitive_port(store):
    """Administrative/database port exposed to the internet (step 58)."""
    for p in store.of_type('port'):
        num = p.value.split(':')[-1]
        if num in _SENSITIVE_PORTS:
            yield Finding('sensitive-port', 'high',
                           f'Port {num} ({_SENSITIVE_PORTS[num]}) exposed: {p.value}', [p.id])

# OpenSSL emite notAfter siempre con el mes en inglés (ej. "Jan 15 12:00:00 2026 GMT").
# strptime('%b') dependía del locale del sistema -> en es_ES no parseaba "Jan" y la regla
# nunca disparaba (fallo silencioso). Este mapa la vuelve independiente del locale.
_MESES_CERT_EN = {'Jan': 1, 'Feb': 2, 'Mar': 3, 'Apr': 4, 'May': 5, 'Jun': 6,
                  'Jul': 7, 'Aug': 8, 'Sep': 9, 'Oct': 10, 'Nov': 11, 'Dec': 12}


def _parse_cert_notafter(s):
    """Parsea 'Jan 15 12:00:00 2026 GMT' sin depender del locale. Devuelve datetime UTC naive o None."""
    partes = s.replace(' GMT', '').strip().split()
    if len(partes) != 4:
        return None
    mes = _MESES_CERT_EN.get(partes[0])
    if not mes:
        return None
    dia, anio = int(partes[1]), int(partes[3])
    hh, mm, ss = (int(x) for x in partes[2].split(':'))
    return datetime.datetime(anio, mes, dia, hh, mm, ss)


@rule
def r_cert_expired(store):
    """Expired TLS certificate on a domain (step 61)."""
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    for d in store.of_type('domain') + store.of_type('subdomain'):
        exp = d.properties.get('cert_expires')
        if not exp:
            continue
        try:
            date = _parse_cert_notafter(exp)
        except (ValueError, TypeError):
            date = None
        if date is None:
            continue
        if date < now:
            yield Finding('cert-expired', 'medium',
                           f'Expired TLS certificate on {d.value} ({exp})', [d.id])

@rule
def r_ip_malicious(store):
    """IP classified malicious by real threat intel (GreyNoise). Step 57."""
    for ip in store.of_type('ip'):
        if 'malicious' in ip.tags:
            quien = [n for n, p in (('GreyNoise', 'greynoise'), ('ThreatFox', 'threats')) if ip.properties.get(p)]
            yield Finding('ip-malicious', 'critical', f'IP {ip.value} classified as malicious'
                          + (f" ({' + '.join(quien)})" if quien else ''), [ip.id])

@rule
def r_ip_listed(store):
    """IP present in a threat feed. A SIGNAL with source, to verify -- not a
    verdict (feeds have false positives)."""
    for ip in store.of_type('ip'):
        if 'threat-listed' in ip.tags:
            source = ip.properties.get('threat_source', 'threat feed')
            yield Finding('ip-listed', 'high',
                           f'IP {ip.value} listed in {source} -- verify (possible false positive)', [ip.id])

@rule
def r_email_leaked(store):
    """Email that appeared in data breaches (part of 56)."""
    for e in store.of_type('email'):
        if 'leaked' in e.tags:
            yield Finding('email-leaked', 'high',
                           f'{e.value} appeared in data breaches', [e.id])

@rule
def r_stealer(store):
    """Email coming from an infostealer-infected machine = compromised credentials."""
    for e in store.of_type('email'):
        if 'stealer-infected' in e.tags:
            yield Finding('stealer-infected', 'critical',
                           f'{e.value} came from an infostealer machine: compromised credentials', [e.id])

@rule
def r_email_spoofable(store):
    """Email domain without SPF -> spoofing possible."""
    for e in store.of_type('email'):
        if 'spoofable' in e.tags:
            yield Finding('email-spoofable', 'medium',
                           f'The domain of {e.value} has no SPF: spoofing possible', [e.id])

@rule
def r_takeover(store):
    """Subdomain marked as vulnerable to takeover (step 55)."""
    for s in store.of_type('subdomain'):
        if 'takeover' in s.tags:
            yield Finding('subdomain-takeover', 'high',
                           f'Subdomain vulnerable to takeover: {s.value}', [s.id])

@rule
def r_shadow_it(store):
    """Shadow IT / forgotten assets (step 150): public buckets (exposed storage)
    and broken subdomains (HTTP 5xx = forgotten/badly maintained)."""
    for b in store.of_type('bucket'):
        if 'public' in b.tags:
            yield Finding('shadow-it', 'high',
                           f'Public bucket -- exposed storage: {b.value}', [b.id])
    for s in store.of_type('subdomain'):
        st = s.properties.get('http_status')
        if isinstance(st, int) and st >= 500:
            yield Finding('shadow-it', 'medium',
                           f'Broken/forgotten subdomain (HTTP {st}): {s.value}', [s.id])

@rule
def r_shared_infra(store):
    """Assets sharing a favicon or cert = probably the same organization (step 147).
    Groups domains/subdomains/ips by shared attribute."""
    from collections import defaultdict
    for campo, label in (('favicon_hash', 'favicon'), ('cert_cn', 'cert')):
        grupos = defaultdict(list)
        for type in ('domain', 'subdomain', 'ip'):
            for e in store.of_type(type):
                v = e.properties.get(campo)
                if v:
                    grupos[str(v)].append(e)
        for v, ents in grupos.items():
            if len(ents) >= 2:
                yield Finding('shared-infra', 'low',
                               f'{len(ents)} assets share {label} ({v[:40]}) -- same '
                               f'infrastructure: ' + ', '.join(e.value for e in ents[:4]),
                               [e.id for e in ents])

@rule
def r_wallet_ransomware(store):
    """Wallet linked to ransomware (step 141)."""
    for w in store.of_type('wallet'):
        if 'ransomware' in w.tags:
            yield Finding('wallet-ransomware', 'critical',
                           f'Wallet linked to ransomware: {w.value}', [w.id])

@rule
def r_leak_login(store):
    """Leaked credential + exposed login panel = probable access path (step 136).
    Explicitly pairs each 'leaked' email with each 'login-panel' in the case,
    naming both -- the concrete attack vector."""
    filtrados = [e for e in store.of_type('email') if 'leaked' in e.tags]
    if not filtrados:
        return
    paneles = [e for type in ('domain', 'subdomain')
               for e in store.of_type(type) if 'login-panel' in e.tags]
    for panel in paneles:
        for cred in filtrados[:3]:
            yield Finding('leak-login', 'critical',
                           f'Leaked credential ({cred.value}) + exposed panel ({panel.value}) '
                           f'= possible account access', [cred.id, panel.id])

@rule
def r_platform_pivot(store):
    """A user present on many platforms = strong pivot to cross identity (step 59).
    Counts the platforms linked to each user."""
    usuarios = {e.id: e for e in store.of_type('user')}
    ids_plat = {e.id for e in store.of_type('platform')}
    counts = {}
    for r in store.relations:
        if r.source in usuarios and r.target in ids_plat:
            counts[r.source] = counts.get(r.source, 0) + 1
    for uid, n in counts.items():
        if n >= 5:
            yield Finding('platform-pivot', 'low',
                           f'{usuarios[uid].value} present on {n} platforms -- strong pivot to cross identity',
                           [uid])

@rule
def r_login_exposed(store):
    """Accessible login/admin panel (step 56). High on its own; CRITICAL if there are
    also leaked credentials in the case -- login + credential = probable access."""
    hay_cred = (any('leaked' in e.tags or 'stealer-infected' in e.tags
                    for e in store.of_type('email'))
                or bool(store.of_type('credential')))
    for type in ('domain', 'subdomain'):
        for e in store.of_type(type):
            if 'login-panel' in e.tags:
                sev = 'critical' if hay_cred else 'high'
                extra = ' + there are leaked credentials in the case' if hay_cred else ''
                yield Finding('login-exposed', sev,
                               f'Login/admin panel exposed: {e.value}{extra}', [e.id])

@rule
def r_secreto_github(store):
    """Hardcoded credential/secret found in a GitHub commit (step 60)."""
    for c in store.of_type('credential'):
        if 'github-secret' in c.tags:
            type = c.properties.get('secret_type', 'secret')
            repo = c.properties.get('repo', '?')
            yield Finding('github-secret', 'critical',
                           f'{type} exposed in a commit of {repo}', [c.id])

@rule
def r_nuclei_vuln(store):
    """Host with high+ severity nuclei findings."""
    for type in ('domain', 'subdomain'):
        for e in store.of_type(type):
            if 'vulnerable' in e.tags:
                n = len(e.properties.get('nuclei', []))
                yield Finding('vuln-nuclei', 'high',
                               f'{e.value}: {n} nuclei finding(s) (high+ severity)', [e.id])

@rule
def r_software_eol(store):
    """Technology past end-of-life = no more security patches (F16, Phase C)."""
    for t in store.of_type('tech'):
        if 'eol' in t.tags:
            since = t.properties.get('eol_since', '')
            yield Finding('software-eol', 'high',
                           f'{t.value} is end-of-life (no security patches)'
                           + (f' since {since}' if since else ''), [t.id])


# tag -> (finding, severidad, texto). Hosts: lo que ponen dns_posture, security_headers,
# cors_check, http_methods, openphish, dnsbl_domain y la importacion de SpiderFoot
_TAGS_HOST = (
    ('phishing', 'phishing-hosted', 'critical', '{v} hosts live phishing (OpenPhish)'),
    ('defaced', 'defaced', 'high', '{v} reported defaced'),
    ('threat-listed', 'host-listed', 'high', '{v} listed in {src} -- verify (possible false positive)'),
    ('cors-credentials', 'cors-credentials', 'high',
     '{v} reflects any Origin WITH credentials: cross-site reads of user data'),
    ('risky-methods', 'risky-http-methods', 'medium', '{v} allows risky HTTP methods'),
    ('spoofable', 'domain-spoofable', 'medium', '{v}: weak SPF/DMARC -- mail can be spoofed'),
    ('trace-enabled', 'http-trace', 'low', '{v} echoes TRACE (cross-site tracing)'),
    ('weak-headers', 'weak-security-headers', 'low', '{v} lacks HSTS/CSP security headers'),
    ('version-leak', 'version-leak', 'low', '{v} discloses software versions in headers'),
)


@rule
def r_postura(store):
    """Defensive posture and reputation signals from the parity modules (t10)."""
    for e in store.of_type('domain') + store.of_type('subdomain'):
        for tag, fid, sev, txt in _TAGS_HOST:
            if tag == 'cors-credentials' and tag not in e.tags and 'cors-reflects-origin' in e.tags:
                yield Finding('cors-reflects-origin', 'medium', f'{e.value} reflects any Origin (CORS)', [e.id])
            if tag in e.tags:
                yield Finding(fid, sev, txt.format(v=e.value, src=e.properties.get('threat_source', 'a blocklist')),
                              [e.id])
    for h in store.of_type('hash'):
        if 'malicious' in h.tags:
            yield Finding('malware-hash', 'critical',
                          f"{h.value} is known malware ({h.properties.get('malware_segun', 'analyst')})", [h.id])
    for e in store.of_type('email'):
        if 'disposable' in e.tags:
            yield Finding('disposable-email', 'low', f'{e.value} uses a disposable mail domain', [e.id])
    for ip in store.of_type('ip'):
        if 'tor-exit' in ip.tags:
            yield Finding('tor-exit', 'low', f'{ip.value} is a Tor exit node (traffic origin hidden)', [ip.id])


_load_pack()
