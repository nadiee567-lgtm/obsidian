"""Playbooks: cadenas de transforms (Machine) integradas + las del usuario en YAML.

Formato (~/.obsidian/playbooks.yaml):
  - name: bug-bounty            # [a-z0-9_-], unico, no puede reusar uno integrado
    input: domain               # tipo de la semilla
    description: "lo que hace"
    steps: [crtsh, takeover, security_headers_sub, cors_check]

Cada paso corre sobre las entidades del tipo que espera (la semilla y lo producido
antes). Un paso que no existe invalida el playbook: Machine lo saltaria en silencio.
PURO salvo `REGISTRO` (para validar nombres)."""
from __future__ import annotations
import re

from core.modelo import valid_type
from core.transforms import REGISTRO

INTEGRADOS = [
    {'name': 'external_recon', 'input': 'domain',
     'description': 'Full external footprint: subdomains, DNS, IPs, tech, CVEs + exploit intel',
     'steps': ['crtsh', 'ct_certspotter', 'subdomains_ht', 'rapiddns',
               'dns_a', 'dns_mx', 'dns_ns', 'rdap', 'http_probe', 'tech',
               'cve_lookup', 'cve_intel', 'geo_ip', 'reverse_ip', 'ports', 'ssl', 'takeover',
               'wayback_urls']},
    {'name': 'attack_surface', 'input': 'domain',
     'description': 'Offensive surface: subdomains, exposed files & secrets, ports, vulns',
     'steps': ['subdomains_ht', 'rapiddns', 'http_probe', 'wayback_urls',
               'exposed_files', 'secret_scan', 'ports', 'deep_scan', 'nuclei', 'tech',
               'cve_lookup', 'cve_intel', 'takeover']},
    {'name': 'bug_bounty', 'input': 'domain',
     'description': 'Bug-bounty quick wins: subdomains, takeover, CORS, risky methods, WordPress users, exposed files (ACTIVE: authorized scope only)',
     'steps': ['crtsh', 'ct_certspotter', 'subdomains_ht', 'http_probe_sub', 'takeover',
               'cors_check', 'http_methods', 'wp_users', 'exposed_files', 'secret_scan', 'tech_sub']},
    {'name': 'defense_posture', 'input': 'domain',
     'description': 'Blue-team check, passive: mail spoofing (SPF chain, DMARC), DNSSEC/CAA, headers, security.txt, typosquats, blocklists',
     'steps': ['dns_posture', 'spf_includes', 'email_spoofable', 'security_headers', 'security_txt',
               'ssl', 'typosquatting', 'openphish', 'dns_a', 'cloud_provider', 'abuse_contact', 'ip_reputation']},
    {'name': 'ip_recon', 'input': 'ip',
     'description': 'Everything about an IP: geo/ASN, neighbors, ports, reputation, passive exposure',
     'steps': ['geo_ip', 'cloud_provider', 'reverse_ip', 'internetdb', 'ports', 'ip_reputation', 'greynoise',
               'ip_blocklist', 'asn_netblocks', 'abuse_contact']},
    {'name': 'person', 'input': 'user',
     'description': 'Username footprint across platforms',
     'steps': ['sherlock', 'maigret', 'github_user', 'keybase_user', 'wikipedia_user']},
    {'name': 'developer', 'input': 'user',
     'description': 'Developer footprint: GitHub (+ real commit emails), GitLab, npm, Docker Hub, Bluesky, HN -- then breaches of the emails found',
     'steps': ['github_user', 'github_commit_emails', 'keybase_user', 'gitlab_user', 'npm_user', 'dockerhub_user',
               'bluesky_user', 'hackernews_user', 'breaches_xon', 'gravatar']},
    {'name': 'email_recon', 'input': 'email',
     'description': 'Email exposure: breaches, infostealer logs, registered sites',
     'steps': ['breaches_xon', 'comb', 'stealer_hudsonrock', 'holehe', 'gravatar', 'email_spoofable']},
]

_NOMBRE = re.compile(r'[a-z0-9][a-z0-9_-]{1,40}')
_USUARIO: list = []


def parse(text: str):
    """Texto YAML -> (playbooks_validos, errores). No toca el estado global."""
    import yaml
    try:
        data = yaml.safe_load(text) or []
    except Exception as e:
        return [], [f'unreadable YAML: {e}']
    if not isinstance(data, list):
        return [], ['the file must be a list of playbooks (- name: ...)']
    integrados = {p['name'] for p in INTEGRADOS}
    vistos, out, errores = set(), [], []
    for p in data:
        if not isinstance(p, dict):
            errores.append('?: each playbook must be a mapping')
            continue
        n = str(p.get('name') or '')
        if not _NOMBRE.fullmatch(n):
            errores.append(f'{n or "?"!r}: name must be [a-z0-9_-], 2-41 chars')
            continue
        if n in integrados or n in vistos:
            errores.append(f'{n!r}: name already used')
            continue
        if not valid_type(str(p.get('input') or '')):
            errores.append(f'{n!r}: unknown input type {p.get("input")!r}')
            continue
        steps = p.get('steps')
        if not isinstance(steps, list) or not steps or len(steps) > 60:
            errores.append(f'{n!r}: steps must be a list of 1-60 transform names')
            continue
        faltan = [s for s in steps if not REGISTRO.by_name(str(s))]
        if faltan:
            errores.append(f'{n!r}: unknown transform(s): {", ".join(map(str, faltan))}')
            continue
        vistos.add(n)
        out.append({'name': n, 'input': p['input'], 'description': str(p.get('description') or '')[:300],
                    'steps': [str(s) for s in steps], 'user': True})
    return out, errores


def cargar(text: str) -> int:
    validos, _ = parse(text)
    _USUARIO[:] = validos
    return len(validos)


def todos() -> list:
    return [dict(p, user=False) for p in INTEGRADOS] + list(_USUARIO)


def buscar(nombre) -> dict | None:
    return next((p for p in todos() if p['name'] == nombre), None)


def activos(p) -> list:
    """Pasos ACTIVOS del playbook (escanean el objetivo): la UI/CLI lo avisan."""
    return [s for s in p['steps'] if getattr(REGISTRO.by_name(s), 'activo', False)]
