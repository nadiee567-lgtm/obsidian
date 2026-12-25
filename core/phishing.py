"""Exposicion a phishing de un caso: que le facilitaria a alguien suplantar al objetivo, y
como cerrarlo. Defensivo a proposito: mide y recomienda, no redacta pretextos ni correos.

Determinista, sin IA: cada punto sale de entidades del caso. Lo que ningun transform
comprobo se dice como 'not checked', nunca como 'ok'."""
from core.modelo import Store


def exposicion(store: Store) -> dict:
    ents = store.entities

    def corrio(tipo, *transforms):
        return any(e.type == tipo and set(e.properties.get('explorado') or ()) & set(transforms) for e in ents)

    def con(tag, *tipos):
        return sorted(e.value for e in ents if tag in e.tags and e.type in tipos)

    puntos = []

    def punto(clave, titulo, peso, evidencia, comprobado, arreglo, entrenar):
        puntos.append({'key': clave, 'title': titulo, 'evidence': evidencia[:20], 'count': len(evidencia),
                       'status': 'exposed' if evidencia else 'ok' if comprobado else 'not checked',
                       'weight': peso, 'fix': arreglo, 'train': entrenar})

    punto('spoofing', 'The domain can be spoofed in the From: header', 35, con('spoofable', 'domain', 'email'),
          corrio('domain', 'dns_posture', 'email_spoofable') or corrio('email', 'email_spoofable'),
          'Publish SPF with -all, sign with DKIM and move DMARC to p=reject.',
          'A message from your own domain is not proof of who sent it.')
    punto('lookalike', 'Look-alike domains registered by third parties', 25, con('typosquat', 'domain'),
          corrio('domain', 'typosquatting', 'dnstwister'),
          'Register the closest variants, watch the rest and request takedown of the ones in use.',
          'Read the domain right to left before typing a password; use a password manager (it will not autofill on a fake).')
    correos = sorted(e.value for e in ents if e.type == 'email')
    punto('emails', 'Public email addresses (target list for an attacker)', 15, correos,
          corrio('domain', 'theharvester', 'hunter'),
          'Use role mailboxes in public pages and filter external mail that imitates internal names.',
          'Being addressed by name and role does not make a message legitimate.')
    punto('breached', 'Addresses that already appear in breaches', 20, con('leaked', 'email'),
          corrio('email', 'breaches', 'email_breaches'),
          'Force a password change, block reused passwords and require phishing-resistant MFA (passkeys/FIDO2).',
          'An old password quoted in a message is recycled from a breach, not proof of access.')
    paneles = con('login-panel', 'url', 'subdomain', 'domain')
    punto('login', 'Exposed login pages (easy to clone)', 5, paneles,
          corrio('subdomain', 'http_probe_sub') or corrio('domain', 'http_probe'),
          'Put admin panels behind VPN/SSO and require MFA.',
          'Reach login pages from a bookmark, never from a link in a message.')
    return {'score': sum(p['weight'] for p in puntos if p['status'] == 'exposed'),
            'not_checked': [p['title'] for p in puntos if p['status'] == 'not checked'], 'points': puntos}
