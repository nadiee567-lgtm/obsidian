"""Remediacion por regla de correlacion: que hacer, en el reporte de pentest.

Texto corto y accionable (ingles, como el reporte). Una regla sin entrada cae en
GENERICA -- un test exige que todas las reglas conocidas tengan la suya."""

GENERICA = 'Review the affected entities and confirm whether the exposure is intended; document the decision.'

POR_REGLA = {
    # acceso / credenciales
    'leak-login': 'Force a password reset for the leaked accounts, enable MFA on the exposed panel and restrict it (VPN / IP allowlist).',
    'login-exposed': 'Move admin/login panels behind VPN or an IP allowlist, enforce MFA and rate-limit / lock out failed logins.',
    'login-weak-headers': 'Serve the login page with HSTS, CSP (frame-ancestors) and X-Frame-Options to block clickjacking and downgrade.',
    'email-leaked': 'Reset passwords of the affected accounts, enable MFA and check for password reuse across services.',
    'mass-leak': 'Run an organization-wide password reset for affected users, enforce MFA and add breached-password screening.',
    'stealer-infected': 'Treat the device as compromised: reimage it, revoke all sessions/tokens of the user and rotate their credentials.',
    'github-secret': 'Revoke and rotate the secret NOW (deleting the commit is not enough), then purge it from history and add pre-commit secret scanning.',
    'exposed-secret': 'Revoke and rotate the exposed credential, remove it from the public location and move secrets to a vault.',
    'wp-user-enum': 'Block unauthenticated access to /wp-json/wp/v2/users (plugin or rule) and enforce strong passwords + login rate limiting.',
    'platform-pivot': 'Advise the person to separate work and personal handles and review what each profile discloses.',
    # suplantacion / correo
    'domain-spoofable': 'Publish SPF ending in -all and DMARC with p=quarantine or p=reject (start with rua reports), and sign mail with DKIM.',
    'email-spoofable': 'Publish SPF ending in -all and DMARC with p=quarantine or p=reject, and sign outgoing mail with DKIM.',
    'spoofable-with-leaks': 'Fix SPF/DMARC first (p=reject) and run phishing awareness for the leaked users -- they are the likely targets.',
    'spf-permerror': 'Reduce SPF to 10 DNS lookups or fewer (flatten includes, drop unused providers); a permerror disables SPF.',
    'typosquat': 'Monitor the look-alike domain; if it hosts content or MX, file a UDRP / registrar abuse report and warn users.',
    'phishing-hosted': 'Take the phishing page down immediately, investigate how it was planted (compromised CMS/credentials) and notify the brand team.',
    'malicious-url': 'Remove the malicious content, find the entry point and request delisting once clean.',
    'disposable-email': 'If used for sign-ups, block disposable mail domains at registration.',
    # infraestructura / DNS
    'subdomain-takeover': 'Remove the dangling DNS record or reclaim the resource it points to (bucket, app, CNAME target).',
    'dangling-dns': 'Audit DNS: delete records of decommissioned hosts so they cannot be taken over.',
    'dns-hardening': 'Sign the zone with DNSSEC and publish CAA records naming only the CAs you use.',
    'shadow-it': 'Make the bucket private (block public access), inventory forgotten assets and fix or retire broken hosts.',
    'dev-host-live': 'Take dev/staging off the internet or put it behind authentication; never reuse production data or secrets there.',
    'exposed-file': 'Remove the file from the web root, block the path at the server and rotate anything it contained.',
    'sensitive-port': 'Close the port to the internet (firewall / security group); expose admin and database services only via VPN.',
    'shared-infra': 'Informational: assets sharing a favicon/cert are probably yours -- add them to the asset inventory.',
    'hosted-on-bad-ip': 'Check why the hosting IP has a bad reputation; move to a clean IP / provider if it affects deliverability or trust.',
    # vulnerabilidades / web
    'cve-actively-exploited': 'Patch immediately (CISA KEV: exploited in the wild); if not possible, isolate the service and apply vendor mitigations.',
    'cve-high-epss': 'Prioritize patching: high exploitation probability (EPSS) in the next 30 days.',
    'vuln-nuclei': 'Validate each nuclei finding manually and patch / reconfigure; re-scan to confirm.',
    'software-eol': 'Upgrade to a supported version: end-of-life software no longer receives security patches.',
    'version-leak': 'Hide version banners (server_tokens off, remove X-Powered-By) to slow down fingerprinting.',
    'risky-http-methods': 'Disable PUT/DELETE/TRACE/WebDAV methods on the web server unless the app needs them.',
    'http-trace': 'Disable the TRACE method on the web server.',
    'cors-credentials': 'Never reflect arbitrary Origins with Access-Control-Allow-Credentials: true -- use an explicit allowlist.',
    'cors-reflects-origin': 'Replace Origin reflection with an explicit allowlist of trusted origins.',
    'weak-security-headers': 'Add HSTS (with preload), a Content-Security-Policy, X-Content-Type-Options and Referrer-Policy.',
    'cert-expired': 'Renew the TLS certificate and automate renewal (ACME / certbot) with expiry monitoring.',
    'invalid-cert': 'Install a valid certificate for the exact hostname from a trusted CA.',
    # reputacion / amenaza
    'malware-hash': 'Do not open it. Isolate the machine it came from, look for the same hash on the others and keep a copy for analysis.',
    'ip-malicious': 'Investigate the IP: if it is yours, look for compromise; if it talks to you, block it at the edge.',
    'ip-listed': 'Find out why the IP is listed (spam, malware, scanning), fix the cause and request delisting.',
    'ip-abusive': 'Block or rate-limit the IP and check your logs for activity from it.',
    'ip-scanner': 'Informational: mass scanner. Block at the edge if it hits you; useful to filter noise from alerts.',
    'host-listed': 'Verify the listing (possible false positive); if real, clean the host and request delisting.',
    'defaced': 'Restore from a clean backup, find the entry point (CMS/plugins/credentials) and patch it before going back online.',
    'tor-exit': 'Informational: Tor exit node -- traffic origin is hidden; apply stricter controls if it reaches sensitive endpoints.',
    'wallet-ransomware': 'Escalate to incident response / law enforcement; do not interact with the wallet.',
    'yara-match': 'Quarantine the file and analyze it in a sandbox; hunt for the same hash across endpoints.',
    'leaks-channel': 'Monitor the channel for your organization\'s data; escalate any mention to incident response.',
    'onion-live': 'Informational: live hidden service -- monitor for mentions of your organization.',
    'github-mentioned': 'Review the public code that mentions you for configs, internal hostnames or credentials, and request removal.',
    'disposable': 'If used for sign-ups, block disposable mail domains at registration.',
}


def para(regla: str) -> str:
    return POR_REGLA.get(regla, GENERICA)
