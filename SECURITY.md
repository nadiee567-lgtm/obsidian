# Security Policy

OBSIDIAN is an offensive/defensive OSINT and reconnaissance framework. It runs a
local Flask server that, by design, includes a web terminal and host/distro tool
execution. Treat it as a privileged tool: run it on a machine you control, bound
to loopback (the default) or over Tailscale — not exposed to an untrusted network.

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.0.x   | ✅        |
| < 1.0   | ❌        |

## Reporting a vulnerability

**Please do not open a public issue for security bugs.**

Use GitHub's private vulnerability reporting instead:
**Security → Advisories → "Report a vulnerability"** on this repository. That keeps
the report private until a fix is out.

Include, if you can:
- what the bug is and where (file / route / transform),
- a minimal way to reproduce it,
- the impact you think it has.

Expect a first reply within a few days. Since this is a solo project, please allow
reasonable time for a fix before any public disclosure (90 days is a good default).

## Scope

In scope: the Flask app (`obsidian_web.py`), the engine (`core/`), the blueprints,
and the CLI. Especially welcome: auth/session issues, CSRF, SSRF, command/argument
injection, path traversal, and anything that turns an authenticated session into
host code execution or file read.

Out of scope: findings that require an already-compromised host, the deliberate web
terminal / host-tool execution when the operator has explicitly opted in
(`OBSIDIAN_TERMINAL_EXPOSED=1`), and results from running the tool against targets
you are not authorized to test (see `DISCLAIMER.md`).

## Authorized use

OBSIDIAN is for authorized security testing and research only. You are responsible
for having permission to investigate any target. See `DISCLAIMER.md`.
