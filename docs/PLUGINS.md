# Writing an OBSIDIAN plugin

A plugin is one Python file in `~/.obsidian/plugins/`. Every function decorated with
`@transform` becomes a transform: it shows up in the right-click menu, runs in recon
(unless you flag it otherwise), feeds the graph, correlation and reports.

```bash
python obsidian_cli.py plugin new my_source      # writes ~/.obsidian/plugins/my_source.py from the template
python obsidian_cli.py plugins                   # what loaded, what failed and why
```

Restart the web server (or re-run the CLI) after editing a plugin.

## The contract

```python
import sys
from core.transforms import transform
W = sys.modules.get('obsidian_web') or sys.modules['__main__']   # OBSIDIAN's helpers

@transform(input='domain', outputs=('subdomain',), name='my_source',
           description='Subdomains from My Source (keyless)')
def _t_my_source(entity, ctx):
    data = W._get_json('My Source', 'https://api.example.org/subs', params={'q': entity.value}, timeout=12)
    for sub in data.get('subdomains', []):
        ctx.emit('subdomain', sub, label='my source')
```

- `entity` is the input (`entity.value`, `entity.properties`, `entity.tag('x')`).
- `ctx.emit(type, value, label='', **properties)` adds an entity, links it to the input
  and records provenance. Types: `domain subdomain ip email user person phone url port
  asn netblock org hash cve tech wallet bucket repo ...` (see `core/modelo.py: TYPES`).
- Set a **tag** on the input to make correlation rules fire (`entity.tag('takeover')`),
  or write your own rule in `~/.obsidian/reglas.yaml`.

## Rules every plugin must follow

1. **Fail loudly (contract H4).** If the source did not answer (timeout, non-200, rate
   limit, missing key) **raise** — the UI shows the transform as failed. Return without
   emitting only when you *did* check and there is nothing. `W._get_json` already raises
   on anything that is not HTTP 200.
2. **Fetch the target through the SSRF guard.** For URLs that come from the target
   (its website, redirects) use `W._fetch_seguro(url)` / `W._fetch_ok(url)`, never plain
   `requests` — a hostile site can redirect you to `169.254.169.254` or your LAN.
3. **Flags:**
   - `requires_key=True` — needs an API key; keyless recon skips it.
   - `toca_objetivo=True` — connects to the target's own servers (HTTP fetch, TLS handshake,
     headless browser) without scanning; the target can log your visit. The passive
     profile skips it; the light-contact profile (`--contacto`) runs it.
   - `activo=True` — scans the target (ports, nuclei, sensitive paths); only the active
     profile runs it. Only for targets you are authorized to test.
   - `third_party=True` — touches hosts other than the input (e.g. the whole /24); recon never runs it.
   - `local=True` — only talks to the target itself; the only kind that runs on private IPs.
4. **Names are unique.** A plugin cannot replace a built-in transform: a duplicate name
   makes the whole file fail to load (listed in `obsidian plugins`).

## Trust

Plugins are ordinary Python running with your permissions — install only code you
read. OBSIDIAN refuses to load a plugin file (or the whole directory) that other users
can write to (`chmod 700 ~/.obsidian/plugins; chmod 600 ~/.obsidian/plugins/*.py`).
