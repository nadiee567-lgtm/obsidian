# Contributing to OBSIDIAN

Thanks for taking a look. OBSIDIAN is a solo project, but clean issues and PRs are
welcome.

## Dev setup

```bash
git clone <your-fork>
cd OBSIDIAN
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt     # runtime + pytest + pyflakes
```

Some transforms call system tools (`dig`, `nmap`, `whois`, `exiftool`, `nuclei`,
`sherlock`/`maigret`). The test suite mocks the network and those tools, so you do
**not** need them installed to run the tests.

## Running the tests

```bash
pytest                 # the whole suite
pytest test_seguridad.py -q
python -m pyflakes obsidian_web.py core/ blueprints/ obsidian_cli.py
```

CI runs the same thing on Python 3.11–3.13 for every push and PR. A PR should be
green before review. **Every behavior change needs a test** — that's the rule that
keeps the suite meaningful.

### Browser smoke test (UI, headers, CSP)

`pytest` drives Flask's test client, which does **not** apply browser rules
(`Origin`/`Referrer-Policy`, CSP, web workers, iframes). If you touch security
headers, the CSP or `web/v2.html`, also run the real-browser smoke test:

```bash
npm i -g playwright && npx playwright install chromium   # once
tools/e2e/run.sh
```

It starts a throwaway server on port 8799 (ephemeral password, your
`auth.json` is untouched), logs in with Chromium, opens every dock panel by
keyboard, loads the world map with all layers + Live TV, and taps through the
mobile flow. It fails on any JS error, CSP violation or own HTTP >= 400.

## How the engine works (quick map)

- `core/modelo.py` — `Entity` / `Store`, deterministic ids, dedup by normalized value.
- `core/transforms.py` — the `@transform(input=, outputs=)` contract + the runner.
- `core/correlacion.py` — `@rule` + YAML rules over the accumulated graph.
- `obsidian_transforms/tNN_*.py` — the 114 built-in transforms, grouped by theme and
  loaded in file order (so the registry order is stable).
- `obsidian_web.py` — the Flask app plus the shared helpers the transforms use.

A transform is a small function decorated with `@transform`. Add it to the matching
`obsidian_transforms/tNN_*.py` file, emit entities with `ctx.emit(...)`, and add a mocked
test. Shared helpers/state are reached through `W` (the live `obsidian_web` module:
`W.SESSION`, `W.run_tool`, `W._rotating_key`...), read at call time, so a test's
`monkeypatch.setattr(obsidian_web, 'run_tool', ...)` still applies. A built-in transform
file that fails to import stops the app on purpose (`load_plugins(..., strict=True)`).

## Style

- Match the surrounding code: no new frameworks, minimal dependencies, surgical diffs.
- **Never swallow a source failure silently.** If a source errors / is rate-limited /
  returns garbage, let it raise (or set an error status) so the UI can tell "the source
  failed" apart from "the target is clean". Silent `except: pass` on network calls is a
  bug, not a style choice.
- OSINT data is attacker-controlled: never put it into `innerHTML` unescaped, and
  validate anything that reaches a subprocess.

## Commits

Clear, present-tense messages explaining the *why*. Group related changes.
