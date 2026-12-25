"""OBSIDIAN CLI -- F7 step 98.

Everything the web engine does, scriptable from the terminal: run transforms, do
automatic recon, correlate risks, generate a report and export -- over the same
persistent workspaces as the UI.

Importing obsidian_web registers ALL transforms in REGISTRO (they live there)
without starting the server. The CLI uses the core directly (Store, transforms,
report, export, workspaces) -- zero logic duplication.

Examples:
    obsidian_cli.py transforms domain
    obsidian_cli.py run domain github.com dns_a
    obsidian_cli.py recon domain github.com -w case-1
    obsidian_cli.py report -w case-1 -o report.html
    obsidian_cli.py export json -w case-1 -o case.json
    obsidian_cli.py workspaces
"""
import argparse
import os
import sys

import importlib
W = importlib.import_module('obsidian_web')  # side effect: registra los transforms en REGISTRO
from core.modelo import Entity, Store, valid_type
from core.transforms import REGISTRO, run_recursivo, run_with_status
from core.correlacion import correlate, risk_score

from core.reporte import generate_report
from core import grafo
from core.exportar import export_json, export_csv, export_obsidian_vault
from core.workspaces import Manager
from core.config import WORKSPACES_DIR, STATIC_DIR, VIS_FILE

_gestor = Manager(WORKSPACES_DIR)


def _store(ws):
    if ws and _gestor.exists(ws):
        return _gestor.load(ws)
    return Store()


def _save(ws, store):
    if ws:
        if not _gestor.exists(ws):
            _gestor.create(ws)
        _gestor.save(ws, store)


def _err(msg):
    print(f"error: {msg}", file=sys.stderr)
    return 1


def _preparar(a):
    """Lo que la web valida antes de tocar la red: tipo/valor bien formados, nombre de
    workspace valido y el perfil OPSEC del workspace (proxies/Tor/kill-switch). Sin esto
    la CLI salia con la IP real aunque el caso tuviera perfil anonimo. '' = ok."""
    if not valid_type(a.type):
        return f"invalid type: {a.type}"
    v = (a.value or '').strip()
    if not v or v.startswith('-') or not Entity(a.type, v).well_formed():
        return f"malformed value for {a.type}: {a.value}"
    if a.workspace and not _gestor._path(a.workspace):
        return f"invalid workspace name: {a.workspace}"
    if a.workspace:
        p = W._apply_opsec_profile(a.workspace)
        if p.get('anonimo') and not W._anon_engaged():
            return "workspace OPSEC profile requires anonymity but Tor is not available -- aborted"
    try:
        W._opsec_guard()
    except ValueError as e:
        return str(e)
    return ''


def cmd_transforms(a):
    ts = REGISTRO.applicable(a.type)
    if not ts:
        if not valid_type(a.type):
            return _err(f"invalid type: {a.type}")
        print(f"(no transforms for type '{a.type}')")
        return 0
    for t in sorted(ts, key=lambda x: x.name):
        key = '  [requires key]' if t.requires_key else ''
        print(f"  {t.name:22} → {', '.join(t.outputs)}{key}")
    return 0


def cmd_run(a):
    if (msg := _preparar(a)):
        return _err(msg)
    store = _store(a.workspace)
    try:
        t = REGISTRO.by_name(a.transform)
        if t is None:
            raise KeyError(f"transform not registered: {a.transform}")
        seed = store.create(a.type, a.value)
        produced, status, error = run_with_status(t, seed, store)
    except (KeyError, ValueError) as e:
        return _err(str(e))
    _save(a.workspace, store)
    if status == 'error':   # fallo de la fuente/herramienta: NO es "+0 resultados"
        return _err(f"{a.transform} failed: {error}")
    print(f"✓ {a.transform} → +{len(produced)} entity(ies) (total {len(store)})")
    for e in produced:
        print(f"    {e.type:12} {e.value}")
    return 0


def cmd_import(a):
    """Imports a Maltego (.mtgx/.graphml) or SpiderFoot (CSV/JSON) export into a workspace."""
    from core.importar import importar
    if not _gestor._path(a.workspace):
        return _err(f"invalid workspace name: {a.workspace}")
    try:
        with open(a.file, 'rb') as f:
            nuevo, st = importar(a.file, f.read(25 * 1024 * 1024 + 1))
    except (OSError, ValueError) as e:
        return _err(f"import failed: {e}")
    except Exception as e:   # XML/zip/json corruptos
        return _err(f"import failed: {e.__class__.__name__}: {e}")
    store = _store(a.workspace)
    for e in nuevo.entities:
        store.add(e)
    for r in nuevo.relations:
        store.relate(r.source, r.target, r.label)
    _save(a.workspace, store)
    print(f"✓ {st['origen']} ({st['formato']}): +{st['entidades']} entities, {st['relaciones']} links, "
          f"{st['saltadas']} skipped · total {len(store)}")
    for t, n in st['tipos_no_mapeados'].items():
        print(f"    unmapped {t}: {n}")
    return 0


def cmd_recon(a):
    """Runs ALL applicable transforms IN PARALLEL (keyless, unless --with-keys)."""
    import time
    if (msg := _preparar(a)):
        return _err(msg)
    store = _store(a.workspace)
    pasivo = not a.activo
    print(f"recon on {a.type} {a.value} -- {'passive' if pasivo else 'ACTIVE'}, "
          f"depth {a.depth}, budget {a.budget} transform(s)")
    t0 = time.time()
    errores = {}
    def _prog(name, n, hechas, total, status, error):
        if status == 'error':
            errores[name] = error
    def _salto(n, frontera, tareas):
        print(f"  hop {n}: {tareas} transform(s) over {frontera} entity(ies)")
    try:
        r = run_recursivo(store, a.type, a.value, a.depth, a.budget, a.with_keys, pasivo,
                          on_progreso=_prog, on_salto=_salto)
    except KeyboardInterrupt:
        return _err("interrupted -- nothing saved (results merge at the end of the batch)")
    res = r['results']
    if r['agotado']:
        print(f"  budget reached ({a.budget}): raise --budget to go deeper")
    for name, n in sorted(res):
        print(f"  {name:22} " + (f"ERROR {errores[name]}" if name in errores else f"+{n}"))
    _save(a.workspace, store)
    h = correlate(store)
    print(f"total: {len(store)} entities · {len(h)} finding(s) · "
          f"risk {risk_score(h)}/100 · {len(errores)} failed · {time.time() - t0:.1f}s")
    for c in grafo.convergencias(store)[:3]:
        print(f"  ◆ {c['type']} {c['value']} <- " + ', '.join(p['value'] for p in c['desde']))
    print(f"  next: obsidian insights -w {a.workspace}" if a.workspace
          else "  (not saved: pass -w <workspace> to keep results)")
    return 0


def _vis_js():
    ruta = os.path.join(STATIC_DIR, VIS_FILE)
    if os.path.exists(ruta):
        with open(ruta, encoding='utf-8') as f:
            return f.read()
    return None


def cmd_insights(a):
    store = _store(a.workspace)
    if not len(store):
        return _err("empty or nonexistent workspace")
    d = grafo.insights(store, lambda e: sum(
        t.name not in set(e.properties.get('explorado') or ())
        for t in REGISTRO.para_recon(e.type, e.value)))
    print(f"CONVERGENCE · {len(d['convergencias'])}  (same datum reached from 2+ entities)")
    for c in d['convergencias']:
        print(f"  {c['type']:<10} {c['value']}  <- " + ', '.join(p['value'] for p in c['desde']))
    print(f"HUBS · {len(d['hubs'])}")
    for h in d['hubs']:
        print(f"  {h['type']:<10} {h['value']}  ({h['grado']} links)")
    print(f"NEXT MOVES · {len(d['sin_explorar'])}  (never pivoted; obsidian recon <type> <value> -w {a.workspace})")
    for x in d['sin_explorar']:
        print(f"  {x['type']:<10} {x['value']}  ({x['modulos']} modules)")
    if d['total_islas'] > 1:
        print(f"ISLANDS · {d['total_islas']}")
        for i in d['islas']:
            print(f"  {i['tamano']:>4} nodes  e.g. {i['ejemplo']['value']}")
    return 0


def cmd_report(a):
    store = _store(a.workspace)
    if not len(store):
        return _err("empty or nonexistent workspace")
    h = correlate(store)
    html = generate_report(store, h, risk_score(h),
                           meta={'workspace': a.workspace},
                           vis_js=None if a.no_graph else _vis_js())
    if a.output:
        with open(a.output, 'w', encoding='utf-8') as f:
            f.write(html)
        print(f"✓ report → {a.output} ({len(html)} bytes)")
    else:
        sys.stdout.write(html)
    return 0


def cmd_export(a):
    store = _store(a.workspace)
    if not len(store):
        return _err("empty or nonexistent workspace")
    if a.formato == 'obsidian':
        h = correlate(store)
        files = export_obsidian_vault(store, h, risk_score(h), {'workspace': a.workspace})
        outdir = a.output or f'{a.workspace}-obsidian'
        for rel, content in files.items():
            path = os.path.join(outdir, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'w', encoding='utf-8') as f:
                f.write(content)
        print(f"✓ export obsidian → {outdir}/  ({len(files)} notes) — open the folder as an Obsidian vault")
        return 0
    if a.formato == 'json':
        h = correlate(store)
        data = export_json(store, h, risk_score(h), {'workspace': a.workspace})
    else:
        data = export_csv(store)
    if a.output:
        with open(a.output, 'w', encoding='utf-8') as f:
            f.write(data)
        print(f"✓ export {a.formato} → {a.output}")
    else:
        sys.stdout.write(data)
    return 0


def cmd_workspaces(a):
    ws = _gestor.list_ws()
    if not ws:
        print("(no workspaces)")
    for w in ws:
        store = _gestor.load(w)
        print(f"  {w:24} {len(store)} entity(ies)")
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog='obsidian', description='OBSIDIAN -- OSINT engine from the terminal')
    sub = p.add_subparsers(dest='cmd', required=True)

    s = sub.add_parser('transforms', help='list transforms of a type')
    s.add_argument('type')
    s.set_defaults(fn=cmd_transforms)

    s = sub.add_parser('run', help='run a transform')
    s.add_argument('type'); s.add_argument('value'); s.add_argument('transform')
    s.add_argument('-w', '--workspace')
    s.set_defaults(fn=cmd_run)

    s = sub.add_parser('import', help='import a Maltego (.mtgx/.graphml) or SpiderFoot (CSV/JSON) case')
    s.add_argument('file')
    s.add_argument('-w', '--workspace', required=True)
    s.set_defaults(fn=cmd_import)

    s = sub.add_parser('recon', help='run all applicable transforms')
    s.add_argument('type'); s.add_argument('value')
    s.add_argument('-w', '--workspace')
    s.add_argument('--with-keys', action='store_true', help='include transforms that require a key')
    s.add_argument('--pasivo', action='store_true', help='(default) passive profile')
    s.add_argument('--activo', action='store_true',
                   help='also run active scans (nmap, nuclei, sensitive paths) -- only on targets you are authorized to test')
    s.add_argument('--depth', type=int, default=1, help='chain recon N hops over new in-scope entities (1-4)')
    s.add_argument('--budget', type=int, default=80, help='max transforms in total (default 80)')
    s.set_defaults(fn=cmd_recon)

    s = sub.add_parser('insights', help='what the graph says: convergences, hubs, next moves')
    s.add_argument('-w', '--workspace', required=True)
    s.set_defaults(fn=cmd_insights)

    s = sub.add_parser('report', help='generate HTML report of a workspace')
    s.add_argument('-w', '--workspace', required=True)
    s.add_argument('-o', '--output')
    s.add_argument('--no-graph', action='store_true')
    s.set_defaults(fn=cmd_report)

    s = sub.add_parser('export', help='export a workspace (json / csv / obsidian notes vault)')
    s.add_argument('formato', choices=['json', 'csv', 'obsidian'])
    s.add_argument('-w', '--workspace', required=True)
    s.add_argument('-o', '--output', help='file (json/csv) or folder (obsidian)')
    s.set_defaults(fn=cmd_export)

    s = sub.add_parser('workspaces', help='list the workspaces')
    s.set_defaults(fn=cmd_workspaces)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    W._load_user_rules()   # las reglas YAML del usuario valen igual en CLI que en la web
    return args.fn(args)


if __name__ == '__main__':
    sys.exit(main())
