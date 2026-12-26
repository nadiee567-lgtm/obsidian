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
import json
import os
import re
import shlex
import sys

import importlib
W = importlib.import_module('obsidian_web')  # side effect: registra los transforms en REGISTRO
from core.modelo import TYPES, Entity, Store, valid_type
from core.transforms import REGISTRO, run_recursivo, run_with_status
from core.correlacion import correlate, risk_score

from core.reporte import generate_report
from core import grafo
from core.espejo import espejo, fractura, origenes
from core.exportar import export_json, export_csv, export_obsidian_vault
from core.workspaces import Manager
from core.config import VERSION, WORKSPACES_DIR, STATIC_DIR, VIS_FILE

# Lo que se imprime viene del objetivo (titulos web, TXT, WHOIS): sus secuencias de control
# mandarian ordenes a tu terminal, y las marcas bidi disfrazan un dominio de otro.
_CONTROL = re.compile('[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]')


def print(*args, _print=print, **kw):
    _print(*(_CONTROL.sub('\N{REPLACEMENT CHARACTER}', str(x)) for x in args), **kw)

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
    return _preparar_red(a)


def _preparar_red(a):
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
    if not a.type:
        for t in sorted(TYPES):
            print(f"  {t:12} {len(REGISTRO.applicable(t))} transforms")
        return 0
    ts = REGISTRO.applicable(a.type)
    if not ts:
        if not valid_type(a.type):
            return _err(f"invalid type: {a.type} (valid: {', '.join(sorted(TYPES))})")
        print(f"(no transforms for type '{a.type}')")
        return 0
    for t in sorted(ts, key=lambda x: x.name):
        marcas = [m for m, si in (('ACTIVE scan', t.activo), ('contacts target', t.toca_objetivo),
                                  ('requires key', t.requires_key)) if si]
        print(f"  {t.name:22} → {', '.join(t.outputs)}{'  [' + ', '.join(marcas) + ']' if marcas else ''}")
        if t.description:
            print(f"  {'':22}   {t.description.splitlines()[0][:100]}")
    return 0


def cmd_run(a):
    if (msg := _preparar(a)):
        return _err(msg)
    store = _store(a.workspace)
    try:
        t = REGISTRO.by_name(a.transform)
        if t is None:
            raise KeyError(f"transform not registered: {a.transform}")
        seed = store.find(a.type, a.value) or store.sembrar(a.type, a.value)
        antes, tags = dict(seed.properties), set(seed.tags)
        store.saltar_alcance = (a.out_of_scope or '').strip()
        produced, status, error = run_with_status(t, seed, store)
    except (KeyError, ValueError) as e:
        return _err(str(e))
    except KeyboardInterrupt:   # lo que se alcanzo a tocar queda en la bitacora
        _save(a.workspace, store)
        return _err("interrupted")
    _save(a.workspace, store)
    if status == 'blocked':
        return _err(f"{a.transform} NOT run -- {error}. To run it anyway: --out-of-scope \"your reason\"")
    if status == 'error':   # fallo de la fuente/herramienta: NO es "+0 resultados"
        return _err(f"{a.transform} failed: {error}")
    print(f"✓ {a.transform} → +{len(produced)} entity(ies) (total {len(store)})")
    for e in produced:
        print(f"    {e.type:12} {e.value}")
    # eol, cve_intel, gravatar... no crean entidades: anotan el dato en la semilla
    for k, v in seed.properties.items():
        if k not in ('explorado', 'fallaron') and antes.get(k) != v:
            txt = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str)
            print(f"    {k} = {txt[:300]}{'…' if len(txt) > 300 else ''}")
    if nuevas := sorted(set(seed.tags) - tags):
        print(f"    tags: {', '.join(nuevas)}")
    if not a.workspace:
        print("  (not saved: pass -w <workspace> to keep results)")
    return 0


def cmd_search(a):
    """Free text over every saved case (values, properties, notes, tags)."""
    from core.buscador import en_casos
    if len(a.text.strip()) < 2:
        return _err("type at least 2 characters")
    r = en_casos(_gestor, a.text.strip())
    for c in r['cases']:
        print(f"{c['case']} · {c['total']}")
        for h in c['hits']:
            print(f"    {h['type']:12} {h['value']}" + ('' if h['in'] == 'value' else f"  ({h['in']})"))
        if c['total'] > len(c['hits']):
            print(f"    … {c['total'] - len(c['hits'])} more")
    for f in r['failed']:
        print(f"  ✗ {f['case']}: could not be read ({f['error']})", file=sys.stderr)
    if not r['cases']:
        print("no matches")
    return 1 if r['failed'] else 0


def cmd_query(a):
    """Shodan / Netlas query (needs the API key); -w adds the hits to a case."""
    from blueprints.busqueda import key_de
    from core import buscador
    if (msg := _preparar_red(a)):
        return _err(msg)
    key = key_de(W, a.engine)
    if not key:
        return _err(f"{a.engine} needs an API key (web UI > keys, or {a.engine.upper()}_API_KEY)")
    try:
        r = buscador.buscar(a.engine, W.SESSION, key, a.query, a.page)
    except RuntimeError as e:
        return _err(str(e))
    print(f"{a.engine}: {r['total']} total, {len(r['hits'])} on page {a.page}")
    for h in r['hits']:
        print(f"  {h['ip']:>15}:{h['port'] or '?':<6} {h['org'][:30]:30} {h['product'][:24]:24} {' '.join(h['hosts'][:2])}")
    if a.workspace:
        store = _store(a.workspace)
        n = buscador.agregar(store, a.engine, r['hits'])
        _save(a.workspace, store)
        print(f"✓ +{n} entity(ies) in {a.workspace}")
    return 0


def cmd_password(a):
    """The password is asked for, never taken from argv (it would stay in the shell history)."""
    import getpass
    from core import clave
    try:
        p = getpass.getpass('password (not shown): ') if sys.stdin.isatty() else sys.stdin.readline().rstrip('\n')
    except (EOFError, KeyboardInterrupt):
        return _err("cancelled")
    if not p:
        return _err("empty password")
    fallo = ''
    d = clave.analizar(p)
    if a.online:
        a.workspace = None
        fallo = _preparar_red(a)
        if not fallo:
            try:
                d = clave.analizar_con_hibp(W.SESSION, p)
            except RuntimeError as e:
                fallo = str(e)
    print(f"score {d['score']}/100 · up to {d['bits']} bits · offline crack: {d['crack_time']}")
    for x in d['problems']:
        print(f"  ! {x}")
    if fallo:
        return _err(fallo)
    if a.online and not d['pwned']:
        print("  not in Have I Been Pwned")
    return 0


def cmd_phishing(a):
    """Phishing exposure of a case and how to close it (defensive: writes no lures)."""
    from core.phishing import exposicion
    store = _store(a.workspace)
    if not len(store):
        return _err("empty or nonexistent workspace")
    d = exposicion(store)
    print(f"phishing exposure {d['score']}/100")
    for p in d['points']:
        print(f"\n [{p['status']}] {p['title']}" + (f" · {p['count']}" if p['count'] else ''))
        if p['status'] == 'exposed':
            print(f"     {', '.join(p['evidence'][:5])}\n     fix:   {p['fix']}\n     train: {p['train']}")
    if d['not_checked']:
        print(f"\n{len(d['not_checked'])} point(s) not checked: the score is a minimum")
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
    modo = 'ACTIVE' if not pasivo else ('passive + light contact' if a.contacto else 'passive (target never contacted)')
    print(f"recon on {a.type} {a.value} -- {modo}, "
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
                          on_progreso=_prog, on_salto=_salto, contacto=a.contacto)
    except KeyboardInterrupt:
        _save(a.workspace, store)   # cada fuente se mezcla al terminar: lo que ya llego sirve
        return _err(f"interrupted -- {len(store)} entities " + (f"saved in {a.workspace}" if a.workspace else "NOT saved (no -w)"))
    res = r['results']
    for v, motivo in list(r['fuera'].items())[:15]:
        print(f"  not touched: {motivo}")
    if len(r['fuera']) > 15:
        print(f"  not touched: {len(r['fuera']) - 15} more out of scope (obsidian scope -w {a.workspace})")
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


def _reforzar(a, store, d):
    """Corre las siguientes pruebas del espejo, una por una (cada respuesta cambia cual conviene
    despues). Nunca las que contactan al objetivo."""
    if (msg := _preparar_red(a)):
        return _err(msg)
    antes, hechas, fallos = d['firmeza'], set(), 0
    try:
        while len(hechas) < a.strengthen:
            x = next((x for x in d['pruebas'] if not x['toca'] and (x['transform'], x['sobre']['id']) not in hechas), None)
            if x is None:
                break
            hechas.add((x['transform'], x['sobre']['id']))
            _, status, error = run_with_status(REGISTRO.by_name(x['transform']), store.get(x['sobre']['id']), store)
            fallos += status == 'error'
            print(f"  {'✕' if status == 'error' else '✓'} {x['transform']:<20} {x['sobre']['value']}" + (f"  {error}" if error else ''))
            d = espejo(store, REGISTRO)
    except KeyboardInterrupt:
        print("  interrupted: what already arrived is saved")
    _save(a.workspace, store)
    if not hechas:
        print("no test left that can strengthen this case without contacting the target or using a key")
        return 0
    print(f"FIRMNESS {antes}% → {d['firmeza']}%  ({len(hechas)} test(s), {fallos} did not answer, {d['total']} findings)")
    return 0


def cmd_scope(a):
    """Authorized scope of a case: what may be contacted, how proven each asset is, and what was contacted."""
    from core import alcance
    if not _gestor._path(a.workspace):
        return _err(f"invalid workspace name: {a.workspace}")
    cambia = a.allow or a.exclude or a.remove or a.file or a.clear
    if not _gestor.exists(a.workspace):
        if not cambia or a.clear:
            return _err(f"no such workspace: {a.workspace}")
    try:
        actual = (_gestor.load(a.workspace).alcance if _gestor.exists(a.workspace) and not a.clear else None) or {'in': [], 'out': []}
        dentro, fuera = actual['in'] + (a.allow or []), actual['out'] + (a.exclude or [])
        if a.file:
            with open(a.file, encoding='utf-8') as f:
                mas = alcance.leer_texto(f.read())
            dentro, fuera = dentro + mas[0], fuera + mas[1]
        quitar = {alcance.entrada(x) for x in a.remove or []}
        nuevo = alcance.crear(dentro, fuera) or {'in': [], 'out': []}
        if falta := quitar - set(nuevo['in']) - set(nuevo['out']):
            return _err(f"not in the scope: {', '.join(sorted(falta))}")
        if cambia:
            queda = [x for x in nuevo['in'] if x not in quitar]
            # sin nada permitido, un alcance deja pasar todo lo no excluido: que no ocurra por quitar una linea
            if nuevo['in'] and not queda and not a.clear:
                return _err("that would leave nothing allowed: use --clear to remove the scope")
            if not _gestor.exists(a.workspace):
                _gestor.create(a.workspace)
            store = _gestor.load(a.workspace)
            _gestor.alcance(a.workspace, store, queda, [x for x in nuevo['out'] if x not in quitar])
    except (OSError, UnicodeDecodeError, ValueError) as e:
        return _err(str(e))
    store = _gestor.load(a.workspace)
    contactos = _gestor.contactos(a.workspace)
    if a.check:
        motivos = []
        for v in a.check:
            try:
                x = alcance.entrada(v)
            except ValueError as e:
                return _err(str(e))
            m = next((m for que in alcance._redes(x) or [x] if (m := alcance.decidir(store.alcance, que))), '')
            motivos.append(m)
            print(f"  {'✕' if m else '✓'} {v}" + (f"  {m}" if m else ''))
        return 1 if any(motivos) else 0
    if a.log:
        for c in contactos:
            print(f"{c['ts']}  {c['ended'] or '(did not finish)':<25}  {c['tool']:<18} {c['target']:<32} {c['verdict']:<12} {c['status']:<8} {c['note']}")
        return 0
    if a.json:
        print(json.dumps({'scope': store.alcance, 'contacts': contactos, 'review': alcance.revision(
            store, espejo(store, REGISTRO), contactos) if store.alcance else None}, ensure_ascii=False, indent=2))
        return 0
    if not store.alcance:
        print("no scope set: nothing is blocked")
    else:
        print("ALLOWED   " + (', '.join(store.alcance['in']) or 'everything not excluded'))
        print("EXCLUDED  " + (', '.join(store.alcance['out']) or '-'))
        r = alcance.revision(store, espejo(store, REGISTRO), contactos)
        for tit, k in (("IN SCOPE  (weakest evidence first: confirm before touching)", 'in'),
                       ("NOT IN THE SCOPE  (best supported first: ask the client)", 'unlisted'), ("EXCLUDED ASSETS", 'excluded')):
            if r[k]:
                print(f"{tit} · {len(r[k])}")
                for x in r[k][:20]:
                    print(f"  {x['type']:<10} {x['value']:<40} {x['nivel']}{'  contacted' if x['touched'] else ''}")
                if len(r[k]) > 20:
                    print(f"  … {len(r[k]) - 20} more (--json)")
    n = sum(c['verdict'] not in ('blocked', 'scope') for c in contactos)
    print(f"LOG · {n} contact(s), {sum(c['verdict'] == 'blocked' for c in contactos)} blocked  (--log)")
    return 0


def cmd_mirror(a):
    """How true the case is: independence of sources, what falls if a datum is false, contradictions."""
    store = _store(a.workspace)
    if not len(store):
        return _err("empty or nonexistent workspace")
    if a.breaks or a.without:
        if a.breaks:
            e = next((x for x in store.entities if x.value == a.breaks.strip().lower() or x.value == a.breaks), None)
            if e is None:
                return _err(f"not in this case: {a.breaks}")
        elif not any(a.without in origenes(p['transform']) for x in store.entities for p in x.provenance if p.get('transform')):
            return _err(f"no datum comes from {a.without!r} -- see the SOURCES list of: obsidian mirror -w {a.workspace}")
        f = fractura(store, e.id if a.breaks else None, a.without)
        print(f"if {a.breaks or a.without} were wrong: {len(f['caen'])} entity(ies) fall, {f['quedan']} stand"
              + (f"  ({', '.join(f'{n} {t}' for t, n in f['por_tipo'].items())})" if f['caen'] else ''))
        for i in f['caen'][:40]:
            print(f"  ✕ {store.get(i).type:<10} {store.get(i).value}")
        if len(f['caen']) > 40:
            print(f"  … and {len(f['caen']) - 40} more")
        return 0
    d = espejo(store, REGISTRO, correlate(store))
    if a.strengthen is not None:
        return _reforzar(a, store, d)
    if a.json:
        print(json.dumps(d, ensure_ascii=False, indent=2))
        return 0
    if d['firmeza'] is None:
        return _err("nothing to weigh yet: run a recon first")
    print(f"FIRMNESS {d['firmeza']}%  of {d['total']} findings were seen directly or by 2+ independent sources")
    print('  ' + ' · '.join(f'{n} {k}' for k, n in reversed(d['niveles'].items()) if n))
    print(f"CONTRADICTIONS · {len(d['contradicciones'])}")
    for x in d['contradicciones']:
        print(f"  {x['type']} {x['value']} ({x['que']}): " + ' / '.join(f'{k}: {v}' for k, v in x['dicen'].items()))
    print("LOAD-BEARING  (check these first; obsidian mirror -w WS --breaks VALUE)")
    for x in d['claves']:
        print(f"  {x['caen']:>4} fall with  {x['type']:<10} {x['value']}  [{x['nivel']}]")
    print("SOURCES")
    for x in d['fuentes'][:12]:
        print(f"  {x['datos']:>4} data, {x['caen']:>4} only from it   {x['fuente']}")
    print(f"ECHOES · {d['total_ecos']}  (several modules, one origin)")
    for x in d['ecos'][:5]:
        print(f"  {x['type']:<10} {x['value']}  {' + '.join(x['transforms'])} = {x['origen']}")
    print("NEXT TEST")
    for x in d['pruebas']:
        print(f"  {x['value']} [{x['nivel']}]: obsidian run {x['sobre']['type']} "
              f"{shlex.quote(x['sobre']['value'])} {x['transform']} -w {shlex.quote(a.workspace)}" + ('   (contacts the target)' if x['toca'] else ''))
    if d['fallaron']:
        print("DID NOT ANSWER  (missing data here proves nothing)")
        for x in d['fallaron'][:8]:
            print(f"  {x['value']}: {', '.join(x['transforms'])}")
    h = d['huella']
    print(f"THEY KNOW · {len(h['terceros'])} service(s) were asked about this case: "
          + ', '.join(f"{x['quien']} ({x['datos']})" for x in h['terceros'][:10]))
    for x in h['objetivo'][:5]:
        print(f"  the target {x['quien']} could see you {x['veces']} time(s)")
    return 0


def cmd_map(a):
    """The case by place: what lives where, how certain it is, who it depends on."""
    from core import mapa
    store = _store(a.workspace)
    if not len(store):
        return _err("empty or nonexistent workspace")
    d = mapa.proyectar(store, espejo(store, REGISTRO), correlate(store))
    r = mapa.resumen(store, d)
    if a.json:
        print(json.dumps({**d, 'summary': r}, ensure_ascii=False, indent=2, default=str))
        return 0
    que = {'exact': 'exact', 'marked': 'marked by you', 'measured': 'measured', 'agree': 'databases agree, not measured', 'single': 'only one source says it',
           'disagree': 'SOURCES DISAGREE', 'shared': 'shared IP: not the real place'}
    print(f"{d['placed']} of {d['total']} data have a place · {len(d['sites'])} site(s)")
    for s in d['sites'][:40]:
        lugar_ = ', '.join(x for x in (s['city'], s['country']) if x) or f"{s['lat']:.4f}, {s['lon']:.4f}"
        extra = [que[s['estado']] + (f" ±{s['km']} km" if s['km'] >= 1 else '')] + [x for x in (s['risk'] and f"risk {s['risk']}", s['scope'] and f"scope: {s['scope']}") if x]
        print(f"  {lugar_} · {len(s['ids'])} · {' · '.join(extra)}")
        for i in s['ids'][:6]:
            print(f"      {store.get(i).type:<10} {store.get(i).value}")
        if len(s['ids']) > 6:
            print(f"      … and {len(s['ids']) - 6} more")
    if len(d['sites']) > 40:
        print(f"  … and {len(d['sites']) - 40} more sites (--json has them all)")
    if r['proveedores']:
        c = r['concentracion']
        print(f"PROVIDERS · {', '.join(f'{k} ({n})' for k, n in r['proveedores'][:6])} · {c['pct']}% on {c['quien']}")
    for x in r['dudosas'][:10]:
        print(f"DO NOT TRUST · {x['value']}: " + '; '.join(
            f"{o['fuente']}: {o['ciudad'] or o['pais'] or '?'}" + (f" (impossible: {o['imposible']})" if o.get('imposible') else '') for o in x['opiniones']))
    if d['missing']:
        print(f"NO PLACE YET · {len(d['missing'])} IP(s): obsidian run ip {store.get(d['missing'][0]).value} geo_ip -w {shlex.quote(a.workspace)}")
    if d['single']:
        print(f"ONE SOURCE · {len(d['single'])} IP(s): a second opinion with geo_ipwhois, or measure it with triangulate")
    return 0


def _tierra():
    try:
        with open(os.path.join(STATIC_DIR, 'land-110m.geojson'), encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def cmd_report(a):
    store = _store(a.workspace)
    if not len(store):
        return _err("empty or nonexistent workspace")
    h = correlate(store)
    html = generate_report(store, h, risk_score(h),
                           meta={'workspace': a.workspace},
                           vis_js=None if a.no_graph else _vis_js(), contactos=_gestor.contactos(a.workspace),
                           tierra=_tierra())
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
    if a.formato == 'mtgx':
        from core.exportar import export_mtgx
        out = a.output or f'{a.workspace}.mtgx'
        with open(out, 'wb') as f:
            f.write(export_mtgx(store))
        print(f"✓ export mtgx → {out}  (opens in Maltego; re-imports into OBSIDIAN with types + tags)")
        return 0
    if a.formato == 'json':
        h = correlate(store)
        data = export_json(store, h, risk_score(h), {'workspace': a.workspace})
    elif a.formato == 'stix':
        from core.exportar import export_stix
        data = export_stix(store, correlate(store), {'workspace': a.workspace})
    elif a.formato == 'misp':
        from core.exportar import export_misp
        data = export_misp(store, {'workspace': a.workspace})
    elif a.formato == 'graphml':
        from core.exportar import export_graphml
        data = export_graphml(store)
    else:
        data = export_csv(store)
    if a.output:
        with open(a.output, 'w', encoding='utf-8') as f:
            f.write(data)
        print(f"✓ export {a.formato} → {a.output}")
    else:
        sys.stdout.write(data)
    return 0


_SEV_ICON = {'critical': '‼', 'high': '!', 'medium': '·', 'low': ' '}


def cmd_findings(a):
    """Correlation findings (with ATT&CK ids) and the attack paths they form."""
    from core.ataque import rutas
    store = _store(a.workspace)
    if not len(store):
        return _err("empty or nonexistent workspace")
    h = correlate(store)
    if a.json:
        print(json.dumps({'score': risk_score(h), 'findings': [x.to_dict() for x in h],
                          'attack_paths': rutas(h)}, ensure_ascii=False, indent=2))
        return 0
    print(f"risk {risk_score(h)}/100 · {len(h)} finding(s)")
    for r in rutas(h):
        print(f"\n PATH [{r['severity']}] {r['name']} ({r['stages_hit']}/{r['stages_total']} stages)")
        for i, p in enumerate(r['steps'], 1):
            print(f"   {i}. {p['stage']}: {'; '.join(p['findings'][:2])}")
            print(f"      {', '.join(p['techniques'])}")
    print()
    for x in h:
        mitre = f"  [{' '.join(x.mitre)}]" if x.mitre else ''
        print(f" {_SEV_ICON.get(x.severity, ' ')} {x.severity:8} {x.message}{mitre}")
    return 0


def cmd_identities(a):
    """Groups of user/email/person that are probably the same person."""
    from core.identidad import resolver, enlazar
    store = _store(a.workspace)
    gs = resolver(store)
    if a.link is not None:
        if not 1 <= a.link <= len(gs):
            return _err(f"--link must be 1..{len(gs)}")
        out = enlazar(store, gs[a.link - 1]['ids'])
        _save(a.workspace, store)
        print(f"✓ {out['enlaces']} 'same identity' links under {out['valor']}")
        return 0
    if not gs:
        print("no identity groups")
    for i, g in enumerate(gs, 1):
        print(f"{i}. {int(g['confianza'] * 100)}%  " + ' · '.join(f"{m['type']}:{m['value']}" for m in g['miembros']))
        for ev in g['evidencia'][:4]:
            print(f"      {ev}")
    return 0


def cmd_rules(a):
    """User YAML correlation rules: list, check a file, install it."""
    from core import correlacion as C
    if a.accion == 'list':
        print(f"built-in pack ({len(C._PACK_RULES)}): " + ', '.join(r['name'] for r in C._PACK_RULES))
        print(f"yours ({len(C._YAML_RULES)}, {W._RULES_FILE}): " + (', '.join(r['name'] for r in C._YAML_RULES) or '—'))
        return 0
    if not a.file:
        return _err(f"rules {a.accion} needs a FILE")
    try:
        with open(a.file, encoding='utf-8') as f:
            texto = f.read()
    except OSError as e:
        return _err(str(e))
    specs, errores = C.parse_yaml_rules(texto)
    for e in errores:
        print(f"  ✗ {e}", file=sys.stderr)
    print(f"{len(specs)} valid rule(s), {len(errores)} error(s)")
    if a.accion == 'check':
        return 1 if errores else 0
    if not specs:
        return _err("nothing valid to install -- existing rules left untouched")
    if os.path.exists(W._RULES_FILE):   # respaldo antes de pisar las reglas del usuario
        import shutil
        shutil.copy2(W._RULES_FILE, W._RULES_FILE + '.bak')
    os.makedirs(os.path.dirname(W._RULES_FILE), exist_ok=True)
    with open(W._RULES_FILE, 'w', encoding='utf-8') as f:
        f.write(texto)
    print(f"✓ installed → {W._RULES_FILE}" + (' (previous saved as .bak)' if os.path.exists(W._RULES_FILE + '.bak') else ''))
    return 0


def cmd_monitor(a):
    """Foreground monitor of a workspace: re-runs its transforms every --interval seconds,
    saves the case and prints changes (+ ntfy if configured). Ctrl+C to stop."""
    import time
    from core.monitor import Monitor, snapshot
    if not _gestor.exists(a.workspace):
        return _err("nonexistent workspace")
    store = _gestor.load(a.workspace)
    W._activar(store, a.workspace)
    tareas = W._tareas_monitor_default()
    if not tareas:
        return _err("nothing to monitor: run transforms on the seed first")
    W._monitor_tareas[:] = tareas
    W._monitor_vistos.clear(); W._monitor_vistos.update(W._hallazgos_graves())

    def refrescar():
        W._monitor_refrescar()
        _save(a.workspace, W._store)

    def alerta(cambios):
        W._monitor_alerta(cambios)
        print(f"[{time.strftime('%H:%M:%S')}] {cambios.summary()}", flush=True)

    m = Monitor(lambda: snapshot(W._store), refrescar, on_alerta=alerta, interval=max(30, a.interval))
    print(f"monitoring {a.workspace}: {len(tareas)} task(s) every {m.interval}s"
          f"{' · ntfy on' if W._ntfy_topic() else ''} -- Ctrl+C to stop", flush=True)
    try:
        while True:
            c = m.cycle()
            if not c.has_changes():
                print(f"[{time.strftime('%H:%M:%S')}] no changes", flush=True)
            if a.once:
                return 0
            time.sleep(m.interval)
    except KeyboardInterrupt:
        print("\nstopped")
        return 0


def cmd_plugins(a):
    """User plugins: loaded transforms and failures (with the reason)."""
    print(f"plugin dir: {W.USER_PLUGINS_DIR}")
    cargados = [t for t in REGISTRO.all_transforms() if t.plugin]
    for t in cargados:
        print(f"  ✓ {t.name:28} {t.input:10} ({t.plugin})")
    for f, e in W._PLUGINS_FALLIDOS:
        print(f"  ✗ {f}: {e}")
    if not cargados and not W._PLUGINS_FALLIDOS:
        print("  (none) -- create one with: obsidian plugin new NAME")
    return 1 if W._PLUGINS_FALLIDOS else 0


def cmd_plugin_new(a):
    import re
    if not re.fullmatch(r'[a-z][a-z0-9_]{2,40}', a.name):
        return _err("name: lowercase letters, digits, _ (3-41 chars), starting with a letter")
    if REGISTRO.by_name(a.name):
        return _err(f"a transform named {a.name!r} already exists")
    destino = os.path.join(W.USER_PLUGINS_DIR, a.name + '.py')
    if os.path.exists(destino):
        return _err(f"{destino} already exists -- not overwriting")
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'plantillas', 'plugin.py'), encoding='utf-8') as f:
        texto = f.read().replace('__NOMBRE__', a.name)
    os.makedirs(W.USER_PLUGINS_DIR, mode=0o700, exist_ok=True)
    os.chmod(W.USER_PLUGINS_DIR, 0o700)
    fd = os.open(destino, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(texto)
    print(f"✓ {destino}\n  edit it (docs/PLUGINS.md), then: obsidian plugins")
    return 0


def cmd_playbooks(a):
    from core import playbooks
    for p in playbooks.todos():
        act = playbooks.activos(p)
        print(f"  {p['name']:18} {p['input']:7} {len(p['steps']):2} steps{' [user]' if p['user'] else ''}"
              f"{' [ACTIVE: ' + ', '.join(act) + ']' if act else ''}\n      {p['description']}")
    return 0


def cmd_playbook(a):
    """Runs a playbook (built-in or ~/.obsidian/playbooks.yaml) on a seed."""
    from core import playbooks
    from core.transforms import Machine, Runner
    pb = playbooks.buscar(a.name)
    if not pb:
        return _err(f"unknown playbook: {a.name} (see: obsidian playbooks)")
    a.type = pb['input']
    if (msg := _preparar(a)):
        return _err(msg)
    act = playbooks.activos(pb)
    if act and not a.activo:
        return _err(f"{a.name} runs ACTIVE steps ({', '.join(act)}) -- add --active, only on authorized targets")
    store = _store(a.workspace)
    seed = store.find(pb['input'], a.value) or store.sembrar(pb['input'], a.value)
    produced = Runner(store).run_machine(Machine(name=pb['name'], steps=tuple(pb['steps'])), seed)
    _save(a.workspace, store)
    for b in store.bloqueados:
        print(f"  NOT run {b['tool']} on {b['target']}: out of scope: {b['reason']}")
    print(f"✓ playbook {pb['name']} → +{len(produced)} entity(ies) (total {len(store)})")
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
    p.add_argument('--version', action='version', version=f'OBSIDIAN {VERSION}')
    sub = p.add_subparsers(dest='cmd', required=True)

    s = sub.add_parser('search', help='search text in ALL saved cases')
    s.add_argument('text')
    s.set_defaults(fn=cmd_search)

    s = sub.add_parser('query', help='free query on Shodan / Netlas, e.g. query shodan \'org:"X" port:22\'')
    s.add_argument('engine', choices=['shodan', 'netlas']); s.add_argument('query')
    s.add_argument('--page', type=int, default=1)
    s.add_argument('-w', '--workspace', help='add the hits to this case')
    s.set_defaults(fn=cmd_query)

    s = sub.add_parser('password', help='check the strength of a password (asked for, never in argv)')
    s.add_argument('--online', action='store_true', help='also ask Have I Been Pwned (only 5 hash characters leave)')
    s.set_defaults(fn=cmd_password)

    s = sub.add_parser('phishing', help='phishing exposure of a case and how to close it')
    s.add_argument('-w', '--workspace', required=True)
    s.set_defaults(fn=cmd_phishing)

    s = sub.add_parser('transforms', help='list transforms of a type (no type: list the types)')
    s.add_argument('type', nargs='?')
    s.set_defaults(fn=cmd_transforms)

    s = sub.add_parser('run', help='run a transform')
    s.add_argument('type'); s.add_argument('value'); s.add_argument('transform')
    s.add_argument('-w', '--workspace')
    s.add_argument('--out-of-scope', metavar='REASON', help='run it even if the case scope does not allow it (the reason is logged)')
    s.set_defaults(fn=cmd_run)

    s = sub.add_parser('import', help='import a Maltego (.mtgx/.graphml) or SpiderFoot (CSV/JSON) case')
    s.add_argument('file')
    s.add_argument('-w', '--workspace', required=True)
    s.set_defaults(fn=cmd_import)

    s = sub.add_parser('recon', help='run all applicable transforms')
    s.add_argument('type'); s.add_argument('value')
    s.add_argument('-w', '--workspace')
    s.add_argument('--with-keys', action='store_true', help='include transforms that require a key')
    s.add_argument('--pasivo', '--passive', action='store_true',
                   help='(default) only third-party sources: the target is never contacted')
    s.add_argument('--contacto', '--contact', action='store_true',
                   help='also light visits to the target (HTTP probe, TLS, headers, screenshot) -- no scans')
    s.add_argument('--activo', '--active', action='store_true',
                   help='also run active scans (nmap, nuclei, sensitive paths) -- only on targets you are authorized to test')
    s.add_argument('--depth', type=int, default=1, help='chain recon N hops over new in-scope entities (1-4)')
    s.add_argument('--budget', type=int, default=80, help='max transforms in total (default 80)')
    s.set_defaults(fn=cmd_recon)

    s = sub.add_parser('scope', help='what you are authorized to contact in a case (optional), and the log of what you did contact')
    s.add_argument('-w', '--workspace', required=True)
    s.add_argument('--allow', nargs='+', metavar='X', help='host, *.host, IP, network or range: acme.com is ONLY that host')
    s.add_argument('--exclude', nargs='+', metavar='X', help='never contact this (wins over --allow; a host drags what hangs from it)')
    s.add_argument('--file', help='one entry per line; "!" in front = excluded, "#" = comment')
    s.add_argument('--remove', nargs='+', metavar='X', help='take entries out of the scope')
    s.add_argument('--clear', action='store_true', help='remove the scope: nothing is blocked any more')
    s.add_argument('--check', nargs='+', metavar='X', help='may I contact this? exit code 1 = no')
    s.add_argument('--log', action='store_true', help='everything that contacted a target, with times')
    s.add_argument('--json', action='store_true')
    s.set_defaults(fn=cmd_scope)

    s = sub.add_parser('mirror', help='how true the case is: independent sources, what falls if a datum is false, contradictions')
    s.add_argument('-w', '--workspace', required=True)
    g = s.add_mutually_exclusive_group()
    g.add_argument('--breaks', metavar='VALUE', help='what falls if this datum is false')
    g.add_argument('--without', metavar='SOURCE', help='what falls without this source, e.g. "Shodan"')
    g.add_argument('--strengthen', metavar='N', type=int, nargs='?', const=20,
                   help='run up to N (20) next tests, one by one, without contacting the target')
    s.add_argument('--json', action='store_true')
    s.set_defaults(fn=cmd_mirror)

    s = sub.add_parser('map', help='the case by place: what lives where, how certain it is, who it depends on')
    s.add_argument('-w', '--workspace', required=True)
    s.add_argument('--json', action='store_true')
    s.set_defaults(fn=cmd_map)

    s = sub.add_parser('insights', help='what the graph says: convergences, hubs, next moves')
    s.add_argument('-w', '--workspace', required=True)
    s.set_defaults(fn=cmd_insights)

    s = sub.add_parser('report', help='generate HTML report of a workspace')
    s.add_argument('-w', '--workspace', required=True)
    s.add_argument('-o', '--output')
    s.add_argument('--no-graph', action='store_true')
    s.set_defaults(fn=cmd_report)

    s = sub.add_parser('export', help='export a workspace (json / csv / obsidian vault / mtgx / stix / misp / graphml)')
    s.add_argument('formato', choices=['json', 'csv', 'obsidian', 'mtgx', 'stix', 'misp', 'graphml'])
    s.add_argument('-w', '--workspace', required=True)
    s.add_argument('-o', '--output', help='file (json/csv) or folder (obsidian)')
    s.set_defaults(fn=cmd_export)

    s = sub.add_parser('findings', help='risk findings with MITRE ATT&CK + attack paths')
    s.add_argument('-w', '--workspace', required=True)
    s.add_argument('--json', action='store_true')
    s.set_defaults(fn=cmd_findings)

    s = sub.add_parser('identities', help='user/email/person groups that look like one person')
    s.add_argument('-w', '--workspace', required=True)
    s.add_argument('--link', type=int, metavar='N', help="tie group N under one person ('same identity' links)")
    s.set_defaults(fn=cmd_identities)

    s = sub.add_parser('rules', help='YAML correlation rules: list | check FILE | install FILE')
    s.add_argument('accion', choices=['list', 'check', 'install'])
    s.add_argument('file', nargs='?')
    s.set_defaults(fn=cmd_rules)

    s = sub.add_parser('monitor', help='watch a workspace in the foreground and alert on changes')
    s.add_argument('-w', '--workspace', required=True)
    s.add_argument('--interval', type=int, default=600, help='seconds between cycles (min 30)')
    s.add_argument('--once', action='store_true', help='one cycle and exit (cron-friendly)')
    s.set_defaults(fn=cmd_monitor)

    s = sub.add_parser('plugins', help='user plugins (~/.obsidian/plugins): loaded and failed')
    s.set_defaults(fn=cmd_plugins)

    s = sub.add_parser('plugin', help='plugin tools: new NAME')
    s.add_argument('accion', choices=['new'])
    s.add_argument('name')
    s.set_defaults(fn=cmd_plugin_new)

    s = sub.add_parser('playbooks', help='list playbooks (built-in + ~/.obsidian/playbooks.yaml)')
    s.set_defaults(fn=cmd_playbooks)

    s = sub.add_parser('playbook', help='run a playbook on a seed')
    s.add_argument('name'); s.add_argument('value')
    s.add_argument('-w', '--workspace')
    s.add_argument('--activo', '--active', action='store_true', help='allow its active steps (authorized targets only)')
    s.set_defaults(fn=cmd_playbook)

    s = sub.add_parser('workspaces', help='list the workspaces')
    s.set_defaults(fn=cmd_workspaces)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    W._load_user_rules()   # las reglas YAML del usuario valen igual en CLI que en la web
    W._load_user_playbooks()
    return args.fn(args)


if __name__ == '__main__':
    sys.exit(main())
