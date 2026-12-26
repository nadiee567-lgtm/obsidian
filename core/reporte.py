"""OBSIDIAN HTML report generator -- F7 step 93.

Takes a Store (typed model) + correlation findings and produces a SELF-CONTAINED
HTML report: risk summary, findings ordered by severity, entity inventory by type,
and the embedded graph (vis-network inline, no CDN).

PURE module: no Flask, no network. EVERY dynamic value (raw target data) goes
through html.escape -> same anti-XSS care as the rest of OBSIDIAN; a report also
opens in a browser."""
from __future__ import annotations
import html
import json
import datetime


def _js(obj):
    """JSON seguro dentro de <script>: '</script>' o U+2028 del objetivo no rompen el bloque."""
    return (json.dumps(obj).replace('<', '\\u003c').replace('>', '\\u003e')
            .replace('&', '\\u0026').replace('\u2028', '\\u2028').replace('\u2029', '\\u2029'))

from core.modelo import TYPES

_SEV_COLOR = {'critical': '#a86a70', 'high': '#b5895c', 'medium': '#a89a6a', 'low': '#6f8aa8'}
_SEV_ORDER = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}


def _e(v) -> str:
    """Escapes any target data before putting it into the HTML."""
    return html.escape(str(v), quote=True)


def _severity_summary(findings) -> dict:
    counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
    for h in findings:
        sev = getattr(h, 'severity', None)
        if sev in counts:
            counts[sev] += 1
    return counts


def _graph_data(store) -> tuple:
    """Nodes/edges for vis-network, with the same per-type color as /v2."""
    nodos, aristas = [], []
    for e in store.entities:
        color = TYPES.get(e.type, {}).get('color', '#8b8b98')
        nodos.append({'id': e.id, 'label': e.value, 'color': color, 'shape': 'dot',
                      'group': e.type})
    for r in store.relations:
        aristas.append({'from': r.source, 'to': r.target, 'label': r.label})
    return nodos, aristas


def generate_report(store, findings=None, score=0, meta=None, vis_js=None, contactos=(), tierra=None) -> str:
    """Returns the full report HTML.

    store   -- typed Store (source of entities/relations)
    findings -- list of Finding from correlacion.correlate() (or None)
    score     -- risk score 0-100 (correlacion.risk_score)
    meta      -- {'workspace','target','generado'} optional
    vis_js    -- vis-network.min.js content to embed (or None: no graph)
    contactos -- log of what contacted the target (core.alcance), oldest first
    tierra    -- GeoJSON coastlines for the map (or None: map without outlines)
    """
    findings = list(findings or [])
    findings.sort(key=lambda h: -_SEV_ORDER.get(getattr(h, 'severity', ''), 0))
    meta = meta or {}
    generado = meta.get('generado') or datetime.datetime.now().strftime('%Y-%m-%d %H:%M')
    ws = meta.get('workspace') or 'ephemeral'
    target = meta.get('target') or '—'
    counts = _severity_summary(findings)

    if score >= 70:   score_col = _SEV_COLOR['critical']
    elif score >= 40: score_col = _SEV_COLOR['high']
    elif score >= 15: score_col = _SEV_COLOR['medium']
    else:             score_col = _SEV_COLOR['low']

    from core.remediacion import para as remediacion_de
    from core.espejo import espejo, NIVELES
    from core.transforms import REGISTRO
    esp = espejo(store, REGISTRO, findings)

    def _firmeza(h):
        ns = [esp['entidades'][i]['nivel'] for i in getattr(h, 'entities', []) or [] if i in esp['entidades']]
        nivel = min(ns, key=NIVELES.index) if ns else None
        return f'<div class="rule">evidence: <b>{_e(nivel)}</b></div>' if nivel else ''

    def _evidencia(h):
        partes = []
        for eid in (getattr(h, 'entities', []) or [])[:5]:
            ent = store.get(eid)
            if ent is None:
                continue
            fuente = ', '.join(sorted(ent.sources)[:3]) or 'manual'
            partes.append(f'{_e(ent.type)} <b>{_e(ent.value)}</b> <span class="rule">via {_e(fuente)}</span>')
        resto = len(getattr(h, 'entities', []) or []) - len(partes)
        return '<br>'.join(partes) + (f'<br><span class="rule">+{resto} more</span>' if resto > 0 else '')

    if findings:
        rows = []
        for h in findings:
            sev = getattr(h, 'severity', 'low')
            col = _SEV_COLOR.get(sev, '#8b8b98')
            rows.append(
                f'<tr><td><span class="sev" style="background:{col}">{_e(sev)}</span></td>'
                f'<td class="rule">{_e(getattr(h, "rule", ""))}</td>'
                f'<td>{_e(getattr(h, "message", ""))}'
                f'<div class="fix"><b>Fix:</b> {_e(remediacion_de(getattr(h, "rule", "")))}</div></td>'
                f'<td class="rule">{_e(" ".join(getattr(h, "mitre", []) or []))}</td>'
                f'<td class="evid">{_evidencia(h)}{_firmeza(h)}</td></tr>')
        hallazgos_html = (
            '<table class="findings"><thead><tr><th>Severity</th><th>Rule</th>'
            '<th>Detail &amp; fix</th><th>ATT&amp;CK</th><th>Evidence</th></tr></thead><tbody>'
            + ''.join(rows) + '</tbody></table>')
    else:
        hallazgos_html = '<p class="vacio">No risks detected by the correlation engine.</p>'

    from core.ataque import rutas
    rts = rutas(findings)
    if rts:
        piezas = []
        for r in rts:
            col = _SEV_COLOR.get(r['severity'], '#8b8b98')
            pasos = ''.join(
                f'<li><b>{_e(p["stage"])}</b> — {_e("; ".join(p["findings"]))}'
                f'<br><span class="rule">{_e(", ".join(p["techniques"]))}</span></li>' for p in r['steps'])
            piezas.append(f'<div class="ruta"><span class="sev" style="background:{col}">{_e(r["severity"])}</span> '
                          f'<b>{_e(r["name"])}</b> · {r["stages_hit"]}/{r["stages_total"]} stages'
                          f'<ol>{pasos}</ol></div>')
        rutas_html = ('<p class="vacio">Pieces present together in this case -- a plausible chain, '
                      'not proof it was exploited.</p>' + ''.join(piezas))
    else:
        rutas_html = '<p class="vacio">No multi-step attack path assembled from the current findings.</p>'

    # resumen ejecutivo: para quien no va a leer la tabla
    graves = [h for h in findings if getattr(h, 'severity', '') in ('critical', 'high')]
    if findings:
        frases = [f'The assessment of <b>{_e(target)}</b> mapped <b>{len(store)}</b> assets and produced '
                  f'<b>{len(findings)}</b> finding(s): {counts.get("critical", 0)} critical, '
                  f'{counts.get("high", 0)} high, {counts.get("medium", 0)} medium, {counts.get("low", 0)} low '
                  f'(risk score {int(score)}/100).']
        if rts:
            r0 = rts[0]
            frases.append(f'The most serious attack path is <b>{_e(r0["name"])}</b> '
                          f'({r0["stages_hit"]}/{r0["stages_total"]} stages present).')
        if graves:
            frases.append('Fix first: ' + '; '.join(_e(getattr(h, 'message', '')) for h in graves[:3]) + '.')
        else:
            frases.append('No critical or high findings: the exposure is mostly hygiene.')
        resumen_html = '<p class="resumen">' + ' '.join(frases) + '</p>'
    else:
        resumen_html = '<p class="resumen">No risks were detected by the correlation engine on the collected data.</p>'

    # el espejo: cuanto se puede confiar en lo de arriba
    if esp['firmeza'] is None:
        espejo_html = '<p class="vacio">Nothing collected yet: there is nothing to weigh.</p>'
    else:
        f0 = max(esp['fuentes'], key=lambda x: x['caen'], default=None)
        partes = [f'<p class="resumen"><b>{esp["firmeza"]}%</b> of the {esp["total"]} collected data were seen directly '
                  'or come from two or more independent sources. '
                  + ', '.join(f'{n} {_e(k)}' for k, n in reversed(esp['niveles'].items()) if n) + '.'
                  + (f' Without <b>{_e(f0["fuente"])}</b>, {f0["caen"]} of them would have no support.' if f0 and f0['caen'] else '')
                  + '</p>']
        if esp['contradicciones']:
            partes.append('<p><b>Sources that contradict each other</b></p><ul>' + ''.join(
                f'<li>{_e(x["value"])} ({_e(x["que"])}): '
                + '; '.join(f'{_e(k)}: <b>{_e(v)}</b>' for k, v in x['dicen'].items()) + '</li>'
                for x in esp['contradicciones'][:20]) + '</ul>')
        if esp['claves']:
            partes.append('<p><b>Verify first</b> (if one of these is wrong, what hangs from it is unsupported)</p><ul>' + ''.join(
                f'<li><span class="val">{_e(x["value"])}</span> <span class="rule">{_e(x["nivel"])}</span> '
                f'— {x["caen"]} depend on it</li>' for x in esp['claves'][:5]) + '</ul>')
        if esp['fallaron']:
            partes.append('<p><b>Did not answer</b> (missing data here is not proof of absence): ' + '; '.join(
                f'{_e(x["value"])}: {_e(", ".join(x["transforms"]))}' for x in esp['fallaron'][:10]) + '</p>')
        espejo_html = ''.join(partes)

    # alcance y actividad: que se autorizo, que se toco y cuando
    actividad_html = ''
    if store.alcance or contactos:
        from core.alcance import revision
        a = store.alcance
        partes = ['<h2>Scope and activity</h2>']
        if a:
            rev = revision(store, esp, contactos)
            partes.append(f'<p><b>Authorized:</b> {_e(", ".join(a["in"]) or "everything not excluded")}'
                          + (f'<br><b>Excluded:</b> {_e(", ".join(a["out"]))}' if a['out'] else '') + '</p>')
            sin = [x for x in rev['in'] if not x['touched']]
            partes.append(f'<p class="resumen">{len(rev["in"])} asset(s) in scope, {len(sin)} of them never contacted. '
                          f'{len(rev["unlisted"])} asset(s) related to the target are not in the scope'
                          f'{", " + str(len(rev["excluded"])) + " excluded" if rev["excluded"] else ""}.</p>')
        else:
            partes.append('<p class="vacio">No scope was set for this case.</p>')
        toques = [c for c in contactos if c['verdict'] not in ('blocked', 'scope')]
        saltos = sum(c['verdict'] == 'override' for c in toques)
        bloq = sum(c['verdict'] == 'blocked' for c in contactos)
        partes.append(f'<p>{len(toques)} contact(s) with the target'
                      f'{f", {saltos} out of scope by decision of the analyst" if saltos else ""}, {bloq} blocked by the scope.</p>')
        if contactos:
            muestra = contactos[-300:]
            if len(muestra) < len(contactos):
                partes.append(f'<p class="vacio">Last {len(muestra)} of {len(contactos)} rows; '
                              'the whole log: <code>obsidian scope -w CASE --log</code>.</p>')
            partes.append('<table class="findings"><thead><tr><th>Start</th><th>End</th><th>Tool</th><th>Target</th>'
                          '<th>Scope</th><th>Result</th></tr></thead><tbody>' + ''.join(
                f'<tr><td class="rule">{_e(c["ts"])}</td><td class="rule">{_e(c["ended"])}</td><td class="rule">{_e(c["tool"])}</td>'
                f'<td>{_e(c["target"])}</td><td>{_e(c["verdict"])}<div class="rule">{_e(c["note"])}</div></td>'
                f'<td class="rule">{_e(c["status"] or "did not finish")}</td></tr>' for c in muestra) + '</tbody></table>')
        actividad_html = ''.join(partes)

    # el mapa: donde vive el caso, de quien depende y que lugares no son de fiar
    from core import mapa
    m = mapa.proyectar(store, esp, findings)
    mapa_html = ''
    if m['sites']:
        r = mapa.resumen(store, m)
        lista = lambda xs: ', '.join(f'{_e(k)} ({n})' for k, n in xs[:8]) + (f' and {len(xs) - 8} more' if len(xs) > 8 else '')
        c = r['concentracion']
        partes = ['<h2>Where it is</h2>', mapa.svg(m, tierra), '<p class="resumen">']
        if r['paises']:
            partes.append(f'<b>Countries:</b> {lista(r["paises"])}.<br>')
        if r['proveedores']:
            partes.append(f'<b>Hosting and networks:</b> {lista(r["proveedores"])}.')
            if c['de'] >= 3 and c['pct'] >= 60:
                partes.append(f' <b>{c["pct"]}%</b> of the {c["de"]} public IPs with a known network depend on {_e(c["quien"])}: if it fails, they all fail.')
        partes.append('</p>')
        if r['dudosas']:
            partes.append('<p><b>Places not to trust</b></p><ul>' + ''.join(
                f'<li><span class="val">{_e(x["value"])}</span>: ' + '; '.join(
                    f'{_e(o["fuente"])} says {_e(o["ciudad"] or o["pais"] or "?")}' + (f' <b>(impossible: {_e(o["imposible"])})</b>' if o.get('imposible') else '')
                    for o in x['opiniones']) + '</li>' for x in r['dudosas'][:15]) + '</ul>')
        notas = ['An IP is placed by databases, at city level at best']
        if r['compartidas']:
            notas.append(f'{r["compartidas"]} (hollow) are shared by servers all over the world, so the point is not where the target is')
        if n := len(m['missing']) + len(m['unknown']):
            notas.append(f'{n} public IP(s) have no known place and are not drawn')
        partes.append(f'<p class="vacio">{"; ".join(notas)}.</p>')
        mapa_html = ''.join(partes)

    # plan: una fila por regla (no por entidad), por prioridad
    plan, vistas = [], set()
    for h in findings:
        regla = getattr(h, 'rule', '')
        if regla in vistas:
            continue
        vistas.add(regla)
        n = sum(1 for x in findings if getattr(x, 'rule', '') == regla)
        sev = getattr(h, 'severity', 'low')
        plazo = {'critical': 'now (24-72 h)', 'high': '1-2 weeks', 'medium': '30 days'}.get(sev, 'next cycle')
        plan.append(f'<tr><td><span class="sev" style="background:{_SEV_COLOR.get(sev, "#8b8b98")}">{_e(sev)}</span></td>'
                    f'<td>{_e(plazo)}</td><td class="rule">{_e(regla)} ×{n}</td><td>{_e(remediacion_de(regla))}</td></tr>')
    plan_html = ('<table class="findings"><thead><tr><th>Priority</th><th>When</th><th>Issue</th>'
                 '<th>Action</th></tr></thead><tbody>' + ''.join(plan) + '</tbody></table>') if plan else \
        '<p class="vacio">Nothing to remediate.</p>'

    bloques = []
    for type, info in TYPES.items():
        ents = store.of_type(type)
        if not ents:
            continue
        color = info['color']
        items = []
        for e in sorted(ents, key=lambda x: x.value):
            tags = ''.join(f'<span class="tag">{_e(t)}</span>' for t in sorted(e.tags))
            props = e.properties or {}
            extra = ''
            if props:
                pares = [f'{_e(k)}: {_e(str(v)[:80])}' for k, v in list(props.items())[:4]]
                extra = '<div class="props">' + ' · '.join(pares) + '</div>'
            fuentes = ', '.join(_e(o) for o in sorted(e.sources)) or '—'
            items.append(
                f'<li><span class="val">{_e(e.value)}</span> {tags}'
                f'<div class="source">sources: {fuentes}</div>{extra}</li>')
        bloques.append(
            f'<section class="type"><h3><span class="dot" style="background:{color}"></span>'
            f'{_e(info["label"])} <span class="cnt">{len(ents)}</span></h3>'
            f'<ul>{"".join(items)}</ul></section>')
    inventario_html = ''.join(bloques) or '<p class="vacio">No entities.</p>'

    if vis_js:
        nodos, aristas = _graph_data(store)
        grafo_html = f'''
  <h2>Relationship graph</h2>
  <div id="grafo"></div>
  <script>{vis_js}</script>
  <script>
    const _nodos = new vis.DataSet({_js(nodos)});
    const _aristas = new vis.DataSet({_js(aristas)});
    new vis.Network(document.getElementById('grafo'),
      {{nodes:_nodos, edges:_aristas}},
      {{physics:{{stabilization:true}}, nodes:{{font:{{color:'#c8c8d0',size:11}}}},
        edges:{{color:'#3a3a45',font:{{color:'#6a6a78',size:9}}}}}});
  </script>'''
    else:
        grafo_html = ''

    chips = ''.join(
        f'<span class="chip" style="border-color:{_SEV_COLOR[s]}">'
        f'<b style="color:{_SEV_COLOR[s]}">{counts[s]}</b> {s}</span>'
        for s in ('critical', 'high', 'medium', 'low'))

    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OBSIDIAN · Report · {_e(ws)}</title>
<style>
  :root{{--bg:#15171b;--panel:#1a1d22;--line:#2c313a;--txt:#c2c6cc;--muted:#767b85;--cyan:#6f9298;--amber:#a98b62}}  /* dry, matte */
  *{{border-radius:0 !important;box-shadow:none !important}}
  *{{box-sizing:border-box}} body{{margin:0;background:var(--bg);color:var(--txt);
    font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;padding:2rem;max-width:1000px;margin:auto}}
  h1{{font-size:1.5rem;margin:0 0 .2rem;letter-spacing:.05em}}
  h1 .sq{{display:inline-block;width:.85rem;height:.85rem;background:#4a5560;vertical-align:middle;margin-right:.5rem}}
  h2{{font-size:1.05rem;margin:2rem 0 .8rem;border-bottom:1px solid var(--line);padding-bottom:.4rem}}
  .meta{{color:var(--muted);font-size:.82rem;margin-bottom:1.5rem}} .meta b{{color:var(--txt)}}
  .score{{display:flex;align-items:center;gap:1rem;margin:1rem 0}}
  .score .barra{{flex:1;height:14px;background:var(--panel);border-radius:7px;overflow:hidden}}
  .score .fill{{height:100%;border-radius:7px}}
  .score .n{{font-family:ui-monospace,monospace;font-size:1.3rem;font-weight:700;min-width:5rem}}
  .chips{{display:flex;gap:.5rem;flex-wrap:wrap;margin:.8rem 0}}
  .chip{{border:1px solid var(--line);border-radius:12px;padding:.15rem .6rem;font-size:.78rem;color:var(--muted)}}
  table{{width:100%;border-collapse:collapse;font-size:.85rem}}
  th{{text-align:left;color:var(--muted);font-weight:600;padding:.4rem .6rem;border-bottom:1px solid var(--line);font-size:.75rem;text-transform:uppercase;letter-spacing:.04em}}
  td{{padding:.5rem .6rem;border-bottom:1px solid var(--line);vertical-align:top}}
  td.num,.num{{text-align:center;color:var(--muted);font-family:ui-monospace,monospace}}
  .rule{{font-family:ui-monospace,monospace;color:var(--cyan);font-size:.8rem}}
  .sev{{display:inline-block;padding:.1rem .5rem;border-radius:4px;color:#16161e;font-weight:700;font-size:.72rem;text-transform:uppercase}}
  .type{{margin:1.2rem 0}} .type h3{{font-size:.92rem;margin:0 0 .5rem;display:flex;align-items:center;gap:.5rem}}
  .type .dot{{width:.7rem;height:.7rem;border-radius:50%}} .type .cnt{{color:var(--muted);font-family:ui-monospace,monospace;font-size:.8rem}}
  .type ul{{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:.5rem}}
  .type li{{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:.6rem .7rem}}
  .val{{font-family:ui-monospace,monospace;color:var(--txt);word-break:break-all}}
  .tag{{display:inline-block;background:#2a2a36;color:var(--amber);border-radius:4px;padding:.02rem .4rem;font-size:.68rem;margin-left:.3rem}}
  .source,.props{{color:var(--muted);font-size:.72rem;margin-top:.3rem;word-break:break-all}}
  .vacio{{color:var(--muted);font-style:italic}}
  .resumen{{font-size:.95rem;line-height:1.55;max-width:70rem}} .fix{{margin-top:.3rem;color:var(--muted);font-size:.8rem}} .evid{{font-size:.75rem}}
  .ruta{{border-left:3px solid var(--line,#333);padding:.4rem .8rem;margin:.6rem 0}} .ruta ol{{margin:.3rem 0 0 1.2rem}} .ruta li{{margin:.2rem 0}}
  #grafo{{height:520px;background:var(--panel);border:1px solid var(--line);border-radius:10px;margin-top:.5rem}}
  footer{{margin-top:3rem;padding-top:1rem;border-top:1px solid var(--line);color:var(--muted);font-size:.78rem}}
  footer .lema{{color:var(--cyan);font-style:italic}}
  .toolbar{{display:flex;gap:.5rem;justify-content:flex-end;margin-bottom:1rem}}
  .toolbar button,.toolbar a{{background:var(--panel);color:var(--txt);border:1px solid var(--line);
    border-radius:6px;padding:.35rem .7rem;font-size:.8rem;cursor:pointer;text-decoration:none;font-family:inherit}}
  .toolbar button:hover,.toolbar a:hover{{border-color:var(--cyan);color:var(--cyan)}}
  @media print{{body{{background:#fff;color:#111;max-width:none}} .type li,.score .barra,#grafo{{background:#f4f4f6}}
    h2{{border-color:#ccc}} td,th{{border-color:#ddd}} #grafo{{display:none}} .no-print{{display:none}}}}
</style></head>
<body>
  <div class="toolbar no-print">
    <button onclick="window.print()">PDF</button>
    <a href="/api/v2/export/json" download>⬇ JSON</a>
    <a href="/api/v2/export/csv" download>⬇ CSV</a>
  </div>
  <h1><span class="sq"></span>OBSIDIAN — Reconnaissance report</h1>
  <div class="meta">Workspace: <b>{_e(ws)}</b> · Target: <b>{_e(target)}</b> ·
    Entities: <b>{len(store)}</b> · Generated: <b>{_e(generado)}</b></div>

  <h2>Risk summary</h2>
  <div class="score">
    <div class="n" style="color:{score_col}">{int(score)}/100</div>
    <div class="barra"><div class="fill" style="width:{max(0,min(100,int(score)))}%;background:{score_col}"></div></div>
  </div>
  <div class="chips">{chips}</div>

  <h2>Executive summary</h2>
  {resumen_html}

  <h2>How solid this is</h2>
  {espejo_html}

  <h2>Attack paths</h2>
  {rutas_html}

  <h2>Findings</h2>
  {hallazgos_html}

  <h2>Remediation plan</h2>
  {plan_html}

  {mapa_html}

  {actividad_html}

  <h2>Entity inventory</h2>
  {inventario_html}
  {grafo_html}

  <footer>
    Generated by <b>OBSIDIAN</b> · {_e(generado)}<br>
    <span class="lema">Security should not come at an exorbitant price.</span>
  </footer>
</body></html>'''
