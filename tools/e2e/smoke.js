// OBSIDIAN — smoke test en navegador REAL (Chromium via Playwright).
// Atrapa la clase de bugs que el test client de Flask NO ve: reglas del navegador
// (Origin/Referrer, CSP, workers, iframes) y errores de JS en la UI.
// Uso: tools/e2e/run.sh   (levanta un server temporal en el puerto 8799)
const PW = process.env.PLAYWRIGHT_MODULE || 'playwright';
const { chromium } = require(PW);
const BASE = process.env.OBS_URL || 'http://127.0.0.1:8799';
const PASS = process.env.OBS_PASS || 'e2e-smoke';
const PARTE = process.env.OBS_PARTE || 'todo', toca = x => PARTE === 'todo' || PARTE === x;   // run.sh corre las 4 partes a la vez
const fallos = [];
const T0 = Date.now();
const check = (ok, msg) => { console.log((ok ? '  ok   ' : '  FAIL ') + ((Date.now() - T0) / 1000).toFixed(0).padStart(3) + 's ' + msg); if (!ok) fallos.push(msg); };

async function login(ctx) {
  ctx.setDefaultTimeout(8000);   // un selector roto falla rapido, no a los 30 s
  const p = await ctx.newPage();
  const errs = [], bad = [];
  p.on('pageerror', e => errs.push('pageerror: ' + e.message));
  // 'Permissions policy violation' lo provoca a ratos el reproductor de YouTube embebido, no esta UI
  p.on('console', m => { if (m.type() === 'error' && !/^Permissions policy violation/.test(m.text())) errs.push(m.text().slice(0, 200)); });
  p.on('response', r => { if (r.status() >= 400) bad.push(r.request().method() + ' ' + r.status() + ' ' + new URL(r.url()).pathname); });
  let origin;
  p.on('request', r => { if (r.method() === 'POST' && r.url().endsWith('/login')) origin = r.headers()['origin']; });
  await p.goto(BASE + '/login');
  await p.fill('input[type=password]', PASS);
  await Promise.all([p.waitForNavigation(), p.press('input[type=password]', 'Enter')]);
  check(origin && origin !== 'null', `login manda Origin real (fue: ${origin})`);
  check(new URL(p.url()).pathname === '/v2', `login entra a /v2 (quedo en ${new URL(p.url()).pathname})`);
  await p.waitForTimeout(1500);
  return { p, errs, bad };
}

(async () => {
  const b = await chromium.launch({ args: ['--use-gl=swiftshader', '--ignore-gpu-blocklist'] });

  if (toca('paneles') || toca('grafo') || toca('recon') || toca('mapa')) {
  console.log('# escritorio: ' + PARTE);
  const desk = await b.newContext({ viewport: { width: 1400, height: 850 }, locale: 'en-US' });
  const { p, errs, bad } = await login(desk);
  if (toca('paneles')) {
  const dock = await p.$$eval('#dock .dockbtn', bs => bs.map(x => [x.id, x.tagName, x.getAttribute('aria-label')]));
  check(dock.length >= 12 && dock.every(([, t, a]) => t === 'BUTTON' && a), `dock: ${dock.length} <button> con aria-label`);
  const PANEL = { btnBrief: 'brief', btnStats: 'stats', btnPlaybooks: 'playbooks', btnRepeater: 'repeater', btnDiff: 'diff',
                  btnTriage: 'triage', btnOpsec: 'opsec', btnTerminal: 'terminal', btnMsf: 'msf', btnKeys: 'keys' };
  for (const [btn, panel] of Object.entries(PANEL)) {
    await p.focus('#' + btn); await p.keyboard.press('Enter'); await p.waitForTimeout(700);
    const vis = await p.evaluate(id => { const d = document.getElementById(id); return !!d && getComputedStyle(d).display !== 'none' && d.offsetHeight > 0; }, panel);
    check(vis, `teclado: Enter en ${btn} abre #${panel}`);
    await p.evaluate(id => { const d = document.getElementById(id); if (d) d.style.display = 'none'; }, panel);
  }
  check((await p.getAttribute('#btnOpsec', 'class')).includes('dockbtn'), 'el estado OPSEC no borra la clase del boton');

  }

  if (toca('grafo')) {
  await p.fill('input[placeholder="example.com"]', 'example.com');
  await p.click('text=Add to graph'); await p.waitForTimeout(1500);
  check((await p.innerText('#filtros')).includes('domain'), 'agregar nodo al grafo');

  await p.click('#btnInsights'); await p.waitForTimeout(1200);
  const ins = await p.innerText('#insights');
  check(/NEXT MOVES/.test(ins) && ins.includes('example.com'), 'insights: sugiere example.com como siguiente jugada');
  await p.evaluate(() => limpiarSel()); await p.click('#btnCamino'); await p.waitForTimeout(400);
  check(/select exactly 2/.test(await p.innerText('#status')), 'path: pide 2 nodos si no hay seleccion');
  await p.click('#grafo'); await p.keyboard.press('/');
  check(await p.evaluate(() => document.activeElement.id) === 'buscar', 'atajo / enfoca la busqueda');
  check(await p.evaluate(() => localStorage.getItem('reconPasivo') !== '0'), 'recon pasivo por defecto');
  // rutas de ataque + identidades: email filtrado + panel de login + usuario con el mismo nombre
  const ids = await p.evaluate(async () => {
    const post = (u, b) => fetch(u, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) }).then(r => r.json());
    const em = await post('/api/v2/entity', { type: 'email', value: 'ana_lopez@example.com' });
    const sub = await post('/api/v2/entity', { type: 'subdomain', value: 'login.example.com' });
    await post('/api/v2/entity', { type: 'user', value: 'ana_lopez' });
    await post('/api/v2/entity/tag', { id: em.id, tag: 'leaked' });
    await post('/api/v2/entity/tag', { id: sub.id, tag: 'login-panel' });
    await pintarGrafo(); await pintarHallazgos();
    return [em.id, sub.id];
  });
  check(ids.every(Boolean), 'API: crear entidades y etiquetarlas');
  check(/PATH[\s\S]*Leaked or hardcoded credentials/.test(await p.innerText('#hallazgos')), 'hallazgos: fila PATH de ruta de ataque');
  await p.click('#btnInsights'); await p.waitForTimeout(1200);
  check(/IDENTITIES[\s\S]*ana_lopez/.test(await p.innerText('#insights')), 'insights: grupo de identidad ana_lopez');
  await p.click('#btnPlaybooks'); await p.waitForTimeout(800);
  const pb = await p.innerText('#playbooks');
  check(/bug_bounty[\s\S]*ACTIVE/.test(pb) && /YOUR PLAYBOOKS/.test(pb), 'playbooks: integrados nuevos, ACTIVE marcado, editor YAML');
  await p.click('#pbCerrar');

  // el espejo: respuesta simulada (el calculo lo prueba pytest); aqui, dibujar, romper un dato, una fuente y reparar
  await p.route('**/api/v2/mirror', async r => { const d = await (await r.fetch()).json(), x = { id: ids[1], type: 'subdomain', value: 'login.example.com', caen: 1 };
    Object.assign(d, { firmeza: 50, total: 2, niveles: { corroborated: 1, guess: 1 }, claves: [{ ...x, nivel: 'corroborated' }], fuentes: [{ fuente: 'Certificate Transparency', datos: 2, caen: 1 }] });
    d.entidades[ids[1]] = { nivel: 'corroborated', propio: 'corroborated', voces: 2, caen: 1 }; d.entidades[ids[0]] = { nivel: 'guess', propio: 'guess', voces: 1, caen: 0 }; await r.fulfill({ json: d }); });
  await p.route('**/api/v2/mirror/fracture*', r => r.fulfill({ json: { caen: [ids[0]], quedan: 2, por_tipo: { email: 1 } } }));
  await p.evaluate(() => document.activeElement.blur()); await p.keyboard.press('m'); await p.waitForTimeout(700);
  check(/50%[\s\S]*corroborated 1[\s\S]*HOLDS UP THE CASE/.test(await p.innerText('#espejo')), 'espejo: firmeza, niveles y lo que sostiene el caso');
  const op = () => p.evaluate(id => nodes.get(id).opacity, ids[0]), firme = await op();
  for (const t of ['⚡ break', '⚡ without it']) {
    await p.click(`#espejo button:has-text("${t}")`); await p.waitForTimeout(900);
    check((await op()) < firme && /1 fall, 2 stand/.test(await p.innerText('#status')), `espejo: ${t} apaga lo que cae`);
    await p.keyboard.press('Escape'); await p.waitForTimeout(300); check((await op()) === firme, 'espejo: Esc repara');
  }
  await p.keyboard.press('m'); await p.waitForTimeout(700);
  check(await p.isHidden('#cardEspejo') && (await op()) === 1, 'espejo: al cerrarlo el grafo vuelve a la normalidad');

  // el alcance: sin caso guardado se dice; con el, API simulada (no crea casos en el HOME real; las reglas las prueba pytest)
  await p.click('#btnAlcance'); await p.waitForTimeout(500);
  check(/create a workspace first/.test(await p.innerText('#status')) && await p.isHidden('#cardAlcance'), 'alcance: en el caso efimero pide crear uno');
  bad.splice(0, bad.length, ...bad.filter(x => x !== 'GET 400 /api/v2/scope'));   // ese 400 es a proposito
  let alc = null; const filas = [];
  await p.route('**/api/v2/scope', async r => { if (r.request().method() === 'POST') { const d = r.request().postDataJSON(), i = d.in.filter(Boolean);
      if (i.includes('no es un host')) return r.fulfill({ status: 200, contentType: 'text/plain', body: 'x' });
      alc = i.length ? { in: i, out: d.out.filter(Boolean) } : null; }
    await r.fulfill({ json: { scope: alc, review: alc && { in: [], excluded: [], unlisted: [{ id: ids[1], type: 'subdomain', value: 'login.example.com', nivel: 'guess', touched: false }] }, contacts: filas, total_contacts: filas.length } }); });
  await p.route('**/api/v2/run', async r => { const d = r.request().postDataJSON(), m = d.out_of_scope_reason;
    filas.unshift({ ts: '2026-01-01T00:00:00+00:00', tool: d.transform, target: d.value, verdict: m ? 'override' : 'blocked', note: m || '', status: m ? 'ok' : 'not run', ended: 'x' });
    await r.fulfill({ json: m ? { produced: [], status: 'empty', total_entities: 2 } : { produced: [], status: 'blocked', error: 'out of scope: 198.51.100.9 is not in the scope' } }); });
  await p.click('#btnAlcance'); await p.waitForSelector('#alcIn');
  check(/No scope: nothing is blocked/.test(await p.innerText('#alcance')), 'alcance: sin alcance no se bloquea nada');
  await p.fill('#alcIn', 'no es un host'); await p.click('#alcGuardar'); await p.waitForTimeout(400);
  check(/scope not saved/.test(await p.innerText('#status')) && await p.inputValue('#alcIn') === 'no es un host', 'alcance: si no se guarda se dice y no se pierde lo escrito');
  await p.fill('#alcIn', '203.0.113.0/24'); await p.click('#alcGuardar'); await p.waitForTimeout(400);
  check(/NOT IN THE SCOPE[\s\S]*login\.example\.com/.test(await p.innerText('#alcance')), 'alcance: activos fuera, con su respaldo');
  await p.fill('#alcOut', 'a medio escribir'); await p.evaluate(() => correr('ip', '198.51.100.9', 'ports')); await p.waitForTimeout(500);
  check(/198\.51\.100\.9 is not in the scope/.test(await p.innerText('#alcance .bloq')) && await p.inputValue('#alcOut') === 'a medio escribir', 'alcance: lo bloqueado dice por que y no borra lo que escribes');
  await p.click('#alcance .bloq button'); check(/write a reason/.test(await p.innerText('#status')) && filas.length === 1, 'alcance: saltarselo pide un motivo');
  await p.fill('#alcance .bloq input', 'permiso por correo'); await p.click('#alcance .bloq button'); await p.waitForTimeout(900);
  check(/override[\s\S]*permiso por correo/.test(await p.innerText('#alcance')), 'alcance: con motivo corre y queda en el registro');
  await p.click('#btnAlcance'); check(await p.isHidden('#cardAlcance'), 'alcance: se cierra');
  await p.unroute('**/api/v2/scope'); await p.unroute('**/api/v2/run');

  // edicion manual del grafo: enlazar 2 nodos y borrar uno (doble confirmacion, sin dialogos)
  const par = await p.evaluate(() => { const ids = nodes.getIds().slice(0, 2); seleccionar(ids); return ids; });
  const antes = await p.evaluate(() => edges.length);
  await p.click('#btnEnlazar'); await p.waitForTimeout(800);
  check((await p.evaluate(() => edges.length)) === antes + 1, 'enlazar 2 nodos a mano');
  await p.evaluate(id => seleccionar([id]), par[1]);
  await p.click('#btnBorrar'); await p.waitForTimeout(700);
  const borrado = await p.evaluate(id => nodes.get(id) === null, par[1]);
  await p.evaluate(() => document.activeElement.blur()); await p.keyboard.press('Control+z'); await p.waitForTimeout(700);
  const vuelve = await p.evaluate(id => nodes.get(id) !== null, par[1]);
  check(borrado && vuelve && (await p.evaluate(() => edges.length)) === antes + 1, 'borrar nodo y Ctrl+Z: vuelve con sus enlaces');
  await p.keyboard.press('Control+Shift+z'); await p.waitForTimeout(700);
  check(await p.evaluate(id => nodes.get(id) === null, par[1]) && await p.isDisabled('#btnRehacer'), 'Ctrl+Shift+Z rehace');
  await p.click('#btnDeshacer'); await p.waitForTimeout(700);

  // seleccion en caja, tabla y acomodos
  await p.evaluate(() => { limpiarSel(); network.fit({ animation: false }); }); await p.waitForTimeout(200);
  await p.locator('#grafo').scrollIntoViewIfNeeded();
  const gb = await (await p.$('#grafo')).boundingBox(), vista = await p.evaluate(() => network.getViewPosition());
  await p.keyboard.down('Shift'); await p.mouse.move(gb.x + 3, gb.y + 3); await p.mouse.down();
  await p.mouse.move(gb.x + gb.width - 3, gb.y + gb.height - 3, { steps: 5 }); await p.mouse.up(); await p.keyboard.up('Shift');
  const caja = await p.evaluate(v => [SEL.size, nodes.length, network.getSelectedNodes().length, Math.abs(network.getViewPosition().x - v.x) < 1, !document.querySelector('.cajasel')], vista);
  check(caja[0] === caja[1] && caja[2] === caja[1] && caja[3] && caja[4], `Shift+arrastrar selecciona sin mover el lienzo (${caja})`);
  await p.click('#lote >> text=interesting'); await p.waitForTimeout(900);
  check(await p.evaluate(() => Object.values(entMap).every(e => e.tags.includes('interesting'))), 'etiquetar toda la seleccion');
  await p.keyboard.press('Control+z'); await p.waitForTimeout(700);
  check(await p.evaluate(() => !Object.values(entMap).some(e => e.tags.includes('interesting'))), 'un solo Ctrl+Z quita la etiqueta a todos');
  await p.evaluate(() => limpiarSel()); await p.keyboard.press('t'); await p.waitForTimeout(300);
  const tab = () => p.$$eval('#tabla tbody tr', rs => rs.map(r => r.cells[2].textContent));
  check((await tab()).length === await p.evaluate(() => nodes.length), 'tabla: una fila por entidad');
  await p.click('#tabla th button:has-text("value")'); const asc = await tab();
  await p.click('#tabla th button:has-text("value")'); const desc = await tab();
  check(asc.join() === [...desc].reverse().join() && await p.getAttribute('#tabla th[aria-sort]', 'aria-sort') === 'descending', 'tabla: ordenar por columna');
  await p.fill('#buscar', 'ana_lopez'); check((await tab()).every(v => v.includes('ana_lopez')) && (await tab()).length === 2, 'tabla: filtrar mientras se escribe');
  await p.click('#tabla thead input'); check(await p.evaluate(() => SEL.size) === 2 && await p.isVisible('#lote'), 'tabla: seleccionar lo filtrado');
  await p.fill('#buscar', ''); await p.click('#btnTabla');
  check(await p.evaluate(() => network.getSelectedNodes().length) === 2 && await p.isVisible('#grafo'), 'la seleccion de la tabla queda en el grafo');
  await p.evaluate(() => limpiarSel());
  for (const l of ['tree', 'radial', 'type']) {
    await p.selectOption('#selLayout', l); await p.waitForTimeout(300);
    const m = await p.evaluate(() => { const v = Object.values(network.getPositions()); let d = Infinity;
      v.forEach((a, i) => v.forEach((b, j) => { if (j > i) d = Math.min(d, Math.hypot(a.x - b.x, a.y - b.y)); })); return Math.round(d); });
    check(m >= 45, `acomodo ${l}: ningun nodo encima de otro (distancia minima ${m})`);
    if (process.env.OBS_SHOTS) await p.screenshot({ path: `${process.env.OBS_SHOTS}/${l}.png` });
  }
  await p.selectOption('#selLayout', 'force'); await p.waitForTimeout(3300);

  // casos simultaneos: API interceptada para no crear casos en el HOME real
  const p2 = await desk.newPage(); const vistos = [];
  const fake = async pg => { await pg.route('**/api/v2/workspaces', r => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ workspaces: ['uno', 'dos'], active: null }) }));
    await pg.route('**/api/v2/workspaces/open', r => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, active: JSON.parse(r.request().postData()).name }) }));
    await pg.route('**/api/v2/grafo', r => { vistos.push(r.request().headers()['x-obsidian-case']); r.fulfill({ status: 200, contentType: 'application/json', body: '{"entities":[],"relations":[]}' }); }); };
  await fake(p2); await p2.goto(BASE + '/v2'); await p2.waitForTimeout(800);
  await p2.selectOption('#wsSel', 'dos'); await p2.click('#btnAbrir'); await p2.waitForTimeout(500);
  check(vistos[0] === '~' && vistos.at(-1) === 'dos' && (await p2.title()).startsWith('dos') && await p.evaluate(() => CASO) === '~', `cada pestana manda su caso (${vistos})`);
  check(await p2.evaluate(() => conCaso('/v2/report')) === '/v2/report?case=dos', 'reporte y descargas llevan el caso');
  await p2.close();

  await p.click('#btnSearch'); await p.fill('#scQ', 'zz-no-existe-zz'); await p.press('#scQ', 'Enter'); await p.waitForTimeout(500);
  check(/no matches/.test(await p.innerText('#scCasosRes')), 'busqueda entre casos'); await p.click('#scCerrar');
  await p.click('#btnPhishing'); await p.waitForTimeout(400);
  check(/Phishing exposure \d+\/100/.test(await p.innerText('#iaResumen')), 'exposicion a phishing');
  await p.click('#btnToolsDock'); await p.waitForTimeout(400); await p.fill('#pwValor', '123456'); await p.press('#pwValor', 'Enter'); await p.waitForTimeout(400);
  check(/most common/.test(await p.innerText('#pwRes')) && await p.inputValue('#pwValor') === '', 'analizador de claves: responde y borra el campo');
  await p.click('#tvBack'); await p.waitForTimeout(300);

  await p.click('#btnPlaybooks'); await p.waitForTimeout(700);
  check(/built-in pack: \d{2}/.test(await p.innerText('#playbooks')), 'editor de reglas YAML carga (sin guardar: e2e usa el HOME real)');
  await p.click('#pbCerrar');
  await p.focus('#btnStats'); await p.keyboard.press('Enter'); await p.waitForTimeout(400); await p.keyboard.press('Escape');
  check(await p.evaluate(() => getComputedStyle(document.getElementById('stats')).display === 'none' && document.activeElement.id === 'btnStats'), 'Esc cierra el panel y devuelve el foco');
  await p.focus('#filtros .chip'); await p.keyboard.press('Enter');
  check(await p.evaluate(() => nodes.get().some(n => n.hidden)), 'filtro por tipo usable con teclado');
  await p.keyboard.press('Enter');

  // fallos simulados: la UI nunca debe presentarlos como exito
  const simular = async (ruta, status, obj, fn) => { await p.route(ruta, r => r.fulfill({ status, contentType: 'application/json', body: JSON.stringify(obj) })); await p.evaluate(fn); await p.unroute(ruta); return p.innerText('#status'); };
  const s1 = await simular('**/api/v2/entity/note', 418, { error: 'nota rota' }, () => guardarNota('x', 'y'));
  check(/NOT saved.*nota rota/.test(s1), `nota fallida se avisa (${s1})`);
  const s2 = await simular('**/api/v2/run', 200, { status: 'error', error: 'fuente caida' }, () => correrEn([Object.keys(entMap)[0]], 'rdap'));
  check(/0\/1.*fuente caida/.test(s2), `transform con status error no cuenta como ok (${s2})`);
  const s3 = await simular('**/api/v2/grafo', 418, { error: 'grafo roto' }, () => pintarGrafo());
  check(/not loaded.*grafo roto/.test(s3), `fallo al cargar el grafo se avisa (${s3})`);
  bad.splice(0, bad.length, ...bad.filter(x => !/ 418 /.test(x)));
  await p.evaluate(() => pintarGrafo());
  const ms = await p.evaluate(async () => {   // repintado en lote: 1 update por nodo tardaba minutos
    const real = window.fetch, N = 2000;
    const g = { entities: Array.from({ length: N }, (_, i) => ({ id: 'n' + i, type: 'ip', value: 'v' + i, properties: {} })),
                relations: Array.from({ length: N - 1 }, (_, i) => ({ id: 'r' + i, source: 'n' + (i >> 3), target: 'n' + (i + 1), label: 'x' })) };
    window.fetch = (u, o) => u === '/api/v2/grafo' ? Promise.resolve(new Response(JSON.stringify(g))) : real(u, o);
    await pintarGrafo(); const t = performance.now(); await pintarGrafo(); const dt = performance.now() - t;
    const seg = async f => { const x = performance.now(); await f(); return Math.round(performance.now() - x); };
    window._g = {};
    for (const l of ['tree', 'radial', 'type']) _g[l] = await seg(() => { _layout = l; reacomodar(); });
    _g.tabla = await seg(verTabla); _g.todo = await seg(() => document.querySelector('#tabla thead input').click());
    _g.sel = SEL.size; _g.filas = document.querySelectorAll('#tabla tbody tr').length; verTabla();
    irA('n1999'); _g.uno = [...SEL].join() + network.getSelectedNodes().join();   // estaba dentro de un grupo
    _agrupar = false; agruparHojas(N); _g.suelto = await seg(() => { _layout = 'radial'; reacomodar(); }); _agrupar = null; _layout = 'force'; limpiarSel();
    window.fetch = real; await pintarGrafo(); return Math.round(dt);
  });
  const gr = await p.evaluate(() => _g);
  check(gr.sel === 2000 && gr.filas === 500 && gr.uno === 'n1999n1999', `2000 nodos: seleccionar todo, tabla por tandas, abrir el grupo del nodo buscado (${JSON.stringify(gr)})`);
  check(['tree', 'radial', 'type', 'tabla', 'todo', 'suelto'].every(k => gr[k] < 2000), '2000 nodos: acomodos y tabla en menos de 2 s');
  check(ms < 3000, `repintar 2000 nodos sin congelar (${ms} ms)`);

  }

  if (toca('recon')) {
  // 127.0.0.2 = esta PC, pero solo con lo que escucha en 0.0.0.0 (menos puertos, nmap termina antes): perfil activo real (ports/deep_scan/ptr)
  await p.evaluate(() => { localStorage.setItem('reconPasivo', '0'); localStorage.setItem('reconSaltos', '1'); reconNodo('ip', '127.0.0.2'); });
  await p.waitForFunction(() => /recon 127\.0\.0\.2 done/.test(document.querySelector('#status').textContent), null, { timeout: 60000 }).catch(() => {});
  const st = await p.innerText('#status');
  check(/done/.test(st) && (await p.innerText('#filtros')).includes('port'), `recon 1-click con progreso en vivo (${st})`);
  }

  if (toca('mapa')) {
  await p.click('#btnMap'); await p.waitForTimeout(4000); await p.click('#wmLayHd');
  for (const r of await p.$$('.wmlay')) { if (!(await r.getAttribute('class')).includes(' on')) { await r.click(); await p.waitForTimeout(250); } }
  await p.waitForTimeout(4000);
  const m1 = await (async () => { await p.route('**/api/v2/map/layer/fires', r => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ points: [], error: 'fires: ReadTimeout' }) }));
    await p.evaluate(() => mapLoadLayer('fires')); await p.unroute('**/api/v2/map/layer/fires'); return p.innerText('#mapinfo'); })();
  check(/fires: not loaded.*ReadTimeout/.test(m1), 'mapa: capa caida se ve como error, no como 0');
  await p.click('#wmTabFeeds'); const tv = await p.$('.wmtv'); if (tv) { await tv.click(); await p.waitForTimeout(1500); }
  const csp = errs.filter(e => /Content Security Policy/.test(e));
  check(csp.length === 0, `mapa (todas las capas) + Live TV sin violaciones CSP (${csp.length})` + (csp[0] ? ' -> ' + csp[0] : ''));
  // el mapa y el grafo comparten la seleccion, en los dos sentidos
  await p.click('#wmTabCase');
  await p.evaluate(async () => { for (const value of ['48.8584,2.2945', '19.4326,-99.1332']) { await api('/api/v2/entity', jsonOpts({ type: 'place', value })); await new Promise(r => setTimeout(r, 1100)); } await pintarGrafo(); });   // en segundos distintos: la linea de tiempo los separa
  await p.waitForFunction(() => MAP_D && MAP_D.sites.length >= 2).catch(() => {});
  await p.waitForTimeout(1200);
  const en = (lon, lat) => p.evaluate(([x, y]) => { const k = MAP.project([x, y]), r = MAP.getCanvas().getBoundingClientRect(); return [k.x + r.left, k.y + r.top]; }, [lon, lat]);
  const sel = () => p.evaluate(() => [...SEL].map(i => entMap[i].value).sort().join(' '));
  await p.evaluate(() => { limpiarSel(); mapaEncuadrar(); }); await p.waitForTimeout(1000);
  await p.mouse.click(...await en(2.2945, 48.8584)); await p.waitForTimeout(600);
  check(await sel() === '48.85840,2.29450', `clic en el mapa selecciona en el grafo (${await sel()})`);
  await p.evaluate(() => irA(Object.values(entMap).find(e => e.value.startsWith('19.43')).id)); await p.waitForTimeout(500);
  check(await p.evaluate(() => sitioActual() && sitioActual().lat.toFixed(2)) === '19.43', 'clic en el grafo mueve el mapa');
  await p.click('#wm_area'); const [x1, y1] = await en(-110, 30), [x2, y2] = await en(-90, 10);
  await p.mouse.move(x1, y1); await p.mouse.down(); await p.mouse.move((x1 + x2) / 2, (y1 + y2) / 2); await p.mouse.move(x2, y2); await p.mouse.up(); await p.waitForTimeout(400);
  check(await sel() === '19.43260,-99.13320', `un recuadro en el mapa selecciona lo de dentro (${await sel()})`);
  await p.fill('#wmSol input[type=datetime-local]', '2024-06-21T23:00'); await p.click('#wmSol button'); await p.waitForTimeout(500);
  check(/night/.test(await p.innerText('#wmSolR')), 'sol: a las 23:00 dice que era de noche');
  await p.evaluate(() => mapaIrT(0)); const ocultos = await p.evaluate(() => nodes.get().filter(n => n.hidden).length);
  await p.focus('#wmClose'); await p.keyboard.press('Escape'); await p.waitForTimeout(400);
  check(ocultos > 0 && await p.evaluate(() => nodes.get().every(n => !n.hidden)), `la linea de tiempo esconde en el grafo (${ocultos}) y cerrar el mapa lo devuelve`);
  check(await p.evaluate(() => !document.getElementById('mapwrap').classList.contains('open') && document.activeElement.id === 'btnMap'), 'Esc cierra el mapa');
  }
  const js = errs.filter(e => !/Content Security Policy/.test(e) && !/Failed to load resource/.test(e));
  check(js.length === 0, `sin errores JS (${js.length})` + (js[0] ? ' -> ' + js[0] : ''));
  const propios = [...new Set(bad)].filter(x => !/\/api\/v2\/map\//.test(x));   // feeds externos pueden fallar por red
  check(propios.length === 0, `sin HTTP >=400 propios (${propios.join(', ')})`);
  await desk.close();
  }

  if (toca('paneles')) {
  console.log('# movil (tactil)');
  const mov = await b.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, locale: 'en-US' });
  const m = await login(mov);
  await m.p.fill('input[placeholder="example.com"]', 'example.com');
  await m.p.tap('text=Add to graph'); await m.p.waitForTimeout(1500);
  const g = await (await m.p.$('#grafo')).boundingBox();
  await m.p.touchscreen.tap(g.x + g.width / 2, g.y + g.height / 2); await m.p.waitForTimeout(1000);
  check((await m.p.innerText('#detalle')).includes('MODULES'), 'tap en el nodo abre el detalle con modulos');
  const lbl = await m.p.$eval('#dock .dockbtn .lbl', x => getComputedStyle(x).display);
  check(lbl !== 'none', 'movil: etiquetas del dock visibles');
  await mov.close();

  console.log('# español');
  const esp = await b.newContext({ viewport: { width: 1400, height: 850 }, locale: 'es-MX' });
  const e = await login(esp);
  check(/Agregar al grafo/.test(await e.p.innerText('#btnAgregar')) && await e.p.getAttribute('html', 'lang') === 'es', 'navegador en español: UI en español');
  await e.p.fill('#value', 'report.com'); await e.p.click('#btnAgregar'); await e.p.waitForTimeout(700);
  await e.p.evaluate(async () => { await fetch('/api/v2/entity', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ type: 'org', value: 'Tools' }) }); await pintarGrafo(); });
  await e.p.selectOption('#type', 'cve'); await e.p.fill('#value', 'cve-2021-44228'); await e.p.click('#btnAgregar'); await e.p.waitForTimeout(500);
  await e.p.click('#btnTabla');
  const filas = await e.p.$$eval('#tabla tbody tr', rs => rs.map(r => r.cells[1].textContent + ':' + r.cells[2].textContent));
  check(filas.includes('org:Tools') && filas.includes('cve:CVE-2021-44228') && filas.includes('domain:report.com'), `los datos del caso no se traducen (${filas})`);
  for (const id of ['btnSearch', 'btnStats', 'btnOpsec', 'btnKeys', 'btnPlaybooks', 'btnExports', 'btnTriage', 'btnDiff', 'btnBrief', 'btnMsf']) { await e.p.evaluate(x => document.getElementById(x).click(), id); await e.p.waitForTimeout(250); }
  if (process.env.OBS_SHOTS) { await e.p.keyboard.press('Escape'); await e.p.screenshot({ path: process.env.OBS_SHOTS + '/es.png' }); }
  check(e.errs.filter(x => !/Failed to load/.test(x)).length === 0, 'paneles en español sin errores JS' + (e.errs[0] || ''));
  await Promise.all([e.p.waitForNavigation(), e.p.selectOption('#selLang', 'en')]);
  check(/Add to graph/.test(await e.p.innerText('#btnAgregar')), 'selector: cambia a ingles');
  await esp.close();
  }

  await b.close();
  console.log(fallos.length ? `\n${fallos.length} FALLO(S)` : '\nTODO OK');
  process.exit(fallos.length ? 1 : 0);
})().catch(e => { console.error('ERROR', e); process.exit(2); });
