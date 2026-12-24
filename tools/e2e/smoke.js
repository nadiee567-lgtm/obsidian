// OBSIDIAN — smoke test en navegador REAL (Chromium via Playwright).
// Atrapa la clase de bugs que el test client de Flask NO ve: reglas del navegador
// (Origin/Referrer, CSP, workers, iframes) y errores de JS en la UI.
// Uso: tools/e2e/run.sh   (levanta un server temporal en el puerto 8799)
const PW = process.env.PLAYWRIGHT_MODULE || 'playwright';
const { chromium } = require(PW);
const BASE = process.env.OBS_URL || 'http://127.0.0.1:8799';
const PASS = process.env.OBS_PASS || 'e2e-smoke';
const fallos = [];
const check = (ok, msg) => { console.log((ok ? '  ok   ' : '  FAIL ') + msg); if (!ok) fallos.push(msg); };

async function login(ctx) {
  const p = await ctx.newPage();
  const errs = [], bad = [];
  p.on('pageerror', e => errs.push('pageerror: ' + e.message));
  p.on('console', m => { if (m.type() === 'error') errs.push(m.text().slice(0, 200)); });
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

  console.log('# escritorio');
  const desk = await b.newContext({ viewport: { width: 1400, height: 850 } });
  const { p, errs, bad } = await login(desk);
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

  await p.fill('input[placeholder="example.com"]', 'example.com');
  await p.click('text=Add to graph'); await p.waitForTimeout(1500);
  check((await p.innerText('#filtros')).includes('domain'), 'agregar nodo al grafo');

  await p.click('#btnInsights'); await p.waitForTimeout(1200);
  const ins = await p.innerText('#insights');
  check(/NEXT MOVES/.test(ins) && ins.includes('example.com'), 'insights: sugiere example.com como siguiente jugada');
  await p.evaluate(() => network.selectNodes([])); await p.click('#btnCamino'); await p.waitForTimeout(400);
  check(/select exactly 2/.test(await p.innerText('#status')), 'path: pide 2 nodos si no hay seleccion');
  await p.click('#grafo'); await p.keyboard.press('/');
  check(await p.evaluate(() => document.activeElement.id) === 'buscar', 'atajo / enfoca la busqueda');
  await p.evaluate(() => reconNodo('ip', '127.0.0.1'));   // IP local: solo ports/deep_scan/ptr
  await p.waitForFunction(() => /recon 127\.0\.0\.1 done/.test(document.querySelector('#status').textContent), null, { timeout: 120000 }).catch(() => {});
  const st = await p.innerText('#status');
  check(/done/.test(st) && (await p.innerText('#filtros')).includes('port'), `recon 1-click con progreso en vivo (${st})`);

  await p.click('#btnMap'); await p.waitForTimeout(4000);
  for (const r of await p.$$('.wmlay')) { if (!(await r.getAttribute('class')).includes(' on')) { await r.click(); await p.waitForTimeout(250); } }
  await p.waitForTimeout(4000);
  const tv = await p.$('.wmtv'); if (tv) { await tv.click(); await p.waitForTimeout(1500); }
  const csp = errs.filter(e => /Content Security Policy/.test(e));
  check(csp.length === 0, `mapa (todas las capas) + Live TV sin violaciones CSP (${csp.length})` + (csp[0] ? ' -> ' + csp[0] : ''));
  const js = errs.filter(e => !/Content Security Policy/.test(e) && !/Failed to load resource/.test(e));
  check(js.length === 0, `sin errores JS (${js.length})` + (js[0] ? ' -> ' + js[0] : ''));
  const propios = [...new Set(bad)].filter(x => !/\/api\/v2\/map\//.test(x));   // feeds externos pueden fallar por red
  check(propios.length === 0, `sin HTTP >=400 propios (${propios.join(', ')})`);
  await desk.close();

  console.log('# movil (tactil)');
  const mov = await b.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  const m = await login(mov);
  await m.p.fill('input[placeholder="example.com"]', 'example.com');
  await m.p.tap('text=Add to graph'); await m.p.waitForTimeout(1500);
  const g = await (await m.p.$('#grafo')).boundingBox();
  await m.p.touchscreen.tap(g.x + g.width / 2, g.y + g.height / 2); await m.p.waitForTimeout(1000);
  check((await m.p.innerText('#detalle')).includes('MODULES'), 'tap en el nodo abre el detalle con modulos');
  const lbl = await m.p.$eval('#dock .dockbtn .lbl', x => getComputedStyle(x).display);
  check(lbl !== 'none', 'movil: etiquetas del dock visibles');
  await mov.close();

  await b.close();
  console.log(fallos.length ? `\n${fallos.length} FALLO(S)` : '\nTODO OK');
  process.exit(fallos.length ? 1 : 0);
})().catch(e => { console.error('ERROR', e); process.exit(2); });
