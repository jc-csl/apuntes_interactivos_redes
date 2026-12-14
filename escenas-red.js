'use strict';
/* ===== Escenas de Switch multicapa, RIP, OSPF y comparativa RIP-OSPF (usan engine.js) ===== */
const C2 = { gi: '#7acef4', fa: '#f0b443', se: '#f472b6', ok: '#3dcc9c', bad: '#ff7070', lsa: '#c084fc', gray: '#4b6680' };

function router(p, x, y, name, side) {
  const g = S('g', { transform: `translate(${x},${y})` }, p);
  const ring = S('circle', { r: 34, class: 'halo' }, g);
  S('circle', { r: 24, class: 'dev' }, g);
  S('path', { d: 'M-11,-6 H11 M5,-11 L11,-6 L5,-1 M11,6 H-11 M-5,1 L-11,6 L-5,11', fill: 'none', stroke: C2.gi, 'stroke-width': 2.2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }, g);
  const pos = side === 'r' ? { x: 34, y: 5, a: 'start' } : side === 'l' ? { x: -34, y: 5, a: 'end' } : { x: 0, y: 44, a: 'middle' };
  S('text', { x: pos.x, y: pos.y, class: 't halo', 'text-anchor': pos.a }, g, name);
  return { g, hl(on) { ring.style.opacity = on ? 1 : 0; } };
}
const txt = (p, x, y, s, cls, anchor) => S('text', { x, y, class: cls || 't', 'text-anchor': anchor || 'middle' }, p, s);
function line(p, a, b, col, w, dash) {
  const l = S('line', { x1: a[0], y1: a[1], x2: b[0], y2: b[1] }, p);
  l.style.stroke = col; l.style.strokeWidth = w; l.style.strokeLinecap = 'round';
  if (dash) l.style.strokeDasharray = dash;
  return l;
}
const mid = (a, b) => [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2];
const empty = g => { while (g.firstChild) g.firstChild.remove(); };

/* ---- transformación «2 equipos → 1 solo» (compartida por mls y mls2) ---- */
const clamp01 = v => Math.max(0, Math.min(1, v));
const scaleAt = (cx, cy, sc) => `translate(${cx},${cy}) scale(${Math.max(sc, .001)}) translate(${-cx},${-cy})`;
const backOut = q => 1 + 2.7 * (q - 1) ** 3 + 1.7 * (q - 1) ** 2; // aparece con un pequeño rebote
// fases de st.p: el router baja y se funde (0-.45) · desaparece el switch de capa 2 (.45-.65) · aparece el MLS (.65-1)
const morphPhases = p => [clamp01(p / .45), clamp01((p - .45) / .2), clamp01((p - .65) / .35), p > .65];
function morphKit(gT, mx, my, cx, cy) {
  const gMsg = S('g', {}, gT);
  const m1 = S('text', { x: mx, y: my, 'text-anchor': 'middle', class: 't halo', style: 'font-size:30px;font-weight:800' }, gMsg);
  const m2 = txt(gMsg, mx, my + 28, '', 't lg halo');
  return {
    gMsg,
    msg(a, b, col) { m1.textContent = a; m2.textContent = b; m1.style.fill = col; },
    async burst(A) {
      const r = S('circle', { cx, cy, r: 40, fill: 'none', stroke: C2.ok, 'stroke-width': 6 }, gT);
      await A.tween(0, 1, 1000, v => { r.setAttribute('r', 40 + 240 * v); r.style.opacity = 1 - v; });
      r.remove();
    }
  };
}
// los 2 equipos (router + switch de capa 2) se rodean de naranja; lo nuevo será verde
function markPair(r, rect, on) {
  r.g.querySelector('circle.halo').style.stroke = C2.fa; r.hl(on);
  rect.style.stroke = on ? C2.fa : ''; rect.style.strokeWidth = on ? 4 : '';
}
async function morphStep(c, A, before, after) {
  c.clear(); c.panel(0); c.st.p = 0; c.render();
  c.msg('2 equipos', before, C2.fa); c.mark(true);
  await A.fade(c.gMsg, 1, 500); await A.sleep(1400);
  c.mark(false);
  await A.tween(0, .65, 3200, v => { c.st.p = v; c.render(); });
  await A.fade(c.gMsg, 0, 300);
  c.msg('1 solo equipo', after, C2.ok);
  await Promise.all([A.tween(.65, 1, 1600, v => { c.st.p = v; c.render(); }), c.burst(A), A.fade(c.gMsg, 1, 900)]);
  c.glow();
}

/* ================= Switch multicapa: router-on-a-stick → MLS ================= */
SCENES.mls = {
  steps: [
    {
      t: 'Punto de partida: router-on-a-stick + salida a Internet',
      h: 'El switch <b>SW1</b> (capa 2) tiene la VLAN 10 y la VLAN 20. El router <b>R1</b> hace de puerta de enlace con dos <b>subinterfaces</b> (<code>Gi0/0.10</code>, <code>Gi0/0.20</code>) por un único <b>troncal</b>, y usa <b>otra interfaz</b> (<code>Gi0/1</code>) para salir al router de Internet.',
      run(c) { c.clear(); c.st.p = 0; c.panel(0); c.render(); }
    },
    {
      t: 'Entre VLAN: el paquete sube y baja por el troncal',
      h: 'PC10 → PC20: la trama sube etiquetada <b>VLAN 10</b>, R1 la enruta de <code>Gi0/0.10</code> a <code>Gi0/0.20</code> y la devuelve <b>por el mismo cable</b> etiquetada <b>VLAN 20</b>. El troncal se recorre dos veces.',
      async run(c, A) {
        c.clear();
        const k = c.pkt(COL.v10);
        await A.move(k.g, [c.P.p10, c.P.swL, c.P.sw], 900);
        await k.tag(A, 10);
        await A.move(k.g, [c.P.sw, c.P.r1], 900);
        c.s20.style.fontWeight = 800; await k.tag(A, null); k.color(COL.v20); await k.tag(A, 20);
        await A.move(k.g, [c.P.r1, c.P.sw], 900);
        await k.tag(A, null); c.s20.style.fontWeight = '';
        await A.move(k.g, [c.P.sw, c.P.swR, c.P.p20], 900);
      }
    },
    {
      t: 'Hacia Internet: sale por otra interfaz del router',
      h: 'PC10 → Internet: sube por el troncal hasta <code>Gi0/0.10</code> y R1 lo reenvía por <code>Gi0/1</code>, una interfaz <b>normal</b> (sin VLAN) hacia el router de salida.',
      async run(c, A) {
        c.clear();
        const k = c.pkt(COL.v10);
        await A.move(k.g, [c.P.p10, c.P.swL, c.P.sw], 900);
        await k.tag(A, 10);
        await A.move(k.g, [c.P.sw, c.P.r1], 900);
        await k.tag(A, null); k.color('#94a3b8');
        await A.move(k.g, [c.P.r1, c.P.isp], 900);
      }
    },
    {
      t: 'Transformación: de 2 equipos a 1 solo',
      h: 'El router <b>R1</b> y el switch <b>SW1</b> (<b>2 equipos</b>) se convierten en <b>1 solo</b>: el <b>switch multicapa</b>, que conmuta y además enruta. Desaparece el troncal. Las IP de las subinterfaces <code>Gi0/0.10</code> y <code>Gi0/0.20</code> pasan <b>tal cual</b> a las <b>SVI</b> <code>Vlan10</code> y <code>Vlan20</code>: siguen siendo el gateway de cada VLAN. La salida a Internet se mantiene en un puerto del propio switch.',
      run: (c, A) => morphStep(c, A, 'router R1 + switch SW1', 'switch multicapa: conmuta y enruta')
    },
    {
      t: 'Equivalencia de comandos',
      h: 'Cada subinterfaz <code>Gi0/0.10</code> pasa a ser <code>interface vlan 10</code> con la <b>misma IP</b> de gateway; ya no hace falta <code>encapsulation dot1Q</code>. Lo nuevo respecto a VLAN: <code>ip routing</code> (activa el enrutamiento), <code>interface vlan N</code> (SVI) y <code>no switchport</code> (puerto enrutado).',
      async run(c, A) { c.clear(); c.st.p = 1; c.render(); await c.panel(1, A); }
    },
    {
      t: 'Entre VLAN, sin salir del switch',
      h: 'PC10 → PC20: la trama entra por <code>Fa0/1</code> (VLAN 10), llega a la SVI <code>Vlan10</code>, el switch la <b>enruta internamente</b> a <code>Vlan20</code> y sale por <code>Fa0/2</code>. Sin troncal, sin etiquetas y más rápido. <b>Sin <code>ip routing</code> no pasaría.</b>',
      async run(c, A) {
        c.clear(); c.st.p = 1; c.render();
        const k = c.pkt(COL.v10);
        await A.move(k.g, [c.P.p10, c.P.swL, c.P.sw], 900);
        c.s10.style.fontWeight = 800; await A.sleep(400);
        c.s10.style.fontWeight = ''; c.s20.style.fontWeight = 800; k.color(COL.v20); await A.sleep(400);
        c.s20.style.fontWeight = '';
        await A.move(k.g, [c.P.sw, c.P.swR, c.P.p20], 900);
      }
    },
    {
      t: 'La salida a Internet: puerto enrutado (no switchport)',
      h: 'PC10 → Internet: el switch enruta de <code>Vlan10</code> a <code>Gi0/1</code>. Ese puerto ya no pertenece a ninguna VLAN: con <code>no switchport</code> se comporta como la interfaz de un router y lleva su propia IP (<code>10.0.0.1/30</code>). Para llegar a Internet, el switch usa una ruta por defecto hacia R-ISP.',
      async run(c, A) {
        c.clear(); c.st.p = 1; c.render();
        const k = c.pkt(COL.v10);
        await A.move(k.g, [c.P.p10, c.P.swL, c.P.sw], 900);
        k.color('#94a3b8'); c.ispLbl.style.fontWeight = 800;
        await A.move(k.g, [c.P.sw, c.P.isp], 1100);
      }
    }
  ],
  build(stage) {
    const svg = svgStage(stage, 1000, 560);
    const gL = S('g', {}, svg), gD = S('g', {}, svg), gT = S('g', {}, svg), gP = S('g', {}, svg);
    const P = { isp: [500, 60], r1: [500, 190], sw: [500, 340], swL: [440, 365], swR: [560, 365], p10: [360, 440], p20: [640, 440] };
    const ispLink = line(gL, [500, 84], [500, 166], C2.gi, 5);
    const trunk = line(gL, [500, 214], [500, 315], '#94a3b8', 9);
    const trunkLbl = txt(gL, 488, 275, 'troncal 802.1Q', 't sm halo', 'end');
    line(gL, P.swL, P.p10, COL.v10, 4); line(gL, P.swR, P.p20, COL.v20, 4);
    txt(gL, 372, 405, 'Fa0/1 · VLAN 10', 't xs halo', 'end').style.fill = COL.v10;
    txt(gL, 628, 405, 'Fa0/2 · VLAN 20', 't xs halo', 'start').style.fill = COL.v20;
    router(gD, 500, 60, 'R-ISP (Internet)', 'r');
    // antes: switch de capa 2 (gris) · después: switch multicapa (verde = lo nuevo)
    const swOld = S('g', {}, gD);
    const swRect = S('rect', { x: 390, y: 315, width: 220, height: 50, rx: 8, class: 'dev' }, swOld);
    txt(swOld, 500, 345, 'SW1 · switch capa 2', 't sm');
    const mls = S('g', {}, gD);
    S('rect', { x: 370, y: 308, width: 260, height: 64, rx: 10, fill: '#0f3b2e', stroke: C2.ok, 'stroke-width': 3 }, mls);
    txt(mls, 500, 346, 'MLS · switch multicapa', 't lg').style.fill = C2.ok;
    S('rect', { x: 452, y: 380, width: 96, height: 20, rx: 10, fill: C2.ok }, mls);
    txt(mls, 500, 394, 'ip routing', 't xs').style.fill = '#071a2c';
    const r1 = router(gD, 500, 190, 'R1', 'l');
    pc(gD, 360, 470, 'PC10', '192.168.10.10', COL.v10);
    pc(gD, 640, 470, 'PC20', '192.168.20.10', COL.v20);
    // IP de gateway: subinterfaces de R1 → SVI del MLS (misma IP)
    const gO = S('g', {}, gT), gN = S('g', {}, gT);
    const o10 = txt(gO, 540, 176, 'Gi0/0.10 · 192.168.10.1', 't lg mono halo', 'start'); o10.style.fill = COL.v10;
    const o20 = txt(gO, 540, 200, 'Gi0/0.20 · 192.168.20.1', 't lg mono halo', 'start'); o20.style.fill = COL.v20;
    const n10 = txt(gN, 636, 300, 'SVI Vlan10 · 192.168.10.1', 't lg mono halo', 'start'); n10.style.fill = C2.ok;
    txt(gN, 636, 316, 'antes Gi0/0.10 · misma IP', 't xs tm halo', 'start');
    const n20 = txt(gN, 636, 342, 'SVI Vlan20 · 192.168.20.1', 't lg mono halo', 'start'); n20.style.fill = C2.ok;
    txt(gN, 636, 358, 'antes Gi0/0.20 · misma IP', 't xs tm halo', 'start');
    const ispLbl = txt(gT, 512, 130, '', 't sm mono halo', 'start');
    const kit = morphKit(gT, 190, 236, 500, 340);
    const gM = S('g', { transform: 'translate(20,110)' }, gT);
    S('rect', { width: 420, height: 196, rx: 8, fill: '#0b2742', stroke: '#1d4566' }, gM);
    [['Router-on-a-stick', 'Switch multicapa', 't sm'],
     ['int g0/0.10', 'interface vlan 10', 't xs mono'],
     ['encapsulation dot1Q 10', '(no hace falta)', 't xs mono'],
     ['ip address …', 'misma IP', 't xs mono'],
     ['(el router ya enruta)', 'ip routing', 't xs mono'],
     ['int g0/1 + ip address', '+ no switchport', 't xs mono']
    ].forEach(([a, b, cls], i) => {
      txt(gM, 14, 30 + i * 30, a, cls, 'start');
      txt(gM, 228, 30 + i * 30, '→', 't sm').style.fill = C2.ok;
      txt(gM, 406, 30 + i * 30, b, cls, 'end').style.fill = i ? C2.ok : '';
    });
    const ctx = {
      P, ispLbl, ...kit, st: { p: 0 },
      render() {
        const [q1, q2, q3, big] = morphPhases(this.st.p);
        r1.g.setAttribute('transform', `translate(500,${190 + 150 * q1}) scale(${1 - .6 * q1})`);
        r1.g.style.opacity = 1 - q1;
        trunk.style.opacity = trunkLbl.style.opacity = 1 - q1;
        gO.setAttribute('transform', `translate(${96 * q1},${124 * q1})`);
        gO.style.opacity = 1 - q2;
        swOld.setAttribute('transform', scaleAt(500, 340, 1 - .7 * q2)); swOld.style.opacity = 1 - q2;
        mls.setAttribute('transform', scaleAt(500, 340, backOut(q3)));
        mls.style.opacity = gN.style.opacity = q3;
        ispLink.setAttribute('y2', lerp(166, 308, q1));
        ispLbl.setAttribute('y', lerp(130, 205, q1));
        ispLbl.textContent = big ? 'Gi0/1 · no switchport · 10.0.0.1/30' : 'Gi0/1 · 10.0.0.1/30';
        ispLbl.style.fill = big ? C2.ok : '';
        this.s10 = big ? n10 : o10; this.s20 = big ? n20 : o20;
        // en modo MLS el paquete no sube a R1: el punto de enrutamiento es el propio switch
        P.r1 = big ? P.sw : [500, 190];
      },
      mark(on) { markPair(r1, swRect, on); },
      glow() { n10.style.fontWeight = n20.style.fontWeight = 800; },
      async panel(on, A) { if (A) await A.fade(gM, on, 500); else gM.style.opacity = on; },
      pkt(col) { const k = packet(gP, col); k.pos(...P.p10); return k; },
      clear() { empty(gP); kit.gMsg.style.opacity = 0; this.mark(false); ispLbl.style.fontWeight = o10.style.fontWeight = o20.style.fontWeight = n10.style.fontWeight = n20.style.fontWeight = ''; }
    };
    ctx.render(); gM.style.opacity = 0;
    return ctx;
  }
};

/* ================= Dos switches: router-on-a-stick + troncal → MLS1 + MLS2 ================= */
SCENES.mls2 = {
  steps: [
    {
      t: 'Punto de partida: router-on-a-stick con dos switches',
      h: '<b>SW1</b> y <b>SW2</b> (capa 2) están unidos por un <b>troncal</b> que lleva las VLAN 10 y 20; la VLAN 99 (servidores) solo existe en SW1. <b>R1</b> es la puerta de enlace con tres <b>subinterfaces</b> (<code>.10</code>, <code>.20</code>, <code>.99</code>) por otro troncal, y sale a Internet por <code>Gi0/1</code>.',
      run(c) { c.clear(); c.st.p = 0; c.panel(0); c.render(); }
    },
    {
      t: 'PC3 (VLAN 20, en SW2) → PC1 (VLAN 10, en SW1)',
      h: 'La trama cruza el troncal SW2–SW1 etiquetada <b>VLAN 20</b>, sube por el troncal hasta R1, R1 la enruta de <code>.20</code> a <code>.10</code> y baja etiquetada <b>VLAN 10</b>. Dos troncales, y el de R1 se recorre dos veces.',
      async run(c, A) {
        c.clear();
        const k = c.pkt(COL.v20, c.P.p3);
        await A.move(k.g, [c.P.p3, c.P.sw2R, c.P.sw2], 800);
        await k.tag(A, 20);
        await A.move(k.g, [c.P.sw2, c.P.sw1], 1100);
        await A.move(k.g, [c.P.sw1, c.P.r1], 800);
        c.s[1].style.fontWeight = 800; await k.tag(A, null);
        c.s[1].style.fontWeight = ''; c.s[0].style.fontWeight = 800; k.color(COL.v10); await k.tag(A, 10); c.s[0].style.fontWeight = '';
        await A.move(k.g, [c.P.r1, c.P.sw1], 800);
        await k.tag(A, null);
        await A.move(k.g, [c.P.sw1, c.P.sw1L, c.P.p1], 800);
      }
    },
    {
      t: 'PC2 → Internet',
      h: 'PC2 (VLAN 10, en SW2): troncal SW2–SW1, troncal hasta <code>Gi0/0.10</code> de R1 y salida por <code>Gi0/1</code>, una interfaz normal sin VLAN.',
      async run(c, A) {
        c.clear();
        const k = c.pkt(COL.v10, c.P.p2);
        await A.move(k.g, [c.P.p2, c.P.sw2L, c.P.sw2], 800);
        await k.tag(A, 10);
        await A.move(k.g, [c.P.sw2, c.P.sw1, c.P.r1], 1500);
        await k.tag(A, null); k.color('#94a3b8');
        await A.move(k.g, [c.P.r1, c.P.isp], 800);
      }
    },
    {
      t: 'Transformación: R1 + SW1 → MLS1 (de 2 equipos a 1 solo)',
      h: 'El router <b>R1</b> y el switch <b>SW1</b> (<b>2 equipos</b>) se convierten en <b>1 solo</b>: <b>MLS1</b>, que conmuta y además enruta. Desaparece el troncal hacia el router. Las IP de las subinterfaces <code>.10</code>, <code>.20</code> y <code>.99</code> pasan <b>tal cual</b> a las <b>SVI</b> <code>Vlan10</code>, <code>Vlan20</code> y <code>Vlan99</code>. <b>SW2 no cambia</b>: sigue en capa 2 y llega a las puertas de enlace por el troncal. La salida a Internet se mantiene en un puerto <code>no switchport</code> de MLS1.',
      run: (c, A) => morphStep(c, A, 'router R1 + switch SW1', 'MLS1: conmuta y enruta')
    },
    {
      t: 'Equivalencia de comandos',
      h: 'En MLS1: <code>ip routing</code>, <code>interface vlan 10/20/99</code> con las mismas IP de gateway y <code>no switchport</code> en <code>Gi0/2</code>. En los dos: troncal con <code>switchport trunk encapsulation dot1q</code> + <code>switchport mode trunk</code>. La VLAN 20 debe existir en MLS1 aunque no tenga puertos allí: su SVI se activa por el troncal.',
      async run(c, A) { c.clear(); c.st.p = 1; c.render(); await c.panel(1, A); }
    },
    {
      t: 'PC3 → PC1: se enruta en MLS1',
      h: 'La trama cruza el troncal etiquetada <b>VLAN 20</b> hasta MLS1, que la enruta internamente de <code>Vlan20</code> a <code>Vlan10</code> y la entrega a PC1. Un troncal en vez de dos y sin ida y vuelta al router.',
      async run(c, A) {
        c.clear(); c.st.p = 1; c.render();
        const k = c.pkt(COL.v20, c.P.p3);
        await A.move(k.g, [c.P.p3, c.P.sw2R, c.P.sw2], 800);
        await k.tag(A, 20);
        await A.move(k.g, [c.P.sw2, c.P.sw1], 1100);
        await k.tag(A, null);
        c.s[1].style.fontWeight = 800; await A.sleep(400);
        c.s[1].style.fontWeight = ''; c.s[0].style.fontWeight = 800; k.color(COL.v10); await A.sleep(400); c.s[0].style.fontWeight = '';
        await A.move(k.g, [c.P.sw1, c.P.sw1L, c.P.p1], 800);
      }
    },
    {
      t: 'PC2 → Internet: troncal y puerto enrutado',
      h: 'PC2 llega por el troncal a la SVI <code>Vlan10</code> de MLS1, que enruta hacia <code>Gi0/2</code> (<code>no switchport</code>, <code>10.0.0.1/30</code>) con la ruta por defecto hacia el router de Internet.',
      async run(c, A) {
        c.clear(); c.st.p = 1; c.render();
        const k = c.pkt(COL.v10, c.P.p2);
        await A.move(k.g, [c.P.p2, c.P.sw2L, c.P.sw2], 800);
        await k.tag(A, 10);
        await A.move(k.g, [c.P.sw2, c.P.sw1], 1100);
        await k.tag(A, null); k.color('#94a3b8'); c.ispLbl.style.fontWeight = 800;
        await A.move(k.g, [c.P.sw1, c.P.isp], 1100);
      }
    }
  ],
  build(stage) {
    const svg = svgStage(stage, 1000, 560);
    const gL = S('g', {}, svg), gD = S('g', {}, svg), gT = S('g', {}, svg), gP = S('g', {}, svg);
    const P = { isp: [380, 50], r1: [380, 170], sw1: [380, 320], sw2: [760, 320], sw1L: [320, 345], sw1R: [440, 345], sw2L: [700, 345], sw2R: [820, 345],
      p1: [290, 440], p99: [470, 440], p2: [670, 440], p3: [850, 440] };
    const ispLink = line(gL, [380, 74], [380, 146], C2.gi, 5);
    const trunkR = line(gL, [380, 194], [380, 295], '#94a3b8', 9);
    const trunkRLbl = txt(gL, 368, 255, 'troncal', 't sm halo', 'end');
    line(gL, [480, 320], [660, 320], '#94a3b8', 9);
    txt(gL, 570, 306, 'troncal 802.1Q', 't sm halo');
    [[P.sw1L, P.p1, COL.v10, 'VLAN 10'], [P.sw1R, P.p99, COL.v99, 'VLAN 99'], [P.sw2L, P.p2, COL.v10, 'VLAN 10'], [P.sw2R, P.p3, COL.v20, 'VLAN 20']].forEach(([a, b, col, t]) => {
      line(gL, a, b, col, 4);
      const right = b[0] > a[0];
      txt(gL, (a[0] + b[0]) / 2 + (right ? 10 : -10), 398, t, 't xs halo', right ? 'start' : 'end').style.fill = col;
    });
    router(gD, 380, 50, 'Router de Internet', 'r');
    // antes: SW1 de capa 2 (gris) · después: MLS1 (verde = lo nuevo)
    const swOld = S('g', {}, gD);
    const sw1Rect = S('rect', { x: 280, y: 295, width: 200, height: 50, rx: 8, class: 'dev' }, swOld);
    txt(swOld, 380, 325, 'SW1 · capa 2', 't sm');
    const mls = S('g', {}, gD);
    S('rect', { x: 265, y: 288, width: 230, height: 64, rx: 10, fill: '#0f3b2e', stroke: C2.ok, 'stroke-width': 3 }, mls);
    txt(mls, 380, 326, 'MLS1 · multicapa', 't lg').style.fill = C2.ok;
    S('rect', { x: 332, y: 358, width: 96, height: 20, rx: 10, fill: C2.ok }, mls);
    txt(mls, 380, 372, 'ip routing', 't xs').style.fill = '#071a2c';
    S('rect', { x: 660, y: 295, width: 200, height: 50, rx: 8, class: 'dev' }, gD);
    const sw2Lbl = txt(gD, 760, 325, '', 't sm');
    const r1 = router(gD, 380, 170, 'R1', 'l');
    pc(gD, 290, 470, 'PC1', '192.168.10.11', COL.v10);
    pc(gD, 470, 470, 'SRV99', '192.168.99.10', COL.v99);
    pc(gD, 670, 470, 'PC2', '192.168.10.12', COL.v10);
    pc(gD, 850, 470, 'PC3', '192.168.20.12', COL.v20);
    // IP de gateway: subinterfaces de R1 → SVI de MLS1 (misma IP)
    const V = [[10, COL.v10], [20, COL.v20], [99, COL.v99]], gO = S('g', {}, gT), gN = S('g', {}, gT);
    const o = V.map(([v, col], i) => { const t = txt(gO, 420, 150 + i * 22, `Gi0/0.${v} · 192.168.${v}.1`, 't lg mono halo', 'start'); t.style.fill = col; return t; });
    const n = V.map(([v], i) => {
      const t = txt(gN, 560, 175 + i * 38, `SVI Vlan${v} · 192.168.${v}.1`, 't lg mono halo', 'start'); t.style.fill = C2.ok;
      txt(gN, 560, 191 + i * 38, `antes Gi0/0.${v} · misma IP`, 't xs tm halo', 'start');
      return t;
    });
    const ispLbl = txt(gT, 392, 112, '', 't sm mono halo', 'start');
    const kit = morphKit(gT, 150, 200, 380, 320);
    const gM = S('g', { transform: 'translate(20,96)' }, gT);
    S('rect', { width: 350, height: 178, rx: 8, fill: '#0b2742', stroke: '#1d4566' }, gM);
    [['R1 + SW1', 'MLS1', 't sm'], ['int g0/0.N', 'interface vlan N', 't xs mono'], ['encap dot1Q', '(no hace falta)', 't xs mono'],
     ['(R1 enruta)', 'ip routing', 't xs mono'], ['R1 Gi0/1', 'Gi0/2 no switchport', 't xs mono'], ['SW2', 'igual (capa 2)', 't xs mono']
    ].forEach(([a, b, cls], i) => {
      txt(gM, 12, 26 + i * 28, a, cls, 'start');
      txt(gM, 140, 26 + i * 28, '→', 't sm').style.fill = C2.ok;
      txt(gM, 338, 26 + i * 28, b, cls, 'end').style.fill = i ? C2.ok : '';
    });
    const ctx = {
      P, ispLbl, ...kit, st: { p: 0 },
      render() {
        const [q1, q2, q3, big] = morphPhases(this.st.p);
        r1.g.setAttribute('transform', `translate(380,${170 + 150 * q1}) scale(${1 - .6 * q1})`);
        r1.g.style.opacity = 1 - q1;
        trunkR.style.opacity = trunkRLbl.style.opacity = 1 - q1;
        gO.setAttribute('transform', `translate(${140 * q1},${25 * q1})`);
        gO.style.opacity = 1 - q2;
        swOld.setAttribute('transform', scaleAt(380, 320, 1 - .7 * q2)); swOld.style.opacity = 1 - q2;
        mls.setAttribute('transform', scaleAt(380, 320, backOut(q3)));
        mls.style.opacity = gN.style.opacity = q3;
        ispLink.setAttribute('y2', lerp(146, 288, q1));
        ispLbl.setAttribute('y', lerp(112, 140, q1));
        ispLbl.textContent = big ? 'Gi0/2 · no switchport · 10.0.0.1/30' : 'Gi0/1 · 10.0.0.1/30';
        ispLbl.style.fill = big ? C2.ok : '';
        sw2Lbl.textContent = big ? 'MLS2 · solo capa 2' : 'SW2 · capa 2';
        this.s = big ? n : o;
        // en modo MLS el paquete no sube a R1: el punto de enrutamiento es MLS1
        P.r1 = big ? P.sw1 : [380, 170];
      },
      mark(on) { markPair(r1, sw1Rect, on); },
      glow() { n.forEach(t => { t.style.fontWeight = 800; }); },
      async panel(on, A) { if (A) await A.fade(gM, on, 500); else gM.style.opacity = on; },
      pkt(col, at) { const k = packet(gP, col); k.pos(...at); return k; },
      clear() { empty(gP); kit.gMsg.style.opacity = 0; this.mark(false); [ispLbl, ...o, ...n].forEach(t => { t.style.fontWeight = ''; }); }
    };
    ctx.render(); gM.style.opacity = 0;
    return ctx;
  }
};

/* ================= RIP: vector distancia ================= */
SCENES['rip-vd'] = {
  steps: [
    {
      t: 'Al arrancar: cada router solo conoce sus redes conectadas',
      h: 'Cuatro routers en fila, cada uno con su LAN. Al principio la tabla solo tiene las redes <b>conectadas (C)</b>.',
      run(c) { c.clear(); c.st.r = 0; c.st.fail = 0; c.render(); }
    },
    {
      t: '1.ª actualización: cada router envía su tabla a sus vecinos',
      h: 'Cada <b>30 s</b> cada router manda <b>toda su tabla</b> a los vecinos directos (RIPv2: multicast <code>224.0.0.9</code>). Quien recibe una red le suma <b>1 salto</b>.',
      async run(c, A) { c.clear(); await c.update(A, 1); }
    },
    {
      t: '2.ª actualización: las redes llegan a 2 saltos',
      h: 'Los routers reenvían lo que aprendieron. Cada router solo sabe <b>a qué vecino</b> enviar y <b>a cuántos saltos</b> está la red: no conoce el mapa completo («enrutamiento por rumor»).',
      async run(c, A) { c.clear(); await c.update(A, 2); }
    },
    {
      t: '3.ª actualización: convergencia',
      h: 'Todos conocen todas las redes. La red ha <b>convergido</b>. Con muchos routers, esto tarda varios ciclos de 30 s: RIP converge despacio.',
      async run(c, A) { c.clear(); await c.update(A, 3); }
    },
    {
      t: 'Métrica = número de saltos (máximo 15)',
      h: 'Para llegar a 192.168.4.0, R1 cuenta los routers que atraviesa: <b>+1 por salto</b>. No le importa la velocidad de los enlaces. <b>16 saltos = inalcanzable</b>, por eso RIP solo sirve para redes pequeñas.',
      async run(c, A) {
        c.clear(); c.st.r = 3; c.render();
        const tok = S('circle', { r: 9, fill: '#fbbf24' }, c.gB);
        for (let i = 0; i < 3; i++) {
          await A.move(tok, [[c.X[i], c.Y], [c.X[i + 1], c.Y]], 800);
          txt(c.gB, (c.X[i] + c.X[i + 1]) / 2, c.Y - 18, '+1', 't lg halo').style.fill = '#fbbf24';
        }
        txt(c.gB, 500, 445, 'R1 → 192.168.4.0/24: 3 saltos  ·  R 192.168.4.0/24 [120/3] via R2', 't mono halo').style.fill = '#fbbf24';
      }
    },
    {
      t: 'Cae un enlace: envenenamiento de ruta (métrica 16)',
      h: 'Se cae R3–R4. R3 anuncia 192.168.4.0 con métrica <b>16</b> (<i>route poisoning</i>) y la noticia viaja salto a salto. Mientras tanto hay rutas viejas: por eso RIP usa temporizadores (<i>hold-down</i> 180 s) y <i>split horizon</i> para evitar bucles.',
      async run(c, A) {
        c.clear(); c.st.r = 3; c.st.fail = 1; c.render();
        for (let i = 2; i > 0; i--) {
          const k = packet(c.gB, C2.bad);
          await A.move(k.g, [[c.X[i], c.Y], [c.X[i - 1], c.Y]], 900);
          k.remove(); c.st.fail++; c.render();
        }
      }
    }
  ],
  build(stage) {
    const svg = svgStage(stage, 1000, 470);
    const gL = S('g', {}, svg), gD = S('g', {}, svg), gB = S('g', {}, svg);
    const X = [140, 380, 620, 860], Y = 110;
    const links = [0, 1, 2].map(i => line(gL, [X[i], Y], [X[i + 1], Y], C2.gi, 5));
    const cut = txt(gL, (X[2] + X[3]) / 2, Y + 11, '✕', 'xmark');
    const rows = X.map((x, i) => {
      router(gD, x, Y, 'R' + (i + 1));
      txt(gD, x, Y - 44, `LAN 192.168.${i + 1}.0`, 't xs mono tm');
      S('rect', { x: x - 114, y: 180, width: 228, height: 130, rx: 8, fill: '#0b2742', stroke: '#1d4566' }, gD);
      txt(gD, x, 202, 'Tabla de R' + (i + 1), 't sm');
      return [0, 1, 2, 3].map(j => ({
        net: txt(gD, x - 104, 228 + j * 22, `192.168.${j + 1}.0`, 't xs mono', 'start'),
        m: txt(gD, x + 104, 228 + j * 22, '', 't xs', 'end')
      }));
    });
    const ctx = {
      X, Y, gB, st: { r: 0, fail: 0 },
      render() {
        const { r, fail } = this.st;
        rows.forEach((rr, i) => rr.forEach((row, j) => {
          const d = Math.abs(i - j), known = d <= r;
          const dead = fail && ((j === 3 && i <= 2 && 2 - i < fail) || (i === 3 && j <= 2));
          row.net.style.opacity = row.m.style.opacity = known ? 1 : 0;
          row.m.textContent = dead ? 'inalcanzable' : d === 0 ? 'C · conectada' : `R · ${d} salto${d > 1 ? 's' : ''}`;
          row.m.style.fill = dead ? C2.bad : d === 0 ? C2.ok : '';
        }));
        cut.style.opacity = fail ? 1 : 0;
        links[2].style.stroke = fail ? C2.bad : C2.gi;
        links[2].style.strokeDasharray = fail ? '6 6' : '';
      },
      async update(A, round) {
        const moves = [];
        for (let i = 0; i < 3; i++) for (const [a, b] of [[i, i + 1], [i + 1, i]]) {
          const k = packet(gB, '#fbbf24');
          moves.push(A.move(k.g, [[X[a], Y], [X[b], Y]], 1000).then(() => k.remove()));
        }
        await Promise.all(moves);
        this.st.r = round; this.render();
      },
      clear() { empty(gB); }
    };
    ctx.render();
    return ctx;
  }
};

/* ================= OSPF: estado de enlace ================= */
const OP = { R1: [150, 250], R2: [450, 110], R3: [450, 390], R4: [800, 250] };
const OL = [['R1', 'R2', 'Gi'], ['R1', 'R3', 'Fa'], ['R2', 'R4', 'Gi'], ['R3', 'R4', 'Gi'], ['R2', 'R3', 'Se']];
SCENES['ospf-le'] = {
  steps: [
    {
      t: 'Cuatro routers OSPF en el área 0',
      h: 'Enlaces <b>Gi</b> (1 Gb/s, gruesos), <b>Fa</b> (100 Mb/s, discontinuos) y un enlace <b>serie</b> R2–R3 (1,544 Mb/s, rosa). A diferencia de RIP, cada router acabará conociendo el <b>mapa completo</b> de la red.',
      run(c) { c.clear(); c.reset(); }
    },
    {
      t: 'Hello: descubrir vecinos',
      h: 'Cada 10 s se envían paquetes <b>Hello</b> (multicast <code>224.0.0.5</code>) por las interfaces OSPF <b>no pasivas</b>. Cada router se presenta con su <b>router-id</b> (una IP que lo identifica, p. ej. <code>1.1.1.1</code>). Si coinciden área y subred, se forma la <b>adyacencia</b> (FULL): <code>show ip ospf neighbor</code>.',
      async run(c, A) {
        c.clear();
        const moves = [];
        for (const [a, b] of OL) for (const [x, y] of [[a, b], [b, a]]) {
          const h = S('circle', { r: 7, fill: '#fff' }, c.gB);
          moves.push(A.move(h, [OP[x], OP[y]], 1000));
        }
        await Promise.all(moves); c.clear();
        c.st.adj = 1; c.render();
      }
    },
    {
      t: 'LSA: cada router anuncia sus enlaces y costes',
      h: 'R1 envía un <b>LSA</b> («estos son mis enlaces y sus costes») y los vecinos lo reenvían a toda el área; los cuatro hacen lo mismo. Así <b>todos tienen el mismo mapa</b>. Solo se repite cuando <b>cambia algo</b>, no cada 30 s como RIP.',
      async run(c, A) {
        c.clear();
        const flood = pairs => Promise.all(pairs.map(([a, b]) => { const k = packet(c.gB, C2.lsa); return A.move(k.g, [OP[a], OP[b]], 1000).then(() => k.remove()); }));
        await flood([['R1', 'R2'], ['R1', 'R3']]);
        await flood([['R2', 'R4'], ['R3', 'R4'], ['R2', 'R3']]);
        await A.tween(0, 1, 500, v => { c.st.lsdb = v; c.render(); });
      }
    },
    {
      t: 'Coste = ancho de banda de referencia / ancho de banda',
      h: 'Con <code>auto-cost reference-bandwidth 1000</code> (1000 Mb/s): <b>Gi = 1000/1000 = 1</b>, <b>Fa = 1000/100 = 10</b> y <b>serie (1,544 Mb/s) = 647</b>. Con la referencia por defecto (100) Gi y Fa valdrían 1 y OSPF no los distinguiría. El coste de cada interfaz se ve en <code>show ip ospf interface brief</code>.',
      async run(c, A) { c.clear(); c.st.se = 647; await A.tween(0, 1, 600, v => { c.st.cost = v; c.render(); }); }
    },
    {
      t: 'Coste manual en el enlace serie: ip ospf cost 20',
      h: 'El serie R2–R3 vale <b>647</b> por defecto. Con <code>ip ospf cost 20</code> en las <b>dos</b> interfaces del enlace (<code>s0/0/0</code> de R2 y de R3) se sustituye el valor calculado por <b>20</b>. <code>ip ospf cost</code> manda sobre el ancho de banda y la referencia. Se comprueba en la columna <i>Cost</i> de <code>show ip ospf interface brief</code>.',
      async run(c, A) { c.clear(); c.st.cost = 1; await A.tween(647, 20, 1400, v => { c.st.se = v; c.render(); }); }
    },
    {
      t: 'SPF (Dijkstra) desde R1: el árbol de menor coste',
      h: 'R1 calcula el camino más barato a cada router <b>sumando costes</b>: R2 = 1, R4 = 1+1 = 2, R3 = 1+1+1 = 3. Por el serie, R1-R2-R3 costaría 1 + 20 = 21: aun con el coste rebajado no es el mejor camino.',
      async run(c, A) {
        c.clear();
        for (const [a, b, cost] of [[null, 'R1', 0], ['R1', 'R2', 1], ['R2', 'R4', 2], ['R4', 'R3', 3]]) {
          if (a) await A.fade(c.tree[[a, b].sort().join()], .55, 500);
          c.badge[b].textContent = 'coste ' + cost; await A.fade(c.badge[b], 1, 300);
        }
      }
    },
    {
      t: 'Resultado: a R3 por R2 y R4, no por el enlace directo',
      h: 'El enlace directo R1–R3 es <b>Fa: coste 10</b>. Pasando por R2 y R4 hay <b>3 routers</b> más, pero todos Gi: <b>coste 3</b>. OSPF elige el menor coste aunque haya más saltos: RIP habría elegido el directo.',
      run(c) { c.clear(); c.st.dim = 1; c.render(); txt(c.gB, 500, 528, 'R1 → R3:  directo (Fa) = 10 ✗   ·   R1-R2-R4-R3 (Gi) = 1+1+1 = 3 ✓', 't halo').style.fill = C2.ok; }
    }
  ],
  build(stage) {
    const svg = svgStage(stage, 1000, 545);
    const gT = S('g', {}, svg), gL = S('g', {}, svg), gD = S('g', {}, svg), gB = S('g', {}, svg);
    const ln = {}, costT = {}, tree = {};
    for (const [a, b, t] of OL) {
      const k = [a, b].sort().join();
      tree[k] = line(gT, OP[a], OP[b], C2.ok, 16);
      ln[k] = line(gL, OP[a], OP[b], C2.gray, 4);
      ln[k].dataset.t = t;
      const [mx, my] = mid(OP[a], OP[b]);
      txt(gL, mx + (a === 'R2' && b === 'R3' ? 12 : 0), my - 10, t === 'Se' ? 'Serie s0/0/0' : t, 't xs halo', a === 'R2' && b === 'R3' ? 'start' : 'middle');
      costT[k] = txt(gL, mx + (a === 'R2' && b === 'R3' ? 12 : 0), my + 18, t === 'Fa' ? '10' : '1', 't lg halo', a === 'R2' && b === 'R3' ? 'start' : 'middle');
      costT[k].style.fill = t === 'Fa' ? C2.fa : t === 'Se' ? C2.se : C2.gi;
      costT[k].dataset.t = t;
    }
    const lsdb = [], badge = {};
    for (const [n, [x, y]] of Object.entries(OP)) {
      router(gD, x, y, n);
      const g = S('g', {}, gD); lsdb.push(g);
      S('rect', { x: x - 34, y: y - 62, width: 68, height: 22, rx: 5, fill: C2.lsa }, g);
      txt(g, x, y - 46, 'mapa ✓', 't xs').style.fill = '#071a2c';
      badge[n] = txt(gD, x, y + 64, '', 't sm halo'); badge[n].style.fill = C2.ok;
    }
    const gF = S('g', { transform: 'translate(640,334)' }, gD);
    S('rect', { width: 340, height: 144, rx: 8, fill: '#0b2742', stroke: '#1d4566' }, gF);
    txt(gF, 16, 28, 'coste = 1000 / BW (Mb/s)', 't mono', 'start');
    txt(gF, 16, 56, 'Gi: 1000 / 1000 = 1', 't sm mono', 'start').style.fill = C2.gi;
    txt(gF, 16, 80, 'Fa: 1000 / 100  = 10', 't sm mono', 'start').style.fill = C2.fa;
    txt(gF, 16, 104, 'Serie: 1000 / 1,544 = 647', 't sm mono', 'start').style.fill = C2.se;
    const manualT = txt(gF, 16, 128, 'Serie con ip ospf cost 20 → 20', 't sm mono', 'start'); manualT.style.fill = C2.se;
    const ctx = {
      gB, tree, badge, st: {},
      reset() { this.st = { adj: 0, lsdb: 0, cost: 0, dim: 0, se: 647 }; Object.values(tree).forEach(l => { l.style.opacity = 0; }); Object.values(badge).forEach(b => { b.style.opacity = 0; }); this.render(); },
      render() {
        const s = this.st;
        for (const [k, l] of Object.entries(ln)) {
          const fa = l.dataset.t === 'Fa', se = l.dataset.t === 'Se';
          l.style.stroke = s.adj ? (fa ? C2.fa : se ? C2.se : C2.gi) : C2.gray;
          l.style.strokeWidth = s.adj && !fa && !se ? 7 : 4;
          l.style.strokeDasharray = s.adj && fa ? '9 6' : s.adj && se ? '14 4 3 4' : '';
          l.style.opacity = s.dim && k === 'R1,R3' ? .3 : 1;
        }
        Object.values(costT).forEach(t => { t.style.opacity = s.cost; if (t.dataset.t === 'Se') t.textContent = Math.round(s.se); });
        manualT.style.opacity = s.se < 647 ? 1 : 0;
        lsdb.forEach(g => { g.style.opacity = s.lsdb; });
        gF.style.opacity = s.cost;
      },
      clear() { empty(gB); }
    };
    ctx.reset();
    return ctx;
  }
};

/* ================= Comparativa RIP / OSPF en la misma topología ================= */
const CP = { A: [60, 280], R1: [190, 280], R2: [500, 120], R4: [810, 280], B: [940, 280], R3: [300, 450], R5: [500, 450], R6: [700, 450] };
const CL = [['R1', 'R2', 'Fa'], ['R2', 'R4', 'Fa'], ['R1', 'R3', 'Gi'], ['R3', 'R5', 'Gi'], ['R5', 'R6', 'Gi'], ['R6', 'R4', 'Gi'], ['R5', 'R4', 'Fa']];
const CROUTES = [['R1', 'R2', 'R4'], ['R1', 'R3', 'R5', 'R4'], ['R1', 'R3', 'R5', 'R6', 'R4']];
const RCOL = ['#fbbf24', '#c084fc', '#3dcc9c'];
// desplazamiento de la etiqueta de cada enlace y del «+N» (al otro lado de la línea, sin pisarla)
const CLBL = { 'R1,R2': [-40, -22, 40, 34], 'R2,R4': [40, -22, -40, 34], 'R1,R3': [-58, 6, 40, 0], 'R3,R5': [0, 24, 0, -30],
  'R5,R6': [0, 24, 0, -30], 'R6,R4': [58, 6, -40, 0], 'R5,R4': [-40, -22, 30, 32] };
const clbl = (a, b) => CLBL[a + ',' + b] || CLBL[b + ',' + a];
const ctype = (a, b) => (CL.find(([x, y]) => (x === a && y === b) || (x === b && y === a)) || [0, 0, 'LAN'])[2];

function cmpTopo(svg, costs) {
  const gO = S('g', {}, svg), gL = S('g', {}, svg), gD = S('g', {}, svg), gB = S('g', {}, svg), gP = S('g', {}, svg);
  line(gL, CP.A, CP.R1, '#94a3b8', 3); line(gL, CP.R4, CP.B, '#94a3b8', 3);
  for (const [a, b, t] of CL) {
    const fa = t === 'Fa';
    line(gL, CP[a], CP[b], fa ? C2.fa : C2.gi, fa ? 3 : 7, fa ? '9 6' : '');
    const [mx, my] = mid(CP[a], CP[b]);
    const [dx, dy] = clbl(a, b);
    const lbl = txt(gL, mx + dx, my + dy, costs ? `${t} · ${fa ? 10 : 1}` : `${t} · ${fa ? '100 Mb/s' : '1 Gb/s'}`, 't sm halo');
    lbl.style.fill = fa ? C2.fa : C2.gi;
  }
  for (const n of ['R1', 'R2', 'R3', 'R4', 'R5', 'R6']) router(gD, CP[n][0], CP[n][1], n, n === 'R2' ? 'r' : undefined);
  pc(gD, 60, 295, 'A', '192.168.1.10'); pc(gD, 940, 295, 'B', '192.168.2.10');
  const ov = CROUTES.map((r, k) => {
    const pl = S('polyline', { points: r.map(n => CP[n].join(',')).join(' '), fill: 'none', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }, gO);
    pl.style.stroke = RCOL[k]; pl.style.strokeWidth = 18; pl.style.opacity = 0;
    return pl;
  });
  return { gB, gP, ov };
}

function calcScene(kind) {
  const rip = kind === 'rip';
  const w = t => (rip ? 1 : t === 'Fa' ? 10 : 1);
  const best = rip ? 0 : 2;
  return {
    steps: [
      {
        t: rip ? 'RIP: misma red, tres caminos de A a B' : 'OSPF: la misma red, ahora con costes',
        h: rip ? 'Para ir de la red de A a la de B, R1 tiene <b>tres rutas</b>. RIP solo cuenta <b>saltos</b>: <b>+1 por cada router</b> que atraviesa, sea el enlace Fa o Gi.'
          : 'Mismas tres rutas. OSPF suma el <b>coste de cada enlace</b> con <code>auto-cost reference-bandwidth 1000</code>: <b>Gi = 1</b>, <b>Fa = 10</b> (cuadro de la derecha). Un enlace <b>serie</b> valdría 647 y saldría muy perjudicado: su coste se puede fijar a mano con <code>ip ospf cost 20</code>. Con la referencia por defecto (100) Gi y Fa valdrían 1 los dos.',
        run(c) { c.clear(); c.reset(); }
      },
      ...CROUTES.map((r, k) => ({
        t: `Ruta ${k + 1}: ${r.join(' → ')}`,
        h: rip ? `Cada salto entre routers suma <b>1</b>. Total: <b>${r.length - 1} saltos</b>.`
          : `Se suma el coste de cada enlace atravesado: <b>${r.slice(1).map((n, i) => w(ctype(r[i], n))).join(' + ')} = ${r.slice(1).reduce((s, n, i) => s + w(ctype(r[i], n)), 0)}</b>.`,
        async run(c, A) { c.clear(); await c.route(k, A); }
      })),
      {
        t: rip ? 'RIP elige la ruta con menos saltos' : 'OSPF elige la ruta de menor coste',
        h: rip ? 'Gana la <b>ruta 1</b> (2 saltos), aunque sus dos enlaces son <b>Fa (100 Mb/s)</b>: RIP no mira la velocidad. En la tabla de R1: <code>R 192.168.2.0/24 [120/2] via R2</code>.'
          : 'Gana la <b>ruta 3</b> (coste 4) aunque atraviesa <b>más routers</b>: todos sus enlaces son <b>Gi</b>. En <code>show ip route</code> se suma además la LAN de B (Gi = 1): <code>O 192.168.2.0/24 [110/5] via R3</code>.',
        run(c) { c.clear(); c.choose(best); }
      }
    ],
    build(stage) {
      const svg = svgStage(stage, 1000, 560), T = cmpTopo(svg, !rip);
      const gR = S('g', { transform: 'translate(20,16)' }, svg);
      S('rect', { width: 360, height: 118, rx: 8, fill: '#0b2742', stroke: '#1d4566' }, gR);
      txt(gR, 14, 26, rip ? 'RIP · métrica = saltos' : 'OSPF · métrica = suma de costes', 't', 'start');
      const rows = CROUTES.map((r, k) => { const t = txt(gR, 14, 54 + k * 24, '', 't sm mono', 'start'); t.style.fill = RCOL[k]; return t; });
      // cuadro de costes por tipo de enlace
      const gC = S('g', { transform: 'translate(620,16)' }, svg);
      S('rect', { width: 360, height: 118, rx: 8, fill: '#0b2742', stroke: '#1d4566' }, gC);
      if (rip) {
        txt(gC, 14, 26, 'RIP: +1 por salto, sin mirar la velocidad', 't', 'start');
        txt(gC, 14, 54, 'Gi (1 Gb/s)        → +1', 't sm mono', 'start').style.fill = C2.gi;
        txt(gC, 14, 78, 'Fa (100 Mb/s)      → +1', 't sm mono', 'start').style.fill = C2.fa;
        txt(gC, 14, 102, 'Serie (1,544 Mb/s) → +1', 't sm mono', 'start').style.fill = C2.se;
      } else {
        txt(gC, 14, 26, 'Coste OSPF = 1000 / BW (referencia 1000)', 't', 'start');
        txt(gC, 14, 54, 'Gi (1 Gb/s):   1000 / 1000 = 1', 't sm mono', 'start').style.fill = C2.gi;
        txt(gC, 14, 78, 'Fa (100 Mb/s): 1000 / 100  = 10', 't sm mono', 'start').style.fill = C2.fa;
        txt(gC, 14, 102, 'Serie: 647 → a mano: ip ospf cost 20', 't sm mono', 'start').style.fill = C2.se;
      }
      const verdict = txt(svg, 500, 545, '', 't lg halo');
      const ctx = {
        reset() { rows.forEach((t, k) => { t.textContent = `Ruta ${k + 1}: ${CROUTES[k].join('-')} = ?`; t.style.fontWeight = ''; }); T.ov.forEach(o => { o.style.opacity = 0; }); verdict.textContent = ''; },
        async route(k, A) {
          const r = CROUTES[k];
          T.ov.forEach((o, i) => { o.style.opacity = i === k ? .45 : 0; });
          const tok = S('circle', { r: 10, fill: RCOL[k], stroke: '#071a2c', 'stroke-width': 2 }, T.gB);
          const parts = [];
          for (let i = 1; i < r.length; i++) {
            await A.move(tok, [CP[r[i - 1]], CP[r[i]]], 750);
            const v = w(ctype(r[i - 1], r[i])); parts.push(v);
            const [mx, my] = mid(CP[r[i - 1]], CP[r[i]]);
            const o = clbl(r[i - 1], r[i]);
            txt(T.gB, mx + o[2], my + o[3], '+' + v, 't xl halo').style.fill = RCOL[k];
            const sum = parts.reduce((s, x) => s + x, 0);
            rows[k].textContent = `Ruta ${k + 1}: ${parts.join(' + ')} = ${sum}${rip ? ' saltos' : ''}`;
          }
        },
        choose(b) {
          T.ov.forEach((o, i) => { o.style.opacity = i === b ? .75 : .08; });
          rows[b].style.fontWeight = 800; rows[b].textContent = '✓ ' + rows[b].textContent.replace(/^✓ /, '');
          verdict.textContent = rip ? 'RIP → ruta 1: 2 saltos (enlaces Fa, lentos)' : 'OSPF → ruta 3: coste 4 (más routers, todos Gi)';
          verdict.style.fill = RCOL[b];
        },
        clear() { empty(T.gB); }
      };
      ctx.reset();
      return ctx;
    }
  };
}
SCENES['cmp-rip'] = calcScene('rip');
SCENES['cmp-ospf'] = calcScene('ospf');

/* mensaje de A a B: primero por la ruta RIP, después por la OSPF, y al final a la vez */
const RIP_HOPS = [
  ['A', 'R1', 'B (192.168.2.10) está en otra red: A envía el paquete a su puerta de enlace, <b>R1</b>.', 'A → puerta de enlace R1'],
  ['R1', 'R2', 'R1 consulta su tabla RIP: <code>R 192.168.2.0/24 [120/2] via R2</code>. Sale por el enlace Fa hacia R2.', 'R1: R 192.168.2.0/24 [120/2] via R2'],
  ['R2', 'R4', 'R2: <code>R 192.168.2.0/24 [120/1] via R4</code>. Otro enlace Fa.', 'R2: R 192.168.2.0/24 [120/1] via R4'],
  ['R4', 'B', 'R4: <code>C 192.168.2.0/24</code> directamente conectada → entrega a B. <b>RIP: 2 saltos, por enlaces de 100 Mb/s.</b>', 'R4: C 192.168.2.0/24 conectada → B']
];
const OSPF_HOPS = [
  ['A', 'R1', 'El mismo mensaje en la red con OSPF. A lo envía a su puerta de enlace R1.', 'A → puerta de enlace R1'],
  ['R1', 'R3', 'R1 consulta su tabla OSPF: <code>O 192.168.2.0/24 [110/5] via R3</code> (4 enlaces Gi + 1 de la LAN de B).', 'R1: O 192.168.2.0/24 [110/5] via R3'],
  ['R3', 'R5', 'R3: <code>O 192.168.2.0/24 [110/4] via R5</code>.', 'R3: O 192.168.2.0/24 [110/4] via R5'],
  ['R5', 'R6', 'R5: <code>[110/3] via R6</code>. Ojo: el enlace directo R5–R4 es Fa (10 + 1 = 11), más caro que seguir por R6 (1 + 1 + 1 = 3).', 'R5: O 192.168.2.0/24 [110/3] via R6 (no por Fa a R4: 11)'],
  ['R6', 'R4', 'R6: <code>O 192.168.2.0/24 [110/2] via R4</code>.', 'R6: O 192.168.2.0/24 [110/2] via R4'],
  ['R4', 'B', 'R4: red conectada → entrega a B. <b>OSPF: 4 routers intermedios más, pero todo por Gi (1 Gb/s).</b>', 'R4: C 192.168.2.0/24 conectada → B']
];
SCENES['cmp-msg'] = {
  steps: [
    {
      t: 'Un mensaje de A a B: ¿por dónde va con RIP y con OSPF?',
      h: 'Misma topología. Naranja: el camino que elige <b>RIP</b> (menos saltos). Verde: el que elige <b>OSPF</b> (menor coste). Avanza paso a paso para seguir el mensaje router a router.',
      run(c) { c.clear(); c.at(c.kr, null); c.at(c.ko, null); c.info('A (192.168.1.10) → B (192.168.2.10)'); }
    },
    ...RIP_HOPS.map(([a, b, h, info], i) => ({
      t: `RIP · paso ${i + 1}: ${a} → ${b}`, h,
      async run(c, A) { c.at(c.ko, null); c.kr.g.style.opacity = 1; c.at(c.kr, a); c.info(info); await A.move(c.kr.g, [CP[a], CP[b]], 1000); }
    })),
    ...OSPF_HOPS.map(([a, b, h, info], i) => ({
      t: `OSPF · paso ${i + 1}: ${a} → ${b}`, h,
      async run(c, A) { c.at(c.kr, 'B'); c.kr.g.style.opacity = .35; c.at(c.ko, a); c.info(info); await A.move(c.ko.g, [CP[a], CP[b]], 1000); }
    })),
    {
      t: 'Los dos a la vez',
      h: 'Salen juntos. El de OSPF atraviesa <b>más routers</b> pero llega <b>antes</b>: sus enlaces son 10 veces más rápidos. (Tiempos orientativos.)',
      async run(c, A) {
        c.kr.g.style.opacity = 1; c.at(c.kr, 'A'); c.at(c.ko, 'A'); c.info('RIP: A-R1-R2-R4-B (Fa)   ·   OSPF: A-R1-R3-R5-R6-R4-B (Gi)');
        const go = (k, path) => path.slice(1).reduce((p, n, i) => p.then(() => {
          const a = CP[path[i]], b = CP[n];
          return A.move(k.g, [a, b], Math.hypot(b[0] - a[0], b[1] - a[1]) * (ctype(path[i], n) === 'Fa' ? 9 : 3));
        }), Promise.resolve());
        await Promise.all([go(c.kr, ['A', 'R1', 'R2', 'R4', 'B']), go(c.ko, ['A', 'R1', 'R3', 'R5', 'R6', 'R4', 'B'])]);
        c.info('OSPF llega primero: menor coste = enlaces más rápidos');
      }
    }
  ],
  build(stage) {
    const svg = svgStage(stage, 1000, 600), T = cmpTopo(svg, true);
    T.ov[0].style.opacity = .4; T.ov[2].style.opacity = .4;
    const gK = S('g', { transform: 'translate(20,16)' }, svg);
    S('rect', { width: 260, height: 70, rx: 8, fill: '#0b2742', stroke: '#1d4566' }, gK);
    txt(gK, 14, 30, '━ RIP: menos saltos', 't', 'start').style.fill = RCOL[0];
    txt(gK, 14, 56, '━ OSPF: menor coste', 't', 'start').style.fill = RCOL[2];
    S('rect', { x: 20, y: 540, width: 960, height: 44, rx: 8, fill: '#0b2742', stroke: '#1d4566' }, svg);
    const infoT = txt(svg, 500, 568, '', 't mono');
    const kr = packet(T.gP, RCOL[0]), ko = packet(T.gP, RCOL[2]);
    return {
      kr, ko,
      at(k, n) { if (n) k.pos(...CP[n]); else k.pos(-200, -200); },
      info(s) { infoT.textContent = s; },
      clear() { empty(T.gB); }
    };
  }
};
