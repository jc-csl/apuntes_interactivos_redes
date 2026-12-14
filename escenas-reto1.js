'use strict';
/* ===== Escenas del reto 1 (usan engine.js): modelo TCP/IP de 5 capas, encapsulación y viaje de un mensaje por varias redes ===== */
const R1C = { app: '#c084fc', tra: '#f0b443', red: '#7acef4', enl: '#3dcc9c', fis: '#94a3b8', mac: '#ff9b6b', hi: '#fbbf24' };
const CAPAS = [
  ['5 · Aplicación', 'Datos', 'HTTP, DNS, DHCP, SSH, Telnet', R1C.app],
  ['4 · Transporte', 'Segmento', 'TCP (fiable) · UDP (rápido) · puertos', R1C.tra],
  ['3 · Red', 'Paquete', 'IP: direcciones IP origen y destino, TTL', R1C.red],
  ['2 · Enlace', 'Trama', 'Ethernet, Wi-Fi, PPP: direcciones MAC y FCS', R1C.enl],
  ['1 · Física', 'Bits', 'cable de cobre, fibra, radio: señales 0/1', R1C.fis]
];
// cabeceras que se van añadiendo de arriba abajo: [texto, color, ancho]
const CAB = [[null], ['TCP · 49152 → 80', R1C.tra, 150], ['IP · .1.10 → .2.10', R1C.red, 165], ['Eth · MAC', R1C.enl, 100]];
const fs = (el, px) => { el.style.fontSize = px + 'px'; return el; }; // tamaño de letra en unidades del dibujo (1000 de ancho)

SCENES['tcpip-enc'] = {
  steps: [
    { t: 'El modelo TCP/IP: 5 capas', h: 'Cada capa hace un trabajo y se apoya en la de abajo. Al <b>enviar</b>, el mensaje baja por las capas y cada una le <b>añade su cabecera</b> (encapsulación). Al <b>recibir</b>, sube y cada capa <b>quita y lee</b> la suya (desencapsulación). El nombre del mensaje (PDU) cambia en cada capa.',
      run(c) { c.show(-1, 0); } },
    { t: 'Capa 5 · Aplicación: datos', h: 'El navegador pide una página: <code>GET /index.html</code> (protocolo <b>HTTP</b>). Otros protocolos de aplicación: <b>DNS</b> (nombre → IP), <b>DHCP</b> (IP automática), <b>SSH</b> y <b>Telnet</b> (acceso remoto). PDU: <b>datos</b>.',
      async run(c, A) { await c.go(A, 0, 0); } },
    { t: 'Capa 4 · Transporte: segmento', h: 'Se añade la cabecera <b>TCP</b> con los <b>puertos</b>: origen aleatorio (49152) y destino el del servicio (<b>80</b> HTTP, 443 HTTPS, 53 DNS, 22 SSH, 23 Telnet, 67/68 DHCP). TCP numera los segmentos y pide confirmación; UDP no. PDU: <b>segmento</b>.',
      async run(c, A) { await c.go(A, 1, 1); } },
    { t: 'Capa 3 · Red: paquete', h: 'Se añade la cabecera <b>IP</b>: IP origen (PC1, 192.168.1.10), IP destino (servidor, 192.168.2.10) y <b>TTL</b>. Estas direcciones <b>no cambian</b> en todo el viaje (sin NAT). Los <b>routers</b> trabajan en esta capa. PDU: <b>paquete</b>.',
      async run(c, A) { await c.go(A, 2, 2); } },
    { t: 'Capa 2 · Enlace: trama', h: 'Se añade la cabecera <b>Ethernet</b> con la <b>MAC destino</b> y la <b>MAC origen</b>, y al final el <b>FCS</b> para detectar errores. La MAC solo sirve <b>dentro de una red</b>: si el destino está en otra red, la MAC destino es la del <b>router</b> (puerta de enlace). Los <b>switches</b> trabajan aquí. PDU: <b>trama</b>.',
      async run(c, A) { await c.go(A, 3, 3); } },
    { t: 'Capa 1 · Física: bits', h: 'La trama se convierte en <b>bits</b> (señales eléctricas, luz o radio) y sale por el cable o el aire. PDU: <b>bits</b>.',
      async run(c, A) { await c.go(A, 4, 3); await c.bits(A); } },
    { t: 'Desencapsulación en el receptor', h: 'El servidor recibe los bits y los <b>sube</b>: capa 2 comprueba que la MAC destino es la suya y el FCS y quita la trama; capa 3 ve que la IP destino es la suya y quita el paquete; capa 4 entrega los datos al puerto 80; la aplicación (servidor web) lee <code>GET /index.html</code>.',
      async run(c, A) { await c.up(A); } }
  ],
  build(stage) {
    const svg = svgStage(stage, 1000, 560), g = S('g', {}, svg), gP = S('g', {}, svg);
    const Y = i => 78 + i * 92, LX = 8, RX = 812, W = 180;
    fs(txt(svg, LX + W / 2, 42, 'PC1 (emisor)', 't'), 21); fs(txt(svg, RX + W / 2, 42, 'Servidor (receptor)', 't'), 21);
    const rows = [];
    CAPAS.forEach(([n, pdu, prot, col], i) => {
      for (const x of [LX, RX]) {
        const r = S('rect', { x, y: Y(i), width: W, height: 72, rx: 8, fill: '#10324f', stroke: col, 'stroke-width': 3 }, g);
        fs(txt(g, x + W / 2, Y(i) + 31, n, 't'), 20).style.fill = col;
        fs(txt(g, x + W / 2, Y(i) + 58, 'PDU: ' + pdu, 't tm'), 17);
        rows.push(r);
      }
      fs(txt(g, 500, Y(i) + 87, prot, 'tm'), 18);
    });
    const st = { n: 0, row: 0, x: 500 };
    // el mensaje: cabeceras (de fuera a dentro) + datos + FCS; se dibuja centrado en la fila de su capa
    function pdu(row, n, grow) {
      empty(gP);
      const parts = [];
      for (let k = Math.min(n, 3); k >= 1; k--) parts.push([CAB[k][0], CAB[k][1], CAB[k][2] * (k === n ? grow : 1)]);
      parts.push(['GET /index.html', R1C.app, 140]);
      if (n >= 3) parts.push(['FCS', R1C.enl, 50 * (n === 3 ? grow : 1)]);
      const tot = parts.reduce((s, p) => s + p[2], 0), y = Y(row) + 10;
      let x = 500 - tot / 2;
      for (const [t, col, w] of parts) {
        if (w > 2) { S('rect', { x, y, width: w, height: 52, rx: 5, fill: col, stroke: '#0b1220', 'stroke-width': 2 }, gP); if (w > 40) fs(txt(gP, x + w / 2, y + 32, t, 't'), 15).style.fill = '#0b1220'; }
        x += w;
      }
    }
    return {
      show(row, n) { empty(gP); if (row >= 0) pdu(row, n, 1); },
      async go(A, row, n) {
        if (row > 0) await A.tween(Y(row - 1), Y(row), 500, y => { gP.setAttribute('transform', `translate(0,${y - Y(row)})`); });
        gP.setAttribute('transform', '');
        if (n > 0 && row === n) await A.tween(0, 1, 900, v => pdu(row, n, v)); else pdu(row, n, 1);
      },
      async bits(A) {
        empty(gP);
        const b = fs(txt(gP, 0, 0, '0110100101101110 …', 't mono'), 22);
        b.style.fill = R1C.hi;
        await A.tween(LX + W + 135, RX - 135, 1800, x => b.setAttribute('transform', `translate(${x},${Y(4) + 44})`), true);
      },
      async up(A) {
        for (let row = 4, n = 3; row >= 0; row--) {
          pdu(row, n, 1);
          await A.sleep(450);
          if (row <= 3 && n > 0) { const k = n; await A.tween(1, 0, 600, v => pdu(row, k, v)); n--; }
          if (row === 4) n = 3;
        }
      }
    };
  }
};

/* ---- viaje de un mensaje por tres redes: la IP no cambia, la trama se lee y se regenera en cada router ---- */
const VP = { PC1: [70, 230], SW1: [230, 230], R1: [400, 230], R2: [620, 230], SW2: [790, 230], SRV: [940, 230] };
const VMAC = { PC1: '00E0.F7A1.0001', R1a: '0060.47B3.1A01', R1b: '0060.47B3.1A02', R2a: '00D0.BC55.2B01', R2b: '00D0.BC55.2B02', SRV: '0002.16C4.0003' };
const TRAMOS = [
  { de: 'PC1', a: 'R1', via: ['PC1', 'SW1', 'R1'], src: VMAC.PC1, dst: VMAC.R1a, ttl: 128, red: 'Red 1 · 192.168.1.0/24' },
  { de: 'R1', a: 'R2', via: ['R1', 'R2'], src: VMAC.R1b, dst: VMAC.R2a, ttl: 127, red: 'Red 2 · 10.0.0.0/30' },
  { de: 'R2', a: 'SRV', via: ['R2', 'SW2', 'SRV'], src: VMAC.R2b, dst: VMAC.SRV, ttl: 126, red: 'Red 3 · 192.168.2.0/24' }
];
SCENES['tcpip-viaje'] = {
  steps: [
    { t: 'Un mensaje de PC1 al servidor a través de 3 redes', h: 'PC1 (192.168.1.10) envía un mensaje al servidor (192.168.2.10). Por el camino hay <b>tres redes</b> separadas por dos routers. Abajo, la <b>trama</b> que viaja en cada momento: cabecera Ethernet (MAC), paquete IP y FCS.',
      run(c) { c.reset(); } },
    { t: 'PC1 envía la trama a su puerta de enlace', h: 'El servidor está en <b>otra red</b>, así que PC1 manda la trama a su <b>puerta de enlace</b> (R1). Con <b>ARP</b> averigua la MAC de R1. <b>MAC destino = R1</b>, aunque la <b>IP destino</b> es la del servidor. El switch SW1 solo mira la MAC (capa 2) y la reenvía por el puerto de R1.',
      async run(c, A) { await c.tramo(A, 0); } },
    { t: 'R1 lee la trama, la quita y lee el paquete IP', h: 'R1 comprueba que la MAC destino es la suya y el FCS, y <b>quita la trama</b> (desencapsula hasta capa 3). Lee la <b>IP destino</b> 192.168.2.10, busca en su <b>tabla de rutas</b> y decide salir hacia R2. Resta 1 al <b>TTL</b> (128 → 127).',
      async run(c, A) { await c.lee(A, 'R1', 1); } },
    { t: 'R1 regenera una trama nueva para la red 2', h: 'R1 <b>encapsula de nuevo</b> el mismo paquete en una <b>trama nueva</b>: MAC origen = la de su interfaz de salida, MAC destino = la de R2, FCS nuevo. Si el enlace fuera serie, la trama sería <b>PPP o HDLC</b>, sin MAC. La <b>IP no cambia</b>.',
      async run(c, A) { await c.tramo(A, 1); } },
    { t: 'R2 hace lo mismo y entrega en la red 3', h: 'R2 quita la trama, lee la IP destino: la red 192.168.2.0/24 está <b>conectada</b>. Con ARP busca la MAC del servidor y crea la tercera trama: <b>MAC origen = R2</b>, <b>MAC destino = servidor</b>. TTL 127 → 126.',
      async run(c, A) { await c.lee(A, 'R2', 2); await c.tramo(A, 2); } },
    { t: 'Resumen: la MAC cambia en cada red, la IP no', h: 'Tres tramos, <b>tres tramas distintas</b> (cada una con sus MAC) y <b>un solo paquete IP</b> de extremo a extremo (192.168.1.10 → 192.168.2.10, con el TTL bajando en cada router). Los switches no cambian nada: solo reenvían por MAC. El servidor desencapsula hasta la aplicación.',
      run(c) { c.resumen(); } }
  ],
  build(stage) {
    const svg = svgStage(stage, 1000, 560), gL = S('g', {}, svg), gB = S('g', {}, svg);
    const nets = [['PC1', 'R1', 0], ['R1', 'R2', 1], ['R2', 'SRV', 2]];
    const col = [R1C.enl, R1C.tra, R1C.app];
    nets.forEach(([a, b, i]) => {
      const x1 = VP[a][0], x2 = VP[b][0];
      S('rect', { x: x1 - 40, y: 120, width: x2 - x1 + 80, height: 170, rx: 14, fill: 'none', stroke: col[i], 'stroke-width': 2, 'stroke-dasharray': '6 6' }, gL);
      fs(txt(gL, (x1 + x2) / 2, 110, TRAMOS[i].red, 't'), 16).style.fill = col[i];
    });
    [['PC1', 'SW1'], ['SW1', 'R1'], ['R1', 'R2'], ['R2', 'SW2'], ['SW2', 'SRV']].forEach(([a, b]) => line(gL, VP[a], VP[b], C2.gi, 4));
    pc(gL, ...VP.PC1, 'PC1', '192.168.1.10');
    pc(gL, ...VP.SRV, 'Servidor', '192.168.2.10');
    const rt = { R1: router(gL, ...VP.R1, 'R1'), R2: router(gL, ...VP.R2, 'R2') };
    for (const s of ['SW1', 'SW2']) { S('rect', { x: VP[s][0] - 34, y: VP[s][1] - 18, width: 68, height: 36, rx: 6, class: 'dev' }, gL); fs(txt(gL, VP[s][0], VP[s][1] + 6, s, 't'), 16); }
    fs(txt(gL, VP.R1[0], 312, 'MAC .1A01 | .1A02', 'tm mono'), 14); fs(txt(gL, VP.R2[0], 312, 'MAC .2B01 | .2B02', 'tm mono'), 14);
    fs(txt(gL, VP.PC1[0], 312, 'MAC .0001', 'tm mono'), 14); fs(txt(gL, VP.SRV[0], 312, 'MAC .0003', 'tm mono'), 14);
    // trama abajo: MAC destino | MAC origen | IP origen | IP destino | TTL | datos | FCS
    const F = [['MAC destino', 150], ['MAC origen', 150], ['IP origen', 140], ['IP destino', 140], ['TTL', 60], ['Datos', 110], ['FCS', 70]];
    const fx = [], tot = F.reduce((s, f) => s + f[1], 0); let x = 500 - tot / 2;
    const gF = S('g', {}, svg), cap = fs(txt(gF, 500, 380, '', 't'), 19);
    const cells = F.map(([n, w], i) => {
      const fill = i < 2 || i === 6 ? '#1d4a3a' : i < 5 ? '#123d5a' : '#3a2a52';
      const r = S('rect', { x, y: 400, width: w, height: 70, rx: 4, fill, stroke: '#7a9bb8' }, gF);
      fs(txt(gF, x + w / 2, 424, n, 'tm'), 15); const v = fs(txt(gF, x + w / 2, 455, '', 't mono'), 14);
      fx.push(x); x += w; return { r, v };
    });
    fs(txt(gF, 500 - tot / 2 + 150, 500, '← trama (capa 2): cambia en cada red →', 't'), 15).style.fill = R1C.enl;
    fs(txt(gF, 500 - tot / 2 + 300 + 170, 500, 'paquete IP (capa 3): no cambia', 't'), 15).style.fill = R1C.red;
    const pk = packet(gB, R1C.enl);
    const set = (t, hi) => {
      const vals = [t.dst, t.src, '192.168.1.10', '192.168.2.10', t.ttl, 'GET /', '✓'];
      cells.forEach((c, i) => { c.v.textContent = vals[i]; c.r.style.stroke = hi && hi.includes(i) ? R1C.hi : '#7a9bb8'; c.r.style.strokeWidth = hi && hi.includes(i) ? 4 : 1; });
      cap.textContent = `Trama en ${t.red}`;
    };
    const showLayer = (dev, s) => { empty(gB); gB.appendChild(pk.g); if (!dev) return; const b = S('g', { transform: `translate(${VP[dev][0]},${VP[dev][1] - 82})` }, gB);
      S('rect', { x: -170, y: -26, width: 340, height: 42, rx: 8, fill: '#0b2742', stroke: R1C.hi, 'stroke-width': 2 }, b); fs(txt(b, 0, 2, s, 't'), 15).style.fill = R1C.hi; };
    return {
      reset() { showLayer(null); pk.pos(...VP.PC1); pk.color(col[0]); set(TRAMOS[0]); Object.values(rt).forEach(r => r.hl(false)); },
      async tramo(A, i) {
        const t = TRAMOS[i]; showLayer(null); Object.values(rt).forEach(r => r.hl(false));
        pk.color(col[i]); set(t, i ? [0, 1, 4, 6] : [0, 1]);
        await A.move(pk.g, t.via.map(n => VP[n]), t.via.length * 650);
      },
      async lee(A, r, i) {
        rt[r].hl(true); showLayer(r, 'capa 2: ¿MAC mía? sí → quito la trama');
        await A.sleep(1400);
        showLayer(r, 'capa 3: IP destino 192.168.2.10 → ruta');
        set({ ...TRAMOS[i - 1], dst: '—', src: '—', ttl: TRAMOS[i].ttl }, [3, 4]);
        cap.textContent = `Dentro de ${r}: sin trama, solo el paquete IP`;
        await A.sleep(1600);
      },
      resumen() {
        showLayer(null); pk.pos(...VP.SRV); set(TRAMOS[2]);
        cap.textContent = 'MAC: PC1→R1 · R1→R2 · R2→Servidor   |   IP: 192.168.1.10 → 192.168.2.10 siempre';
      }
    };
  }
};

/* ---- ida y vuelta por un router: en cada salto R1 lee solo la MAC y la IP destino, y reescribe las MAC; las capas 4 y 5 solo las leen los extremos ---- */
const KX = [110, 650, 1190], KY = i => 92 + i * 78, KW = 180, KH = 62; // columnas PC1, R1, Servidor; filas capa 5 (0) … capa 1 (4)
const KCOL = [R1C.app, R1C.tra, R1C.red, R1C.enl, R1C.fis];
// campos de la trama (abajo): [id, título, ancho, capa (fila)]
const KF = [['mdst', 'MAC destino', 165, 3], ['msrc', 'MAC origen', 165, 3], ['ipo', 'IP origen', 150, 2], ['ipd', 'IP destino', 150, 2], ['ttl', 'TTL', 70, 2],
  ['port', 'Puertos TCP', 160, 1], ['data', 'Datos (HTTP)', 180, 0], ['fcs', 'FCS', 80, 3]];
const KM = { pc: '00E0.F7A1.0001', r0: '0060.47B3.1A01', r1: '0060.47B3.1A02', srv: '0002.16C4.0003' };
const IDA = { mdst: KM.r0, msrc: KM.pc, ipo: '192.168.1.10', ipd: '192.168.2.10', ttl: '128', port: '49152 → 80', data: 'GET /index.html', fcs: '✓' };
const VUELTA = { mdst: KM.r1, msrc: KM.srv, ipo: '192.168.2.10', ipd: '192.168.1.10', ttl: '128', port: '80 → 49152', data: '200 OK · página', fcs: '✓' };
SCENES['tcpip-capas'] = {
  steps: [
    { t: 'Ida y vuelta por un router: ¿qué lee cada equipo?', h: 'PC1 pide una página al servidor, que está en otra red, y el servidor responde. Por el medio hay un <b>router</b> (R1). PC1 y el servidor usan las <b>5 capas</b>; el router solo trabaja hasta la <b>capa 3</b>: lee la <b>MAC destino</b> y la <b>IP destino</b>, nunca el segmento TCP ni los datos. Abajo, la trama que viaja, campo a campo.',
      run(c) { c.reset(); } },
    { t: 'Ida · PC1 encapsula la petición', h: 'Datos HTTP (capa 5) → TCP con los <b>puertos</b> 49152 → 80 (capa 4) → IP 192.168.1.10 → 192.168.2.10, TTL 128 (capa 3) → Ethernet con <b>MAC destino = R1</b> (su puerta de enlace), MAC origen = PC1 y FCS (capa 2) → bits.',
      async run(c, A) { await c.encap(A, 0); } },
    { t: 'Ida · los bits llegan a R1', h: 'Por el cable solo van <b>bits</b>. R1 los recibe por Gi0/0.',
      async run(c, A) { await c.cable(A, 0, 1); } },
    { t: 'Ida · R1 lee la MAC destino y la IP destino', h: 'Capa 2: la <b>MAC destino</b> es la suya (.1A01) → quita la trama. Capa 3: lee la <b>IP destino</b> 192.168.2.10, la busca en su tabla de rutas (salida Gi0/1) y resta 1 al TTL. Las capas 4 y 5 <b>no las abre</b>.',
      async run(c, A) { await c.router(A, -1, 'IP destino 192.168.2.10 → ruta por Gi0/1'); } },
    { t: 'Ida · R1 reescribe las MAC', h: 'R1 crea una <b>trama nueva</b> para la red 2: <b>MAC origen</b> = la de su salida Gi0/1 (.1A02), <b>MAC destino</b> = el servidor (.0003, por ARP) y <b>FCS nuevo</b>. IP, puertos y datos no cambian.',
      async run(c, A) { await c.rewrite(A, -1, KM.r1, KM.srv); } },
    { t: 'Ida · los bits llegan al servidor', h: 'La trama nueva sale por Gi0/1 hasta el servidor.',
      async run(c, A) { await c.cable(A, 1, 2); } },
    { t: 'Ida · el servidor desencapsula las 5 capas', h: 'Capa 2: MAC destino suya → quita la trama. Capa 3: IP destino suya. Capa 4: <b>puerto 80</b> → servidor web. Capa 5: lee <code>GET /index.html</code>. <b>Solo los extremos leen las capas 4 y 5.</b>',
      async run(c, A) { await c.decap(A, 2, -1, 'GET /index.html', '80 → servidor web'); } },
    { t: 'Vuelta · el servidor encapsula la respuesta', h: 'La respuesta lleva todo <b>al revés</b>: IP origen 192.168.2.10 → IP destino 192.168.1.10, puertos 80 → 49152. Como PC1 está en otra red, la <b>MAC destino es la de R1</b> en esa red (.1A02), su puerta de enlace; MAC origen = servidor.',
      async run(c, A) { await c.encap(A, 2); } },
    { t: 'Vuelta · los bits llegan a R1', h: 'R1 recibe la respuesta por Gi0/1.',
      async run(c, A) { await c.cable(A, 2, 1); } },
    { t: 'Vuelta · R1 vuelve a leer solo MAC e IP destino', h: 'Capa 2: MAC destino .1A02 = la suya → quita la trama. Capa 3: <b>IP destino 192.168.1.10</b> → red conectada a Gi0/0; TTL − 1. Otra vez, los puertos y los datos <b>no los abre</b>.',
      async run(c, A) { await c.router(A, 1, 'IP destino 192.168.1.10 → conectada en Gi0/0'); } },
    { t: 'Vuelta · R1 reescribe las MAC hacia PC1', h: 'Trama nueva para la red 1: <b>MAC origen</b> = .1A01 (su Gi0/0), <b>MAC destino</b> = PC1 (.0001), FCS nuevo. Las MAC de la ida y de la vuelta son distintas en cada red; las IP solo se han dado la vuelta.',
      async run(c, A) { await c.rewrite(A, 1, KM.r0, KM.pc); } },
    { t: 'Vuelta · los bits llegan a PC1', h: 'La respuesta sale por Gi0/0 de R1 hasta PC1.',
      async run(c, A) { await c.cable(A, 1, 0); } },
    { t: 'Vuelta · PC1 desencapsula y lee la respuesta', h: 'Capa 2: MAC destino suya. Capa 3: IP destino suya. Capa 4: <b>puerto 49152</b> → el navegador que hizo la petición. Capa 5: el navegador muestra la página.',
      async run(c, A) { await c.decap(A, 0, 1, '200 OK: el navegador muestra la página', '49152 → el navegador'); } },
    { t: 'Resumen', h: '<b>Extremos</b> (PC1 y servidor): las 5 capas. <b>Router</b>: capas 1–3; en cada salto, de ida y de vuelta, lee la MAC destino y la IP destino, quita la trama y crea una nueva con <b>MAC nuevas</b>, TTL − 1 y FCS nuevo. <b>IP y puertos</b> no los cambia: en la vuelta solo están intercambiados. Un <b>switch</b> (no dibujado) solo lee la MAC y no cambia nada.',
      run(c) { c.summary(); } }
  ],
  build(stage) {
    const svg = svgStage(stage, 1300, 668), gS = S('g', {}, svg), gF = S('g', {}, svg), gT = S('g', {}, svg), gN = S('g', {}, svg);
    const names = ['5 · Aplicación', '4 · Transporte', '3 · Red', '2 · Enlace', '1 · Física'], PDU = ['Datos', 'Segmento', 'Paquete', 'Trama', 'Bits'];
    const heads = [['PC1', '192.168.1.10 · MAC .0001'], ['R1 (router)', 'Gi0/0 .1A01 · Gi0/1 .1A02'], ['Servidor web', '192.168.2.10 · MAC .0003']];
    const box = [[], [], []];
    line(gS, [KX[0] + KW / 2, KY(4) + KH / 2], [KX[1] - KW / 2, KY(4) + KH / 2], C2.gi, 5);
    line(gS, [KX[1] + KW / 2, KY(4) + KH / 2], [KX[2] - KW / 2, KY(4) + KH / 2], C2.gi, 5);
    fs(txt(gS, (KX[0] + KX[1]) / 2, KY(4) + KH / 2 + 28, 'Red 1 · 192.168.1.0/24', 'tm'), 17);
    fs(txt(gS, (KX[1] + KX[2]) / 2, KY(4) + KH / 2 + 28, 'Red 2 · 192.168.2.0/24', 'tm'), 17);
    KX.forEach((cx, k) => {
      fs(txt(gS, cx, 30, heads[k][0], 't'), 21); fs(txt(gS, cx, 54, heads[k][1], 'tm mono'), 14.5);
      names.forEach((n, i) => {
        const none = k === 1 && i < 2;
        box[k][i] = S('rect', { x: cx - KW / 2, y: KY(i), width: KW, height: KH, rx: 9, fill: none ? 'none' : '#10324f', stroke: none ? '#4b6680' : KCOL[i], 'stroke-width': none ? 2 : 3, 'stroke-dasharray': none ? '7 6' : '' }, gS);
        const t = fs(txt(gS, cx, KY(i) + (none ? 38 : 28), none ? n + ': no la lee' : n, 't'), none ? 15 : 19);
        t.style.fill = none ? '#6b8299' : KCOL[i];
        if (!none) fs(txt(gS, cx, KY(i) + 51, PDU[i], 'tm'), 17);
      });
    });
    const tot = KF.reduce((s, f) => s + f[2], 0), F = {};
    let x = 650 - tot / 2;
    const cap = fs(txt(gF, 650, 556, '', 't'), 19);
    for (const [id, n, w, L] of KF) {
      const g = S('g', {}, gF), r = S('rect', { x, y: 572, width: w, height: 76, rx: 5, fill: ['#3a2a52', '#4a3a1a', '#123d5a', '#1d4a3a'][L], stroke: '#7a9bb8', 'stroke-width': 1 }, g);
      fs(txt(g, x + w / 2, 597, n, 'tm'), 16);
      F[id] = { g, r, v: fs(txt(g, x + w / 2, 632, '', 't mono'), 17) }; x += w;
    }
    const field = (id, state, val) => {
      const f = F[id]; if (val !== undefined) f.v.textContent = val;
      f.g.style.opacity = state === 'off' ? .12 : state === 'gone' ? .3 : state === 'dim' ? .45 : 1;
      f.v.style.textDecoration = state === 'gone' ? 'line-through' : '';
      f.r.style.stroke = state === 'read' ? R1C.hi : state === 'new' ? R1C.mac : '#7a9bb8';
      f.r.style.strokeWidth = state === 'read' || state === 'new' ? 4 : 1;
    };
    const layer = (L, state) => KF.filter(f => f[3] === L).forEach(f => field(f[0], state));
    const tok = S('g', {}, gT), tr = S('rect', { x: -62, y: -18, width: 124, height: 36, rx: 8, stroke: '#0b1220', 'stroke-width': 2 }, tok), tt = fs(txt(tok, 0, 6, '', 't'), 17);
    tt.style.fill = '#0b1220';
    const lane = (k, side) => KX[k] + side * (KW / 2 + 72), cy = i => KY(i) + KH / 2;
    const setTok = i => { tr.style.fill = KCOL[i]; tt.textContent = PDU[i]; };
    const put = (x, y) => tok.setAttribute('transform', `translate(${x},${y})`);
    const lit = (k, i, on) => { const r = box[k][i]; r.style.filter = on ? 'drop-shadow(0 0 8px #fbbf24)' : ''; r.style.strokeWidth = on ? 6 : 3; };
    const unlit = () => box.forEach((c, k) => c.forEach((r, i) => !(k === 1 && i < 2) && lit(k, i, false)));
    const note = (k, s) => { empty(gN); if (!s) return; const w = Math.max(260, s.length * 9.6);
      const b = S('g', { transform: `translate(${Math.min(1300 - w / 2 - 4, Math.max(w / 2 + 4, KX[k]))},508)` }, gN);
      S('rect', { x: -w / 2, y: -22, width: w, height: 34, rx: 8, fill: '#0b2742', stroke: R1C.hi, 'stroke-width': 2 }, b); fs(txt(b, 0, 2, s, 't'), 17).style.fill = R1C.hi; };
    const set = V => KF.forEach(f => field(f[0], 'on', V[f[0]]));
    let at = [lane(0, 1), cy(0)];
    const go = async (A, pts, ms) => { await A.move(tok, [at, ...pts], ms); at = pts[pts.length - 1]; };
    return {
      reset() { unlit(); note(0, ''); KF.forEach(f => field(f[0], 'off', IDA[f[0]])); setTok(0); at = [lane(0, 1), cy(0)]; put(...at); cap.textContent = 'Trama que viaja por el cable'; },
      // un extremo encapsula: baja por su lado del cable (PC1 a la derecha, servidor a la izquierda)
      async encap(A, k) {
        const side = k ? -1 : 1, add = [['data'], ['port'], ['ipo', 'ipd', 'ttl'], ['mdst', 'msrc', 'fcs']], V = k ? VUELTA : IDA;
        note(0, ''); KF.forEach(f => field(f[0], 'off', V[f[0]]));
        cap.textContent = k ? 'Vuelta · trama en la red 2: del servidor a R1' : 'Ida · trama en la red 1: de PC1 a R1';
        at = [lane(k, side), cy(0)]; put(...at);
        for (let i = 0; i < 5; i++) {
          unlit(); lit(k, i, true); setTok(i);
          await go(A, [[lane(k, side), cy(i)]], 400);
          if (i < 4) { add[i].forEach(id => field(id, 'new')); await A.sleep(600); add[i].forEach(id => field(id, 'on')); }
        }
      },
      async cable(A, from, to) {
        unlit(); note(0, ''); setTok(4);
        await go(A, [[lane(to, from < to ? -1 : 1), cy(4)]], 1300);
        lit(to, 4, true);
      },
      // el router sube por el lado de entrada (side) hasta la capa 3: lee MAC destino e IP destino
      async router(A, side, route) {
        unlit(); lit(1, 3, true); setTok(3);
        await go(A, [[lane(1, side), cy(3)]], 400);
        field('mdst', 'read'); field('fcs', 'read'); note(1, `Capa 2: MAC destino ${F.mdst.v.textContent.slice(-5)} = la mía ✔ → quita la trama`); await A.sleep(1300);
        layer(3, 'gone');
        unlit(); lit(1, 2, true); setTok(2);
        await go(A, [[lane(1, side), cy(2)]], 400);
        field('ipd', 'read'); layer(1, 'dim'); layer(0, 'dim'); note(1, 'Capa 3: ' + route); await A.sleep(1400);
        field('ttl', 'new', String(+F.ttl.v.textContent - 1)); note(1, 'TTL − 1 · capas 4 y 5: no las abre 🔒'); await A.sleep(900);
        field('ipd', 'on'); field('ttl', 'on');
      },
      // crea la trama nueva y baja por el lado de salida
      async rewrite(A, side, src, dst) {
        unlit(); lit(1, 3, true); setTok(3);
        await go(A, [[KX[1], KY(2) - 8], [lane(1, -side), cy(2)], [lane(1, -side), cy(3)]], 700);
        field('msrc', 'new', src); field('mdst', 'new', dst); field('fcs', 'new', '✓ nuevo'); layer(1, 'on'); layer(0, 'on');
        cap.textContent = side < 0 ? 'Ida · trama nueva en la red 2: de R1 al servidor' : 'Vuelta · trama nueva en la red 1: de R1 a PC1';
        note(1, `MAC origen ${src.slice(-5)} · MAC destino ${dst.slice(-5)} · FCS nuevo`); await A.sleep(1500);
        unlit(); lit(1, 4, true); setTok(4);
        await go(A, [[lane(1, -side), cy(4)]], 400);
        layer(3, 'on'); note(1, '');
      },
      // un extremo desencapsula las 5 capas
      async decap(A, k, side, app, port) {
        const msg = ['Capa 5: ' + app, 'Capa 4: puerto ' + port, `Capa 3: IP destino ${F.ipd.v.textContent} = la mía ✔`, `Capa 2: MAC destino ${F.mdst.v.textContent.slice(-5)} = la mía ✔ · FCS ✔`];
        for (let i = 3; i >= 0; i--) {
          unlit(); lit(k, i, true); setTok(i);
          await go(A, [[lane(k, side), cy(i)]], 400);
          layer(i, 'read'); note(k, msg[i]); await A.sleep(1200);
          if (i) layer(i, 'gone');
        }
      },
      summary() {
        unlit(); note(1, 'R1 en cada salto: lee MAC destino e IP destino · reescribe MAC · TTL − 1');
        [0, 2].forEach(k => [0, 1, 2, 3, 4].forEach(i => lit(k, i, true))); [2, 3, 4].forEach(i => lit(1, i, true));
        set(VUELTA); field('mdst', 'new', KM.pc); field('msrc', 'new', KM.r0); field('ttl', 'new', '127'); field('fcs', 'new', '✓ nuevo');
        cap.textContent = 'Respuesta al llegar a PC1 · en naranja, lo que reescribe el router: MAC, TTL y FCS';
      }
    };
  }
};
