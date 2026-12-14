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
      fs(txt(g, 500, Y(i) + 87, prot, 'tm'), 16);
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
