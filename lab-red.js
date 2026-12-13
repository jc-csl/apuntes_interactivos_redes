'use strict';
/* ===== Laboratorio comprobable: analiza la configuración IOS escrita y calcula tablas de rutas, ping y traceroute =====
   shortcut: simula solo lo que usan estos laboratorios (un área OSPF, sin resumen automático de RIP, sin ARP ni temporizadores);
   si se añaden laboratorios con más protocolos, ampliar parse() y routesOf(). */
(function (root) {

/* ---------- direcciones IPv4 ---------- */
const ip2n = s => { const p = String(s).split('.').map(Number); return p.length === 4 && p.every(x => x >= 0 && x <= 255 && Number.isInteger(x)) ? ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0 : null; };
const n2ip = n => [24, 16, 8, 0].map(s => (n >>> s) & 255).join('.');
const maskLen = m => { const n = ip2n(m); if (n === null) return null; const len = n.toString(2).replace(/0+$/, '').length; return ((len ? (0xffffffff << (32 - len)) >>> 0 : 0) === n) ? len : null; };
const lenMask = l => (l ? (0xffffffff << (32 - l)) >>> 0 : 0);
const netOf = (ip, len) => (ip2n(ip) & lenMask(len)) >>> 0;
const inNet = (ip, net, len) => netOf(ip, len) === net;
const classful = ip => { const a = ip2n(ip) >>> 24; const len = a < 128 ? 8 : a < 192 ? 16 : 24; return n2ip(netOf(ip, len)); };

/* ---------- nombres de interfaz y palabras abreviadas ---------- */
function normIf(s) {
  const m = String(s).replace(/\s+/g, '').match(/^([a-z]+)([\d/.]+)$/i);
  if (!m) return null;
  const p = m[1].toLowerCase();
  const pre = [['gigabitethernet', 'Gi', 1], ['fastethernet', 'Fa', 1], ['vlan', 'Vlan', 1], ['loopback', 'Lo', 1], ['serial', 'Se', 1]]
    .find(([w, , min]) => p.length >= min && w.startsWith(p));
  return pre ? pre[1] + m[2] : null;
}
const is = (tok, word, min) => !!tok && tok.length >= (min || 1) && word.startsWith(tok.toLowerCase());
const ifLong = n => n.replace(/^Gi/, 'GigabitEthernet').replace(/^Fa/, 'FastEthernet').replace(/^Lo/, 'Loopback').replace(/^Se/, 'Serial');

/* "f0/1 - 3", "f0/1 , f0/5" → [Fa0/1, Fa0/2, Fa0/3] */
function ifRange(txt) {
  const out = [];
  for (const part of txt.split(',')) {
    const m = part.trim().match(/^(.+?)(\d+)\s*-\s*(\d+)$/);
    if (m) { for (let i = +m[2]; i <= +m[3]; i++) { const n = normIf(m[1] + i); if (n) out.push(n); } }
    else { const n = normIf(part); if (n) out.push(n); }
  }
  return out;
}

/* ---------- analizador ---------- */
function newCfg() {
  return { ipRouting: false, vlans: new Set([1]), ifs: {}, rip: null, ospf: null, statics: [], warn: [] };
}
function iface(cfg, name) {
  return cfg.ifs[name] || (cfg.ifs[name] = { name, ip: null, len: null, shut: null, noSw: false, mode: null, vlan: 1, cost: null, bw: null, encap: false, allowed: null });
}
const IGNORE = /^(en(able?)?|conf(igure)?(\s+t(erminal)?)?|end|exit|wr(ite)?(\s+.*)?|copy\s+.*|do\s+.*|!.*|description\s+.*|name\s+.*|duplex\s+.*|speed\s+.*|no\s+ip\s+domain[- ]lookup|banner\s+.*|line\s+.*|password\s+.*|login|service\s+.*|enable\s+secret\s+.*|hostname\s+.*|spanning-tree\s+.*|show\s+.*)$/i;

function parse(text) {
  const cfg = newCfg();
  let ctx = 'g', cur = [];
  for (let raw of String(text || '').split(/\r?\n/)) {
    const line = raw.replace(/^\s*[\w-]+(\([\w-]+\))?[#>]\s*/, '').trim(); // admite líneas pegadas con el prompt
    if (!line) continue;
    const t = line.split(/\s+/), lo = line.toLowerCase();
    const sub = () => {
      if (ctx === 'if') return ifCmd(t);
      if (ctx === 'rip') return ripCmd(t);
      if (ctx === 'ospf') return ospfCmd(t);
      if (ctx === 'vlan') return is(t[0], 'name', 2);
      return false;
    };
    if (ctx !== 'g' && sub()) continue;
    if (globalCmd(t, lo)) continue;
    if (IGNORE.test(line)) { if (/^(end|exit)$/i.test(line)) ctx = 'g'; continue; }
    cfg.warn.push(line);
  }
  return cfg;

  function globalCmd(t, lo) {
    if (is(t[0], 'interface', 3)) {
      const range = is(t[1], 'range', 1);
      const names = range ? ifRange(t.slice(2).join(' ')) : [normIf(t.slice(1).join(''))].filter(Boolean);
      if (!names.length) return false;
      cur = names.map(n => iface(cfg, n)); ctx = 'if'; return true;
    }
    if (t[0] === 'ip' && is(t[1], 'routing', 4) && t.length === 2) { cfg.ipRouting = true; ctx = 'g'; return true; }
    if (t[0] === 'no' && t[1] === 'ip' && is(t[2], 'routing', 4)) { cfg.ipRouting = false; ctx = 'g'; return true; }
    if (t[0] === 'ip' && is(t[1], 'route', 5) && t.length >= 5) {
      const len = maskLen(t[3]);
      if (ip2n(t[2]) === null || len === null) return false;
      cfg.statics.push({ net: netOf(t[2], len), len, nh: ip2n(t[4]) !== null ? t[4] : null, out: ip2n(t[4]) === null ? normIf(t.slice(4).join('')) : null });
      ctx = 'g'; return true;
    }
    if (is(t[0], 'vlan', 2) && t[1] && /^[\d,\s-]+$/.test(t.slice(1).join(''))) {
      for (const part of t.slice(1).join('').split(',')) {
        const [a, b] = part.split('-').map(Number);
        for (let v = a; v <= (b || a); v++) if (v >= 1 && v <= 4094) cfg.vlans.add(v);
      }
      ctx = 'vlan'; return true;
    }
    if (t[0] === 'no' && is(t[1], 'vlan', 2) && +t[2]) { cfg.vlans.delete(+t[2]); ctx = 'g'; return true; }
    if (is(t[0], 'router', 3) && is(t[1], 'rip', 3)) { cfg.rip = cfg.rip || { version: 1, nets: [], auto: true, passive: new Set() }; ctx = 'rip'; return true; }
    if (is(t[0], 'router', 3) && is(t[1], 'ospf', 2) && +t[2]) { cfg.ospf = cfg.ospf || { pid: +t[2], rid: null, ref: 100, nets: [], passive: new Set() }; ctx = 'ospf'; return true; }
    return false;
  }
  function ifCmd(t) {
    const all = f => { cur.forEach(f); return true; };
    if (t[0] === 'ip' && is(t[1], 'address', 2) && t.length === 4) {
      const len = maskLen(t[3]);
      if (ip2n(t[2]) === null || len === null) { cfg.warn.push('Dirección o máscara no válida: ' + t.slice(2).join(' ')); return true; }
      return all(i => { i.ip = t[2]; i.len = len; });
    }
    if (t[0] === 'no' && t[1] === 'ip' && is(t[2], 'address', 2)) return all(i => { i.ip = null; i.len = null; });
    if (is(t[0], 'shutdown', 4) && t.length === 1) return all(i => { i.shut = true; });
    if (t[0] === 'no' && is(t[1], 'shutdown', 4)) return all(i => { i.shut = false; });
    if (t[0] === 'no' && is(t[1], 'switchport', 2) && t.length === 2) return all(i => { i.noSw = true; });
    if (is(t[0], 'switchport', 2)) {
      if (t.length === 1) return all(i => { i.noSw = false; });
      if (is(t[1], 'mode', 2) && is(t[2], 'access', 2)) return all(i => { i.mode = 'access'; });
      if (is(t[1], 'mode', 2) && is(t[2], 'trunk', 2)) return all(i => { i.mode = 'trunk'; });
      if (is(t[1], 'access', 2) && is(t[2], 'vlan', 2) && +t[3]) return all(i => { i.vlan = +t[3]; });
      if (is(t[1], 'trunk', 2) && is(t[2], 'encapsulation', 2) && is(t[3], 'dot1q', 2)) return all(i => { i.encap = true; });
      if (is(t[1], 'trunk', 2) && is(t[2], 'allowed', 2) && is(t[3], 'vlan', 2) && t[4]) {
        const add = is(t[4], 'add', 3), list = (add ? t.slice(5) : t.slice(4)).join('');
        if (!/^[\d,-]+$/.test(list)) return false;
        const vs = list.split(',').flatMap(x => { const [a, b] = x.split('-').map(Number); return Array.from({ length: (b || a) - a + 1 }, (_, k) => a + k); });
        return all(i => { i.allowed = add && i.allowed ? new Set([...i.allowed, ...vs]) : new Set(vs); });
      }
      if (is(t[1], 'trunk', 2) || is(t[1], 'nonegotiate', 3)) return true;
      return false;
    }
    if (t[0] === 'ip' && is(t[1], 'ospf', 2) && is(t[2], 'cost', 2) && +t[3]) return all(i => { i.cost = +t[3]; });
    if (is(t[0], 'bandwidth', 3) && +t[1]) return all(i => { i.bw = +t[1]; });
    return false;
  }
  function ripCmd(t) {
    const r = cfg.rip;
    if (is(t[0], 'version', 2) && (t[1] === '1' || t[1] === '2')) { r.version = +t[1]; return true; }
    if (is(t[0], 'network', 3) && ip2n(t[1]) !== null) { r.nets.push(classful(t[1])); return true; }
    if (t[0] === 'no' && is(t[1], 'auto-summary', 4)) { r.auto = false; return true; }
    if (is(t[0], 'auto-summary', 4)) { r.auto = true; return true; }
    if (is(t[0], 'passive-interface', 3)) { const n = normIf(t.slice(1).join('')); if (n) { r.passive.add(n); return true; } }
    if (is(t[0], 'default-information', 9)) return true;
    return false;
  }
  function ospfCmd(t) {
    const o = cfg.ospf;
    if (is(t[0], 'router-id', 8) && ip2n(t[1]) !== null) { o.rid = t[1]; return true; }
    if (is(t[0], 'network', 3) && ip2n(t[1]) !== null && ip2n(t[2]) !== null && is(t[3], 'area', 2) && t[4] !== undefined) {
      o.nets.push({ ip: ip2n(t[1]), wild: ip2n(t[2]), area: t[4].includes('.') ? String(ip2n(t[4])) : String(+t[4]) }); return true;
    }
    if (is(t[0], 'passive-interface', 3)) { const n = normIf(t.slice(1).join('')); if (n) { o.passive.add(n); return true; } }
    if (is(t[0], 'auto-cost', 4) && is(t[1], 'reference-bandwidth', 3) && +t[2]) { o.ref = +t[2]; return true; }
    return false;
  }
}

/* ---------- modelo de red ---------- */
const AD = { C: 0, S: 1, O: 110, R: 120 };

function build(lab, texts) {
  const D = {};
  for (const [name, d] of Object.entries(lab.devices)) {
    const cfg = parse((d.base || '') + '\n' + (texts[name] || ''));
    D[name] = { name, type: d.type, cfg, l3: [] };
  }
  // capa 2: troncales 802.1Q entre switches (en 3560 hace falta encapsulation dot1q antes del modo trunk)
  const isSw = n => D[n].type !== 'router';
  const trunkUp = (dev, port) => { const i = D[dev].cfg.ifs[port]; return !!i && !i.noSw && i.mode === 'trunk' && i.encap && i.shut !== true; };
  const carries = (dev, port, v) => { const i = D[dev].cfg.ifs[port]; return D[dev].cfg.vlans.has(v) && (!i.allowed || i.allowed.has(v)); };
  const trunks = lab.links.filter(([a, pa, b, pb]) => isSw(a) && isSw(b) && trunkUp(a, pa) && trunkUp(b, pb));
  // dominio de la VLAN v visto desde dev: { equipo: equipo anterior }, para reconstruir el camino de capa 2
  function vdom(dev, v) {
    if (!D[dev].cfg.vlans.has(v)) return {};
    const prev = { [dev]: null }, q = [dev];
    while (q.length) {
      const x = q.shift();
      for (const [a, pa, b, pb] of trunks) for (const [s, ps, t, pt] of [[a, pa, b, pb], [b, pb, a, pa]])
        if (s === x && !(t in prev) && carries(s, ps, v) && carries(t, pt, v)) { prev[t] = x; q.push(t); }
    }
    return prev;
  }
  const l2path = (prev, to) => { const p = []; for (let x = to; x != null; x = prev[x]) p.unshift(x); return p; };
  const hostsIn = (dev, v) => Object.values(lab.hosts).some(h => h.at[0] === dev && accessVlan(D[dev].cfg, h.at[1]) === v);
  const trunkHas = (dev, v) => trunks.some(([a, pa, b, pb]) => (a === dev || b === dev) && carries(a, pa, v) && carries(b, pb, v));

  // interfaces de capa 3 activas
  for (const d of Object.values(D)) {
    const c = d.cfg;
    for (const i of Object.values(c.ifs)) {
      if (!i.ip) continue;
      let up;
      if (d.type === 'router') up = i.shut === false;
      else if (i.name.startsWith('Vlan')) {
        const v = +i.name.slice(4);
        up = i.shut === false && c.vlans.has(v) && (hostsIn(d.name, v) || trunkHas(d.name, v));
      } else up = i.noSw && i.shut !== true;
      if (!up) continue;
      const bwK = i.bw || (i.name.startsWith('Fa') ? 100000 : i.name.startsWith('Se') ? 1544 : 1000000);
      const ref = c.ospf ? c.ospf.ref : 100;
      d.l3.push({ dev: d.name, name: i.name, ip: i.ip, len: i.len, net: netOf(i.ip, i.len), cost: i.cost || Math.max(1, Math.floor(ref * 1000 / bwK)) });
    }
  }
  function accessVlan(c, port) { const i = c.ifs[port]; return i ? (i.noSw ? null : i.vlan) : 1; }
  function l3For(dev, port) {
    const d = D[dev];
    if (d.type === 'router') return d.l3.find(i => i.name === port) || null;
    const i = d.cfg.ifs[port];
    if (i && i.noSw) return d.l3.find(x => x.name === port) || null;
    return d.l3.find(x => x.name === 'Vlan' + accessVlan(d.cfg, port)) || null;
  }
  // vecinos de capa 3 por cada enlace físico
  const adj = [];
  for (const [a, pa, b, pb] of lab.links) {
    const ia = l3For(a, pa), ib = l3For(b, pb);
    if (ia && ib && ia.net === ib.net && ia.len === ib.len) adj.push({ a, ia, b, ib }, { a: b, ia: ib, b: a, ib: ia });
  }
  const routes = {};
  for (const d of Object.values(D)) routes[d.name] = [];
  const add = (dev, r) => routes[dev].push(r);
  for (const d of Object.values(D)) for (const i of d.l3) add(d.name, { t: 'C', net: i.net, len: i.len, out: i.name, metric: 0 });

  // RIP: vector distancia, métrica = saltos
  const ripOn = (d, i) => d.cfg.rip && d.cfg.rip.nets.includes(classful(i.ip));
  const ripM = {};
  for (const d of Object.values(D)) {
    ripM[d.name] = {};
    if (d.cfg.rip) for (const i of d.l3) if (ripOn(d, i)) ripM[d.name][i.net + '/' + i.len] = { m: 0, via: [] };
  }
  for (let round = 0; round < 16; round++) {
    let changed = false;
    for (const e of adj) {
      const A = D[e.a], B = D[e.b];
      if (!ripOn(A, e.ia) || !ripOn(B, e.ib) || A.cfg.rip.passive.has(e.ia.name)) continue;
      for (const [k, r] of Object.entries(ripM[e.a])) {
        const m = r.m + 1; if (m > 15) continue;
        const cur = ripM[e.b][k];
        if (!cur || m < cur.m) { ripM[e.b][k] = { m, via: [{ nh: e.ia.ip, out: e.ib.name, dev: e.a }] }; changed = true; }
        else if (m === cur.m && cur.m > 0 && !cur.via.some(v => v.nh === e.ia.ip)) { cur.via.push({ nh: e.ia.ip, out: e.ib.name, dev: e.a }); changed = true; }
      }
    }
    if (!changed) break;
  }

  // OSPF: estado de enlace + Dijkstra, coste = referencia / ancho de banda
  const ospfOn = (d, i) => d.cfg.ospf && d.cfg.ospf.nets.find(n => ((ip2n(i.ip) & ~n.wild) >>> 0) === ((n.ip & ~n.wild) >>> 0));
  const oAdj = adj.filter(e => {
    const A = D[e.a], B = D[e.b], na = ospfOn(A, e.ia), nb = ospfOn(B, e.ib);
    return na && nb && na.area === nb.area && !A.cfg.ospf.passive.has(e.ia.name) && !B.cfg.ospf.passive.has(e.ib.name);
  });
  const ospfRoutes = {};
  for (const src of Object.values(D)) {
    ospfRoutes[src.name] = [];
    if (!src.cfg.ospf) continue;
    const dist = { [src.name]: 0 }, first = { [src.name]: [] }, done = new Set();
    for (;;) {
      let u = null;
      for (const k in dist) if (!done.has(k) && (u === null || dist[k] < dist[u])) u = k;
      if (u === null) break;
      done.add(u);
      for (const e of oAdj.filter(e => e.a === u)) {
        const nd = dist[u] + e.ia.cost;
        const hop = u === src.name ? [{ nh: e.ib.ip, out: e.ia.name, dev: e.b }] : first[u];
        if (dist[e.b] === undefined || nd < dist[e.b]) { dist[e.b] = nd; first[e.b] = hop.slice(); }
        else if (nd === dist[e.b]) hop.forEach(h => { if (!first[e.b].some(x => x.nh === h.nh)) first[e.b].push(h); });
      }
    }
    const best = {};
    for (const r in dist) for (const i of D[r].l3) {
      if (!ospfOn(D[r], i)) continue;
      const k = i.net + '/' + i.len, m = dist[r] + i.cost;
      if (r === src.name) { best[k] = { m: -1 }; continue; }
      if (!best[k] || m < best[k].m) best[k] = { m, via: first[r].slice() };
      else if (m === best[k].m) first[r].forEach(h => { if (!best[k].via.some(x => x.nh === h.nh)) best[k].via.push(h); });
    }
    for (const [k, b] of Object.entries(best)) if (b.m >= 0) { const [net, len] = k.split('/').map(Number); ospfRoutes[src.name].push({ net, len, m: b.m, via: b.via }); }
  }

  // tabla final: por cada red, la fuente de menor distancia administrativa
  for (const d of Object.values(D)) {
    const conn = new Set(routes[d.name].map(r => r.net + '/' + r.len));
    const cand = {};
    const offer = (k, r) => { if (!conn.has(k) && (!cand[k] || AD[r.t] < AD[cand[k][0].t])) cand[k] = [r]; else if (cand[k] && AD[r.t] === AD[cand[k][0].t] && cand[k][0].t !== 'S') cand[k].push(r); };
    for (const s of d.cfg.statics) {
      const i = s.nh ? d.l3.find(x => inNet(s.nh, x.net, x.len)) : d.l3.find(x => x.name === s.out);
      if (i) offer(s.net + '/' + s.len, { t: 'S', net: s.net, len: s.len, nh: s.nh, out: i.name, metric: 0 });
    }
    for (const r of ospfRoutes[d.name]) r.via.forEach(v => offer(r.net + '/' + r.len, { t: 'O', net: r.net, len: r.len, nh: v.nh, out: v.out, metric: r.m, dev: v.dev }));
    for (const [k, r] of Object.entries(ripM[d.name])) if (r.m > 0) { const [net, len] = k.split('/').map(Number); r.via.forEach(v => offer(k, { t: 'R', net, len, nh: v.nh, out: v.out, metric: r.m, dev: v.dev })); }
    for (const list of Object.values(cand)) list.forEach(r => add(d.name, r));
    routes[d.name].sort((x, y) => x.net - y.net || x.len - y.len || x.t.localeCompare(y.t));
  }

  /* ---- reenvío salto a salto ---- */
  const hostAt = h => lab.hosts[h];
  // VLAN y dominio de capa 2 de un equipo conectado a un switch (null si cuelga de un router o de un puerto enrutado)
  function hostSide(h) {
    const d = D[h.at[0]], i = d.cfg.ifs[h.at[1]];
    if (d.type === 'router' || (i && i.noSw)) return null;
    const v = accessVlan(d.cfg, h.at[1]);
    return { v, dom: vdom(h.at[0], v) };
  }
  // interfaces de capa 3 que ve el equipo y el camino de capa 2 hasta cada una
  function hostGws(h) {
    const s = hostSide(h);
    if (!s) { const i = l3For(h.at[0], h.at[1]); return i ? [{ i, l2: [h.at[0]] }] : []; }
    return Object.keys(s.dom).flatMap(dv => D[dv].l3.filter(x => x.name === 'Vlan' + s.v).map(i => ({ i, l2: l2path(s.dom, dv) })));
  }
  function forward(fromHost, dstIp) {
    const h = hostAt(fromHost), path = [fromHost];
    const hl = h.len || 24;
    if (inNet(dstIp, netOf(h.ip, hl), hl)) {
      const dst = Object.entries(lab.hosts).find(([, x]) => x.ip === dstIp);
      if (!dst) return { ok: false, path, why: 'No hay ningún equipo con ' + dstIp };
      const s = hostSide(h), sx = hostSide(dst[1]);
      if (!s && !sx && h.at.join() === dst[1].at.join()) return { ok: true, path: path.concat(dst[0]) };
      if (s && sx && s.v === sx.v && dst[1].at[0] in s.dom) return { ok: true, path: path.concat(l2path(s.dom, dst[1].at[0]), dst[0]) };
      return { ok: false, path, why: `${fromHost} y ${dst[0]} no están en la misma VLAN conectada (revisa VLAN, puertos access y troncal)` };
    }
    const g = hostGws(h).find(x => x.i.ip === h.gw);
    if (!g) return { ok: false, path, why: `${fromHost}: su puerta de enlace ${h.gw} no responde (¿SVI creada y activa, VLAN en el troncal?)` };
    path.push(...g.l2.slice(0, -1));
    let dev = g.i.dev, ttl = 16;
    while (ttl--) {
      path.push(dev);
      const d = D[dev];
      if (d.type === 'mls' && !d.cfg.ipRouting) return { ok: false, path, why: `${dev}: sin «ip routing» el switch no enruta entre redes` };
      const r = routes[dev].filter(r => inNet(dstIp, r.net, r.len)).sort((a, b) => b.len - a.len || AD[a.t] - AD[b.t])[0];
      if (!r) return { ok: false, path, why: `${dev}: no tiene ruta hacia ${dstIp}` };
      if (r.t === 'C') {
        for (const [n, x] of Object.entries(lab.hosts)) {
          if (x.ip !== dstIp) continue;
          const gx = hostGws(x).find(q => q.i.dev === dev && q.i.name === r.out);
          if (gx) return { ok: true, path: path.concat(gx.l2.slice(0, -1).reverse(), n) };
        }
        return { ok: false, path, why: `${dev}: la red está conectada pero no llega a ${dstIp}` };
      }
      const e = adj.find(e => e.a === dev && e.ia.name === r.out && e.ib.ip === r.nh);
      if (!e) return { ok: false, path, why: `${dev}: el siguiente salto ${r.nh} no responde` };
      dev = e.b;
    }
    return { ok: false, path, why: 'Bucle de enrutamiento (TTL agotado)' };
  }
  function ping(a, b) {
    const go = forward(a, hostAt(b).ip);
    if (!go.ok) return { ok: false, go, why: go.why };
    const back = forward(b, hostAt(a).ip);
    return { ok: back.ok, go, back, why: back.ok ? '' : 'Falla la respuesta: ' + back.why };
  }
  const neighbors = dev => oAdj.filter(e => e.a === dev).map(e => e.b);
  // router-id: el configurado; si no, la IP más alta de una loopback y, si no hay, la más alta de las interfaces activas
  const rid = dev => {
    const d = D[dev], lo = d.l3.filter(i => i.name.startsWith('Lo')), pool = lo.length ? lo : d.l3;
    return (d.cfg.ospf && d.cfg.ospf.rid) || (pool.length ? n2ip(Math.max(...pool.map(i => ip2n(i.ip)))) : '0.0.0.0');
  };
  return { D, routes, adj, oAdj, ping, forward, neighbors, l3For, rid, ospfOn: i => ospfOn(D[i.dev], i) };
}

/* ---------- show ip route ---------- */
function showRoute(net, dev) {
  const rs = net.routes[dev];
  const def = rs.find(r => r.len === 0 && r.t === 'S');
  const L = ['Codes: L - local, C - connected, S - static, R - RIP, O - OSPF', '',
    def ? `Gateway of last resort is ${def.nh} to network 0.0.0.0` : 'Gateway of last resort is not set', ''];
  for (const r of rs) {
    const pfx = `${n2ip(r.net)}/${r.len}`;
    if (r.t === 'C') {
      const i = net.D[dev].l3.find(x => x.name === r.out);
      L.push(`C       ${pfx} is directly connected, ${ifLong(r.out)}`);
      L.push(`L       ${i.ip}/32 is directly connected, ${ifLong(r.out)}`);
    } else if (r.t === 'S') L.push(`S${r.len === 0 ? '*' : ' '}      ${pfx} [1/0] via ${r.nh || ifLong(r.out)}`);
    else L.push(`${r.t}       ${pfx} [${AD[r.t]}/${r.metric}] via ${r.nh}, ${ifLong(r.out)}`);
  }
  return L.join('\n');
}

/* ---------- show ip ospf interface brief / show ip ospf neighbor ---------- */
const pad = (s, n) => String(s).padEnd(n);
function showOspfIf(net, dev) {
  const d = net.D[dev];
  if (!d.cfg.ospf) return '% OSPF no está configurado';
  const L = [pad('Interface', 11) + pad('PID', 5) + pad('Area', 6) + pad('IP Address/Mask', 20) + pad('Cost', 6) + 'Nbrs F/C'];
  for (const i of d.l3) {
    const n = net.ospfOn(i);
    if (!n) continue;
    const nb = net.oAdj.filter(e => e.a === dev && e.ia.name === i.name).length;
    L.push(pad(i.name, 11) + pad(d.cfg.ospf.pid, 5) + pad(n.area, 6) + pad(`${i.ip}/${i.len}`, 20) + pad(i.cost, 6) + `${nb}/${nb}` + (d.cfg.ospf.passive.has(i.name) ? '   (pasiva)' : ''));
  }
  return L.join('\n');
}
function showOspfNb(net, dev) {
  const L = [pad('Neighbor ID', 15) + pad('Pri', 5) + pad('State', 12) + pad('Address', 16) + 'Interface'];
  for (const e of net.oAdj.filter(e => e.a === dev)) L.push(pad(net.rid(e.b), 15) + pad('1', 5) + pad(e.ia.name.startsWith('Se') ? 'FULL/  -' : 'FULL/DR', 12) + pad(e.ib.ip, 16) + ifLong(e.ia.name));
  return L.join('\n');
}

/* ---------- laboratorios ---------- */
const BASE_TRI = {
  R1: `interface gi0/0\n ip address 10.0.12.1 255.255.255.252\n no shutdown\ninterface fa0/1\n ip address 10.0.13.1 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.1.1 255.255.255.0\n no shutdown`,
  R2: `interface gi0/0\n ip address 10.0.12.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.23.1 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.2.1 255.255.255.0\n no shutdown`,
  R3: `interface fa0/1\n ip address 10.0.13.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.23.2 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.3.1 255.255.255.0\n no shutdown`
};
const TRI = {
  devices: {
    R1: { type: 'router', x: 230, y: 110, base: BASE_TRI.R1 },
    R2: { type: 'router', x: 500, y: 270, base: BASE_TRI.R2 },
    R3: { type: 'router', x: 770, y: 110, base: BASE_TRI.R3 }
  },
  hosts: {
    PCA: { x: 80, y: 250, ip: '192.168.1.10', gw: '192.168.1.1', at: ['R1', 'Gi0/2'] },
    PCB: { x: 500, y: 380, ip: '192.168.2.10', gw: '192.168.2.1', at: ['R2', 'Gi0/2'] },
    PCC: { x: 920, y: 250, ip: '192.168.3.10', gw: '192.168.3.1', at: ['R3', 'Gi0/2'] }
  },
  links: [['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R1', 'Fa0/1', 'R3', 'Fa0/1'], ['R2', 'Gi0/1', 'R3', 'Gi0/1']],
  labels: [[300, 215, 'Gi · 10.0.12.0/30'], [700, 215, 'Gi · 10.0.23.0/30'], [500, 95, 'Fa · 10.0.13.0/30']]
};
const has = (net, dev, t, ip) => net.routes[dev].some(r => r.t === t && n2ip(r.net) === ip);
const pathTxt = p => p.join(' → ');

const LABS = {
  rip: Object.assign({}, TRI, {
    traces: [['PCA', 'PCC'], ['PCA', 'PCB'], ['PCB', 'PCC']],
    sol: {
      R1: `router rip\n version 2\n no auto-summary\n network 10.0.0.0\n network 192.168.1.0\n passive-interface gi0/2`,
      R2: `router rip\n version 2\n no auto-summary\n network 10.0.0.0\n network 192.168.2.0\n passive-interface gi0/2`,
      R3: `router rip\n version 2\n no auto-summary\n network 10.0.0.0\n network 192.168.3.0\n passive-interface gi0/2`
    },
    checks(net) {
      const out = [];
      for (const r of ['R1', 'R2', 'R3']) {
        const rip = net.D[r].cfg.rip, n = r.slice(1);
        out.push([!!rip && rip.version === 2, `${r}: RIP versión 2 (router rip · version 2)`]);
        out.push([!!rip && !rip.auto, `${r}: sin resumen automático (no auto-summary)`]);
        out.push([!!rip && rip.nets.includes('10.0.0.0') && rip.nets.includes(`192.168.${n}.0`), `${r}: anuncia 10.0.0.0 y 192.168.${n}.0`]);
        out.push([!!rip && rip.passive.has('Gi0/2'), `${r}: Gi0/2 (LAN) como passive-interface`]);
        const others = ['1', '2', '3'].filter(x => x !== n);
        out.push([others.every(x => has(net, r, 'R', `192.168.${x}.0`)), `${r}: aprende por RIP las LAN 192.168.${others[0]}.0 y 192.168.${others[1]}.0`]);
      }
      const p = net.ping('PCA', 'PCC');
      out.push([p.ok, 'Ping PCA → PCC' + (p.ok ? '' : ': ' + p.why)]);
      out.push([p.ok && pathTxt(p.go.path) === 'PCA → R1 → R3 → PCC', 'RIP elige R1 → R3 (1 salto por el enlace Fa) aunque haya un camino Gi']);
      out.push([net.ping('PCA', 'PCB').ok && net.ping('PCB', 'PCC').ok, 'Ping PCA → PCB y PCB → PCC']);
      return out;
    }
  }),
  // OSPF: el mismo triángulo + un enlace serie de respaldo R1–R3 (coste 647 por defecto, 20 con ip ospf cost)
  ospf: Object.assign({}, TRI, {
    devices: {
      R1: Object.assign({}, TRI.devices.R1, { base: BASE_TRI.R1 + `\ninterface s0/0/0\n ip address 10.0.31.1 255.255.255.252\n no shutdown` }),
      R2: TRI.devices.R2,
      R3: Object.assign({}, TRI.devices.R3, { base: BASE_TRI.R3 + `\ninterface s0/0/0\n ip address 10.0.31.2 255.255.255.252\n no shutdown` })
    },
    links: TRI.links.concat([['R1', 'Se0/0/0', 'R3', 'Se0/0/0', -60]]),
    labels: TRI.labels.concat([[500, 40, 'Serie s0/0/0 · 10.0.31.0/30']]),
    traces: [['PCA', 'PCC'], ['PCA', 'PCB'], ['PCB', 'PCC']],
    sol: {
      R1: `interface s0/0/0\n ip ospf cost 20\nrouter ospf 1\n router-id 1.1.1.1\n auto-cost reference-bandwidth 1000\n network 10.0.12.0 0.0.0.3 area 0\n network 10.0.13.0 0.0.0.3 area 0\n network 10.0.31.0 0.0.0.3 area 0\n network 192.168.1.0 0.0.0.255 area 0\n passive-interface gi0/2`,
      R2: `router ospf 1\n router-id 2.2.2.2\n auto-cost reference-bandwidth 1000\n network 10.0.12.0 0.0.0.3 area 0\n network 10.0.23.0 0.0.0.3 area 0\n network 192.168.2.0 0.0.0.255 area 0\n passive-interface gi0/2`,
      R3: `interface s0/0/0\n ip ospf cost 20\nrouter ospf 1\n router-id 3.3.3.3\n auto-cost reference-bandwidth 1000\n network 10.0.13.0 0.0.0.3 area 0\n network 10.0.23.0 0.0.0.3 area 0\n network 10.0.31.0 0.0.0.3 area 0\n network 192.168.3.0 0.0.0.255 area 0\n passive-interface gi0/2`
    },
    checks(net) {
      const out = [], rids = [];
      for (const r of ['R1', 'R2', 'R3']) {
        const o = net.D[r].cfg.ospf, n = r.slice(1);
        out.push([!!o, `${r}: proceso OSPF (router ospf 1)`]);
        out.push([!!o && !!o.rid, `${r}: router-id fijado (p. ej. ${n}.${n}.${n}.${n})`]);
        if (o && o.rid) rids.push(o.rid);
        out.push([!!o && o.ref === 1000, `${r}: auto-cost reference-bandwidth 1000 (Gi = 1, Fa = 10)`]);
        const nb = r === 'R2' ? 2 : 3;
        out.push([net.neighbors(r).length === nb, `${r}: ${nb} vecinos OSPF (show ip ospf neighbor)`]);
        if (r !== 'R2') {
          const se = net.D[r].l3.find(i => i.name === 'Se0/0/0');
          out.push([!!se && net.D[r].cfg.ifs['Se0/0/0'].cost === 20 && !!net.ospfOn(se), `${r}: enlace serie Se0/0/0 en OSPF con ip ospf cost 20 (en vez de 647)`]);
        }
        out.push([!!o && o.passive.has('Gi0/2'), `${r}: Gi0/2 (LAN) como passive-interface`]);
        const others = ['1', '2', '3'].filter(x => x !== n);
        out.push([others.every(x => has(net, r, 'O', `192.168.${x}.0`)), `${r}: aprende por OSPF las LAN 192.168.${others[0]}.0 y 192.168.${others[1]}.0`]);
      }
      out.push([rids.length === 3 && new Set(rids).size === 3, 'Los router-id son distintos']);
      const p = net.ping('PCA', 'PCC');
      out.push([p.ok, 'Ping PCA → PCC' + (p.ok ? '' : ': ' + p.why)]);
      out.push([p.ok && pathTxt(p.go.path) === 'PCA → R1 → R2 → R3 → PCC', 'OSPF elige R1 → R2 → R3 (coste 1+1+1 = 3) y no el Fa directo (10+1 = 11) ni el serie (20+1 = 21)']);
      out.push([net.ping('PCA', 'PCB').ok && net.ping('PCB', 'PCC').ok, 'Ping PCA → PCB y PCB → PCC']);
      return out;
    }
  }),
  multicapa: {
    devices: {
      MLS: { type: 'mls', x: 330, y: 140 },
      R1: { type: 'router', x: 700, y: 140, base: `interface gi0/0\n ip address 10.0.0.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 172.16.0.1 255.255.255.0\n no shutdown\nip route 192.168.10.0 255.255.255.0 10.0.0.1\nip route 192.168.20.0 255.255.255.0 10.0.0.1` }
    },
    hosts: {
      PC10: { x: 200, y: 300, ip: '192.168.10.10', gw: '192.168.10.1', at: ['MLS', 'Fa0/1'] },
      PC20: { x: 460, y: 300, ip: '192.168.20.10', gw: '192.168.20.1', at: ['MLS', 'Fa0/2'] },
      SRV: { x: 880, y: 140, ip: '172.16.0.10', gw: '172.16.0.1', at: ['R1', 'Gi0/1'] }
    },
    links: [['MLS', 'Gi0/1', 'R1', 'Gi0/0']],
    labels: [[515, 125, 'Gi0/1 ↔ Gi0/0 · 10.0.0.0/30'], [790, 125, '172.16.0.0/24'], [185, 215, 'Fa0/1 · VLAN 10'], [480, 215, 'Fa0/2 · VLAN 20']],
    traces: [['PC10', 'PC20'], ['PC10', 'SRV'], ['PC20', 'SRV']],
    sol: {
      MLS: `vlan 10\n name VENTAS\nvlan 20\n name ADMIN\ninterface fa0/1\n switchport mode access\n switchport access vlan 10\ninterface fa0/2\n switchport mode access\n switchport access vlan 20\nip routing\ninterface vlan 10\n ip address 192.168.10.1 255.255.255.0\n no shutdown\ninterface vlan 20\n ip address 192.168.20.1 255.255.255.0\n no shutdown\ninterface gi0/1\n no switchport\n ip address 10.0.0.1 255.255.255.252\n no shutdown\nip route 0.0.0.0 0.0.0.0 10.0.0.2`
    },
    checks(net) {
      const c = net.D.MLS.cfg, i = n => c.ifs[n] || {};
      const svi = (v, ip) => i('Vlan' + v).ip === ip && i('Vlan' + v).len === 24 && i('Vlan' + v).shut === false;
      const p1 = net.ping('PC10', 'PC20'), p2 = net.ping('PC10', 'SRV');
      return [
        [c.vlans.has(10) && c.vlans.has(20), 'VLAN 10 y VLAN 20 creadas'],
        [i('Fa0/1').mode === 'access' && i('Fa0/1').vlan === 10, 'Fa0/1: switchport mode access · access vlan 10'],
        [i('Fa0/2').mode === 'access' && i('Fa0/2').vlan === 20, 'Fa0/2: switchport mode access · access vlan 20'],
        [c.ipRouting, 'Enrutamiento activado (ip routing)'],
        [svi(10, '192.168.10.1'), 'SVI interface vlan 10 · 192.168.10.1/24 · no shutdown'],
        [svi(20, '192.168.20.1'), 'SVI interface vlan 20 · 192.168.20.1/24 · no shutdown'],
        [i('Gi0/1').noSw && i('Gi0/1').ip === '10.0.0.1', 'Gi0/1 puerto enrutado: no switchport · 10.0.0.1/30'],
        [net.routes.MLS.some(r => r.t === 'S' && r.len === 0 && r.nh === '10.0.0.2'), 'Ruta por defecto hacia R1 (ip route 0.0.0.0 0.0.0.0 10.0.0.2)'],
        [p1.ok, 'Ping PC10 → PC20 (entre VLAN, dentro del switch)' + (p1.ok ? '' : ': ' + p1.why)],
        [p2.ok, 'Ping PC10 → servidor 172.16.0.10 (sale por el puerto enrutado)' + (p2.ok ? '' : ': ' + p2.why)]
      ];
    }
  },
  // dos switches multicapa unidos por troncal: MLS1 enruta (SVI 10, 20, 99) y sale a R1; MLS2 solo conmuta VLAN 10 y 20
  multicapa2: {
    devices: {
      MLS1: { type: 'mls', x: 380, y: 100 },
      MLS2: { type: 'mls', x: 380, y: 290 },
      R1: { type: 'router', x: 720, y: 100, base: `interface gi0/0\n ip address 10.0.0.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 172.16.0.1 255.255.255.0\n no shutdown\nip route 192.168.10.0 255.255.255.0 10.0.0.1\nip route 192.168.20.0 255.255.255.0 10.0.0.1\nip route 192.168.99.0 255.255.255.0 10.0.0.1` }
    },
    hosts: {
      PC1: { x: 150, y: 70, ip: '192.168.10.11', gw: '192.168.10.1', at: ['MLS1', 'Fa0/1'] },
      SRV99: { x: 150, y: 190, ip: '192.168.99.10', gw: '192.168.99.1', at: ['MLS1', 'Fa0/3'] },
      PC2: { x: 250, y: 390, ip: '192.168.10.12', gw: '192.168.10.1', at: ['MLS2', 'Fa0/1'] },
      PC3: { x: 510, y: 390, ip: '192.168.20.12', gw: '192.168.20.1', at: ['MLS2', 'Fa0/2'] },
      INET: { x: 900, y: 100, ip: '172.16.0.10', gw: '172.16.0.1', at: ['R1', 'Gi0/1'] }
    },
    links: [['MLS1', 'Gi0/1', 'MLS2', 'Gi0/1'], ['MLS1', 'Gi0/2', 'R1', 'Gi0/0']],
    labels: [[555, 85, 'Gi0/2 no switchport · 10.0.0.0/30'], [810, 85, '172.16.0.0/24'], [500, 200, 'troncal 802.1Q · Gi0/1 ↔ Gi0/1'],
      [255, 62, 'Fa0/1 · VLAN 10'], [290, 165, 'Fa0/3 · VLAN 99'], [250, 335, 'Fa0/1 · VLAN 10'], [520, 335, 'Fa0/2 · VLAN 20']],
    traces: [['PC3', 'PC1'], ['PC2', 'PC1'], ['PC3', 'SRV99'], ['PC2', 'INET']],
    sol: {
      MLS1: `vlan 10\n name VENTAS\nvlan 20\n name ADMIN\nvlan 99\n name SERVIDORES\ninterface fa0/1\n switchport mode access\n switchport access vlan 10\ninterface fa0/3\n switchport mode access\n switchport access vlan 99\ninterface gi0/1\n switchport trunk encapsulation dot1q\n switchport mode trunk\nip routing\ninterface vlan 10\n ip address 192.168.10.1 255.255.255.0\n no shutdown\ninterface vlan 20\n ip address 192.168.20.1 255.255.255.0\n no shutdown\ninterface vlan 99\n ip address 192.168.99.1 255.255.255.0\n no shutdown\ninterface gi0/2\n no switchport\n ip address 10.0.0.1 255.255.255.252\n no shutdown\nip route 0.0.0.0 0.0.0.0 10.0.0.2`,
      MLS2: `vlan 10\n name VENTAS\nvlan 20\n name ADMIN\ninterface fa0/1\n switchport mode access\n switchport access vlan 10\ninterface fa0/2\n switchport mode access\n switchport access vlan 20\ninterface gi0/1\n switchport trunk encapsulation dot1q\n switchport mode trunk`
    },
    checks(net) {
      const c1 = net.D.MLS1.cfg, c2 = net.D.MLS2.cfg;
      const i1 = n => c1.ifs[n] || {}, i2 = n => c2.ifs[n] || {};
      const acc = (i, v) => i.mode === 'access' && i.vlan === v;
      const trunk = i => i.encap && i.mode === 'trunk' && !i.noSw;
      const svi = (v, ip) => i1('Vlan' + v).ip === ip && i1('Vlan' + v).len === 24 && i1('Vlan' + v).shut === false;
      const pings = [['PC2', 'PC1', 'misma VLAN 10 a través del troncal'], ['PC3', 'PC1', 'VLAN 20 → VLAN 10, enrutado en MLS1'],
        ['PC3', 'SRV99', 'VLAN 20 → VLAN 99'], ['PC2', 'INET', 'sale a Internet por el puerto enrutado de MLS1']];
      return [
        [[10, 20, 99].every(v => c1.vlans.has(v)), 'MLS1: VLAN 10, 20 y 99 creadas'],
        [[10, 20].every(v => c2.vlans.has(v)), 'MLS2: VLAN 10 y 20 creadas'],
        [acc(i1('Fa0/1'), 10) && acc(i1('Fa0/3'), 99), 'MLS1: Fa0/1 access VLAN 10 · Fa0/3 access VLAN 99'],
        [acc(i2('Fa0/1'), 10) && acc(i2('Fa0/2'), 20), 'MLS2: Fa0/1 access VLAN 10 · Fa0/2 access VLAN 20'],
        [trunk(i1('Gi0/1')) && trunk(i2('Gi0/1')), 'Gi0/1 troncal en los dos: switchport trunk encapsulation dot1q + switchport mode trunk'],
        [c1.ipRouting, 'MLS1: ip routing'],
        [svi(10, '192.168.10.1') && svi(20, '192.168.20.1') && svi(99, '192.168.99.1'), 'MLS1: SVI vlan 10, 20 y 99 (.1/24) con no shutdown'],
        [i1('Gi0/2').noSw && i1('Gi0/2').ip === '10.0.0.1', 'MLS1: Gi0/2 no switchport · 10.0.0.1/30 hacia R1'],
        [net.routes.MLS1.some(r => r.t === 'S' && r.len === 0 && r.nh === '10.0.0.2'), 'MLS1: ruta por defecto hacia R1 (10.0.0.2)'],
        ...pings.map(([a, b, t]) => { const p = net.ping(a, b); return [p.ok, `Ping ${a} → ${b} (${t})` + (p.ok ? '' : ': ' + p.why)]; })
      ];
    }
  }
};

/* ---------- interfaz ---------- */
const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

function mount(el, id) {
  const lab = LABS[id], devs = Object.keys(lab.devices).filter(d => !lab.devices[d].base || lab.sol[d]);
  const key = 'lab-red:' + id;
  let saved = {};
  try { saved = JSON.parse(localStorage.getItem(key) || '{}'); } catch (e) { saved = {}; }
  el.innerHTML = `<div class="lab-topo"></div>
    <div class="lab-tabs" role="tablist">${devs.map((d, k) => `<button type="button" role="tab" aria-selected="${k === 0}" data-d="${d}">${d}</button>`).join('')}</div>
    ${devs.map((d, k) => `<div class="lab-dev" data-d="${d}" ${k ? 'hidden' : ''}>
      ${lab.devices[d].base ? `<details class="base"><summary>Configuración de partida de ${d} (ya cargada)</summary><pre>${esc(lab.devices[d].base)}</pre></details>` : ''}
      <label>Comandos de <b>${d}</b> (modo configuración, se admiten abreviaturas y el prompt pegado)
      <textarea spellcheck="false" autocapitalize="off" data-d="${d}" placeholder="${d}(config)# ..."></textarea></label></div>`).join('')}
    <div class="lab-actions">
      <button type="button" class="btn primary" data-a="check">✔ Comprobar</button>
      <button type="button" class="btn" data-a="sol">Cargar solución</button>
      <button type="button" class="btn" data-a="clear">Borrar</button>
    </div>
    <div class="lab-out" aria-live="polite"></div>`;
  const ta = {};
  el.querySelectorAll('textarea').forEach(t => { ta[t.dataset.d] = t; t.value = saved[t.dataset.d] || ''; t.oninput = save; });
  function save() { try { localStorage.setItem(key, JSON.stringify(Object.fromEntries(devs.map(d => [d, ta[d].value])))); } catch (e) { /* almacenamiento no disponible: se pierde al recargar */ } }
  el.querySelectorAll('[role=tab]').forEach(b => b.onclick = () => {
    el.querySelectorAll('[role=tab]').forEach(x => x.setAttribute('aria-selected', x === b));
    el.querySelectorAll('.lab-dev').forEach(p => { p.hidden = p.dataset.d !== b.dataset.d; });
  });
  const out = el.querySelector('.lab-out');
  drawTopo(el.querySelector('.lab-topo'), lab, null);
  el.querySelector('[data-a=check]').onclick = check;
  el.querySelector('[data-a=sol]').onclick = () => { devs.forEach(d => { ta[d].value = lab.sol[d] || ''; }); save(); check(); };
  el.querySelector('[data-a=clear]').onclick = () => { devs.forEach(d => { ta[d].value = ''; }); save(); out.innerHTML = ''; drawTopo(el.querySelector('.lab-topo'), lab, null); };

  function check() {
    const texts = Object.fromEntries(devs.map(d => [d, ta[d].value]));
    const net = build(lab, texts), res = lab.checks(net), okN = res.filter(r => r[0]).length;
    const warns = devs.flatMap(d => net.D[d].cfg.warn.map(w => `${d}: ${w}`));
    const [a, b] = lab.traces[0], p = net.ping(a, b);
    drawTopo(el.querySelector('.lab-topo'), lab, p.go.path);
    const routers = Object.keys(lab.devices);
    out.innerHTML = `<div class="callout ${okN === res.length ? 'ok' : 'warn'}"><span class="score">${okN} de ${res.length} comprobaciones correctas</span>${okN === res.length ? ' · ¡laboratorio superado!' : ''}</div>
      <ul class="checks">${res.map(([ok, t]) => `<li class="${ok ? 'ok' : ''}">${esc(t)}</li>`).join('')}</ul>
      ${warns.length ? `<p class="warnings">Líneas no reconocidas por el simulador: ${warns.map(esc).join(' · ')}</p>` : ''}
      <div class="terminal"><div class="terminal-bar"><span class="terminal-dots" aria-hidden="true"><i></i><i></i><i></i></span><span>traceroute / ping</span></div><pre>${lab.traces.map(([x, y]) => {
        const q = net.ping(x, y);
        return esc(`${x}> ping ${lab.hosts[y].ip}   ${q.ok ? '!!!!!  éxito' : '.....  falla'}\n   ida:    ${pathTxt(q.go.path)}${q.ok ? '\n   vuelta: ' + pathTxt(q.back.path) : '\n   ' + q.why}`);
      }).join('\n\n')}</pre></div>
      ${routers.map(r => `<details><summary>${r}# show ip route</summary><pre>${esc(showRoute(net, r))}</pre></details>`).join('')}
      ${id === 'ospf' ? routers.map(r => `<details><summary>${r}# show ip ospf interface brief · show ip ospf neighbor</summary><pre>${esc(`Router ID ${net.rid(r)}\n\n${showOspfIf(net, r)}\n\n${showOspfNb(net, r)}`)}</pre></details>`).join('') : ''}`;
  }
}

/* topología estática (SVG claro) con el camino del primer ping resaltado */
function drawTopo(box, lab, path) {
  const NSs = 'http://www.w3.org/2000/svg';
  const mk = (tag, a, p, txt) => { const e = document.createElementNS(NSs, tag); for (const k in a) e.setAttribute(k, a[k]); if (txt !== undefined) e.textContent = txt; p.appendChild(e); return e; };
  box.innerHTML = '';
  const svg = mk('svg', { viewBox: '0 0 1000 440', class: 'svg', role: 'img', 'aria-label': 'Topología del laboratorio' }, box);
  const pos = n => lab.devices[n] || lab.hosts[n];
  const onPath = (a, b) => path && path.some((x, k) => (x === a && path[k + 1] === b) || (x === b && path[k + 1] === a));
  const edges = lab.links.map(([a, pa, b, , bend]) => [a, b, pa.slice(0, 2), bend || 0]).concat(Object.entries(lab.hosts).map(([h, x]) => [h, x.at[0], 'LAN', 0]));
  const STY = { Fa: ['#a06600', 3, '8 5'], Se: ['#c0267a', 3, '14 4 3 4'], Gi: ['#0769ad', 5, 'none'], LAN: ['#0769ad', 5, 'none'] };
  for (const [a, b, t, bend] of edges) {
    const A = pos(a), B = pos(b), hl = onPath(a, b) && !bend, [col, w, dash] = STY[t] || STY.Gi;
    // enlace paralelo (bend): curva para que no tape al otro enlace entre los mismos equipos
    const cx = (A.x + B.x) / 2 + (bend ? (A.y - B.y) / Math.hypot(B.x - A.x, B.y - A.y) * bend * 2 : 0);
    const cy = (A.y + B.y) / 2 + (bend ? (B.x - A.x) / Math.hypot(B.x - A.x, B.y - A.y) * bend * 2 : 0);
    mk('path', { d: `M${A.x},${A.y} Q${cx},${cy} ${B.x},${B.y}`, fill: 'none', stroke: hl ? '#0b8763' : col, 'stroke-width': hl ? 7 : w, 'stroke-dasharray': hl ? 'none' : dash, 'stroke-linecap': 'round' }, svg);
  }
  for (const [x, y, t] of lab.labels || []) mk('text', { x, y, 'text-anchor': 'middle', class: 'tm sm' }, svg, t);
  for (const [n, d] of Object.entries(lab.devices)) {
    const g = mk('g', { transform: `translate(${d.x},${d.y})` }, svg);
    if (d.type === 'router') mk('circle', { r: 28, fill: '#0769ad' }, g);
    else mk('rect', { x: -60, y: -24, width: 120, height: 48, rx: 6, fill: '#054a7a' }, g);
    mk('text', { y: d.type === 'mls' ? -2 : 5, 'text-anchor': 'middle', class: 't', style: 'fill:#fff' }, g, n);
    if (d.type === 'mls') mk('text', { y: 14, 'text-anchor': 'middle', class: 'xs', style: 'fill:#cfe6f5' }, g, 'switch multicapa');
  }
  for (const [n, h] of Object.entries(lab.hosts)) {
    const g = mk('g', { transform: `translate(${h.x},${h.y})` }, svg);
    mk('rect', { x: -22, y: -16, width: 44, height: 30, rx: 4, fill: '#fff', stroke: '#0b2742', 'stroke-width': 2 }, g);
    mk('text', { y: 32, 'text-anchor': 'middle', class: 't sm' }, g, n);
    mk('text', { y: 46, 'text-anchor': 'middle', class: 'tm xs mono' }, g, h.ip);
  }
  if (path) mk('text', { x: 20, y: 28, class: 't sm', style: 'fill:#0b8763' }, svg, 'Camino del primer ping: ' + pathTxt(path));
}

const api = { parse, build, showRoute, showOspfIf, showOspfNb, LABS, mount, normIf, classful };
if (typeof module !== 'undefined' && module.exports) module.exports = api;
else {
  root.LabRed = api;
  document.addEventListener('DOMContentLoaded', () => document.querySelectorAll('[data-lab]').forEach(el => mount(el, el.dataset.lab)));
}
})(typeof window !== 'undefined' ? window : globalThis);
