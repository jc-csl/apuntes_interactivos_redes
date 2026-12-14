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
  const pre = [['gigabitethernet', 'Gi', 1], ['fastethernet', 'Fa', 1], ['vlan', 'Vlan', 1], ['loopback', 'Lo', 1], ['serial', 'Se', 1], ['port-channel', 'Po', 2], ['tunnel', 'Tu', 2]]
    .find(([w, , min]) => p.length >= min && w.startsWith(p));
  return pre ? pre[1] + m[2] : null;
}
const is = (tok, word, min) => !!tok && tok.length >= (min || 1) && word.startsWith(tok.toLowerCase());
const ifLong = n => n.replace(/^Gi/, 'GigabitEthernet').replace(/^Fa/, 'FastEthernet').replace(/^Lo/, 'Loopback').replace(/^Se/, 'Serial').replace(/^Po/, 'Port-channel').replace(/^Tu/, 'Tunnel');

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

/* ---------- contraseñas: tipo 5 (secret, hash) y tipo 7 (password cifrada, reversible), como las muestra show running-config ---------- */
const hash5 = p => { let a = 0x811c9dc5, b = 0x9e3779b9; for (const ch of String(p)) { a = Math.imul(a ^ ch.charCodeAt(0), 16777619) >>> 0; b = Math.imul(b + ch.charCodeAt(0), 2654435761) >>> 0; } return '$1$mERr$' + (a.toString(36) + b.toString(36) + 'xxxxxxxxxx').slice(0, 22); };
const to7 = p => Array.from(String(p)).map(ch => ch.charCodeAt(0).toString(16).padStart(2, '0')).join('').toUpperCase();
const from7 = h => /^([0-9A-F]{2})+$/i.test(h) ? h.match(/../g).map(x => String.fromCharCode(parseInt(x, 16))).join('') : h;
// W = palabras tras "secret" / "password": [clave] o [0|5|7, clave]
const pwOf = W => { const k = W.length > 1 && /^[057]$/.test(W[0]) ? W[0] : null, v = W[W.length - 1]; return k === '5' ? { pass: null, hash: v } : { pass: k === '7' ? from7(v) : v, hash: null }; };
const passOk = (o, p) => !!o && (o.pass === p || (!!o.hash && hash5(p) === o.hash));

/* ---------- analizador ---------- */
function newCfg() {
  return { ipRouting: false, vlans: new Set([1]), vlanNames: {}, ifs: {}, rip: null, ospf: null, statics: [], shows: [], warn: [],
    hostname: null, domain: null, rsa: 0, sshVer: null, users: {}, enable: null, encrypt: false, banner: null, lines: {},
    acls: {}, nat: { rules: [], pools: {} }, dhcp: { excl: [], pools: {} }, stp: { mode: 'pvst', prio: {} },
    vtp: { mode: 'server', domain: '', password: '', version: 1 } };
}
function iface(cfg, name) {
  return cfg.ifs[name] || (cfg.ifs[name] = { name, ip: null, len: null, shut: null, noSw: false, mode: null, vlan: 1, cost: null, bw: null, encap: false, allowed: null,
    encapS: null, clock: null, ppp: null, papSent: null, aclIn: null, aclOut: null, nat: null, helper: null, dhcpCl: false, dot1q: null, dot1qNat: false, native: null, noneg: false,
    ps: null, chan: null, portfast: false, bpdu: false, hsrp: null });
}
// interfaces pasivas: admite "passive-interface default" y las excepciones "no passive-interface X"
function passiveSet() {
  return { def: false, yes: new Set(), no: new Set(),
    has(n) { return this.def ? !this.no.has(n) : this.yes.has(n); },
    add(n) { this.yes.add(n); this.no.delete(n); },
    del(n) { this.yes.delete(n); this.no.add(n); } };
}
// comandos IOS válidos que no cambian nada de lo simulado: se aceptan sin aviso (también abreviados y con "no")
const HARMLESS = [['enable', 2], ['disable', 4], ['configure', 4], ['end', 3], ['exit', 2], ['write', 2], ['copy', 2], ['reload', 3], ['clear', 3],
  ['ping', 2], ['traceroute', 3], ['terminal', 3], ['clock', 2], ['debug', 3], ['undebug', 2], ['logout', 4],
  ['description', 4], ['banner', 2], ['logging', 4], ['service', 4], ['spanning-tree', 3], ['duplex', 2], ['speed', 3], ['cdp', 3],
  ['ipv6', 4], ['ntp', 3], ['snmp-server', 3], ['errdisable', 3], ['mac', 3], ['udld', 3], ['power', 3], ['vrrp', 3], ['glbp', 3],
  ['lldp', 3], ['mdix', 2], ['vtp', 3], ['storm-control', 3], ['history', 4], ['log-adjacency-changes', 3], ['timers', 3],
  ['maximum-paths', 3], ['distance', 4], ['neighbor', 3], ['area', 3], ['mtu', 3], ['keepalive', 4], ['name', 2]];
// órdenes de modo exec (no se guardan en la configuración) y comandos de valor único (el nuevo sustituye al anterior)
const EXEC_W = [['enable', 2], ['disable', 4], ['configure', 4], ['write', 2], ['copy', 2], ['reload', 3], ['clear', 3], ['ping', 2], ['traceroute', 3],
  ['terminal', 3], ['debug', 3], ['undebug', 2], ['logout', 4], ['end', 3], ['exit', 2]];
const SINGLE = ['description', 'speed', 'duplex', 'mtu', 'keepalive', 'banner'];
function harmless(t) {
  const w = t[0] === 'no' ? t.slice(1) : t;
  if (!w.length) return false;
  if (HARMLESS.some(([k, m]) => is(w[0], k, m))) return true;
  if (w[0] === 'ip' && w[1] && ['domain-lookup', 'ssh', 'helper-address', 'http', 'name-server', 'cef', 'classless', 'subnet-zero'].some(k => is(w[1], k, k === 'domain-lookup' ? 8 : 3))) return true; // «ip dom» es ambiguo en IOS: no se acepta en silencio
  if (w[0] === 'ip' && is(w[1], 'ospf', 2) && w[2] && !is(w[2], 'cost', 2)) return true; // hello-interval, priority, authentication...
  if (is(w[0], 'encapsulation', 3) && /^(ppp|hdlc|fr)/.test(w[1] || '')) return true;
  if (is(w[0], 'switchport', 2) && ['voice', 'port-security', 'host', 'protected', 'priority'].some(k => is(w[1], k, 2))) return true;
  return false;
}

/* ACL: tipo por número y una regla "permit|deny ..." → { act, proto, src, dst, sp, dp, icmp, text } */
const aclType = n => (n >= 1 && n <= 99) || (n >= 1300 && n <= 1999) ? 'std' : (n >= 100 && n <= 199) || (n >= 2000 && n <= 2699) ? 'ext' : null;
const ICMP_T = ['echo', 'echo-reply', 'unreachable', 'time-exceeded', 'redirect', 'traceroute', 'host-unreachable', 'net-unreachable', 'port-unreachable'];
function aclAddr(t, k, std) {
  if (is(t[k], 'any', 2)) return [{ ip: 0, wild: 0xffffffff }, k + 1];
  if (is(t[k], 'host', 2) && ip2n(t[k + 1]) !== null) return [{ ip: ip2n(t[k + 1]), wild: 0 }, k + 2];
  if (ip2n(t[k]) === null) return null;
  if (ip2n(t[k + 1]) !== null) return [{ ip: ip2n(t[k]), wild: ip2n(t[k + 1]) }, k + 2];
  return std ? [{ ip: ip2n(t[k]), wild: 0 }, k + 1] : null; // en estándar, sin wildcard = host
}
function aclPorts(t, k) {
  if (['eq', 'neq', 'gt', 'lt'].includes(t[k]) && t[k + 1]) return [t.slice(k, k + 2).join(' '), k + 2];
  if (t[k] === 'range' && t[k + 1] && t[k + 2]) return [t.slice(k, k + 3).join(' '), k + 3];
  return [null, k];
}
function aclRule(t, type) {
  const act = ['permit', 'deny'].find(x => is(t[0], x, 1));
  if (!act) return null;
  if (type === 'std') {
    const a = aclAddr(t, 1, true);
    if (!a || (a[1] < t.length && !is(t[a[1]], 'log', 3))) return null;
    return { act, proto: 'ip', src: a[0], dst: { ip: 0, wild: 0xffffffff }, text: t.join(' ') };
  }
  const proto = t[1] && (['ip', 'icmp', 'tcp', 'udp', 'eigrp', 'ospf', 'gre', 'esp', 'ahp', 'pim'].find(x => is(t[1], x, 2)) || (/^\d+$/.test(t[1]) ? t[1] : null));
  if (!proto) return null;
  const s = aclAddr(t, 2, false); if (!s) return null;
  const [sp, k1] = aclPorts(t, s[1]);
  const d = aclAddr(t, k1, false); if (!d) return null;
  let [dp, k] = aclPorts(t, d[1]), icmp = null;
  if (proto === 'icmp' && t[k] && (ICMP_T.includes(t[k]) || /^\d+$/.test(t[k]))) icmp = t[k++];
  while (k < t.length && ['log', 'log-input', 'established'].some(x => is(t[k], x, 3))) k++;
  if (k < t.length) return null;
  if ((sp || dp) && proto !== 'tcp' && proto !== 'udp') return null;
  return { act, proto, src: s[0], dst: d[0], sp, dp, icmp, text: t.join(' ') };
}
const wmatch = (ip, a) => ((ip2n(ip) & ~a.wild) >>> 0) === ((a.ip & ~a.wild) >>> 0);
// el paquete simulado es un ping ICMP (kind: echo o echo-reply)
function aclPermits(acl, src, dst, kind) {
  if (!acl) return true; // ACL aplicada pero no creada: IOS deja pasar todo
  const r = acl.rules.find(r => (r.proto === 'ip' || r.proto === 'icmp' || r.proto === '1') && wmatch(src, r.src) && wmatch(dst, r.dst) && (!r.icmp || r.icmp === kind));
  return !!r && r.act === 'permit'; // deny implícito al final
}

function parse(text) {
  const cfg = newCfg();
  let ctx = 'g', cur = [], curV = [], curAcl = null, curPool = null, curLine = null, T = [];
  for (let raw of String(text || '').split(/\r?\n/)) {
    const line = raw.replace(/^\s*[\w-]+(\([\w-]+\))?[#>]\s*/, '').trim(); // admite líneas pegadas con el prompt
    if (!line) continue;
    T = line.split(/\s+/); const t = T.map(x => x.toLowerCase());
    if (t[0].startsWith('!')) continue;
    // show (también "do show"): se guarda para mostrar su salida al comprobar
    const sh = t[0] === 'do' ? t.slice(1) : t;
    if (is(sh[0], 'show', 2)) { cfg.shows.push(sh.join(' ')); continue; }
    const sub = () => {
      if (ctx === 'if') return ifCmd(t);
      if (ctx === 'rip') return ripCmd(t);
      if (ctx === 'ospf') return ospfCmd(t);
      if (ctx === 'vlan' && is(t[0], 'name', 2) && T[1]) { curV.forEach(v => { cfg.vlanNames[v] = T[1]; }); return true; }
      if (ctx === 'acl') return aclEntry(t, T);
      if (ctx === 'dhcp') return dhcpCmd(t, T);
      if (ctx === 'line') return lineCmd(t, T);
      return false;
    };
    if (ctx !== 'g' && sub()) continue;
    if (globalCmd(t)) continue;
    if (t[0] === 'do' || harmless(t)) { if (is(t[0], 'end', 3) || is(t[0], 'exit', 2)) ctx = 'g'; else if (t[0] !== 'do') keepExtra(line, t); continue; }
    cfg.warn.push(line);
  }
  // modo en que queda: lo usa la terminal para el prompt
  cfg.ctx = ctx === 'acl' ? (curAcl.type === 'std' ? 'stdacl' : 'extacl') : ctx === 'if' && cur.some(i => i.name.includes('.')) ? 'subif' : ctx === 'if' && cur.length > 1 ? 'ifrange' : ctx;
  return cfg;

  // líneas válidas sin efecto en la simulación: se guardan en su bloque para que show running-config las muestre
  function keepExtra(line, t) {
    if (EXEC_W.some(([k, m]) => is(t[0], k, m))) return;
    const hs = ctx === 'if' ? cur : ctx === 'rip' ? [cfg.rip] : ctx === 'ospf' ? [cfg.ospf] : ctx === 'line' ? [curLine] : ctx === 'dhcp' ? [curPool] : ctx === 'g' ? [cfg] : [];
    const no = t[0] === 'no', key = no ? t[1] : t[0], first = x => x.toLowerCase().split(/\s+/)[0];
    const same = x => !!key && (first(x).startsWith(key) || key.startsWith(first(x)));
    for (const h of hs) {
      h.extra = (h.extra || []).filter(x => !(same(x) && (no || SINGLE.some(k => is(key, k, 2)))));
      const hk = HARMLESS.find(([k, m]) => is(t[0], k, m)); // abreviatura → palabra completa, como IOS
      if (!no) h.extra.push(hk ? line.replace(/^\S+/, hk[0]) : line);
    }
  }
  function globalCmd(t) {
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
      let rest = t.slice(4), nh = null, out = null;
      if (ip2n(rest[0]) !== null) nh = rest.shift();
      else { // interfaz de salida ("gi0/1" o "gi 0/1") y, opcionalmente, siguiente salto
        for (let k = 1; k <= Math.min(2, rest.length) && !out; k++) { const n = normIf(rest.slice(0, k).join('')); if (n) { out = n; rest = rest.slice(k); } }
        if (!out) return false;
        if (ip2n(rest[0]) !== null) nh = rest.shift();
      }
      const ad = /^\d+$/.test(rest[0] || '') ? +rest[0] : 1; // estática flotante: distancia administrativa al final
      cfg.statics.push({ net: netOf(t[2], len), len, nh, out, ad });
      ctx = 'g'; return true;
    }
    if (t[0] === 'no' && t[1] === 'ip' && is(t[2], 'route', 5) && t.length >= 5) {
      const len = maskLen(t[4]);
      if (ip2n(t[3]) === null || len === null) return false;
      const net = netOf(t[3], len);
      cfg.statics = cfg.statics.filter(r => !(r.net === net && r.len === len)); ctx = 'g'; return true;
    }
    // VTP: modo, dominio, contraseña y versión (en client no se pueden crear VLAN: las recibe del server)
    if (is(t[0], 'vtp', 3) || (t[0] === 'no' && is(t[1], 'vtp', 3))) {
      const no = t[0] === 'no', w = no ? t.slice(1) : t, W = no ? T.slice(1) : T;
      const mode = is(w[1], 'mode', 2) && (no ? 'server' : ['server', 'client', 'transparent'].find(x => is(w[2], x, 2)));
      if (mode) cfg.vtp.mode = mode;
      else if (is(w[1], 'domain', 2) && W[2] && !no) cfg.vtp.domain = W[2];
      else if (is(w[1], 'password', 2) && (no || W[2])) cfg.vtp.password = no ? '' : W[2];
      else if (is(w[1], 'version', 2) && (no || /^[12]$/.test(w[2]))) cfg.vtp.version = no ? 1 : +w[2];
      else return false;
      ctx = 'g'; return true;
    }
    if (is(t[0], 'vlan', 2) && t[1] && /^[\d,\s-]+$/.test(t.slice(1).join(''))) {
      if (cfg.vtp.mode === 'client') { cfg.warn.push('VTP VLAN configuration not allowed when device is in CLIENT mode. (antes: vtp mode server o transparent)'); ctx = 'g'; return true; }
      curV = [];
      for (const part of t.slice(1).join('').split(',')) {
        const [a, b] = part.split('-').map(Number);
        for (let v = a; v <= (b || a); v++) if (v >= 1 && v <= 4094) { cfg.vlans.add(v); curV.push(v); }
      }
      ctx = 'vlan'; return true;
    }
    if (t[0] === 'no' && is(t[1], 'vlan', 2) && +t[2]) { cfg.vlans.delete(+t[2]); ctx = 'g'; return true; }
    if (is(t[0], 'router', 3) && is(t[1], 'rip', 2)) { cfg.rip = cfg.rip || { version: 1, nets: [], auto: true, passive: passiveSet(), defOrig: false }; ctx = 'rip'; return true; }
    if (is(t[0], 'router', 3) && is(t[1], 'ospf', 2) && +t[2]) { cfg.ospf = cfg.ospf || { pid: +t[2], rid: null, ref: 100, nets: [], passive: passiveSet() }; ctx = 'ospf'; return true; }
    if (t[0] === 'no' && is(t[1], 'router', 3) && is(t[2], 'rip', 2)) { cfg.rip = null; ctx = 'g'; return true; }
    if (t[0] === 'no' && is(t[1], 'router', 3) && is(t[2], 'ospf', 2)) { cfg.ospf = null; ctx = 'g'; return true; }
    const r = securityCmd(t) || aclGlobal(t) || natGlobal(t) || dhcpGlobal(t) || stpGlobal(t);
    if (r) ctx = r === 'keep' ? ctx : r === true ? 'g' : r;
    return !!r;
  }
  /* --- SSH, usuarios, contraseñas, consola y vty --- */
  function securityCmd(t) {
    const no = t[0] === 'no', w = no ? t.slice(1) : t, W = no ? T.slice(1) : T;
    if (is(w[0], 'hostname', 2) && W[1] && !no) { cfg.hostname = W[1]; return true; }
    if (w[0] === 'ip' && ((w[1] === 'domain' && is(w[2], 'name', 1) && W[3]) || (is(w[1], 'domain-name', 8) && W[2]))) { cfg.domain = no ? null : W[W.length - 1]; return true; }
    if (w[0] === 'ip' && is(w[1], 'default-gateway', 9) && (no || ip2n(w[2]) !== null)) { cfg.defGw = no ? null : w[2]; return true; }
    if (is(w[0], 'crypto', 3) && is(w[1], 'key', 2) && is(w[2], 'zeroize', 2)) { cfg.rsa = 0; return true; }
    if (is(w[0], 'crypto', 3) && is(w[1], 'key', 2) && is(w[2], 'generate', 2) && is(w[3], 'rsa', 1) && !no) {
      if (!cfg.hostname) { cfg.warn.push('% Please define a hostname other than Router. (hostname …)'); return true; }
      if (!cfg.domain) { cfg.warn.push('% Please define a domain-name first. (ip domain-name …)'); return true; }
      const m = w.findIndex(x => is(x, 'modulus', 3)), bits = m > 0 ? +w[m + 1] : 1024;
      if (!(bits >= 360 && bits <= 4096)) { cfg.warn.push('Módulo RSA no válido (360-4096): ' + w[m + 1]); return true; }
      cfg.rsa = bits; return true;
    }
    if (w[0] === 'ip' && is(w[1], 'ssh', 3)) {
      if (is(w[2], 'version', 2) && /^[12]$/.test(w[3] || '')) {
        if (!no && w[3] === '2' && cfg.rsa < 768) { cfg.warn.push('Please create RSA keys to enable SSH (and of atleast 768 bits for SSH v2).'); return true; }
        cfg.sshVer = no ? null : +w[3]; return true;
      }
      return !!w[2]; // time-out, authentication-retries...
    }
    if (is(w[0], 'username', 3) && W[1]) {
      if (no) { delete cfg.users[W[1]]; return true; }
      const k = w.findIndex((x, i) => i > 1 && (is(x, 'secret', 3) || is(x, 'password', 4)));
      if (k < 0 || !W[k + 1]) return false;
      const pv = w.findIndex(x => is(x, 'privilege', 3));
      cfg.users[W[1]] = Object.assign(pwOf(W.slice(k + 1)), { secret: is(w[k], 'secret', 3), priv: pv > 0 ? +w[pv + 1] : 1 }); return true;
    }
    if (is(w[0], 'enable', 2) && (is(w[1], 'secret', 3) || is(w[1], 'password', 4))) {
      if (no) { cfg.enable = null; return true; }
      if (!W[2]) return false;
      cfg.enable = Object.assign(pwOf(W.slice(2)), { secret: is(w[1], 'secret', 3) }); return true;
    }
    if (is(w[0], 'service', 4) && is(w[1], 'password-encryption', 3)) { cfg.encrypt = !no; return 'keep'; }
    if (is(w[0], 'banner', 2) && is(w[1], 'motd', 2)) { cfg.banner = no ? null : W.slice(2).join(' ').replace(/^(\S)(.*)\1$/, '$2'); return 'keep'; }
    if (is(w[0], 'line', 3) && !no) {
      const k = is(w[1], 'vty', 1) ? 'vty' : is(w[1], 'console', 3) ? 'con' : is(w[1], 'aux', 2) ? 'aux' : null;
      if (!k || !/^\d+$/.test(w[2] || '')) return false;
      curLine = cfg.lines[k] = cfg.lines[k] || { range: w.slice(2).join(' '), pass: null, login: null, input: null, acl: null };
      return 'line';
    }
    return false;
  }
  function lineCmd(t, T) {
    const L = curLine, no = t[0] === 'no', w = no ? t.slice(1) : t;
    if (is(w[0], 'password', 4)) { if (no) { L.pass = null; return true; } if (!T[1]) return false; L.pass = pwOf(T.slice(1)).pass; return true; }
    if (is(w[0], 'login', 4)) { L.login = no ? 'none' : is(w[1], 'local', 2) ? 'local' : w[1] ? null : 'line'; return no || !w[1] || is(w[1], 'local', 2); }
    if (is(w[0], 'transport', 4) && is(w[1], 'input', 1)) {
      const v = w.slice(2);
      if (!no && (!v.length || !v.every(x => ['ssh', 'telnet', 'all', 'none'].some(k => is(x, k, 2))))) return false;
      L.input = no ? null : v.map(x => ['ssh', 'telnet', 'all', 'none'].find(k => is(x, k, 2))); return true;
    }
    if (is(w[0], 'access-class', 3)) { if (!no && !(T[1] && /^(in|out)$/.test(t[2] || ''))) return false; L.acl = no ? null : T[1]; return true; }
    return ['exec-timeout', 'logging', 'privilege', 'history', 'session-timeout', 'transport', 'exec', 'motd-banner', 'stopbits', 'speed', 'length', 'width'].some(k => is(w[0], k, 3));
  }
  /* --- ACL numeradas y con nombre --- */
  function getAcl(name, type) { return cfg.acls[name] = cfg.acls[name] || { name, type, rules: [], remarks: [] }; }
  function aclGlobal(t) {
    if (is(t[0], 'access-list', 3) && /^\d+$/.test(t[1] || '')) {
      const type = aclType(+t[1]);
      if (!type) return false;
      if (is(t[2], 'remark', 3)) { getAcl(t[1], type).remarks.push(T.slice(3).join(' ')); return 'keep'; }
      const r = aclRule(t.slice(2), type);
      if (!r) return false;
      const a = getAcl(t[1], type); r.seq = (a.rules.length ? a.rules[a.rules.length - 1].seq : 0) + 10; a.rules.push(r); return 'keep';
    }
    if (t[0] === 'no' && is(t[1], 'access-list', 3) && /^\d+$/.test(t[2] || '')) { delete cfg.acls[t[2]]; return 'keep'; }
    if (t[0] === 'ip' && is(t[1], 'access-list', 3) && (is(t[2], 'standard', 2) || is(t[2], 'extended', 2)) && T[3]) {
      curAcl = getAcl(T[3], is(t[2], 'standard', 2) ? 'std' : 'ext'); return 'acl';
    }
    if (t[0] === 'no' && t[1] === 'ip' && is(t[2], 'access-list', 3) && T[4]) { delete cfg.acls[T[4]]; return 'keep'; }
    return false;
  }
  function aclEntry(t, T) {
    if (is(t[0], 'remark', 3)) { curAcl.remarks.push(T.slice(1).join(' ')); return true; }
    if (t[0] === 'no' && /^\d+$/.test(t[1] || '')) { curAcl.rules = curAcl.rules.filter(r => r.seq !== +t[1]); return true; }
    const seq = /^\d+$/.test(t[0]) ? +t.shift() : null, r = aclRule(t, curAcl.type);
    if (!r) return false;
    r.seq = seq || (curAcl.rules.length ? Math.max(...curAcl.rules.map(x => x.seq)) : 0) + 10;
    curAcl.rules = curAcl.rules.filter(x => x.seq !== r.seq).concat(r).sort((a, b) => a.seq - b.seq);
    return true;
  }
  /* --- NAT --- */
  function natGlobal(t) {
    const no = t[0] === 'no', w = no ? t.slice(1) : t, W = no ? T.slice(1) : T;
    if (w[0] !== 'ip' || !is(w[1], 'nat', 3)) return false;
    const N = cfg.nat;
    if (is(w[2], 'pool', 2) && W[3]) {
      if (no) { delete N.pools[W[3]]; return 'keep'; }
      const len = is(w[6], 'netmask', 3) ? maskLen(w[7]) : is(w[6], 'prefix-length', 3) ? +w[7] : null;
      if (ip2n(w[4]) === null || ip2n(w[5]) === null || len === null || !(len >= 0 && len <= 32)) return false;
      N.pools[W[3]] = { start: w[4], end: w[5], len }; return 'keep';
    }
    if (is(w[2], 'inside', 2) && is(w[3], 'source', 2)) {
      let r = null;
      if (is(w[4], 'static', 2) && ip2n(w[5]) !== null && ip2n(w[6]) !== null) r = { type: 'static', local: w[5], global: w[6] };
      else if (is(w[4], 'list', 2) && W[5]) {
        if (is(w[6], 'interface', 3)) {
          const ifn = normIf(w[7] || '') || normIf((w[7] || '') + (w[8] || ''));
          if (!ifn) return false;
          r = { type: 'list', acl: W[5], iface: ifn, overload: w.some(x => is(x, 'overload', 2)) };
        } else if (is(w[6], 'pool', 2) && W[7]) r = { type: 'list', acl: W[5], pool: W[7], overload: w.some(x => is(x, 'overload', 2)) };
      }
      if (!r) return false;
      const same = x => x.type === r.type && (r.type === 'static' ? x.local === r.local : x.acl === r.acl);
      N.rules = N.rules.filter(x => !same(x));
      if (!no) N.rules.push(r);
      return 'keep';
    }
    return false;
  }
  /* --- DHCP --- */
  function dhcpGlobal(t) {
    const no = t[0] === 'no', w = no ? t.slice(1) : t, W = no ? T.slice(1) : T;
    if (w[0] !== 'ip' || !is(w[1], 'dhcp', 3)) return false;
    if (is(w[2], 'excluded-address', 2) && ip2n(w[3]) !== null && (!w[4] || ip2n(w[4]) !== null)) {
      const k = w[3] + '-' + (w[4] || w[3]);
      cfg.dhcp.excl = cfg.dhcp.excl.filter(x => x.join('-') !== k);
      if (!no) cfg.dhcp.excl.push([w[3], w[4] || w[3]]);
      return 'keep';
    }
    if (is(w[2], 'pool', 2) && W[3]) {
      if (no) { delete cfg.dhcp.pools[W[3]]; return 'keep'; }
      curPool = cfg.dhcp.pools[W[3]] = cfg.dhcp.pools[W[3]] || { name: W[3], net: null, len: null, gw: null, dns: [], domain: null };
      return 'dhcp';
    }
    return !!w[2] && ['snooping', 'relay', 'conflict', 'ping'].some(k => is(w[2], k, 3)) && 'keep';
  }
  function dhcpCmd(t, T) {
    const P = curPool;
    if (is(t[0], 'network', 3) && ip2n(t[1]) !== null) {
      const len = t[2] && t[2].startsWith('/') ? +t[2].slice(1) : maskLen(t[2]);
      if (len === null || !(len >= 0 && len <= 32)) return false;
      P.net = n2ip(netOf(t[1], len)); P.len = len; return true;
    }
    if (is(t[0], 'default-router', 3) && ip2n(t[1]) !== null) { P.gw = t[1]; return true; }
    if (is(t[0], 'dns-server', 3) && t.length > 1 && t.slice(1).every(x => ip2n(x) !== null)) { P.dns = t.slice(1); return true; }
    if (is(t[0], 'domain-name', 3) && T[1]) { P.domain = T[1]; return true; }
    return ['lease', 'option', 'netbios-name-server', 'host', 'client-identifier', 'hardware-address'].some(k => is(t[0], k, 3)) && t.length > 1;
  }
  /* --- spanning-tree global --- */
  function stpGlobal(t) {
    if (!is(t[0], 'spanning-tree', 3)) return false;
    if (is(t[1], 'mode', 2)) { const m = ['pvst', 'rapid-pvst', 'mst'].find(x => is(t[2], x, 2)); if (!m) return false; cfg.stp.mode = m; return 'keep'; }
    if (is(t[1], 'vlan', 2) && /^[\d,-]+$/.test(t[2] || '')) {
      const vs = t[2].split(',').flatMap(x => { const [a, b] = x.split('-').map(Number); return Array.from({ length: (b || a) - a + 1 }, (_, k) => a + k); });
      let p;
      if (is(t[3], 'priority', 2)) { p = +t[4]; if (!(p >= 0 && p <= 61440 && p % 4096 === 0)) { cfg.warn.push('% Bridge Priority must be in increments of 4096: ' + t[4]); return 'keep'; } }
      else if (is(t[3], 'root', 2)) p = is(t[4], 'primary', 2) ? 24576 : is(t[4], 'secondary', 2) ? 28672 : null;
      if (p == null) return false;
      const how = is(t[3], 'root', 2) ? 'root ' + (p === 24576 ? 'primary' : 'secondary') : 'priority ' + p;
      vs.forEach(v => { cfg.stp.prio[v] = p; (cfg.stp.how = cfg.stp.how || {})[v] = how; }); return 'keep';
    }
    return false;
  }
  function vlanList(txt) {
    const parts = txt.split(',').map(x => x.match(/^(\d+)(?:-(\d+))?$/));
    if (parts.some(m => !m || +m[1] < 1 || +(m[2] || m[1]) > 4094 || +(m[2] || m[1]) < +m[1])) return null;
    return parts.flatMap(([, a, b]) => Array.from({ length: +(b || a) - +a + 1 }, (_, k) => +a + k));
  }
  function ifCmd(t) {
    const all = f => { cur.forEach(f); return true; };
    const ext = ifExtra(t);
    if (ext !== null) return ext;
    if (t[0] === 'ip' && is(t[1], 'address', 2) && t.length === 4) {
      const len = maskLen(t[3]);
      if (ip2n(t[2]) === null || len === null) { cfg.warn.push('Dirección o máscara no válida: ' + t.slice(2).join(' ')); return true; }
      return all(i => { i.ip = t[2]; i.len = len; });
    }
    if (t[0] === 'no' && t[1] === 'ip' && is(t[2], 'address', 2)) return all(i => { i.ip = null; i.len = null; });
    if (is(t[0], 'shutdown', 2) && t.length === 1) return all(i => { i.shut = true; });
    if (t[0] === 'no' && is(t[1], 'shutdown', 2)) return all(i => { i.shut = false; });
    if (t[0] === 'no' && is(t[1], 'switchport', 2)) {
      if (t.length === 2) return all(i => { i.noSw = true; });
      if (is(t[2], 'access', 2)) return all(i => { i.vlan = 1; });
      if (is(t[2], 'mode', 2)) return all(i => { i.mode = null; });
      if (is(t[2], 'trunk', 2) && is(t[3], 'encapsulation', 2)) return all(i => { i.encap = false; });
      if (is(t[2], 'trunk', 2) && is(t[3], 'allowed', 2)) return all(i => { i.allowed = null; });
      if (is(t[2], 'trunk', 2) && is(t[3], 'native', 2)) return all(i => { i.native = null; });
      if (is(t[2], 'nonegotiate', 3)) return all(i => { i.noneg = false; });
      if (is(t[2], 'trunk', 2)) return true;
      return false;
    }
    if (is(t[0], 'switchport', 2)) {
      if (t.length === 1) return all(i => { i.noSw = false; });
      if (is(t[1], 'mode', 2) && is(t[2], 'access', 2)) return all(i => { i.mode = 'access'; });
      if (is(t[1], 'mode', 2) && is(t[2], 'trunk', 2)) return all(i => { i.mode = 'trunk'; });
      if (is(t[1], 'mode', 2) && is(t[2], 'dynamic', 2)) {
        if (cur.some(i => i.noneg)) { cfg.warn.push("Command rejected: Conflict between 'nonegotiate' and 'dynamic' status." + ' (antes: no switchport nonegotiate)'); return true; }
        return all(i => { i.mode = is(t[3], 'desirable', 1) ? 'desirable' : 'dynamic'; });
      }
      if (is(t[1], 'nonegotiate', 3)) {
        if (cur.some(i => i.mode !== 'access' && i.mode !== 'trunk')) { cfg.warn.push("Command rejected: Conflict between 'nonegotiate' and 'dynamic' status." + ' (antes: switchport mode trunk o access)'); return true; }
        return all(i => { i.noneg = true; });
      }
      if (is(t[1], 'trunk', 2) && is(t[2], 'native', 2) && is(t[3], 'vlan', 2) && +t[4] >= 1 && +t[4] <= 4094) return all(i => { i.native = +t[4]; });
      if (is(t[1], 'access', 2) && is(t[2], 'vlan', 2) && +t[3]) return all(i => { i.vlan = +t[3]; });
      if (is(t[1], 'trunk', 2) && is(t[2], 'encapsulation', 2) && is(t[3], 'dot1q', 2)) return all(i => { i.encap = true; });
      if (is(t[1], 'trunk', 2) && is(t[2], 'allowed', 2) && is(t[3], 'vlan', 2) && t[4]) {
        const full = () => new Set(Array.from({ length: 4094 }, (_, k) => k + 1));
        if (is(t[4], 'all', 2)) return all(i => { i.allowed = null; });
        if (is(t[4], 'none', 2)) return all(i => { i.allowed = new Set(); });
        const op = ['add', 'remove', 'except'].find(o => is(t[4], o, 2)), vs = vlanList((op ? t.slice(5) : t.slice(4)).join(''));
        if (!vs) return false;
        return all(i => {
          const curS = i.allowed ? new Set(i.allowed) : full();
          if (op === 'add') i.allowed = i.allowed ? new Set([...i.allowed, ...vs]) : null;
          else if (op === 'remove') { vs.forEach(v => curS.delete(v)); i.allowed = curS; }
          else if (op === 'except') { const f = full(); vs.forEach(v => f.delete(v)); i.allowed = f; }
          else i.allowed = new Set(vs);
        });
      }
      if (is(t[1], 'trunk', 2)) return true;
      return false;
    }
    if (t[0] === 'ip' && is(t[1], 'ospf', 2) && is(t[2], 'cost', 2) && +t[3]) return all(i => { i.cost = +t[3]; });
    if (t[0] === 'no' && t[1] === 'ip' && is(t[2], 'ospf', 2) && is(t[3], 'cost', 2)) return all(i => { i.cost = null; });
    if (is(t[0], 'bandwidth', 3) && +t[1]) return all(i => { i.bw = +t[1]; });
    if (t[0] === 'no' && is(t[1], 'bandwidth', 3)) return all(i => { i.bw = null; });
    return false;
  }
  function ifExtra(t) {
    const all = f => { cur.forEach(f); return true; }, no = t[0] === 'no', w = no ? t.slice(1) : t, W = no ? T.slice(1) : T;
    if (is(w[0], 'encapsulation', 3)) {
      if (/^(ppp|hdlc)$/.test(w[1] || '')) return all(i => { i.encapS = no ? null : w[1]; });
      if (is(w[1], 'dot1q', 2) && (no || +w[2])) return all(i => { i.dot1q = no ? null : +w[2]; i.dot1qNat = !no && is(w[3], 'native', 2); });
      return null;
    }
    if (is(w[0], 'clock', 2) && is(w[1], 'rate', 2)) { if (!no && !+w[2]) return false; return all(i => { i.clock = no ? null : +w[2]; }); }
    if (is(w[0], 'ppp', 3)) {
      if (is(w[1], 'authentication', 3)) {
        const m = w.slice(2).filter(x => x === 'chap' || x === 'pap');
        if (!no && !m.length) return false;
        return all(i => { i.ppp = no ? null : m; });
      }
      if (is(w[1], 'chap', 3) && is(w[2], 'hostname', 3)) { if (!no && !W[3]) return false; return all(i => { i.chapHost = no ? null : W[3]; }); }
      if (is(w[1], 'chap', 3) && is(w[2], 'password', 3)) { if (!no && !W[3]) return false; return all(i => { i.chapPass = no ? null : W[W.length - 1]; }); }
      if (is(w[1], 'pap', 3) && is(w[2], 'sent-username', 3) && W[3] && is(w[4], 'password', 4) && W[W.length - 1]) return all(i => { i.papSent = no ? null : { u: W[3], p: W[W.length - 1] }; });
      return !!w[1] || null;
    }
    if (w[0] === 'ip' && is(w[1], 'access-group', 8)) {
      const dir = ['in', 'out'].find(d => w.slice(2).includes(d)), name = W[2] && !/^(in|out)$/i.test(W[2]) ? W[2] : null;
      if (!dir || (!no && !name)) return false;
      return all(i => { i[dir === 'in' ? 'aclIn' : 'aclOut'] = no ? null : name; });
    }
    if (w[0] === 'ip' && is(w[1], 'nat', 3) && w.length === 3 && (is(w[2], 'inside', 2) || is(w[2], 'outside', 2))) return all(i => { i.nat = no ? null : is(w[2], 'inside', 2) ? 'inside' : 'outside'; });
    if (w[0] === 'ip' && is(w[1], 'helper-address', 3)) { if (!no && ip2n(w[2]) === null) return false; return all(i => { i.helper = no ? null : w[2]; }); }
    if (w[0] === 'ip' && is(w[1], 'address', 2) && is(w[2], 'dhcp', 2)) return all(i => { i.dhcpCl = !no; if (!no) { i.ip = null; i.len = null; } });
    if (is(w[0], 'switchport', 2) && is(w[1], 'port-security', 3)) {
      if (!no && w.length === 2 && cur.some(i => i.mode !== 'access')) { cfg.warn.push(`Command rejected: ${cur.find(i => i.mode !== 'access').name} is a dynamic port. (antes: switchport mode access)`); return true; }
      return all(i => {
        const ps = i.ps = i.ps || { on: false, max: 1, sticky: false, macs: [], violation: 'shutdown' };
        if (w.length === 2) ps.on = !no;
        else if (is(w[2], 'maximum', 2) && +w[3]) ps.max = no ? 1 : +w[3];
        else if (is(w[2], 'mac-address', 3)) { if (is(w[3], 'sticky', 2)) ps.sticky = !no; else if (W[3]) ps.macs.push(W[3]); }
        else if (is(w[2], 'violation', 2)) ps.violation = ['protect', 'restrict', 'shutdown'].find(x => is(w[3], x, 2)) || 'shutdown';
      });
    }
    if (is(w[0], 'channel-group', 3)) {
      if (no) return all(i => { i.chan = null; });
      const m = ['active', 'passive', 'on', 'desirable', 'auto'].find(x => is(w[3], x, 2));
      if (!+w[1] || !is(w[2], 'mode', 2) || !m) return false;
      return all(i => { i.chan = { n: +w[1], mode: m }; });
    }
    if (is(w[0], 'channel-protocol', 9)) return !!w[1];
    if (is(w[0], 'spanning-tree', 3) && is(w[1], 'portfast', 2)) return all(i => { i.portfast = !no; });
    if (is(w[0], 'spanning-tree', 3) && is(w[1], 'bpduguard', 2)) return all(i => { i.bpdu = !no && !is(w[2], 'disable', 2); });
    if (is(w[0], 'standby', 3) && /^\d+$/.test(w[1] || '')) {
      return all(i => {
        const h = i.hsrp = i.hsrp || { group: +w[1], ip: null, prio: 100, preempt: false };
        if (is(w[2], 'ip', 2) && ip2n(w[3]) !== null) h.ip = no ? null : w[3];
        else if (is(w[2], 'priority', 2) && +w[3]) h.prio = no ? 100 : +w[3];
        else if (is(w[2], 'preempt', 2)) h.preempt = !no;
      });
    }
    return null;
  }
  // passive-interface [default] / no passive-interface X, igual en RIP y OSPF
  function passiveCmd(p, t) {
    const no = t[0] === 'no', w = no ? t.slice(1) : t;
    if (!is(w[0], 'passive-interface', 3)) return false;
    if (is(w[1], 'default', 3)) { p.def = !no; if (!no) p.no.clear(); return true; }
    const n = normIf(w.slice(1).join(''));
    if (!n) return false;
    if (no) p.del(n); else p.add(n);
    return true;
  }
  function ripCmd(t) {
    const r = cfg.rip;
    if (passiveCmd(r.passive, t)) return true;
    if (is(t[0], 'version', 2) && (t[1] === '1' || t[1] === '2')) { r.version = +t[1]; return true; }
    if (t[0] === 'no' && is(t[1], 'version', 2)) { r.version = 1; return true; }
    if (is(t[0], 'network', 3) && ip2n(t[1]) !== null) { if (!r.nets.includes(classful(t[1]))) r.nets.push(classful(t[1])); return true; }
    if (t[0] === 'no' && is(t[1], 'network', 3) && ip2n(t[2]) !== null) { r.nets = r.nets.filter(n => n !== classful(t[2])); return true; }
    if (t[0] === 'no' && is(t[1], 'auto-summary', 2)) { r.auto = false; return true; }
    if (is(t[0], 'auto-summary', 2)) { r.auto = true; return true; }
    const w = t[0] === 'no' ? t.slice(1) : t;
    if (is(w[0], 'default-information', 3) && is(w[1], 'originate', 2)) { r.defOrig = t[0] !== 'no'; return true; }
    if (is(w[0], 'redistribute', 3)) return true; // shortcut: se acepta pero el simulador no redistribuye
    return false;
  }
  function ospfCmd(t) {
    const o = cfg.ospf;
    if (passiveCmd(o.passive, t)) return true;
    if (is(t[0], 'router-id', 3) && ip2n(t[1]) !== null) { o.rid = t[1]; return true; }
    if (t[0] === 'no' && is(t[1], 'router-id', 3)) { o.rid = null; return true; }
    const net = w => ip2n(w[1]) !== null && ip2n(w[2]) !== null && is(w[3], 'area', 1) && w[4] !== undefined
      ? { ip: ip2n(w[1]), wild: ip2n(w[2]), area: w[4].includes('.') ? String(ip2n(w[4])) : String(+w[4]) } : null;
    if (is(t[0], 'network', 3) && net(t)) { o.nets.push(net(t)); return true; }
    if (t[0] === 'no' && is(t[1], 'network', 3) && net(t.slice(1))) { const n = net(t.slice(1)); o.nets = o.nets.filter(x => !(x.ip === n.ip && x.wild === n.wild)); return true; }
    if (is(t[0], 'auto-cost', 4) && is(t[1], 'reference-bandwidth', 3) && +t[2]) { o.ref = +t[2]; return true; }
    if (t[0] === 'no' && is(t[1], 'auto-cost', 4)) { o.ref = 100; return true; }
    const w = t[0] === 'no' ? t.slice(1) : t;
    // reparte la ruta por defecto del router (o siempre, con always) como O*E2
    if (is(w[0], 'default-information', 3) && is(w[1], 'originate', 2)) { o.defOrig = t[0] === 'no' ? null : { always: w.slice(2).some(x => is(x, 'always', 2)) }; return true; }
    if (is(w[0], 'redistribute', 3)) return true; // shortcut: se acepta pero el simulador no reparte estáticas ni conectadas
    return false;
  }
}

/* ---------- modelo de red ---------- */
const AD = { C: 0, S: 1, O: 110, R: 120 };
const adOf = r => r.ad || AD[r.t];

// estado de un enlace serie entre A.pa y B.pb: 'up' o el motivo de que el protocolo esté caído
function serialState(A, pa, B, pb) {
  const ia = A.cfg.ifs[pa] || {}, ib = B.cfg.ifs[pb] || {}, ea = ia.encapS || 'hdlc', eb = ib.encapS || 'hdlc';
  if (ea !== eb) return `encapsulación distinta (${A.name} ${ea.toUpperCase()}, ${B.name} ${eb.toUpperCase()})`;
  if (ea !== 'ppp') return 'up';
  // X autentica a Y con el primer método de "ppp authentication"
  const auth = (X, ix, Y, iy) => {
    const m = (ix.ppp || [])[0];
    if (!m) return null;
    if (m === 'chap') { // Y responde con su nombre (ppp chap hostname o hostname) y la clave del username de X (o ppp chap password)
      const nx = ix.chapHost || X.cfg.hostname, ny = iy.chapHost || Y.cfg.hostname, u1 = X.cfg.users[ny];
      if (!u1) return `CHAP: ${X.name} no tiene username ${ny}`;
      const sec = (Y.cfg.users[nx] || {}).pass || iy.chapPass;
      if (!sec) return `CHAP: ${Y.name} no tiene username ${nx}`;
      return u1.pass !== null && u1.pass === sec ? null : 'CHAP: las contraseñas no coinciden' + (u1.pass === null ? ' (CHAP necesita username … password, no secret)' : '');
    }
    const s = iy.papSent, u = s && X.cfg.users[s.u];
    if (!s) return `PAP: ${Y.name} no envía usuario (ppp pap sent-username)`;
    return u && u.pass === s.p ? null : `PAP: ${X.name} rechaza el usuario ${s.u}`;
  };
  return auth(A, ia, B, ib) || auth(B, ib, A, ia) || 'up';
}

/* ---------- equipos finales (PC, portátil, servidor) y punto de acceso: configuración gráfica guardada como texto ----------
   Una línea por dato: ip IP MÁSCARA · dhcp · gateway IP · dns IP · ssid NOMBRE · security open|wpa2 · key CLAVE · channel N
   · dns-service on|off · record NOMBRE IP · http on|off · index TEXTO */
function parseEnd(text) {
  const e = { dhcp: false, ip: null, len: null, gw: null, dns: null, ssid: null, sec: 'open', key: null, channel: 1, dnsOn: false, records: [], httpOn: true, index: null };
  for (const raw of String(text || '').split(/\r?\n/)) {
    const m = raw.trim().match(/^(\S+)\s*(.*)$/);
    if (!m) continue;
    const k = m[1].toLowerCase(), v = m[2].trim();
    if (k === 'dhcp') e.dhcp = true;
    else if (k === 'ip') { const [a, b] = v.split(/\s+/), len = maskLen(b); if (ip2n(a) !== null && len !== null) { e.ip = a; e.len = len; } }
    else if (k === 'gateway') e.gw = ip2n(v) !== null ? v : null;
    else if (k === 'dns') e.dns = ip2n(v) !== null ? v : null;
    else if (k === 'ssid') e.ssid = v || null;
    else if (k === 'security') e.sec = v === 'wpa2' ? 'wpa2' : 'open';
    else if (k === 'key') e.key = v || null;
    else if (k === 'channel') e.channel = +v || 1;
    else if (k === 'dns-service') e.dnsOn = v === 'on';
    else if (k === 'record') { const [n, a] = v.split(/\s+/); if (n && ip2n(a) !== null) e.records.push({ name: n.toLowerCase(), ip: a }); }
    else if (k === 'http') e.httpOn = v !== 'off';
    else if (k === 'index') e.index = v;
  }
  return e;
}
function endText(e) {
  const L = [];
  if (e.dhcp) L.push('dhcp');
  else { if (e.ip && e.len !== null) L.push(`ip ${e.ip} ${n2ip(lenMask(e.len))}`); if (e.gw) L.push('gateway ' + e.gw); if (e.dns) L.push('dns ' + e.dns); }
  if (e.ssid) L.push('ssid ' + e.ssid);
  if (e.sec === 'wpa2') L.push('security wpa2');
  if (e.key) L.push('key ' + e.key);
  if (e.channel && e.channel !== 1) L.push('channel ' + e.channel);
  if (e.dnsOn) L.push('dns-service on');
  e.records.forEach(r => L.push(`record ${r.name} ${r.ip}`));
  if (!e.httpOn) L.push('http off');
  if (e.index) L.push('index ' + e.index);
  return L.join('\n');
}
// MAC de cada equipo (la usa STP para desempatar): fija a partir del nombre si el laboratorio no la da
const macOf = n => { let x = 7; for (const ch of String(n)) x = (x * 131 + ch.charCodeAt(0)) % 0xffffff; return '00D0.' + (x >> 8).toString(16).toUpperCase().padStart(4, '0') + '.' + (x & 255).toString(16).toUpperCase().padStart(2, '0') + '01'; };
const portNo = p => { const m = String(p).match(/^(Fa|Gi)\d+\/(\d+)$/); return m ? (m[1] === 'Gi' ? 24 : 0) + +m[2] : 1; };

function build(lab, texts) {
  const D = {};
  for (const [name, d] of Object.entries(lab.devices)) {
    const ap = d.type === 'ap', cfg = ap ? newCfg() : parse(texts[name] || '');
    if (ap) cfg.wifi = parseEnd(texts[name]);
    cfg.hostSet = !!cfg.hostname; cfg.hostname = cfg.hostname || name;
    D[name] = { name, type: d.type, cfg, l3: [], mac: d.mac || macOf(name) };
  }
  // equipos finales: con lab.endCfg la IP sale de su configuración (estática o DHCP); si no, viene en la definición del laboratorio
  const H = {};
  for (const [n, h] of Object.entries(lab.hosts)) {
    if (!lab.endCfg) { H[n] = Object.assign({ end: parseEnd('') }, h); continue; }
    const e = parseEnd(texts[n]);
    H[n] = Object.assign({}, h, { ip: e.dhcp ? null : e.ip, len: e.dhcp ? null : e.len, gw: e.dhcp ? null : e.gw, dns: e.dhcp ? null : e.dns, dhcp: e.dhcp, end: e });
  }
  /* ---- capa 2: switches (2960 y multicapa), troncales 802.1Q, STP y punto de acceso ---- */
  const swKind = n => D[n].type === 'mls' || D[n].type === 'switch';
  const portIf = (dev, port) => D[dev].cfg.ifs[port] || {};
  const upPort = (dev, port) => portIf(dev, port).shut !== true;
  const l3Port = (dev, port) => D[dev].type === 'router' || (D[dev].type === 'mls' && !!portIf(dev, port).noSw);
  function accessVlan(c, port) { const i = c.ifs[port]; return i ? (i.noSw ? null : i.vlan) : 1; }
  // troncal: switchport mode trunk (en el 3560 con encapsulation dot1q antes); un 2960 en dynamic auto se hace troncal frente a un trunk (DTP)
  const wantsTrunk = (dev, port) => { const i = portIf(dev, port); return swKind(dev) && !i.noSw && i.mode === 'trunk' && i.shut !== true && (D[dev].type !== 'mls' || i.encap); };
  const autoTrunk = (dev, port) => { const i = portIf(dev, port); return D[dev].type === 'switch' && (!i.mode || i.mode === 'dynamic') && i.shut !== true; };
  // dynamic desirable propone el troncal; con switchport nonegotiate el puerto trunk no envía DTP y un dynamic auto no lo acepta
  const desir = (dev, port) => { const i = portIf(dev, port); return D[dev].type === 'switch' && i.mode === 'desirable' && i.shut !== true; };
  const asks = (dev, port) => (wantsTrunk(dev, port) && !portIf(dev, port).noneg) || desir(dev, port);
  const dtpEnd = (dev, port) => autoTrunk(dev, port) || desir(dev, port);
  const trunks = lab.links.filter(([a, pa, b, pb]) => swKind(a) && swKind(b)
    && ((wantsTrunk(a, pa) && wantsTrunk(b, pb)) || (asks(a, pa) && (wantsTrunk(b, pb) || dtpEnd(b, pb))) || (asks(b, pb) && (wantsTrunk(a, pa) || dtpEnd(a, pa)))));
  // VTP: por los troncales, los switches server y client del mismo dominio y contraseña comparten las VLAN de los server
  // (un transparent no las toma, pero las deja pasar). shortcut: sin número de revisión real; con varios server se unen sus VLAN
  const vtpOf = n => D[n].cfg.vtp, seen = new Set();
  for (const s0 of Object.keys(D).filter(swKind)) {
    if (seen.has(s0)) continue;
    const comp = [s0]; seen.add(s0);
    for (let k = 0; k < comp.length; k++) for (const [a, , b] of trunks) { const y = a === comp[k] ? b : b === comp[k] ? a : null; if (y && !seen.has(y)) { seen.add(y); comp.push(y); } }
    const groups = {};
    for (const n of comp) { const v = vtpOf(n); if (v.mode !== 'transparent' && v.domain) (groups[v.domain + '|' + v.password] = groups[v.domain + '|' + v.password] || []).push(n); }
    for (const g of Object.values(groups)) {
      const srv = g.filter(n => vtpOf(n).mode === 'server');
      if (!srv.length) continue;
      const vl = new Set(srv.flatMap(n => [...D[n].cfg.vlans])), names = Object.assign({}, ...srv.map(n => D[n].cfg.vlanNames));
      const rev = Math.max(...srv.map(n => D[n].cfg.vlans.size - 1 + Object.keys(D[n].cfg.vlanNames).length));
      for (const n of g) { D[n].cfg.vlans = new Set(vl); D[n].cfg.vlanNames = Object.assign({}, names); D[n].vtpRev = rev; }
    }
  }
  const isTrunk = (dev, port) => wantsTrunk(dev, port) || trunks.some(([a, pa, b, pb]) => (a === dev && pa === port) || (b === dev && pb === port));
  const nativeOf = (dev, port) => portIf(dev, port).native || 1;
  const carries = (dev, port, v) => { const i = portIf(dev, port); return D[dev].cfg.vlans.has(v) && (!i.allowed || i.allowed.has(v)); };
  // VLAN nativa distinta en los dos extremos (CDP avisa). Simplificación: esas VLAN nativas no cruzan el troncal; las etiquetadas sí
  const natOk = ([a, pa, b, pb], v) => nativeOf(a, pa) === nativeOf(b, pb) || (v !== nativeOf(a, pa) && v !== nativeOf(b, pb));
  const accessIn = (dev, port, v) => swKind(dev) && !portIf(dev, port).noSw && upPort(dev, port) && !isTrunk(dev, port) && accessVlan(D[dev].cfg, port) === v;
  // enlaces entre switches que llevan la VLAN v: troncal que la permite o puertos access en la misma VLAN por los dos lados
  const l2Links = v => lab.links.filter(l => {
    const [a, pa, b, pb] = l;
    if (!swKind(a) || !swKind(b) || !D[a].cfg.vlans.has(v) || !D[b].cfg.vlans.has(v)) return false;
    return trunks.includes(l) ? carries(a, pa, v) && carries(b, pb, v) && natOk(l, v) : accessIn(a, pa, v) && accessIn(b, pb, v);
  });
  // STP (PVST, 802.1D): por VLAN, raíz = menor (prioridad + VLAN, MAC); coste Fa 19, Gi 4; puerto raíz, designado o bloqueado (Altn)
  const STP = {};
  function stp(v) {
    if (STP[v]) return STP[v];
    const links = l2Links(v), sws = Object.keys(D).filter(n => swKind(n) && D[n].cfg.vlans.has(v));
    const prio = n => (D[n].cfg.stp.prio[v] ?? 32768) + v, bid = n => [prio(n), D[n].mac];
    const lt = (x, y) => { for (let k = 0; k < x.length; k++) if (x[k] !== y[k]) return x[k] < y[k]; return false; };
    const pc = p => (p.startsWith('Fa') ? 19 : 4);
    const S = { v, links, blocked: new Set(), root: {}, cost: {}, rport: {}, roles: {} };
    const nb = n => links.flatMap(l => l[0] === n ? [[l[1], l[2], l[3], l]] : l[2] === n ? [[l[3], l[0], l[1], l]] : []);
    const comp = {};
    for (const s of sws) {
      if (comp[s]) continue;
      const mem = [s], seen = new Set([s]);
      for (let k = 0; k < mem.length; k++) for (const [, t] of nb(mem[k])) if (!seen.has(t)) { seen.add(t); mem.push(t); }
      const r = mem.reduce((a, b) => (lt(bid(b), bid(a)) ? b : a));
      mem.forEach(m => { comp[m] = r; S.root[m] = r; });
      // coste hasta la raíz (Dijkstra): se suma el coste del puerto que recibe
      const cost = { [r]: 0 }, done = new Set();
      for (;;) {
        let u = null;
        for (const k in cost) if (!done.has(k) && (u === null || cost[k] < cost[u])) u = k;
        if (u === null) break;
        done.add(u);
        for (const [, t, pt] of nb(u)) if (cost[t] === undefined || cost[u] + pc(pt) < cost[t]) cost[t] = cost[u] + pc(pt);
      }
      Object.assign(S.cost, cost);
      for (const m of mem) if (m !== r) {
        let best = null;
        for (const [p, t, pt] of nb(m)) {
          const key = [cost[t] + pc(p), ...bid(t), portNo(pt), portNo(p)];
          if (!best || lt(key, best.key)) best = { key, p };
        }
        if (best) S.rport[m] = best.p;
      }
    }
    for (const l of links) {
      const [a, pa, b, pb] = l, ka = [S.cost[a], ...bid(a), portNo(pa)], kb = [S.cost[b], ...bid(b), portNo(pb)];
      const [dg, dp, ot, op] = lt(ka, kb) ? [a, pa, b, pb] : [b, pb, a, pa];
      S.roles[dg + '|' + dp] = 'Desg';
      S.roles[ot + '|' + op] = S.rport[ot] === op ? 'Root' : 'Altn';
      if (S.roles[ot + '|' + op] === 'Altn') S.blocked.add(l);
    }
    return (STP[v] = S);
  }
  // dominio de la VLAN v visto desde dev (switch o punto de acceso): { equipo: equipo anterior }, sin cruzar puertos bloqueados por STP
  function vdom(dev, v) {
    if (swKind(dev) && !D[dev].cfg.vlans.has(v)) return {};
    const S = v == null ? null : stp(v), prev = { [dev]: null }, q = [dev];
    while (q.length) {
      const x = q.shift();
      for (const l of lab.links) for (const [s, ps, t, pt] of [[l[0], l[1], l[2], l[3]], [l[2], l[3], l[0], l[1]]]) {
        if (s !== x || t in prev) continue;
        const ok = swKind(s) && swKind(t) ? !!S && S.links.includes(l) && !S.blocked.has(l)
          : swKind(s) && D[t].type === 'ap' ? accessIn(s, ps, v) : D[s].type === 'ap' && swKind(t) ? accessIn(t, pt, v) : false;
        if (ok) { prev[t] = x; q.push(t); }
      }
    }
    return prev;
  }
  const l2path = (prev, to) => { const p = []; for (let x = to; x != null; x = prev[x]) p.unshift(x); return p; };
  const between = (prev, x, y) => { const px = l2path(prev, x), py = l2path(prev, y); let k = 0; while (k < px.length && k < py.length && px[k] === py[k]) k++; return px.slice(k - 1).reverse().concat(py.slice(k)); };
  // puertos de capa 3 (router o puerto no switchport) conectados a un dominio de capa 2
  function attach(dom, v) {
    const out = [];
    for (const [a, pa, b, pb] of lab.links) for (const [s, ps, t, pt] of [[a, pa, b, pb], [b, pb, a, pa]]) {
      if (!(s in dom) || !l3Port(t, pt)) continue;
      if (D[s].type === 'ap' || accessIn(s, ps, v)) out.push({ dev: t, port: pt, sw: s });
      else if (D[t].type === 'router' && wantsTrunk(s, ps) && carries(s, ps, v)) { // router-on-a-stick: la nativa va sin etiqueta (puerto físico o dot1Q N native); el resto, a la subinterfaz dot1Q v
        const nat = nativeOf(s, ps) === v;
        if (nat) out.push({ dev: t, port: pt, sw: s });
        for (const i of Object.values(D[t].cfg.ifs)) if (i.name.startsWith(pt + '.') && i.dot1q === v && i.dot1qNat === nat) out.push({ dev: t, port: i.name, sw: s });
      }
    }
    return out;
  }
  // una VLAN está activa en un switch si algún puerto conectado está en ella (access o troncal que la lleva)
  const vlanUp = (dev, v) => Object.values(H).some(h => h.at[0] === dev && accessVlan(D[dev].cfg, h.at[1]) === v)
    || lab.links.some(l => [[l[0], l[1]], [l[2], l[3]]].some(([x, p]) => x === dev && (trunks.includes(l) ? carries(x, p, v) : accessIn(x, p, v))));
  // conexión inalámbrica: mismo SSID, misma seguridad y, con WPA2, la misma clave (de 8 caracteres o más)
  function assoc(h) {
    if (!h || h.at[1] !== 'wifi') return { ok: true };
    const ap = D[h.at[0]].cfg.wifi, e = h.end;
    if (!ap.ssid) return { ok: false, why: `${h.at[0]} no tiene SSID` };
    if (e.ssid !== ap.ssid) return { ok: false, why: e.ssid ? `su SSID «${e.ssid}» no es el de ${h.at[0]}` : 'no tiene SSID (pestaña Inalámbrico)' };
    if (ap.sec !== e.sec) return { ok: false, why: `la seguridad no coincide con ${h.at[0]} (abierta / WPA2-PSK)` };
    if (ap.sec === 'wpa2' && (!ap.key || ap.key.length < 8)) return { ok: false, why: `${h.at[0]}: la clave WPA2 necesita 8 caracteres o más` };
    if (ap.sec === 'wpa2' && e.key !== ap.key) return { ok: false, why: 'la clave WPA2 no coincide' };
    return { ok: true };
  }

  // interfaces de capa 3 activas
  for (const d of Object.values(D)) {
    const c = d.cfg;
    for (const i of Object.values(c.ifs)) {
      if (!i.ip) continue;
      let up;
      if (d.type === 'router' && i.name.includes('.')) up = i.shut !== true && !!i.dot1q && (c.ifs[i.name.split('.')[0]] || {}).shut === false; // subinterfaz: activa si lo está la física
      else if (d.type === 'router') up = i.shut === false;
      else if (i.name.startsWith('Vlan')) { const v = +i.name.slice(4); up = i.shut === false && c.vlans.has(v) && vlanUp(d.name, v); }
      else up = d.type === 'mls' && i.noSw && i.shut !== true;
      if (!up) continue;
      const bwK = i.bw || (i.name.startsWith('Fa') ? 100000 : i.name.startsWith('Se') ? 1544 : 1000000);
      const ref = c.ospf ? c.ospf.ref : 100;
      d.l3.push({ dev: d.name, name: i.name, ip: i.ip, len: i.len, net: netOf(i.ip, i.len), cost: i.cost || Math.max(1, Math.floor(ref * 1000 / bwK)) });
    }
  }
  // enlaces serie: protocolo up solo si coincide la encapsulación (HDLC por defecto), con PPP pasa la autenticación y, si el laboratorio marca el DCE, este tiene clock rate
  const serial = {};
  for (const [a, pa, b, pb] of lab.links) {
    if (!pa.startsWith('Se') && !pb.startsWith('Se')) continue;
    const dce = [[a, pa], [b, pb]].find(([x, px]) => (lab.dce || []).includes(x + '|' + px));
    const st = dce && !portIf(...dce).clock ? `sin reloj: falta clock rate en el DCE (${dce[0]} ${dce[1]})` : serialState(D[a], pa, D[b], pb);
    serial[a + '|' + pa] = serial[b + '|' + pb] = st;
    if (st !== 'up') for (const [x, px] of [[a, pa], [b, pb]]) D[x].l3 = D[x].l3.filter(i => i.name !== px);
  }
  function l3For(dev, port) {
    const d = D[dev];
    if (d.type === 'router') return d.l3.find(i => i.name === port) || null;
    if (d.type === 'ap') return null;
    const i = d.cfg.ifs[port];
    if (i && i.noSw) return d.l3.find(x => x.name === port) || null;
    return d.l3.find(x => x.name === 'Vlan' + accessVlan(d.cfg, port)) || null;
  }
  // vecinos de capa 3: por cada enlace directo entre puertos de capa 3 y, dentro de cada dominio de capa 2, entre todas sus interfaces (mid = switches que se cruzan)
  const adj = [];
  const pushAdj = (a, ia, b, ib, mid) => adj.push({ a, ia, b, ib, mid }, { a: b, ia: ib, b: a, ib: ia, mid: mid.slice().reverse() });
  for (const [a, pa, b, pb] of lab.links) {
    if (!l3Port(a, pa) || !l3Port(b, pb)) continue;
    const ia = l3For(a, pa), ib = l3For(b, pb);
    if (ia && ib && ia.net === ib.net && ia.len === ib.len) pushAdj(a, ia, b, ib, []);
  }
  const seenDom = new Set();
  for (const s of Object.keys(D).filter(swKind)) for (const v of D[s].cfg.vlans) {
    const dom = vdom(s, v), key = v + ':' + Object.keys(dom).sort().join();
    if (seenDom.has(key)) continue;
    seenDom.add(key);
    const eps = Object.keys(dom).filter(swKind).flatMap(x => D[x].l3.filter(i => i.name === 'Vlan' + v).map(i => ({ i, sw: x })))
      .concat(attach(dom, v).map(t => ({ i: l3For(t.dev, t.port), sw: t.sw })).filter(e => e.i));
    for (let x = 0; x < eps.length; x++) for (let y = x + 1; y < eps.length; y++) {
      const E = eps[x], F = eps[y];
      if (E.i.dev === F.i.dev || E.i.net !== F.i.net || E.i.len !== F.i.len) continue;
      pushAdj(E.i.dev, E.i, F.i.dev, F.i, between(dom, E.sw, F.sw).filter(n => n !== E.i.dev && n !== F.i.dev));
    }
  }
  const routes = {};
  for (const d of Object.values(D)) routes[d.name] = [];
  const add = (dev, r) => routes[dev].push(r);
  for (const d of Object.values(D)) for (const i of d.l3) add(d.name, { t: 'C', net: i.net, len: i.len, out: i.name, metric: 0 });

  // ruta por defecto estática que funciona (su salida está activa): la que reparte default-information originate en RIP y OSPF
  const hasDef = d => d.cfg.statics.some(s => s.len === 0 && (s.out ? d.l3.some(x => x.name === s.out) : d.l3.some(x => inNet(s.nh, x.net, x.len))));
  // RIP: vector distancia, métrica = saltos
  const ripOn = (d, i) => d.cfg.rip && d.cfg.rip.nets.includes(classful(i.ip));
  const ripM = {};
  for (const d of Object.values(D)) {
    ripM[d.name] = {};
    if (d.cfg.rip) for (const i of d.l3) if (ripOn(d, i)) ripM[d.name][i.net + '/' + i.len] = { m: 0, via: [] };
    if (d.cfg.rip && d.cfg.rip.defOrig && hasDef(d)) ripM[d.name]['0/0'] = { m: 0, via: [] };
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
  // router de borde: default-information originate y una ruta por defecto que funcione (o always)
  const defOrigOn = d => !!(d.cfg.ospf && d.cfg.ospf.defOrig) && (d.cfg.ospf.defOrig.always || hasDef(d));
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
    // default-information originate: E2 con métrica 1 (no suma costes); entre varios routers de borde, el más cercano
    const orig = Object.keys(dist).filter(r => r !== src.name && defOrigOn(D[r]));
    const near = Math.min(...orig.map(r => dist[r]));
    if (orig.length) ospfRoutes[src.name].push({ net: 0, len: 0, m: 1, e2: true, via: orig.filter(r => dist[r] === near).flatMap(r => first[r]) });
  }

  // tabla final: por cada red, la fuente de menor distancia administrativa (un 2960 solo tiene su ip default-gateway)
  for (const d of Object.values(D)) {
    if (d.type === 'switch') {
      const g = d.cfg.defGw, i = g && d.l3.find(x => inNet(g, x.net, x.len));
      if (i) add(d.name, { t: 'S', net: 0, len: 0, nh: g, out: i.name, metric: 0, gw: true });
      continue;
    }
    const conn = new Set(routes[d.name].map(r => r.net + '/' + r.len));
    const cand = {};
    const offer = (k, r) => { if (!conn.has(k) && (!cand[k] || adOf(r) < adOf(cand[k][0]))) cand[k] = [r]; else if (cand[k] && adOf(r) === adOf(cand[k][0]) && cand[k][0].t !== 'S') cand[k].push(r); };
    for (const s of d.cfg.statics) {
      const i = s.out ? d.l3.find(x => x.name === s.out) : d.l3.find(x => inNet(s.nh, x.net, x.len));
      if (i) offer(s.net + '/' + s.len, { t: 'S', net: s.net, len: s.len, nh: s.nh, out: i.name, metric: 0, ad: s.ad });
    }
    for (const r of ospfRoutes[d.name]) r.via.forEach(v => offer(r.net + '/' + r.len, { t: 'O', net: r.net, len: r.len, nh: v.nh, out: v.out, metric: r.m, dev: v.dev, e2: r.e2 }));
    for (const [k, r] of Object.entries(ripM[d.name])) if (r.m > 0) { const [net, len] = k.split('/').map(Number); r.via.forEach(v => offer(k, { t: 'R', net, len, nh: v.nh, out: v.out, metric: r.m, dev: v.dev })); }
    for (const list of Object.values(cand)) list.forEach(r => add(d.name, r));
    routes[d.name].sort((x, y) => x.net - y.net || x.len - y.len || x.t.localeCompare(y.t));
  }

  /* ---- reenvío salto a salto ---- */
  // VLAN y dominio de capa 2 de un equipo final conectado a un switch o a un punto de acceso (null si cuelga de un router o de un puerto enrutado)
  function hostSide(h) {
    const d = D[h.at[0]];
    if (d.type === 'ap') {
      if (!assoc(h).ok) return { v: null, dom: {} };
      const w = lab.links.find(l => l[0] === d.name || l[2] === d.name), [s, ps] = !w ? [] : w[0] === d.name ? [w[2], w[3]] : [w[0], w[1]];
      const v = s && swKind(s) ? accessVlan(D[s].cfg, ps) : null;
      return { v, dom: vdom(d.name, v) };
    }
    const i = d.cfg.ifs[h.at[1]];
    if (d.type === 'router' || (i && i.noSw)) return null;
    const v = accessVlan(d.cfg, h.at[1]);
    return { v, dom: vdom(h.at[0], v) };
  }
  // interfaces de capa 3 que ve el equipo (SVI y puertos de router de su dominio) y el camino de capa 2 hasta cada una
  function hostGws(h) {
    const s = hostSide(h);
    if (!s) { const i = l3For(h.at[0], h.at[1]); return i ? [{ i, l2: [h.at[0]] }] : []; }
    const svi = Object.keys(s.dom).filter(swKind).flatMap(dv => D[dv].l3.filter(x => x.name === 'Vlan' + s.v).map(i => ({ i, l2: l2path(s.dom, dv) })));
    return svi.concat(attach(s.dom, s.v).map(t => ({ i: l3For(t.dev, t.port), l2: l2path(s.dom, t.sw).concat(t.dev) })).filter(x => x.i));
  }
  // NAT: traducciones creadas por el tráfico simulado (las ve show ip nat translations)
  const natLog = [];
  const ifOf = (dev, n) => n && D[dev].cfg.ifs[n] || {};
  // ACL de entrada o salida de una interfaz: devuelve el motivo si descarta el paquete
  function aclDrop(dev, ifn, dir, src, dst, kind) {
    const name = ifOf(dev, ifn)[dir === 'in' ? 'aclIn' : 'aclOut'];
    if (!name || aclPermits(D[dev].cfg.acls[name], src, dst, kind)) return null;
    return `${dev}: la ACL ${name} (${dir} en ${ifn}) descarta ${kind} ${src} → ${dst}`;
  }
  function natOut(dev, inIf, outIf, src, dst) { // de dentro a fuera: traduce el origen
    const c = D[dev].cfg;
    if (ifOf(dev, inIf).nat !== 'inside' || ifOf(dev, outIf).nat !== 'outside') return src;
    for (const r of c.nat.rules) {
      let g = null;
      if (r.type === 'static' && r.local === src) g = r.global;
      if (r.type === 'list' && aclPermits(c.acls[r.acl], src, dst, 'echo') && c.acls[r.acl]) {
        if (r.iface) { const i = D[dev].l3.find(x => x.name === r.iface); g = i && i.ip; }
        else if (c.nat.pools[r.pool]) g = c.nat.pools[r.pool].start;
      }
      if (g) { if (!natLog.some(x => x.dev === dev && x.local === src && x.out === dst)) natLog.push({ dev, local: src, global: g, out: dst, type: r.type }); return g; }
    }
    return src;
  }
  function natIn(dev, inIf, dst, src) { // de fuera a dentro: deshace la traducción del destino
    if (ifOf(dev, inIf).nat !== 'outside') return dst;
    const st = D[dev].cfg.nat.rules.find(r => r.type === 'static' && r.global === dst);
    if (st) return st.local;
    const t = natLog.find(x => x.dev === dev && x.global === dst && x.out === src) || natLog.find(x => x.dev === dev && x.global === dst);
    return t ? t.local : dst;
  }
  const ownerOf = ip => Object.values(D).find(d => d.l3.some(i => i.ip === ip));
  // anota cada enlace entre equipos que cruza el paquete (para dibujar el enlace exacto si hay dos entre los mismos)
  let used = [], hopRec = null; // hopRec: equipos de capa 3 por los que pasa el paquete (para tracert)
  const wrap = f => (...a) => { used = []; const r = f(...a); r.used = used; return r; };
  // ping ICMP salto a salto desde un equipo final; kind = echo (ida) o echo-reply (vuelta)
  function forward0(fromHost, dstIp, kind, srcIp) {
    const h = H[fromHost], path = [fromHost];
    const w = assoc(h);
    if (!w.ok) return { ok: false, path, why: `${fromHost}: sin conexión inalámbrica: ${w.why}` };
    if (!h.ip) return { ok: false, path, why: `${fromHost}: no tiene dirección IP` + (h.dhcp ? ` (DHCP: ${h.dhcpWhy || 'sin respuesta'})` : ' (configúrala en su Escritorio → Configuración IP)') };
    let src = srcIp || h.ip;
    const dst = dstIp;
    kind = kind || 'echo';
    const hl = h.len || 24;
    if (inNet(dst, netOf(h.ip, hl), hl)) {
      const dstH = Object.entries(H).find(([, x]) => x.ip === dst);
      const s = hostSide(h);
      if (!dstH) { // la IP de su puerta de enlace, de un switch o de otra interfaz de router en su red
        const g = hostGws(h).find(x => x.i.ip === dst);
        return g ? { ok: true, path: path.concat(g.l2), to: g.i.dev, src } : { ok: false, path, why: 'No hay ningún equipo con ' + dst };
      }
      const sx = hostSide(dstH[1]);
      if (!s && !sx && h.at.join() === dstH[1].at.join()) return { ok: true, path: path.concat(dstH[0]), to: dstH[0], src };
      if (s && sx && s.v === sx.v && dstH[1].at[0] in s.dom) return { ok: true, path: path.concat(l2path(s.dom, dstH[1].at[0]), dstH[0]), to: dstH[0], src };
      return { ok: false, path, why: `${fromHost} y ${dstH[0]} no están en la misma VLAN conectada (revisa VLAN, puertos access, troncal y Wi-Fi)` };
    }
    if (!h.gw) return { ok: false, path, why: `${fromHost}: no tiene puerta de enlace (gateway) para salir de su red` };
    const g = hostGws(h).find(x => x.i.ip === h.gw);
    if (!g) return { ok: false, path, why: `${fromHost}: su puerta de enlace ${h.gw} no responde ` + (h.at[1] === 'wifi' || lab.devices[h.at[0]].type !== 'router'
      ? '(¿interfaz del router o SVI con esa IP y no shutdown, en su misma red?)' : `(¿${h.at[0]} ${h.at[1]} con ip address ${h.gw} y no shutdown?)`) };
    path.push(...g.l2.slice(0, -1));
    return route(g.i.dev, g.i.name, src, dst, kind, path, false);
  }
  // reenvío desde un equipo de red; origin: el paquete nace en él (un switch de capa 2 solo puede enviar lo suyo, por su ip default-gateway)
  function route(dev, inIf, src, dst, kind, path, origin) {
    let ttl = 16;
    while (ttl--) {
      path.push(dev);
      if (hopRec) hopRec.push({ dev, inIf, src });
      const d = D[dev];
      // orden de IOS: ACL de entrada · NAT fuera→dentro · enrutamiento · NAT dentro→fuera · ACL de salida
      let why = aclDrop(dev, inIf, 'in', src, dst, kind);
      if (why) return { ok: false, path, why };
      dst = natIn(dev, inIf, dst, src);
      if (d.l3.some(i => i.ip === dst)) return { ok: true, path, to: dev, src }; // es una IP del propio equipo
      if (!origin && d.type === 'switch') return { ok: false, path, why: `${dev}: un switch de capa 2 no enruta entre redes` };
      if (!origin && d.type === 'mls' && !d.cfg.ipRouting) return { ok: false, path, why: `${dev}: sin «ip routing» el switch no enruta entre redes` };
      origin = false;
      const r = routes[dev].filter(r => inNet(dst, r.net, r.len)).sort((a, b) => b.len - a.len || adOf(a) - adOf(b))[0];
      if (!r) return { ok: false, path, why: `${dev}: no tiene ruta hacia ${dst}` + (d.type === 'switch' ? ' (¿ip default-gateway?)' : '') };
      src = natOut(dev, inIf, r.out, src, dst);
      why = aclDrop(dev, r.out, 'out', src, dst, kind);
      if (why) return { ok: false, path, why };
      if (r.t === 'C') {
        for (const [n, x] of Object.entries(H)) {
          if (x.ip !== dst) continue;
          const gx = hostGws(x).find(q => q.i.dev === dev && q.i.name === r.out);
          if (gx) return { ok: true, path: path.concat(gx.l2.slice(0, -1).reverse(), n), to: n, src };
        }
        const o = ownerOf(dst), e = o && adj.find(e => e.a === dev && e.ia.name === r.out && e.b === o.name);
        if (e) { used.push(dev + '|' + e.ia.name); path.push(...e.mid); dev = e.b; inIf = e.ib.name; continue; } // la IP de un vecino
        return { ok: false, path, why: `${dev}: la red está conectada pero no llega a ${dst}` };
      }
      const e = adj.find(e => e.a === dev && e.ia.name === r.out && (!r.nh || e.ib.ip === r.nh));
      if (!e) return { ok: false, path, why: `${dev}: el siguiente salto ${r.nh} no responde` };
      used.push(dev + '|' + e.ia.name); path.push(...e.mid); dev = e.b; inIf = e.ib.name;
    }
    return { ok: false, path, why: 'Bucle de enrutamiento (TTL agotado)' };
  }
  const forward = wrap(forward0);
  const fromDev = wrap((dev, dst, kind, src) => route(dev, null, src || (D[dev].l3[0] || {}).ip, dst, kind || 'echo', [], true));
  // ping desde un equipo final a una IP: ida (echo) y vuelta (echo-reply) hacia el origen con el que llegó (traducido si hubo NAT)
  function pingIp(a, ip) {
    const go = forward(a, ip, 'echo');
    if (!go.ok) return { ok: false, go, why: go.why };
    const back = H[go.to] ? forward(go.to, go.src, 'echo-reply', ip) : fromDev(go.to, go.src, 'echo-reply', ip);
    return { ok: back.ok, go, back, why: back.ok ? '' : 'Falla la respuesta: ' + back.why };
  }
  // IP con la que sale un equipo hacia dst (la de la interfaz de salida de su ruta)
  const srcFor = (dev, dst) => {
    const own = D[dev].l3.find(i => i.ip === dst); if (own) return own.ip;
    const r = routes[dev].filter(r => inNet(dst, r.net, r.len)).sort((a, b) => b.len - a.len || adOf(a) - adOf(b))[0];
    const i = r && D[dev].l3.find(x => x.name === r.out);
    return i ? i.ip : (D[dev].l3[0] || {}).ip;
  };
  // ping desde un router o switch (IOS): ida desde la IP de su interfaz de salida y vuelta
  function pingDev(dev, ip) {
    const src = srcFor(dev, ip), go = fromDev(dev, ip, 'echo', src);
    if (!go.ok) return { ok: false, go, why: go.why, src };
    const back = H[go.to] ? forward(go.to, go.src, 'echo-reply', ip) : go.to === dev ? go : fromDev(go.to, go.src, 'echo-reply', ip);
    return { ok: back.ok, go, back, src, why: back.ok ? '' : 'Falla la respuesta: ' + back.why };
  }
  // tracert / traceroute: cada router del camino responde (ICMP time-exceeded) desde la IP por la que entró el paquete;
  // esa respuesta tiene que volver al origen: si el router no sabe volver, su salto sale como * (falta la ruta de vuelta)
  function traceRun(go, rec, ip, final, skipFirst) {
    const hops = rec.slice(skipFirst ? 1 : 0).map(({ dev, inIf, src }) => {
      const i = inIf && D[dev].l3.find(x => x.name === inIf), hip = i ? i.ip : srcFor(dev, src);
      const last = go.ok && go.to === dev;
      const b = last ? final : fromDev(dev, src, 'time-exceeded', hip);
      return { dev, ip: last ? ip : hip, ok: b.ok, why: b.ok ? '' : b.why };
    });
    if (go.ok && (!hops.length || hops[hops.length - 1].dev !== go.to)) hops.push({ dev: go.to, ip, ok: final.ok, why: final.ok ? '' : final.why });
    const bad = hops.find(h => !h.ok);
    return { ok: go.ok && !bad, go, hops, why: !go.ok ? go.why : bad ? `${bad.dev} no puede devolver la respuesta: ${bad.why}` : '' };
  }
  function trace(a, ip) {
    hopRec = [];
    const go = forward(a, ip, 'echo'), rec = hopRec; hopRec = null;
    return traceRun(go, rec, ip, go.ok ? pingIp(a, ip) : go, false);
  }
  function traceDev(dev, ip) {
    hopRec = [];
    const src = srcFor(dev, ip), go = fromDev(dev, ip, 'echo', src), rec = hopRec; hopRec = null;
    return traceRun(go, rec, ip, go.ok ? pingDev(dev, ip) : go, true);
  }

  // DHCP: cada equipo con DHCP pide IP en su red; responde el router o SVI con un pool de esa red o, con ip helper-address, el servidor al que reenvía
  const leases = [];
  const poolFor = (dev, ip) => D[dev].type !== 'ap' && Object.values(D[dev].cfg.dhcp.pools).find(p => p.net && inNet(ip, ip2n(p.net), p.len));
  const taken = new Set([...Object.values(D).flatMap(d => d.l3.map(i => i.ip)), ...Object.values(H).filter(h => !h.dhcp && h.ip).map(h => h.ip)]);
  for (const [n, h] of Object.entries(H)) {
    if (!h.dhcp) continue;
    if (!assoc(h).ok) { h.dhcpWhy = 'sin conexión inalámbrica'; continue; }
    let got = null, why = 'ningún servidor DHCP responde en su red (¿pool con network de esta red?)';
    for (const g of hostGws(h)) {
      let srv = poolFor(g.i.dev, g.i.ip) ? g.i.dev : null, relay = null;
      const helper = ifOf(g.i.dev, g.i.name).helper;
      if (!srv && helper) {
        const o = ownerOf(helper);
        if (!o || !poolFor(o.name, g.i.ip)) { why = `${g.i.dev} reenvía a ${helper} (ip helper-address), pero allí no hay un pool para ${n2ip(g.i.net)}/${g.i.len}`; continue; }
        const r1 = fromDev(g.i.dev, helper, 'echo', g.i.ip), r2 = r1.ok ? fromDev(o.name, g.i.ip, 'echo-reply', helper) : null;
        if (!r1.ok || !r2.ok) { why = `el reenvío de ${g.i.dev} a ${helper} no tiene ida y vuelta: ${(r2 || r1).why}`; continue; }
        srv = o.name; relay = g.i.dev;
      }
      if (!srv) continue;
      const p = poolFor(srv, g.i.ip), c = D[srv].cfg, size = 2 ** (32 - p.len), base = ip2n(p.net);
      const excl = a => c.dhcp.excl.some(([x, y]) => ip2n(a) >= ip2n(x) && ip2n(a) <= ip2n(y));
      let ip = null;
      for (let k = 1; k < size - 1 && k < 65536 && !ip; k++) { const a = n2ip((base + k) >>> 0); if (!excl(a) && !taken.has(a)) ip = a; }
      if (!ip) { why = `el pool ${p.name} de ${srv} no tiene direcciones libres`; break; }
      taken.add(ip);
      got = { ip, len: p.len, gw: p.gw, dns: p.dns[0] || null, server: srv, pool: p.name, relay, sip: relay ? helper : g.i.ip };
      break;
    }
    if (got) { Object.assign(h, { ip: got.ip, len: got.len, gw: got.gw, dns: got.dns, lease: got }); leases.push(Object.assign({ host: n, mac: macOf(n) }, got)); }
    else h.dhcpWhy = why;
  }

  const ping = (a, b) => H[b].ip ? pingIp(a, H[b].ip) : { ok: false, go: { path: [a], used: [] }, why: `${b} no tiene dirección IP` };
  const neighbors = dev => oAdj.filter(e => e.a === dev).map(e => e.b);
  // router-id: el configurado; si no, la IP más alta de una loopback y, si no hay, la más alta de las interfaces activas
  const rid = dev => {
    const d = D[dev], lo = d.l3.filter(i => i.name.startsWith('Lo')), pool = lo.length ? lo : d.l3;
    return (d.cfg.ospf && d.cfg.ospf.rid) || (pool.length ? n2ip(Math.max(...pool.map(i => ip2n(i.ip)))) : '0.0.0.0');
  };
  return { D, hosts: H, routes, adj, oAdj, trunks, ping, pingIp, pingDev, trace, traceDev, forward, fromDev, neighbors, l3For, rid, serial, natLog, leases, stp, vdom,
    assoc: n => assoc(H[n]), ownerOf: ip => (ownerOf(ip) || {}).name, ospfOn: i => ospfOn(D[i.dev], i), ripOn: i => ripOn(D[i.dev], i) };
}

/* ---------- show ip route ---------- */
function showRoute(net, dev, only) {
  if (net.D[dev].type === 'switch') { const g = net.D[dev].cfg.defGw; return `Default gateway is ${g || 'not set'}\n\nHost               Gateway           Last Use    Total Uses  Interface\nICMP redirect cache is empty`; }
  const rs = net.routes[dev].filter(r => !only || r.t === only);
  const def = net.routes[dev].find(r => r.len === 0);
  const L = ['Codes: L - local, C - connected, S - static, R - RIP, O - OSPF', '       E2 - OSPF external type 2, * - candidate default', '',
    def ? `Gateway of last resort is ${def.nh || ifLong(def.out)} to network 0.0.0.0` : 'Gateway of last resort is not set', ''];
  for (const r of rs) {
    const pfx = `${n2ip(r.net)}/${r.len}`;
    if (r.t === 'C') {
      const i = net.D[dev].l3.find(x => x.name === r.out);
      L.push(`C       ${pfx} is directly connected, ${ifLong(r.out)}`);
      L.push(`L       ${i.ip}/32 is directly connected, ${ifLong(r.out)}`);
    } else if (r.t === 'S') L.push(`S${r.len === 0 ? '*' : ' '}      ${pfx} [${adOf(r)}/0] via ${r.nh || ifLong(r.out)}`);
    else L.push(`${(r.e2 ? 'O*E2' : r.t + (r.len === 0 ? '*' : '')).padEnd(8)}${pfx} [${AD[r.t]}/${r.metric}] via ${r.nh}, ${ifLong(r.out)}`);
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

/* ---------- comandos show que escribe el alumno ---------- */
const SHOWS = 'show ip route [rip|ospf|static|connected] · show ip interface brief · show interfaces [X] · show controllers serial X · show ip protocols · show ip ospf [neighbor | interface brief] · show ip rip database · show access-lists · show ip nat translations | statistics · show ip dhcp pool | binding · show ip ssh · show crypto key mypubkey rsa · show vlan brief · show vtp status · show interfaces trunk · show interfaces X switchport · show spanning-tree [vlan N] · show etherchannel summary · show port-security · show standby brief · show cdp neighbors · show users · show version · show clock · show running-config';
const byIf = (a, b) => a.localeCompare(b, 'en', { numeric: true });
function portsOf(lab, dev) {
  const ps = new Set();
  for (const [a, pa, b, pb] of lab.links) { if (a === dev) ps.add(pa); if (b === dev) ps.add(pb); }
  for (const h of Object.values(lab.hosts)) if (h.at[0] === dev) ps.add(h.at[1]);
  return ps;
}
function showIpIntBrief(net, lab, dev) {
  const d = net.D[dev], wired = portsOf(lab, dev);
  const names = [...new Set([...wired, ...Object.keys(d.cfg.ifs)])].sort(byIf);
  const L = [pad('Interface', 23) + pad('IP-Address', 16) + 'OK? Method ' + pad('Status', 22) + 'Protocol'];
  for (const n of names) {
    const c = d.cfg.ifs[n] || {}, l3 = d.l3.find(i => i.name === n);
    const sub = n.includes('.'), admin = sub ? c.shut === true : d.type === 'router' || n.startsWith('Vlan') ? c.shut !== false : c.shut === true;
    const ser = net.serial[dev + '|' + n], lineUp = l3 ? true : !admin && (n.startsWith('Vlan') ? false : sub ? (d.cfg.ifs[n.split('.')[0]] || {}).shut === false : wired.has(n));
    const up = lineUp && (!ser || ser === 'up'); // serie: línea up pero protocolo down si falla PPP/HDLC
    const st = admin ? 'administratively down' : lineUp ? 'up' : 'down';
    L.push(pad(ifLong(n), 23) + pad(c.ip || (c.dhcpCl ? 'unassigned' : 'unassigned'), 16) + 'YES ' + pad(c.dhcpCl ? 'DHCP' : c.ip ? 'manual' : 'unset', 7) + pad(st, 22) + (up ? 'up' : 'down'));
  }
  return L.join('\n');
}
function showProtocols(net, dev) {
  const d = net.D[dev], c = d.cfg, L = [];
  const pas = p => d.l3.filter(i => p.has(i.name)).map(i => '    ' + ifLong(i.name));
  if (c.rip) L.push('Routing Protocol is "rip"', `  Default version control: send version ${c.rip.version}, receive version ${c.rip.version === 2 ? 2 : '1 2'}`,
    `  Automatic network summarization is ${c.rip.auto ? 'in effect' : 'not in effect'}`, '  Routing for Networks:', ...c.rip.nets.map(n => '    ' + n),
    '  Passive Interface(s):', ...pas(c.rip.passive), '  Distance: (default is 120)', '');
  if (c.ospf) L.push(`Routing Protocol is "ospf ${c.ospf.pid}"`, `  Router ID ${net.rid(dev)}`, '  Routing for Networks:',
    ...c.ospf.nets.map(n => `    ${n2ip(n.ip)} ${n2ip(n.wild)} area ${n.area}`), '  Passive Interface(s):', ...pas(c.ospf.passive),
    `  Reference bandwidth unit is ${c.ospf.ref} mbps`, '  Distance: (default is 110)');
  return L.length ? L.join('\n') : '% No hay ningún protocolo de enrutamiento configurado';
}
function showRipDb(net, dev) {
  const d = net.D[dev];
  if (!d.cfg.rip) return '% RIP no está configurado';
  const L = [];
  for (const i of d.l3) if (net.ripOn(i)) L.push(`${n2ip(i.net)}/${i.len}    directly connected, ${ifLong(i.name)}`);
  for (const r of net.routes[dev].filter(r => r.t === 'R')) L.push(`${n2ip(r.net)}/${r.len}`, `    [${r.metric}] via ${r.nh}, ${ifLong(r.out)}`);
  return L.join('\n');
}
function showVlan(net, lab, dev) {
  const d = net.D[dev];
  if (d.type === 'router') return "% Invalid input detected: show vlan es un comando de switch";
  const ports = [...new Set([...portsOf(lab, dev), ...Object.keys(d.cfg.ifs)])].filter(n => /^(Fa|Gi)/.test(n)).sort(byIf);
  const L = [pad('VLAN', 5) + pad('Name', 33) + pad('Status', 10) + 'Ports', '---- -------------------------------- --------- -------------------------------'];
  for (const v of [...d.cfg.vlans].sort((a, b) => a - b)) {
    const ps = ports.filter(n => { const c = d.cfg.ifs[n] || {}; return !c.noSw && c.mode !== 'trunk' && !net.trunks.some(([a, pa, b, pb]) => (a === dev && pa === n) || (b === dev && pb === n)) && (c.vlan || 1) === v; });
    L.push(pad(v, 5) + pad(d.cfg.vlanNames[v] || (v === 1 ? 'default' : 'VLAN' + String(v).padStart(4, '0')), 33) + pad('active', 10) + ps.join(', '));
  }
  return L.join('\n');
}
function showTrunk(net, dev) {
  const d = net.D[dev];
  if (d.type === 'router') return '% Invalid input detected: show interfaces trunk es un comando de switch';
  const peer = n => net.trunks.map(([a, pa, b, pb]) => a === dev && pa === n ? [b, pb] : b === dev && pb === n ? [a, pa] : null).find(Boolean);
  const tr = Object.values(d.cfg.ifs).filter(i => !i.noSw && (i.mode === 'trunk' || peer(i.name))).sort((a, b) => byIf(a.name, b.name));
  if (!tr.length) return '';
  const nat = (x, n) => (net.D[x].cfg.ifs[n] || {}).native || 1, mode = i => i.mode === 'trunk' ? 'on' : i.mode === 'desirable' ? 'desirable' : 'auto';
  const L = ['Port        Mode         Encapsulation  Status        Native vlan'];
  tr.forEach(i => L.push(pad(i.name, 12) + pad(mode(i), 13) + pad(i.encap || d.type === 'switch' ? '802.1q' : '(falta dot1q)', 15) + pad(peer(i.name) || i.mode === 'trunk' && i.shut !== true ? 'trunking' : 'not-trunking', 14) + (i.native || 1)));
  const list = s => { if (!s) return '1-4094'; const v = [...s].sort((a, b) => a - b), out = []; for (let k = 0; k < v.length; k++) { let j = k; while (v[j + 1] === v[j] + 1) j++; out.push(j > k ? `${v[k]}-${v[j]}` : `${v[k]}`); k = j; } return out.join(',') || 'none'; };
  L.push('', 'Port        Vlans allowed on trunk'); tr.forEach(i => L.push(pad(i.name, 12) + list(i.allowed)));
  L.push('', 'Port        Vlans allowed and active in management domain'); tr.forEach(i => L.push(pad(i.name, 12) + list(new Set([...d.cfg.vlans].filter(v => !i.allowed || i.allowed.has(v))))));
  for (const i of tr) { const p = peer(i.name); if (p && nat(dev, i.name) !== nat(...p)) L.push('', `%CDP-4-NATIVE_VLAN_MISMATCH: Native VLAN mismatch discovered on ${ifLong(i.name)} (${nat(dev, i.name)}), with ${p[0]} ${ifLong(p[1])} (${nat(...p)}).`); }
  return L.join('\n');
}
// show interfaces X switchport: modo administrativo (lo escrito) y operativo (sin modo, el puerto hacia un PC funciona como access)
function showSwitchport(net, dev, n) {
  const d = net.D[dev], c = d.cfg;
  if (d.type === 'router') return '% Invalid input detected: show interfaces X switchport es un comando de switch';
  const i = c.ifs[n] || { mode: null, vlan: 1, noSw: false, encap: false, allowed: null };
  if (i.noSw) return `Name: ${n}\nSwitchport: Disabled`;
  const nm = v => !c.vlans.has(v) ? 'Inactive' : c.vlanNames[v] || (v === 1 ? 'default' : 'VLAN' + String(v).padStart(4, '0'));
  const on = i.mode === 'trunk' || net.trunks.some(([a, pa, b, pb]) => (a === dev && pa === n) || (b === dev && pb === n)), nv = i.native || 1;
  return [`Name: ${n}`, 'Switchport: Enabled', `Administrative Mode: ${i.mode === 'trunk' ? 'trunk' : i.mode === 'access' ? 'static access' : i.mode === 'desirable' ? 'dynamic desirable' : 'dynamic auto'}`,
    `Operational Mode: ${on ? 'trunk' : 'static access'}`, `Administrative Trunking Encapsulation: ${i.encap || d.type === 'switch' ? 'dot1q' : 'negotiate'}`, `Negotiation of Trunking: ${i.noneg ? 'Off' : 'On'}`,
    `Access Mode VLAN: ${i.vlan} (${nm(i.vlan)})`, `Trunking Native Mode VLAN: ${nv} (${nv === 1 ? 'default' : nm(nv)})`, `Trunking VLANs Enabled: ${i.allowed ? [...i.allowed].sort((a, b) => a - b).join(',') || 'NONE' : 'ALL'}`].join('\n');
}
function showOspf(net, dev) {
  const o = net.D[dev].cfg.ospf;
  if (!o) return '% OSPF no está configurado';
  return [` Routing Process "ospf ${o.pid}" with ID ${net.rid(dev)}`, ` Reference bandwidth unit is ${o.ref} mbps`, ' Number of areas in this router is 1. 1 normal 0 stub 0 nssa',
    `    Area BACKBONE(0)`, `        Number of interfaces in this area is ${net.D[dev].l3.filter(i => net.ospfOn(i)).length}`].join('\n');
}
// show running-config: se genera desde la configuración interpretada (estado final, nombres largos y sangría), como IOS
// plain: los comandos tal como se escriben (contraseñas en claro, no shutdown, crypto key, root primary): para pistas y para comparar con la solución
function runningConfig(lab, dev, text, plain) {
  const c = parse(text), type = lab.devices[dev].type, sw = type !== 'router', out = [], add = (...l) => out.push(...l);
  const mask = len => n2ip(lenMask(len));
  const sec = (k, p, h) => plain && !h ? `${k ? 'secret' : 'password'} ${p}` : k ? `secret 5 ${h || hash5(p)}` : c.encrypt ? `password 7 ${to7(p)}` : `password ${p}`;
  const sep = () => { if (out[out.length - 1] !== '!') add('!'); };
  add('Building configuration...', '', `Current configuration : ${(text || '').length * 3 + 600} bytes`, '!', 'version 15.2');
  if (c.encrypt) add('service password-encryption');
  sep(); if (!plain || c.hostname) add('hostname ' + (c.hostname || dev)); sep();
  if (c.enable) add('enable ' + sec(c.enable.secret || !!c.enable.hash, c.enable.pass, c.enable.hash));
  Object.entries(c.users).forEach(([u, x]) => add(`username ${u}${x.priv !== 1 ? ' privilege ' + x.priv : ''} ${sec(x.secret || !!x.hash, x.pass, x.hash)}`));
  if (c.domain) add('ip domain-name ' + c.domain);
  if (plain && c.rsa) add('crypto key generate rsa modulus ' + c.rsa);
  if (c.defGw) add('ip default-gateway ' + c.defGw);
  c.dhcp.excl.forEach(([a, b]) => add(`ip dhcp excluded-address ${a}${a !== b ? ' ' + b : ''}`));
  Object.values(c.dhcp.pools).forEach(P => { sep(); add('ip dhcp pool ' + P.name); if (P.net) add(` network ${P.net} ${mask(P.len)}`); if (P.gw) add(' default-router ' + P.gw);
    if (P.dns.length) add(' dns-server ' + P.dns.join(' ')); if (P.domain) add(' domain-name ' + P.domain); (P.extra || []).forEach(l => add(' ' + l)); });
  sep();
  if (sw && c.ipRouting) add('ip routing');
  if (c.sshVer) add('ip ssh version ' + c.sshVer);
  (c.extra || []).forEach(l => add(l));
  // VTP: IOS lo guarda en vlan.dat; aquí se muestra para poder revisarlo (y la pista lo usa)
  if (sw && c.vtp.domain) add('vtp domain ' + c.vtp.domain);
  if (sw && (c.vtp.mode !== 'server' || (plain && c.vtp.domain))) add('vtp mode ' + c.vtp.mode);
  if (sw && c.vtp.password) add('vtp password ' + c.vtp.password);
  if (sw) { add('spanning-tree mode ' + c.stp.mode); Object.entries(c.stp.prio).forEach(([v, p]) => add(`spanning-tree vlan ${v} ${plain && c.stp.how ? c.stp.how[v] : 'priority ' + p}`)); }
  if (sw) [...c.vlans].filter(v => v !== 1).sort((a, b) => a - b).forEach(v => { sep(); add('vlan ' + v); if (c.vlanNames[v]) add(' name ' + c.vlanNames[v]); }); // como el laboratorio VLAN (VTP transparente)
  const order = n => n.replace(/\d+/g, d => d.padStart(4, '0'));
  for (const i of Object.values(c.ifs).sort((a, b) => order(a.name).localeCompare(order(b.name)))) {
    const svi = i.name.startsWith('Vlan'), l3 = !sw || svi || i.noSw, sub = i.name.includes('.');
    sep(); add('interface ' + ifLong(i.name));
    (i.extra || []).filter(l => /^desc/i.test(l)).forEach(l => add(' ' + l));
    if (i.dot1q) add(' encapsulation dot1Q ' + i.dot1q + (i.dot1qNat ? ' native' : ''));
    if (sw && !svi && i.noSw) add(' no switchport');
    if (i.ip) add(` ip address ${i.ip} ${mask(i.len)}`); else if (i.dhcpCl) add(' ip address dhcp'); else if (l3 && !plain) add(' no ip address');
    if (i.helper) add(' ip helper-address ' + i.helper);
    if (i.aclIn) add(` ip access-group ${i.aclIn} in`);
    if (i.aclOut) add(` ip access-group ${i.aclOut} out`);
    if (i.nat) add(' ip nat ' + i.nat);
    if (i.cost) add(' ip ospf cost ' + i.cost);
    if (i.hsrp) { const h = i.hsrp; if (h.ip) add(` standby ${h.group} ip ${h.ip}`); if (h.prio !== 100) add(` standby ${h.group} priority ${h.prio}`); if (h.preempt) add(` standby ${h.group} preempt`); }
    if (i.encapS === 'ppp') add(' encapsulation ppp');
    if (i.ppp) add(' ppp authentication ' + i.ppp.join(' '));
    if (i.chapHost) add(' ppp chap hostname ' + i.chapHost);
    if (i.chapPass) add(' ppp chap password 0 ' + i.chapPass);
    if (i.papSent) add(` ppp pap sent-username ${i.papSent.u} password 0 ${i.papSent.p}`);
    if (i.bw) add(' bandwidth ' + i.bw);
    if (i.clock) add(' clock rate ' + i.clock);
    if (sw && !l3) {
      if (i.encap) add(' switchport trunk encapsulation dot1q');
      if (i.vlan !== 1) add(' switchport access vlan ' + i.vlan);
      if (i.native) add(' switchport trunk native vlan ' + i.native);
      if (i.allowed) add(' switchport trunk allowed vlan ' + ([...i.allowed].sort((a, b) => a - b).join(',') || 'none'));
      if (i.mode && i.mode !== 'dynamic') add(' switchport mode ' + (i.mode === 'desirable' ? 'dynamic desirable' : i.mode));
      if (i.noneg) add(' switchport nonegotiate');
      if (i.ps) { const P = i.ps; if (P.max !== 1) add(' switchport port-security maximum ' + P.max); if (P.violation !== 'shutdown') add(' switchport port-security violation ' + P.violation);
        if (P.sticky) add(' switchport port-security mac-address sticky'); P.macs.forEach(m => add(' switchport port-security mac-address ' + m)); if (P.on) add(' switchport port-security'); }
      if (i.chan) add(` channel-group ${i.chan.n} mode ${i.chan.mode}`);
      if (i.portfast) add(' spanning-tree portfast');
      if (i.bpdu) add(' spanning-tree bpduguard enable');
    }
    (i.extra || []).filter(l => !/^desc/i.test(l)).forEach(l => add(' ' + l));
    if (plain) { if (i.shut !== null) add(i.shut ? ' shutdown' : ' no shutdown'); }
    else if (i.shut === true || (i.shut !== false && (!sw || svi) && !sub)) add(' shutdown');
  }
  const pas = p => p.def ? [' passive-interface default', ...[...p.no].map(n => ' no passive-interface ' + ifLong(n))] : [...p.yes].map(n => ' passive-interface ' + ifLong(n));
  if (c.rip) { const r = c.rip; sep(); add('router rip'); if (r.version === 2) add(' version 2'); add(...pas(r.passive)); r.nets.forEach(n => add(' network ' + n)); if (!r.auto) add(' no auto-summary'); if (r.defOrig) add(' default-information originate'); (r.extra || []).forEach(l => add(' ' + l)); }
  if (c.ospf) { const o = c.ospf; sep(); add('router ospf ' + o.pid); if (o.rid) add(' router-id ' + o.rid); if (o.ref !== 100) add(' auto-cost reference-bandwidth ' + o.ref);
    add(...pas(o.passive)); o.nets.forEach(n => add(` network ${n2ip(n.ip)} ${n2ip(n.wild)} area ${n.area.length > 4 ? n2ip(+n.area) : n.area}`)); if (o.defOrig) add(' default-information originate' + (o.defOrig.always ? ' always' : '')); (o.extra || []).forEach(l => add(' ' + l)); }
  sep();
  Object.entries(c.nat.pools).forEach(([n, P]) => add(`ip nat pool ${n} ${P.start} ${P.end} netmask ${mask(P.len)}`));
  c.nat.rules.forEach(r => add(r.type === 'static' ? `ip nat inside source static ${r.local} ${r.global}`
    : `ip nat inside source list ${r.acl} ${r.iface ? 'interface ' + ifLong(r.iface) : 'pool ' + r.pool}${r.overload ? ' overload' : ''}`));
  c.statics.forEach(r => add(`ip route ${n2ip(r.net)} ${mask(r.len)}${r.out ? ' ' + ifLong(r.out) : ''}${r.nh ? ' ' + r.nh : ''}${r.ad !== 1 ? ' ' + r.ad : ''}`));
  sep();
  for (const a of Object.values(c.acls)) {
    if (/^\d+$/.test(a.name)) { a.remarks.forEach(x => add(`access-list ${a.name} remark ${x}`)); a.rules.forEach(r => add(`access-list ${a.name} ${r.text}`)); }
    else { add(`ip access-list ${a.type === 'std' ? 'standard' : 'extended'} ${a.name}`); a.remarks.forEach(x => add(' remark ' + x)); a.rules.forEach(r => add(' ' + r.text)); }
  }
  if (c.banner) { sep(); add(`banner motd ^C${c.banner}^C`); }
  for (const [k, L] of Object.entries(c.lines)) {
    sep(); add(`line ${k} ${L.range}`);
    if (L.acl) add(` access-class ${L.acl} in`);
    if (L.pass) add(' ' + sec(false, L.pass));
    if (L.login) add(L.login === 'local' ? ' login local' : L.login === 'none' ? ' no login' : ' login');
    if (L.input) add(' transport input ' + L.input.join(' '));
    (L.extra || []).forEach(l => add(' ' + l));
  }
  sep(); add('! (se omiten las interfaces con valores por defecto)', 'end');
  return out.join('\n');
}
/* --- show de las tecnologías añadidas --- */
const wildTxt = a => a.wild === 0xffffffff ? 'any' : a.wild === 0 ? 'host ' + n2ip(a.ip) : n2ip(a.ip) + ' ' + n2ip(a.wild);
function showAcls(net, dev, only) {
  const L = [];
  for (const a of Object.values(net.D[dev].cfg.acls)) {
    if (only && a.name !== only) continue;
    L.push(`${a.type === 'std' ? 'Standard' : 'Extended'} IP access list ${a.name}`);
    for (const r of a.rules) L.push(`    ${r.seq} ${r.act} ${a.type === 'std' ? wildTxt(r.src) : [r.proto, wildTxt(r.src), r.sp, wildTxt(r.dst), r.dp, r.icmp].filter(Boolean).join(' ')}`);
  }
  return L.join('\n') || '% No hay ninguna ACL configurada';
}
function showNat(net, dev, stats) {
  const c = net.D[dev].cfg, ifs = k => Object.values(c.ifs).filter(i => i.nat === k).map(i => ifLong(i.name)).join(', ') || '(ninguna)';
  const dyn = net.natLog.filter(x => x.dev === dev && x.type !== 'static');
  if (stats) return [`Total active translations: ${c.nat.rules.filter(r => r.type === 'static').length + dyn.length} (${c.nat.rules.filter(r => r.type === 'static').length} static, ${dyn.length} dynamic)`,
    `Outside interfaces:\n  ${ifs('outside')}`, `Inside interfaces:\n  ${ifs('inside')}`, 'Dynamic mappings:',
    ...c.nat.rules.filter(r => r.type === 'list').map(r => `-- Inside Source\n  access-list ${r.acl} ${r.iface ? 'interface ' + ifLong(r.iface) : 'pool ' + r.pool}${r.overload ? ' overload' : ''}`)].join('\n');
  const L = [pad('Pro', 5) + pad('Inside global', 22) + pad('Inside local', 22) + pad('Outside local', 22) + 'Outside global'];
  for (const r of c.nat.rules.filter(r => r.type === 'static')) L.push(pad('---', 5) + pad(r.global, 22) + pad(r.local, 22) + pad('---', 22) + '---');
  dyn.forEach((x, k) => L.push(pad('icmp', 5) + pad(x.global + ':' + (k + 1), 22) + pad(x.local + ':' + (k + 1), 22) + pad(x.out + ':' + (k + 1), 22) + x.out + ':' + (k + 1)));
  if (L.length === 1) L.push(c.nat.rules.length ? '(sin traducciones: lanza un ping desde dentro hacia fuera)' : '% NAT no está configurado');
  return L.join('\n');
}
function showDhcp(net, dev, binding) {
  const c = net.D[dev].cfg, pools = Object.values(c.dhcp.pools);
  const ls = (net.leases || []).filter(l => l.server === dev);
  if (binding) return 'Bindings from all pools not associated with VRF:\n' + pad('IP address', 20) + pad('Client-ID/', 24) + pad('Lease expiration', 24) + 'Type\n' + pad('', 20) + 'Hardware address\n' +
    (ls.length ? ls.map(l => pad(l.ip, 20) + pad('01' + l.mac.replace(/\./g, '').toLowerCase().replace(/(....)/g, '$1.').replace(/\.$/, ''), 24) + pad('--', 24) + 'Automatic').join('\n')
      : pools.length ? '(ninguna: ningún equipo ha recibido IP de este router)' : '% No hay pools DHCP');
  if (!pools.length) return '% No hay pools DHCP (ip dhcp pool NOMBRE)';
  return pools.map(p => [`Pool ${p.name} :`, ` Network ${p.net ? p.net + '/' + p.len : '(sin network)'}`, ` Default router ${p.gw || '(sin default-router)'}`,
    ` DNS server ${p.dns.join(' ') || '-'}`, ` Domain ${p.domain || '-'}`, ` Leased addresses ${ls.filter(l => l.pool === p.name).length}`, ' Excluded addresses: ' + (c.dhcp.excl.map(x => x[0] === x[1] ? x[0] : x.join(' - ')).join(', ') || '-')].join('\n')).join('\n\n');
}
function showSsh(net, dev) {
  const c = net.D[dev].cfg;
  if (!c.rsa) return 'SSH Disabled - version 1.99\n%Please create RSA keys to enable SSH (and of atleast 768 bits for SSH v2).';
  const vty = c.lines.vty, warn = !vty ? '\n! Falta line vty 0 4 con login local y transport input ssh' : vty.login !== 'local' ? '\n! En line vty falta login local' : !(vty.input || []).some(x => x === 'ssh' || x === 'all') ? '\n! En line vty falta transport input ssh' : !Object.keys(c.users).length ? '\n! Falta un username … secret …' : '';
  return `SSH Enabled - version ${c.sshVer === 2 ? '2.0' : c.sshVer === 1 ? '1.5' : '1.99'}\nAuthentication timeout: 120 secs; Authentication retries: 3` + warn;
}
function showIf(net, lab, dev, name) {
  const d = net.D[dev], names = name ? [name] : [...new Set([...portsOf(lab, dev), ...Object.keys(d.cfg.ifs)])].sort(byIf);
  return names.map(n => {
    const c = d.cfg.ifs[n] || {}, l3 = d.l3.find(i => i.name === n), ser = net.serial[dev + '|' + n];
    const admin = d.type === 'router' || n.startsWith('Vlan') ? c.shut !== false : c.shut === true;
    const line = admin ? 'administratively down' : l3 || ser || portsOf(lab, dev).has(n) ? 'up' : 'down';
    const proto = l3 || (!admin && !n.startsWith('Vlan') && !ser && portsOf(lab, dev).has(n)) ? 'up' : 'down';
    const bw = c.bw || (n.startsWith('Fa') ? 100000 : n.startsWith('Se') ? 1544 : 1000000);
    return [`${ifLong(n)} is ${line}, line protocol is ${proto}`, c.ip ? `  Internet address is ${c.ip}/${c.len}` : '  Internet address is not set',
      `  MTU 1500 bytes, BW ${bw} Kbit/sec`, `  Encapsulation ${n.startsWith('Se') ? (c.encapS || 'hdlc').toUpperCase() + (c.encapS === 'ppp' ? ', LCP ' + (ser === 'up' ? 'Open' : 'Closed') : '') : c.dot1q ? '802.1Q Virtual LAN, Vlan ID ' + c.dot1q : 'ARPA'}`,
      ser && ser !== 'up' ? '  ! ' + ser : null].filter(Boolean).join('\n');
  }).join('\n');
}
function showCdp(lab, dev) {
  const L = ['Capability Codes: R - Router, S - Switch', '', pad('Device ID', 17) + pad('Local Intrfce', 18) + pad('Holdtme', 9) + pad('Capability', 12) + pad('Platform', 10) + 'Port ID'];
  for (const [a, pa, b, pb] of lab.links) for (const [x, px, y, py] of [[a, pa, b, pb], [b, pb, a, pa]])
    if (x === dev) L.push(pad(y, 17) + pad(ifLong(px).replace(/^(\w{3})\D*/, '$1 '), 18) + pad('150', 9) + pad(lab.devices[y].type === 'router' ? 'R' : 'R S I', 12) + pad(lab.devices[y].type === 'router' ? 'ISR4321' : 'WS-C3560', 10) + ifLong(py).replace(/^(\w{3})\D*/, '$1 '));
  return L.join('\n');
}
function showMisc(net, lab, dev, w, k) {
  const d = net.D[dev], c = d.cfg, ifs = Object.values(c.ifs);
  if (k(0, 'spanning-tree', 2)) return showStp(net, lab, dev, k(1, 'vlan', 1) ? +w[2] : null);
  if (k(0, 'etherchannel', 3)) {
    const g = {};
    ifs.filter(i => i.chan).forEach(i => { (g[i.chan.n] = g[i.chan.n] || []).push(i); });
    const proto = m => ['active', 'passive'].includes(m) ? 'LACP' : ['desirable', 'auto'].includes(m) ? 'PAgP' : '-';
    return ['Flags:  D - down  P - bundled in port-channel  S - Layer2  U - in use', '', 'Group  Port-channel  Protocol    Ports', '------+-------------+-----------+------------------',
      ...Object.entries(g).map(([n, l]) => `${pad(n, 7)}${pad('Po' + n + '(SU)', 14)}${pad(proto(l[0].chan.mode), 12)}${l.map(i => i.name + '(P)').join(' ')}`)].join('\n') + (Object.keys(g).length ? '' : '\n(sin EtherChannel: channel-group N mode active)');
  }
  if (k(0, 'port-security', 3)) return [pad('Secure Port', 13) + pad('MaxSecureAddr', 15) + pad('CurrentAddr', 13) + pad('SecurityViolation', 19) + 'Security Action',
    ...ifs.filter(i => i.ps && i.ps.on).map(i => pad(i.name, 13) + pad(String(i.ps.max), 15) + pad(String(i.ps.macs.length), 13) + pad('0', 19) + i.ps.violation[0].toUpperCase() + i.ps.violation.slice(1))].join('\n');
  if (k(0, 'standby', 3)) return [pad('Interface', 11) + pad('Grp', 5) + pad('Pri', 5) + pad('P', 3) + pad('State', 9) + 'Virtual IP',
    ...ifs.filter(i => i.hsrp).map(i => pad(i.name, 11) + pad(String(i.hsrp.group), 5) + pad(String(i.hsrp.prio), 5) + pad(i.hsrp.preempt ? 'P' : '', 3) + pad(i.hsrp.ip ? 'Active' : 'Init', 9) + (i.hsrp.ip || 'unknown'))].join('\n');
  if (k(0, 'cdp', 2)) return showCdp(lab, dev);
  if (k(0, 'controllers', 3)) {
    const n = normIf(w.slice(1).join('').replace(/^serial/i, 'se')) || normIf(w.slice(2).join(''));
    const i = n && c.ifs[n];
    if (!n || !n.startsWith('Se')) return '% Indica la interfaz serie: show controllers serial 0/0/0';
    const dce = lab.dce ? lab.dce.includes(dev + '|' + n) : !!(i && i.clock);
    return `Interface ${ifLong(n)}\nHardware is PowerQUICC MPC860\n${dce ? (i && i.clock ? 'DCE V.35, clock rate ' + i.clock : 'DCE V.35, no clock (falta clock rate)') : 'DTE V.35 TX and RX clocks detected'}`;
  }
  if (k(0, 'crypto', 2)) return c.rsa ? `% Key pair was generated at: 10:00:00 UTC\nKey name: ${c.hostname}.${c.domain}\n Storage Device: not specified\n Usage: General Purpose Key\n Key is not exportable.\n Key Data: (${c.rsa} bits)` : '% No hay claves RSA (crypto key generate rsa)';
  if (k(0, 'users', 2)) return '    Line       User       Host(s)              Idle       Location\n*  0 con 0                idle                 00:00:00';
  if (k(0, 'version', 2)) return `Cisco IOS Software (simulado), Version 15.2\n${c.hostname} uptime is 1 hour\n${d.type === 'router' ? 'cisco ISR4321' : 'cisco WS-C3560-24PS'} (simulador de clase)\nConfiguration register is 0x2102`;
  if (k(0, 'clock', 2)) return '*10:00:00.000 UTC Mon Mar 1 2027';
  if (k(0, 'history', 3)) return '(el historial de esta terminal se recorre con ↑ y ↓)';
  return null;
}

// "show … | include X" (también exclude, begin, section; sin distinguir mayúsculas)
function runShow(net, lab, dev, line, text) {
  const [cmd, ...pipe] = line.split('|');
  const res = runShow1(net, lab, dev, cmd, text);
  if (!pipe.length || typeof res !== 'string') return res;
  const m = pipe[0].trim().match(/^(\S+)\s+(.+)$/), op = m && ['include', 'exclude', 'begin', 'section'].find(k => is(m[1], k, 1));
  if (!op) return "% Filtro no válido: usa | include, | exclude, | begin o | section";
  const re = (() => { try { return new RegExp(m[2].trim(), 'i'); } catch (e) { return { test: x => x.toLowerCase().includes(m[2].trim().toLowerCase()) }; } })();
  const L = res.split('\n');
  if (op === 'include') return L.filter(x => re.test(x)).join('\n');
  if (op === 'exclude') return L.filter(x => !re.test(x)).join('\n');
  if (op === 'begin') { const k = L.findIndex(x => re.test(x)); return k < 0 ? '' : L.slice(k).join('\n'); }
  const B = []; // section: bloques completos (cabecera y líneas con sangría) en los que alguna línea coincide
  for (const x of L) { if (!/^\s/.test(x) || !B.length) B.push([]); B[B.length - 1].push(x); }
  return B.filter(b => b.some(x => re.test(x))).flat().join('\n');
}
function runShow1(net, lab, dev, line, text) {
  const w = line.trim().toLowerCase().split(/\s+/).slice(1), k = (i, word, min) => is(w[i], word, min);
  if (k(0, 'running-config', 3) || k(0, 'startup-config', 3)) return runningConfig(lab, dev, text);
  if (k(0, 'vlan', 2)) return showVlan(net, lab, dev);
  if (k(0, 'vtp', 3)) return k(1, 'status', 2) ? showVtp(net, dev) : k(1, 'password', 2) ? (net.D[dev].cfg.vtp.password ? 'VTP Password: ' + net.D[dev].cfg.vtp.password : 'The VTP password is not configured.') : '% Incomplete command.';
  if (k(0, 'interfaces', 2) && k(1, 'trunk', 2)) return showTrunk(net, dev);
  if (k(0, 'interfaces', 2) && w.length > 2 && k(w.length - 1, 'switchport', 2)) { const n = normIf(w.slice(1, -1).join('')); return n ? showSwitchport(net, dev, n) : '% Interfaz no válida'; }
  if (k(0, 'interfaces', 2)) { const n = w[1] && (normIf(w.slice(1).join('')) || null); if (w[1] && !n) return '% Interfaz no válida'; return showIf(net, lab, dev, n); }
  if (k(0, 'access-lists', 3) || (w[0] === 'ip' && k(1, 'access-lists', 3))) return showAcls(net, dev, w[0] === 'ip' ? w[2] && line.trim().split(/\s+/)[3] : w[1] && line.trim().split(/\s+/)[2]);
  if (w[0] === 'ip' && k(1, 'nat', 3)) return showNat(net, dev, k(2, 'statistics', 2));
  if (w[0] === 'ip' && k(1, 'dhcp', 3)) return showDhcp(net, dev, k(2, 'binding', 2));
  if (w[0] === 'ip' && k(1, 'ssh', 3)) return showSsh(net, dev);
  const misc = showMisc(net, lab, dev, w, k);
  if (misc !== null) return misc;
  if (w[0] === 'ip' && k(1, 'route', 2)) {
    const f = { c: 'C', s: 'S', r: 'R', o: 'O' }[(w[2] || '')[0]];
    if (w[2] && !['connected', 'static', 'rip', 'ospf'].some(x => k(2, x, 1))) return showRoute(net, dev).split('\n').filter(l => l.includes(w[2]) || l.startsWith('Codes')).join('\n');
    return showRoute(net, dev, f);
  }
  if (w[0] === 'ip' && k(1, 'interface', 2) && k(2, 'brief', 2)) return showIpIntBrief(net, lab, dev);
  if (w[0] === 'ip' && k(1, 'protocols', 3)) return showProtocols(net, dev);
  if (w[0] === 'ip' && k(1, 'rip', 2)) return showRipDb(net, dev);
  if (w[0] === 'ip' && k(1, 'ospf', 2)) {
    if (k(2, 'neighbor', 2)) return showOspfNb(net, dev);
    if (k(2, 'interface', 2)) return showOspfIf(net, dev);
    if (!w[2]) return showOspf(net, dev);
  }
  return `% El simulador no muestra «show ${w.join(' ')}».\n  Disponibles: ${SHOWS}`;
}

/* show vtp status: dominio, modo, VLAN existentes (con las 1002-1005) y revisión */
function showVtp(net, dev) {
  const d = net.D[dev];
  if (d.type !== 'switch' && d.type !== 'mls') return '% Invalid input detected: show vtp es un comando de switch';
  const v = d.cfg.vtp, rev = v.mode === 'transparent' ? 0 : d.vtpRev !== undefined ? d.vtpRev : d.cfg.vlans.size - 1 + Object.keys(d.cfg.vlanNames).length;
  return ['VTP Version capable             : 1 to 2', `VTP version running             : ${v.version}`, `VTP Domain Name                 : ${v.domain}`,
    'VTP Pruning Mode                : Disabled', 'VTP Traps Generation            : Disabled', `Device ID                       : ${d.mac}`,
    'Configuration last modified by 0.0.0.0 at 3-1-93 00:00:00', '', 'Feature VLAN :', '--------------',
    `VTP Operating Mode                : ${v.mode[0].toUpperCase() + v.mode.slice(1)}`, 'Maximum VLANs supported locally   : 255',
    `Number of existing VLANs          : ${d.cfg.vlans.size + 4}`, `Configuration Revision            : ${rev}`].join('\n');
}

/* show spanning-tree [vlan N]: raíz, coste, puerto raíz y papel de cada puerto conectado (Root, Desg, Altn = bloqueado) */
function showStp(net, lab, dev, only) {
  const d = net.D[dev];
  if (d.type === 'router' || d.type === 'ap') return '% Invalid input detected: show spanning-tree es un comando de switch';
  const prio = (x, v) => net.D[x].cfg.stp.prio[v] ?? 32768;
  const ports = [...portsOf(lab, dev)].sort(byIf);
  const out = [];
  for (const v of [...d.cfg.vlans].sort((a, b) => a - b)) {
    if (only != null && v !== only) continue;
    const S = net.stp(v), tr = l => net.trunks.includes(l);
    const rows = ports.filter(p => { const i = d.cfg.ifs[p] || {}; if (i.noSw || i.shut === true) return false;
      const l = lab.links.find(l => (l[0] === dev && l[1] === p) || (l[2] === dev && l[3] === p));
      return l && tr(l) ? (!i.allowed || i.allowed.has(v)) : !(i.mode === 'trunk') && (i.vlan || 1) === v; });
    if (!rows.length) continue;
    const root = S.root[dev] || dev, rp = S.rport[dev];
    out.push(`VLAN${String(v).padStart(4, '0')}`, `  Spanning tree enabled protocol ${d.cfg.stp.mode === 'rapid-pvst' ? 'rstp' : 'ieee'}`,
      `  Root ID    Priority    ${prio(root, v) + v}`, `             Address     ${net.D[root].mac}`,
      ...(root === dev ? ['             This bridge is the root'] : [`             Cost        ${S.cost[dev]}`, `             Port        ${portNo(rp)} (${ifLong(rp)})`]),
      '             Hello Time  2 sec  Max Age 20 sec  Forward Delay 15 sec', '',
      `  Bridge ID  Priority    ${prio(dev, v) + v}  (priority ${prio(dev, v)} sys-id-ext ${v})`, `             Address     ${d.mac}`,
      '             Hello Time  2 sec  Max Age 20 sec  Forward Delay 15 sec', '             Aging Time  20', '',
      'Interface        Role Sts Cost      Prio.Nbr Type', '---------------- ---- --- --------- -------- --------------------------------',
      ...rows.map(p => { const r = S.roles[dev + '|' + p] || 'Desg'; return pad(p, 17) + pad(r, 5) + pad(r === 'Altn' ? 'BLK' : 'FWD', 4) + pad(p.startsWith('Fa') ? 19 : 4, 10) + pad('128.' + portNo(p), 9) + 'P2p'; }), '');
  }
  return out.join('\n').trimEnd() || '% No hay VLAN con puertos activos';
}

/* ---------- acceso remoto (Telnet / SSH) a un router o switch desde un equipo final ---------- */
// abre la conexión: devuelve { err, why } si no llega o la vty no lo admite; si no, { dev, login: local|line|none, vty }
function vtyOpen(net, host, ip, proto) {
  const p = net.pingIp(host, ip);
  if (!p.ok) return { err: '% Connection timed out; remote host not responding', why: p.why };
  const dev = net.ownerOf(ip);
  if (!dev) return { err: '% Connection refused by remote host', why: ip + ' es un equipo final: no acepta ' + proto };
  const c = net.D[dev].cfg, vty = c.lines.vty || {}, input = vty.input || ['all']; // sin transport input, la vty acepta telnet y ssh
  if (!input.some(x => x === proto || x === 'all')) return { dev, err: proto === 'ssh' ? '% Connection refused by remote host' : `[Connection to ${ip} closed by foreign host]`, why: `${dev}: line vty con transport input ${input.join(' ')} (no admite ${proto})` };
  if (proto === 'ssh' && !c.rsa) return { dev, err: '% Connection refused by remote host', why: `${dev} no tiene claves RSA (hostname, ip domain-name y crypto key generate rsa)` };
  const login = vty.login === 'local' ? 'local' : vty.login === 'none' ? 'none' : 'line';
  if (proto === 'ssh' && login !== 'local') return { dev, err: '% Connection refused by remote host', why: `${dev}: SSH necesita login local en line vty y un username` };
  if (login === 'line' && !vty.pass) return { dev, err: `Password required, but none set\n[Connection to ${ip} closed by foreign host]`, why: `${dev}: line vty sin password (o sin login local)` };
  return { dev, login, vty };
}
const vtyAuth = (net, o, user, pass) => { const u = net.D[o.dev].cfg.users[user]; return o.login === 'none' || (o.login === 'line' ? o.vty.pass === pass : passOk(u, pass)); };
// para las comprobaciones: '' si el acceso funciona; si no, el motivo
function remoteOk(net, host, ip, proto, user, pass) {
  const o = vtyOpen(net, host, ip, proto);
  return o.err ? (o.why || o.err) : vtyAuth(net, o, user, pass) ? '' : `${o.dev}: el usuario ${user} o su contraseña no son los pedidos`;
}
/* ---------- DNS y web desde un equipo final ---------- */
function resolve(net, host, name) {
  if (ip2n(name) !== null) return { ip: name };
  const h = net.hosts[host];
  if (!h.dns) return { err: `${host} no tiene servidor DNS` };
  const p = net.pingIp(host, h.dns);
  if (!p.ok) return { err: `el servidor DNS ${h.dns} no responde`, why: p.why, server: h.dns };
  const srv = Object.values(net.hosts).find(x => x.ip === h.dns);
  if (!srv || !srv.end.dnsOn) return { err: `${h.dns} no tiene el servicio DNS activo`, server: h.dns };
  const r = srv.end.records.find(r => r.name === name.toLowerCase());
  return r ? { ip: r.ip, server: h.dns } : { err: `el DNS no tiene el registro ${name}`, server: h.dns };
}
const DEF_INDEX = 'Cisco Packet Tracer · página de ejemplo';
function browse(net, host, url) {
  const name = String(url).replace(/^https?:\/\//i, '').split('/')[0];
  if (!name) return { err: 'Escribe una URL: http://nombre' };
  const r = resolve(net, host, name);
  if (r.err) return { err: 'Host Name Unresolved: ' + r.err };
  const p = net.pingIp(host, r.ip);
  if (!p.ok) return { err: 'Request Timeout: ' + p.why };
  const srv = Object.values(net.hosts).find(x => x.ip === r.ip);
  if (!srv || !srv.end.httpOn) return { err: `Server Reset Connection: ${r.ip} no tiene el servicio HTTP` };
  return { ip: r.ip, page: srv.end.index || DEF_INDEX };
}

/* ---------- símbolo del sistema de un PC: ipconfig, ping, tracert, nslookup, ssh, telnet; dentro de una sesión, la CLI del equipo remoto ---------- */
// líneas de un tracert (PC, formato de Packet Tracer) o traceroute (IOS); al final, el motivo si falla
function traceLines(t, pc) {
  const L = [], n = k => String(k).padStart(3);
  t.hops.forEach((h, k) => L.push(h.ok ? [pc ? `${n(k + 1)}   0 ms      0 ms      0 ms      ${h.ip}` : `${n(k + 1)} ${h.ip} 0 msec 0 msec 0 msec`, 'o']
    : [pc ? `${n(k + 1)}   *         *         *         Request timed out.` : `${n(k + 1)}  *  *  *`, 'err']));
  if (!t.go.ok) L.push([pc ? `${n(t.hops.length + 1)}   *         *         *         Request timed out.` : `${n(t.hops.length + 1)}  *  *  *`, 'err']);
  L.push(t.ok ? [pc ? '\nTrace complete.' : '', 'o'] : ['  Motivo (simulador): ' + t.why, 'info']);
  if (t.hops.length) L.push(['  Saltos: ' + t.hops.map(h => `${h.dev} (${h.ip})`).join(' → '), 'info']);
  return L.filter(l => l[0] !== '');
}
const pcPrompt = ps => ps.wait ? ps.wait.prompt : ps.sess ? promptOf(ps.sess.dev, ps.sess.st) : 'C:\\>';
const PC_HELP = 'ipconfig · ipconfig /all · ipconfig /renew · ping IP|NOMBRE · tracert IP|NOMBRE · nslookup NOMBRE · ssh -l USUARIO IP · telnet IP · exit (cierra la sesión remota)';
// ps = { sess, wait }: estado del PC. devST(d) da el estado de la terminal del equipo remoto ({ text }): lo escrito por Telnet/SSH cambia su configuración
function pcLine(lab, host, ps, line, getNet, devST) {
  const out = [], say = (x, c) => out.push([x, c || '']), net = getNet();
  const t = line.trim().split(/\s+/), c0 = (t[0] || '').toLowerCase();
  if (ps.wait) { // usuario o contraseña de la sesión que se está abriendo, o la de enable
    const w = ps.wait; ps.wait = null;
    if (w.type === 'user') { ps.wait = Object.assign({}, w, { type: 'pass', prompt: 'Password: ', user: line.trim() }); return out; }
    if (w.type === 'enable') {
      const en = net.D[ps.sess.dev].cfg.enable;
      if (passOk(en, line)) ps.sess.st.mode = 'priv'; else say('% Access denied', 'err');
      return out;
    }
    if (vtyAuth(net, w.o, w.user, line)) {
      const u = net.D[w.o.dev].cfg.users[w.user], b = net.D[w.o.dev].cfg.banner;
      ps.sess = { dev: w.o.dev, ip: w.ip, proto: w.proto, st: { text: '', mode: w.o.login === 'local' && u && u.priv === 15 ? 'priv' : 'user' } };
      if (b) say(b);
      return out;
    }
    if (w.tries < 2) { say('% Login invalid', 'err'); ps.wait = Object.assign({}, w, { tries: w.tries + 1, type: w.o.login === 'local' && w.proto === 'telnet' ? 'user' : 'pass', prompt: w.o.login === 'local' && w.proto === 'telnet' ? 'Username: ' : 'Password: ' }); return out; }
    say(`% Login invalid\n[Connection to ${w.ip} closed by foreign host]`, 'err');
    return out;
  }
  if (ps.sess) { // sesión remota: la CLI del router o switch
    const S = ps.sess, mode = S.st.mode;
    if (mode === 'user' && is(c0, 'enable', 2)) {
      if (!net.D[S.dev].cfg.enable) { say('% No password set', 'err'); return out; }
      ps.wait = { type: 'enable', prompt: 'Password: ' }; return out;
    }
    if ((mode === 'user' || mode === 'priv') && (is(c0, 'exit', 2) || is(c0, 'logout', 4) || is(c0, 'quit', 4))) { say(`\n[Connection to ${S.ip} closed by foreign host]`); ps.sess = null; return out; }
    const R = devST(S.dev);
    S.st.text = R.text;
    cliLine(lab, S.dev, S.st, line, getNet).forEach(x => out.push(x));
    out.changed = S.st.text !== R.text; R.text = S.st.text;
    return out;
  }
  if (!c0) return out;
  const H = net.hosts[host], wifi = H.at[1] === 'wifi';
  const target = x => { if (!x) return null; const r = resolve(net, host, x); return r; };
  if (c0 === '?' || c0 === 'help') say('Comandos: ' + PC_HELP, 'info');
  else if (c0 === 'ipconfig') {
    const all = /all/i.test(t[1] || ''), renew = /renew/i.test(t[1] || '');
    if (renew && !H.dhcp) { say('La configuración IP es estática: elige DHCP en Escritorio → Configuración IP.', 'info'); return out; }
    if (H.dhcp && !H.ip) { say('DHCP request failed. ' + (H.dhcpWhy || ''), 'err'); if (renew) return out; }
    const L = [`${wifi ? 'Wireless0' : 'FastEthernet0'} Connection:(default port)`, '', `   Connection-specific DNS Suffix..: `,
      `   IPv4 Address....................: ${H.ip || '0.0.0.0'}`, `   Subnet Mask.....................: ${H.ip ? n2ip(lenMask(H.len || 24)) : '0.0.0.0'}`,
      `   Default Gateway.................: ${H.gw || '0.0.0.0'}`];
    if (all || renew) L.push(`   DNS Servers.....................: ${H.dns || '0.0.0.0'}`, `   DHCP Servers....................: ${H.lease ? H.lease.sip : '0.0.0.0'}`,
      `   DHCP Enabled....................: ${H.dhcp ? 'Yes' : 'No'}`);
    say(L.join('\n'), 'o');
  } else if (c0 === 'ping' || c0 === 'tracert' || c0 === 'nslookup') {
    const x = t[t.length - 1];
    if (t.length < 2) { say(`Uso: ${c0} IP o nombre`, 'info'); return out; }
    const r = target(x);
    if (c0 === 'nslookup') {
      say(`Server: [${r.server || H.dns || '-'}]\nAddress:  ${r.server || H.dns || '-'}\n`, 'o');
      if (r.err) say(`*** ${r.server || 'DNS'} can't find ${x}: ${r.err}`, 'err'); else say(`Non-authoritative answer:\nName:   ${x}\nAddress:  ${r.ip}`, 'o');
      return out;
    }
    if (r.err) { say(`Ping request could not find host ${x}. Please check the name and try again.`, 'err'); say('  ' + r.err + (r.why ? ': ' + r.why : ''), 'info'); return out; }
    if (c0 === 'tracert') {
      out.trace = r.ip;
      say(`Tracing route to ${x === r.ip ? r.ip : x + ' [' + r.ip + ']'} over a maximum of 30 hops:\n`, 'o');
      traceLines(net.trace(host, r.ip), true).forEach(l => out.push(l));
      return out;
    }
    const p = net.pingIp(host, r.ip);
    out.ping = r.ip;
    say(`Pinging ${x === r.ip ? r.ip : x + ' [' + r.ip + ']'} with 32 bytes of data:\n`, 'o');
    for (let k = 0; k < 4; k++) say(p.ok ? `Reply from ${r.ip}: bytes=32 time<1ms TTL=${255 - (p.go.path.length - 2)}` : 'Request timed out.', p.ok ? 'o' : 'err');
    say(`\nPing statistics for ${r.ip}:\n    Packets: Sent = 4, Received = ${p.ok ? 4 : 0}, Lost = ${p.ok ? 0 : 4} (${p.ok ? 0 : 100}% loss),`, 'o');
    if (!p.ok) say('  Motivo (simulador): ' + p.why, 'info');
  } else if (c0 === 'ssh' || c0 === 'telnet') {
    const li = t.findIndex(x => x === '-l'), user = li > 0 ? t[li + 1] : null, x = t.length > 1 ? t[t.length - 1] : null;
    if (c0 === 'ssh' && (!user || !x || li === t.length - 2)) { say('Invalid Command.\n\nUsage: ssh -l username target', 'err'); return out; }
    if (c0 === 'telnet' && !x) { say('Uso: telnet IP', 'info'); return out; }
    const r = target(x);
    if (r.err) { say(`% Unknown command or computer name, or unable to find computer address (${r.err})`, 'err'); return out; }
    if (c0 === 'telnet') say(`Trying ${r.ip} ...`, 'o');
    const o = vtyOpen(net, host, r.ip, c0);
    if (o.err) { say(o.err, 'err'); if (o.why) say('  Motivo (simulador): ' + o.why, 'info'); return out; }
    if (c0 === 'telnet') say('Open\n\n\nUser Access Verification\n', 'o');
    if (o.login === 'none') { ps.sess = { dev: o.dev, ip: r.ip, proto: c0, st: { text: '', mode: 'user' } }; return out; }
    ps.wait = { type: c0 === 'telnet' && o.login === 'local' ? 'user' : 'pass', prompt: c0 === 'telnet' && o.login === 'local' ? 'Username: ' : 'Password: ', o, user, ip: r.ip, proto: c0, tries: 0 };
  } else if (c0 === 'exit') say('(no hay ninguna sesión remota abierta)', 'info');
  else say('Invalid Command. Escribe help para ver los comandos.', 'err');
  return out;
}

/* ---------- laboratorios ---------- */
const BASE_TRI = {
  R1: `hostname R1\ninterface gi0/0\n ip address 10.0.12.1 255.255.255.252\n no shutdown\ninterface fa0/1\n ip address 10.0.13.1 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.1.1 255.255.255.0\n no shutdown`,
  R2: `hostname R2\ninterface gi0/0\n ip address 10.0.12.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.23.1 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.2.1 255.255.255.0\n no shutdown`,
  R3: `hostname R3\ninterface fa0/1\n ip address 10.0.13.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.23.2 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.3.1 255.255.255.0\n no shutdown`
};
const TRI = {
  devices: {
    R1: { type: 'router', x: 210, y: 110, base: BASE_TRI.R1 },
    R2: { type: 'router', x: 500, y: 330, base: BASE_TRI.R2 },
    R3: { type: 'router', x: 790, y: 110, base: BASE_TRI.R3 }
  },
  hosts: {
    PCA: { x: 60, y: 270, ip: '192.168.1.10', gw: '192.168.1.1', at: ['R1', 'Gi0/2'] },
    PCB: { x: 500, y: 480, ip: '192.168.2.10', gw: '192.168.2.1', at: ['R2', 'Gi0/2'] },
    PCC: { x: 940, y: 270, ip: '192.168.3.10', gw: '192.168.3.1', at: ['R3', 'Gi0/2'] }
  },
  links: [['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R1', 'Fa0/1', 'R3', 'Fa0/1'], ['R2', 'Gi0/1', 'R3', 'Gi0/1']],
  labels: [[385, 192, 'Gi · 10.0.12.0/30'], [615, 192, 'Gi · 10.0.23.0/30'], [500, 95, 'Fa · 10.0.13.0/30']]
};
// k de las misiones (pista exacta): /^EQUIPO: comando/ sobre la solución en forma canónica, ver cmdPaths
const kx = (devs, ...alts) => new RegExp(`^(?:${devs}): (?:${alts.join('|')})`);
const K_IP = devs => kx(devs, 'hostname ', 'interface \\S+ > (?:ip address|(?:no )?shutdown)');
/* ---------- ayudas para los laboratorios del reto 1 (Packet Tracer: routers, switches 2960, Wi-Fi, DHCP, SSH, STP, PPP) ---------- */
const cidr = s => { const [ip, l] = s.split('/'); return `${ip} ${n2ip(lenMask(+l))}`; };
// configuración básica de un router o switch: hostname y, por interfaz, IP y no shutdown
const rb = (name, ifs) => [`hostname ${name}`, ...(ifs || []).map(([n, a]) => `interface ${n}\n ip address ${cidr(a)}\n no shutdown`)].join('\n');
// configuración IP de un equipo final (Escritorio → Configuración IP)
const pcCfg = (a, gw, dns, more) => [`ip ${cidr(a)}`, gw && 'gateway ' + gw, dns && 'dns ' + dns, more].filter(Boolean).join('\n');
// ruta estática instalada: por siguiente salto o por interfaz de salida
const sroute = (net, dev, pfx, nh, out) => { const [a, l] = pfx.split('/'); return net.routes[dev].some(r => r.t === 'S' && n2ip(r.net) === a && r.len === +l && (r.nh === nh || (!r.nh && r.out === out))); };
const routeChk = (net, dev, pfx, nh, out, txt) => [sroute(net, dev, pfx, nh, out), `${dev}: ${pfx === '0.0.0.0/0' ? 'ruta por defecto' : 'ruta estática a ' + pfx} ${txt || 'por ' + nh}`];
const pingChk = (net, a, b, t) => { const p = net.ping(a, b); return [p.ok, `Ping ${a} → ${b}${t ? ' (' + t + ')' : ''}` + (p.ok ? '' : ': ' + p.why)]; };
const enableChk = (net, devs, p) => [devs.every(d => passOk(net.D[d].cfg.enable, p)), `${devs.join(', ')}: enable secret ${p}`];
// pool DHCP de una red (el nombre del pool da igual) y direcciones que reparte de verdad (las de su red menos las excluidas)
const poolOf = (net, dev, pfx) => { const [a, l] = pfx.split('/'); return Object.values(net.D[dev].cfg.dhcp.pools).find(p => p.net === a && p.len === +l); };
function poolChk(net, dev, pfx, gw, dns) {
  const p = poolOf(net, dev, pfx);
  return [!!p && p.gw === gw && (!dns || p.dns[0] === dns), `${dev}: pool DHCP de ${pfx} con default-router ${gw}${dns ? ' y dns-server ' + dns : ''}`];
}
function exclChk(net, dev, pfx, a, b) {
  const p = poolOf(net, dev, pfx), c = net.D[dev].cfg, free = [];
  if (p) for (let k = 1, base = ip2n(p.net), size = 2 ** (32 - p.len); k < size - 1 && k < 4096; k++) {
    const x = (base + k) >>> 0;
    if (!c.dhcp.excl.some(([e, f]) => x >= ip2n(e) && x <= ip2n(f))) free.push(x);
  }
  const ok = !!p && free.length === ip2n(b) - ip2n(a) + 1 && free[0] === ip2n(a);
  return [ok, `${dev}: excluded-address para que el pool solo reparta de ${a} a ${b}`];
}
function pppChk(net, a, pa, b, pb) {
  const i = (d, p) => net.D[d].cfg.ifs[p] || {}, ok = (d, p) => i(d, p).encapS === 'ppp' && (i(d, p).ppp || [])[0] === 'chap', st = net.serial[a + '|' + pa];
  return [ok(a, pa) && ok(b, pb) && st === 'up', `PPP ${a}–${b}: encapsulation ppp y ppp authentication chap en los dos extremos, enlace up` + (st !== 'up' ? ` (ahora: ${st})` : '')];
}
const clockChk = (net, dev, ports) => [ports.every(p => +(net.D[dev].cfg.ifs[p] || {}).clock > 0), `${dev}: clock rate en ${ports.join(', ')} (es el DCE de los enlaces serie)`];
const remoteChk = (net, proto, host, ip, dev, user, pass) => { const r = remoteOk(net, host, ip, proto, user, pass); return [!r, `${proto === 'ssh' ? 'SSH' : 'Telnet'} ${host} → ${dev} (${proto === 'ssh' ? 'ssh -l ' + user + ' ' + ip : 'telnet ' + ip + ' · ' + user}${r ? '): ' + r : ')'}`]; };
// SSH en un router: dominio, claves RSA, usuario y vty con login local y solo SSH
function sshChks(net, dev, dom, bits, user) {
  const c = net.D[dev].cfg, vty = c.lines.vty || {};
  return [[c.domain === dom && c.rsa === bits, `${dev}: dominio ${dom} y claves RSA de ${bits} bits (ip domain-name, crypto key generate rsa)`],
    [!!c.users[user] && vty.login === 'local', `${dev}: usuario ${user} y line vty 0 4 con login local`],
    [!!vty.input && vty.input.length === 1 && vty.input[0] === 'ssh', `${dev}: solo SSH en las vty (transport input ssh)`]];
}
const telnetChks = (net, dev, user) => { const c = net.D[dev].cfg, vty = c.lines.vty || {};
  return [[!!c.users[user] && vty.login === 'local' && !!vty.input && vty.input.some(x => x === 'telnet' || x === 'all'), `${dev}: usuario ${user} y line vty 0 4 con login local y transport input telnet`]]; };
const stpRootChk = (net, dev, v) => { const S = net.stp(v); return [S.root[dev] === dev && net.D[dev].cfg.stp.prio[v] < 32768, `${dev}: raíz de STP en la VLAN ${v} (spanning-tree vlan ${v} root primary)` + (S.root[dev] && S.root[dev] !== dev ? ` (ahora la raíz es ${S.root[dev]})` : '')]; };
const dnsChk = (net, dns, recs) => { const e = net.hosts[dns].end; return [e.dnsOn && recs.every(([n, a]) => e.records.some(r => r.name === n && r.ip === a)), `${dns}: servicio DNS activo con ${recs.map(r => r[0]).join(', ')}`]; };
const webChk = (net, web, txt) => { const e = net.hosts[web].end; return [e.httpOn && (e.index || '').includes(txt), `${web}: index.html con «${txt}» (Servicios → HTTP)`]; };
const nsChk = (net, host, name, ip) => { const r = resolve(net, host, name); return [r.ip === ip, `${host}: nslookup ${name} → ${ip}` + (r.err ? ': ' + r.err : '')]; };
const webGetChk = (net, host, name, txt) => { const r = browse(net, host, 'http://' + name); return [!!r.page && r.page.includes(txt), `${host}: navegador http://${name} → «${txt}»` + (r.err ? ': ' + r.err : '')]; };
// equipos finales y puntos de acceso: lo que se configura en su Escritorio (IP estática o DHCP, Wi-Fi)
function endChecks(net, lab) {
  const out = [];
  for (const [n, d] of Object.entries(lab.devices)) if (d.type === 'ap' && lab.sol[n]) {
    const s = parseEnd(lab.sol[n]), e = net.D[n].cfg.wifi;
    out.push([e.ssid === s.ssid && e.sec === s.sec && (s.sec === 'open' || e.key === s.key), `${n}: Wi-Fi con SSID ${s.ssid}${s.sec === 'wpa2' ? ', WPA2-PSK y clave ' + s.key : ''}`]);
  }
  for (const [n, h] of Object.entries(lab.hosts)) {
    const s = parseEnd(lab.sol[n]), H = net.hosts[n], e = H.end;
    if (h.at[1] === 'wifi') { const w = net.assoc(n); out.push([w.ok, `${n}: conectado a la Wi-Fi ${s.ssid} (Inalámbrico: SSID, WPA2-PSK y clave)` + (w.ok ? '' : ': ' + w.why)]); }
    if (s.dhcp) {
      const [a, b] = h.range || [], ok = !!H.lease && (!a || (ip2n(H.ip) >= ip2n(a) && ip2n(H.ip) <= ip2n(b))) && (!h.gw || H.gw === h.gw) && (!h.dns || H.dns === h.dns);
      out.push([ok, `${n}: recibe por DHCP una IP${a ? ` entre ${a} y ${b}` : ''}${h.gw ? `, gateway ${h.gw}` : ''}${h.dns ? ` y DNS ${h.dns}` : ''}` + (H.ip ? ` (tiene ${H.ip})` : e.dhcp ? ` (${H.dhcpWhy || 'sin respuesta'})` : ' (elige DHCP en Configuración IP)')]);
    } else out.push([e.ip === s.ip && e.len === s.len && e.gw === s.gw && e.dns === s.dns, `${n}: IP estática ${s.ip}/${s.len}, gateway ${s.gw}${s.dns ? ', DNS ' + s.dns : ''}`]);
  }
  return out;
}
// el mismo texto de misión para nombre e IP de routers y switches
const M_RED = devs => ({ t: 'Nombre e IP de routers y switches', m: /^(R\d|SW\d|ISP): (hostname|IP y no shutdown|ip default-gateway)/, k: kx('R\\d|SW\\d|ISP', 'hostname ', 'interface \\S+ > (?:ip address|(?:no )?shutdown)', 'ip default-gateway'), d: `Los equipos empiezan vacíos. En ${devs}: hostname y, en cada interfaz, la IP de la topología y no shutdown.` });
const M_PING = { t: 'Comprueba con ping', m: /^(Ping|Conectividad)/, d: 'Lanza los ping desde el panel de arriba (o desde el símbolo del sistema de un PC) y mira el recorrido. Si falla, el motivo dice dónde se pierde.', hint: '! En un PC (Escritorio → Símbolo del sistema): ping IP_DESTINO\n! Si falla: show ip route en el router donde se pierde' };

const has = (net, dev, t, ip) => net.routes[dev].some(r => r.t === t && n2ip(r.net) === ip);
// verificaciones con show: vecinos OSPF y rutas aprendidas
const vNb = (r, n) => [r, 'show ip ospf neighbor', net => net.neighbors(r).length === n, `${n} vecinos en estado FULL`];
const vLearn = (r, t, ips, cmd) => [r, cmd || 'show ip route', net => ips.every(x => has(net, r, t, x)), `rutas ${t} hacia ${ips.join(', ')}`];
const vRoute = (r, pfx, nh, cmd) => [r, cmd || 'show ip route', net => { const [a, l] = pfx.split('/'); return net.routes[r].some(x => n2ip(x.net) === a && x.len === +l && (!nh || x.nh === nh)); },
  `${pfx === '0.0.0.0/0' ? 'S* 0.0.0.0/0 (Gateway of last resort)' : pfx}${nh ? ' via ' + nh : ''}`];
const pathTxt = p => p.join(' → ');

/* ---------- laboratorio VLAN (reto 2): dos 2960 con troncal y router-on-a-stick, y su versión averiada ---------- */
const VLAN_SW = 'vlan 10\n name VENTAS\nvlan 20\n name ADMIN\nvlan 99\n name NATIVA\ninterface fa0/1\n switchport mode access\n switchport access vlan 10\ninterface fa0/2\n switchport mode access\n switchport access vlan 20';
const VLAN_TR = (p, nat = 99, allow = '10,20,99') => `interface ${p}\n switchport mode trunk${nat ? '\n switchport trunk native vlan ' + nat : ''}\n switchport trunk allowed vlan ${allow}`;
const VLAN_R1 = (v20 = 20) => `interface gi0/0\n no shutdown\ninterface gi0/0.10\n encapsulation dot1Q 10\n ip address 192.168.10.1 255.255.255.0\ninterface gi0/0.20\n encapsulation dot1Q ${v20}\n ip address 192.168.20.1 255.255.255.0`;
const VLAN_DEV = () => ({ S1: { type: 'switch', x: 320, y: 280 }, S2: { type: 'switch', x: 740, y: 280 }, R1: { type: 'router', x: 320, y: 70 } });
const VLAN_PCS = { PC1: ['S1', 'Fa0/1', '192.168.10.11'], PC2: ['S1', 'Fa0/2', '192.168.20.11'], PC3: ['S2', 'Fa0/1', '192.168.10.12'], PC4: ['S2', 'Fa0/2', '192.168.20.12'] };
const VLAN_X = { PC1: 180, PC2: 440, PC3: 620, PC4: 880 };
const vlanHosts = withIp => Object.fromEntries(Object.entries(VLAN_PCS).map(([n, [s, p, ip]]) => [n, Object.assign({ kind: 'pc', x: VLAN_X[n], y: 470, at: [s, p] }, withIp ? { ip, gw: ip.replace(/\d+$/, '1') } : {})]));
const VLAN_PCTXT = Object.fromEntries(Object.entries(VLAN_PCS).map(([n, [, , ip]]) => [n, `ip ${ip} 255.255.255.0\ngateway ${ip.replace(/\d+$/, '1')}`]));
const VLAN_LINKS = [['S1', 'Gi0/1', 'R1', 'Gi0/0'], ['S1', 'Gi0/2', 'S2', 'Gi0/1']];
const VLAN_LABELS = [[455, 175, 'troncal · S1 Gi0/1 ↔ R1 Gi0/0 (subinterfaces .10 y .20)'], [530, 245, 'troncal 802.1Q · S1 Gi0/2 ↔ S2 Gi0/1'],
  [180, 430, 'Fa0/1 · VLAN 10'], [440, 430, 'Fa0/2 · VLAN 20'], [620, 430, 'Fa0/1 · VLAN 10'], [880, 430, 'Fa0/2 · VLAN 20']];
const ifc = (net, d, n) => net.D[d].cfg.ifs[n] || {};
const trk = (net, d, n) => net.trunks.some(([a, pa, b, pb]) => (a === d && pa === n) || (b === d && pb === n));
const vlist = s => s ? [...s].sort((a, b) => a - b).join(',') || 'ninguna' : 'todas';
const now = (ok, txt) => ok ? '' : ` (ahora: ${txt})`; // en una comprobación en rojo, lo que hay ahora
const modeTxt = i => i.mode === 'desirable' ? 'dynamic desirable' : i.mode && i.mode !== 'dynamic' ? i.mode : 'dynamic auto';
const subOk = (net, v, tag = v) => { const i = ifc(net, 'R1', 'Gi0/0.' + v); return i.dot1q === tag && !i.dot1qNat && i.ip === `192.168.${v}.1` && i.len === 24 && i.shut !== true; };
const VLAN_VERIFY = [
  ['S1', 'show vlan brief', net => ifc(net, 'S1', 'Fa0/1').vlan === 10 && ifc(net, 'S1', 'Fa0/2').vlan === 20 && net.D.S1.cfg.vlanNames[99] === 'NATIVA', 'Fa0/1 en VENTAS (10), Fa0/2 en ADMIN (20) y la VLAN 99 NATIVA'],
  ['S1', 'show interfaces trunk', net => trk(net, 'S1', 'Gi0/2') && ifc(net, 'S1', 'Gi0/1').mode === 'trunk' && ifc(net, 'S1', 'Gi0/2').native === 99, 'Gi0/1 y Gi0/2 en trunking; Gi0/2 con nativa 99 y VLAN 10,20,99'],
  ['S2', 'show interfaces trunk', net => trk(net, 'S2', 'Gi0/1') && ifc(net, 'S2', 'Gi0/1').native === 99 && !/NATIVE_VLAN_MISMATCH/.test(showTrunk(net, 'S2')), 'Gi0/1 en trunking con nativa 99, sin aviso de CDP'],
  ['R1', 'show ip interface brief', net => ['Gi0/0.10', 'Gi0/0.20'].every(n => net.D.R1.l3.some(i => i.name === n)), 'Gi0/0.10 (192.168.10.1) y Gi0/0.20 (192.168.20.1) up / up']];
const VLAN_PING = { t: 'Comprueba con ping', m: /^Ping/, d: 'Desde el panel de arriba (o con ping en el router): la misma VLAN cruza el troncal y entre VLAN el paquete sube a R1 y vuelve a bajar por el mismo cable. Si falla, el motivo dice dónde se pierde.', hint: '! En R1 (modo privilegiado):\nping 192.168.10.12\nping 192.168.20.12\n! Si falla: show interfaces trunk en S1 y S2, show vlan brief y show ip interface brief en R1' };
const vlanPings = net => [pingChk(net, 'PC1', 'PC3', 'VLAN 10 a través del troncal'), pingChk(net, 'PC2', 'PC4', 'VLAN 20 a través del troncal'), pingChk(net, 'PC1', 'PC4', 'entre VLAN, pasando por R1'), pingChk(net, 'PC3', 'PC2', 'entre VLAN, pasando por R1')];
const TRK = cmd => new RegExp(`^(?:S1: interface GigabitEthernet0/2|S2: interface GigabitEthernet0/1) > ${cmd}`);
/* ---- más laboratorios de VLAN: VLAN con nombre, puertos access, troncales y router-on-a-stick ---- */
const swBase = (vl, ports) => vl.map(([v, n]) => `vlan ${v}\n name ${n}`).join('\n') + (ports ? (vl.length ? '\n' : '') + ports : '');
const acc = (ifs, v) => `interface ${ifs}\n switchport mode access\n switchport access vlan ${v}`;
const V4 = [[10, 'VENTAS'], [20, 'ADMIN'], [30, 'INVITADOS'], [99, 'NATIVA']];
const trunkS = (p, nat, allow, noneg) => `interface ${p}\n switchport mode trunk` + (nat ? '\n switchport trunk native vlan ' + nat : '') + (allow ? '\n switchport trunk allowed vlan ' + allow : '') + (noneg ? '\n switchport nonegotiate' : '');
const roas = vs => 'interface gi0/0\n no shutdown' + vs.map(v => `\ninterface gi0/0.${v}\n encapsulation dot1Q ${v}\n ip address 192.168.${v}.1 255.255.255.0`).join('');
// comprobaciones de un troncal (los extremos que son switch): modo trunk, trunking, nativa, VLAN permitidas y nonegotiate
function trunkChks(net, [a, pa, b, pb], o = {}) {
  const T = `Troncal ${a}–${b}: `, E = [[a, pa], [b, pb]].filter(([d]) => net.D[d].type !== 'router'), I = (d, n) => ifc(net, d, n);
  const bad = f => E.find(([d, n]) => !f(I(d, n))), both = E.map(([d, n]) => `${d} ${n}`).join(' y '), out = [];
  const m = bad(i => i.mode === 'trunk');
  out.push([!m, T + both + ' en modo trunk' + now(!m, m && `${m[0]} ${m[1]} en ${modeTxt(I(...m))}`)]);
  if (E.length === 2) out.push([trk(net, a, pa), T + 'el enlace funciona como troncal (trunking)']);
  if (o.nat) { const x = bad(i => (i.native || 1) === o.nat); out.push([!x, T + `nativa ${o.nat} en ` + both + now(!x, x && `${x[0]} ${x[1]} con nativa ${I(...x).native || 1}`)]); }
  if (o.allow) { const x = bad(i => !!i.allowed && i.allowed.size === o.allow.length && o.allow.every(v => i.allowed.has(v))); out.push([!x, T + `solo VLAN ${o.allow.join(',')} en ` + both + now(!x, x && `${x[0]} ${x[1]}: ${vlist(I(...x).allowed)}`)]); }
  if (o.noneg) { const x = bad(i => !!i.noneg); out.push([!x, T + 'switchport nonegotiate en ' + both + ' (sin DTP)']); }
  return out;
}
const VTP_CFG = mode => `vtp mode ${mode}\nvtp domain ASIR\nvtp password cisco`;
const vtpChk = (net, d, mode) => { const v = net.D[d].cfg.vtp, ok = v.mode === mode && v.domain === 'ASIR' && v.password === 'cisco';
  return [ok, `${d}: VTP ${mode} del dominio ASIR con contraseña cisco` + now(ok, `${v.mode}, dominio «${v.domain}»${v.password ? '' : ', sin contraseña'}`)]; };
const accChk = (net, d, ps) => { const ok = ps.every(([p, v]) => { const i = ifc(net, d, p); return i.mode === 'access' && i.vlan === v; }); return [ok, `${d}: puertos access ${ps.map(([p, v]) => `${p} → VLAN ${v}`).join(', ')}`]; };
const vlanChk = (net, d, vl) => { const c = net.D[d].cfg, ok = vl.every(([v, n]) => c.vlans.has(v) && c.vlanNames[v] === n); return [ok, `${d}: VLAN ${vl.map(([v, n]) => `${v} (${n})`).join(', ')}`]; };
const learned = (net, d, vs) => { const c = net.D[d].cfg, ok = vs.every(v => c.vlans.has(v)); return [ok, `${d}: tiene las VLAN ${vs.join(', ')} aprendidas por VTP` + now(ok, 'solo ' + [...c.vlans].sort((x, y) => x - y).join(', '))]; };
// ruta estática flotante: la misma red por otro vecino con distancia administrativa mayor que 1
const floatOf = (net, d, ip, nh) => net.D[d].cfg.statics.find(s => n2ip(s.net) === ip && s.len === 24 && s.nh === nh && s.ad > 1);
// Reto 2, simulacro del examen
const R2X_V = [[10, 'ADMIN'], [20, 'BULEGOA'], [99, 'NATIVA']];
const R2X_DNS = [['server0.nombre-alumno.com', '192.168.10.34'], ['server1.nombre-alumno.com', '192.168.10.35'], ['http.nombre-alumno.com', '192.168.10.43'], ['dns.nombre-alumno.com', '192.168.10.44'], ['www.nombre-alumno.com', '192.168.10.43']];
/* ---------- laboratorios RIP ---------- */
const RIP_V2 = (nets, lan = true) => 'router rip\n version 2\n no auto-summary\n' + nets.map(n => ` network ${n}`).join('\n') + (lan ? '\n passive-interface gi0/2' : '');
const ripProto = (net, r) => { const x = net.D[r].cfg.rip; return !!x && x.version === 2 && !x.auto && x.passive.has('Gi0/2'); };
function ripChks(net, r, nets, lan = true) {
  const x = net.D[r].cfg.rip, out = [[!!x && x.version === 2 && !x.auto, `${r}: RIP versión 2 sin resumen automático (version 2 · no auto-summary)`],
    [!!x && nets.every(n => x.nets.includes(n)), `${r}: anuncia ${nets.join(' y ')}` + now(!!x && nets.every(n => x.nets.includes(n)), x ? x.nets.join(', ') || 'ninguna red' : 'sin router rip')]];
  if (lan) out.push([!!x && x.passive.has('Gi0/2') && !x.passive.has('Gi0/0') && !x.passive.has('Gi0/1'), `${r}: Gi0/2 (LAN) como passive-interface, y solo ella`]);
  return out;
}
const M_RIPIP = (devs, more) => ({ t: 'Nombre e IP de los routers', m: /^(R\d|ISP): (hostname|IP y no shutdown|clock rate|rutas)/, k: kx('R\\d|ISP', 'hostname ', 'interface \\S+ > (?:ip address|(?:no )?shutdown|clock rate)', ...(/ISP/.test(more || '') ? ['ip route 192'] : [])), d: `Los routers empiezan vacíos. En ${devs}: hostname y la IP de cada interfaz con no shutdown.${more || ''}` });
const M_RIPV2 = { t: 'RIP versión 2 sin resumen automático', m: /^R\d: RIP versión 2/, k: kx('R\\d', 'router rip > (?:version|no auto-summary)'), d: 'router rip, version 2 (envía la máscara de cada red) y no auto-summary (no resume a la red con clase).' };
const M_RIPNET = d => ({ t: 'Redes anunciadas y LAN pasiva', m: /^R\d: (anuncia|Gi0\/2)/, k: kx('R\\d', 'router rip > (?:network|passive-interface)'), d: d + ' En RIP, network lleva la red con clase, sin máscara.' });
// cadena R1–R2–R3 con salida a un ISP por serie (laboratorio 5 y su reto)
const RIPB = {
  R1: { type: 'router', x: 120, y: 250, base: rb('R1', [['gi0/0', '10.0.12.1/30'], ['gi0/2', '192.168.1.1/24']]) },
  R2: { type: 'router', x: 420, y: 250, base: rb('R2', [['gi0/0', '10.0.12.2/30'], ['gi0/1', '10.0.23.1/30'], ['gi0/2', '192.168.2.1/24']]) },
  R3: { type: 'router', x: 720, y: 250, base: rb('R3', [['gi0/1', '10.0.23.2/30'], ['s0/0/0', '203.0.113.2/30']]) },
  ISP: { type: 'router', x: 1100, y: 250, base: rb('ISP', [['s0/0/0', '203.0.113.1/30'], ['gi0/1', '198.51.100.1/24']]).replace('203.0.113.1 255.255.255.252', '203.0.113.1 255.255.255.252\n clock rate 64000') + '\nip route 192.168.0.0 255.255.0.0 203.0.113.2' }
};
const RIPB_HOSTS = { PC1: { x: 120, y: 450, ip: '192.168.1.10', gw: '192.168.1.1', at: ['R1', 'Gi0/2'] }, PC2: { x: 420, y: 450, ip: '192.168.2.10', gw: '192.168.2.1', at: ['R2', 'Gi0/2'] },
  SRV: { x: 1100, y: 450, ip: '198.51.100.10', gw: '198.51.100.1', at: ['ISP', 'Gi0/1'] } };
const RIPB_LINKS = [['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R2', 'Gi0/1', 'R3', 'Gi0/1'], ['R3', 'Se0/0/0', 'ISP', 'Se0/0/0']];
const RIPB_LABELS = [[270, 226, 'Gi · 10.0.12.0/30'], [570, 226, 'Gi · 10.0.23.0/30'], [910, 226, 'Serie · 203.0.113.0/30'], [420, 120, 'RIP v2: R1, R2 y R3 · el ISP no usa RIP']];
const RIPB_SOL = { R1: RIP_V2(['10.0.0.0', '192.168.1.0']), R2: RIP_V2(['10.0.0.0', '192.168.2.0']), R3: 'ip route 0.0.0.0 0.0.0.0 203.0.113.1\n' + RIP_V2(['10.0.0.0'], false) + '\n default-information originate' };
const RIPB_FULL = Object.fromEntries(Object.entries(RIPB).map(([n, d]) => [n, d.base + (RIPB_SOL[n] ? '\n' + RIPB_SOL[n] : '')]));
function ripbChecks(net) {
  const r3 = net.D.R3.cfg.rip, out = [clockChk(net, 'ISP', ['Se0/0/0']), ...ripChks(net, 'R1', ['10.0.0.0', '192.168.1.0']), ...ripChks(net, 'R2', ['10.0.0.0', '192.168.2.0']), ...ripChks(net, 'R3', ['10.0.0.0'], false)];
  out.push([!!r3 && !r3.nets.includes('203.0.113.0'), 'R3: el serie con el ISP (203.0.113.0) fuera de RIP']);
  out.push(routeChk(net, 'R3', '0.0.0.0/0', '203.0.113.1', null, 'hacia el ISP (ip route 0.0.0.0 0.0.0.0 203.0.113.1)'));
  out.push([!!r3 && r3.defOrig, 'R3: default-information originate en router rip']);
  for (const r of ['R2', 'R1']) out.push([has(net, r, 'R', '0.0.0.0'), `${r}: recibe por RIP la ruta por defecto (R* 0.0.0.0/0)`]);
  out.push(pingChk(net, 'PC1', 'SRV', 'servidor exterior, por la ruta por defecto'), pingChk(net, 'PC2', 'SRV'), pingChk(net, 'PC1', 'PC2', 'dentro de RIP'));
  return out;
}
/* ---------- laboratorios multicapa ---------- */
const V3 = [[10, 'VENTAS'], [20, 'ADMIN'], [30, 'INVITADOS']], VG = [[10, 'VENTAS'], [20, 'ADMIN'], [99, 'GESTION']];
const sviS = (v, ip) => `interface vlan ${v}\n ip address ${ip || `192.168.${v}.1`} 255.255.255.0\n no shutdown`;
const sviChk = (net, d, v, ip) => { const i = ifc(net, d, 'Vlan' + v), want = ip || `192.168.${v}.1`, ok = i.ip === want && i.len === 24 && i.shut === false;
  return [ok, `${d}: SVI interface vlan ${v} · ${want}/24 · no shutdown` + now(ok, i.ip ? i.ip + (i.shut !== false ? ', apagada' : '') : 'sin IP')]; };
const ipRtChk = (net, d) => [!!net.D[d].cfg.ipRouting, `${d}: ip routing (enrutamiento entre VLAN)`];
const rtdChk = (net, d, p, ip, to) => { const i = ifc(net, d, p); return [!!i.noSw && i.ip === ip && i.shut !== true, `${d}: ${p} no switchport · ${ip}/30 hacia ${to}`]; };
const ospfNets = (net, d, n) => { const l3 = net.D[d].l3; return [!!net.D[d].cfg.ospf && l3.length === n && l3.every(x => { const o = net.ospfOn(x); return o && o.area === '0'; }), `${d}: OSPF 1 anuncia sus ${n} redes en el área 0`]; };
const ridChk = (net, d, id) => [!!net.D[d].cfg.ospf && net.rid(d) === id, `${d}: router-id ${id}`];
const MLS_OSPF = (id, vs, ip1, ip2) => 'ip routing\n' + vs.map(v => sviS(v)).join('\n') +
  `\ninterface gi0/1\n no switchport\n ip address ${ip1} 255.255.255.252\n no shutdown\ninterface gi0/2\n no switchport\n ip address ${ip2} 255.255.255.252\n no shutdown\nrouter ospf 1\n router-id ${id}\n` +
  vs.map(v => ` network 192.168.${v}.0 0.0.0.255 area 0\n`).join('') + ` network ${ip1.replace(/\d+$/, '0')} 0.0.0.3 area 0\n network 10.0.12.0 0.0.0.3 area 0\n passive-interface default\n no passive-interface gi0/1\n no passive-interface gi0/2`;
// MLS de núcleo con dos 2960 de acceso (laboratorio 3 y su reto)
const ACC_HOSTS = Object.fromEntries([['PC1', 'S1', 1, 10, 11, 130], ['PC2', 'S1', 2, 20, 11, 370], ['PC3', 'S2', 1, 10, 12, 630], ['PC4', 'S2', 2, 20, 12, 870]]
  .map(([n, d, p, v, h, x]) => [n, { x, y: 460, ip: `192.168.${v}.${h}`, gw: `192.168.${v}.1`, at: [d, 'Fa0/' + p] }]));
const ACC_TR = '\n switchport mode trunk\n switchport trunk allowed vlan 10,20,99';
const ACC_SOL = {
  MLS: ['gi0/1', 'gi0/2'].map(p => `interface ${p}\n switchport trunk encapsulation dot1q` + ACC_TR).join('\n') + '\nip routing\n' + [10, 20, 99].map(v => sviS(v)).join('\n'),
  S1: 'interface gi0/1' + ACC_TR + '\n' + sviS(99, '192.168.99.2') + '\nip default-gateway 192.168.99.1',
  S2: 'interface gi0/1' + ACC_TR + '\n' + sviS(99, '192.168.99.3') + '\nip default-gateway 192.168.99.1'
};
const ACC_FULL = { MLS: 'hostname MLS\n' + swBase(VG) + '\n' + ACC_SOL.MLS };
for (const s of ['S1', 'S2']) ACC_FULL[s] = `hostname ${s}\n` + swBase(VG, [acc('fa0/1', 10), acc('fa0/2', 20)].join('\n')) + '\n' + ACC_SOL[s];
function accChecks(net) {
  const out = [], enc = ['Gi0/1', 'Gi0/2'].filter(p => !ifc(net, 'MLS', p).encap);
  out.push([!enc.length, 'MLS: encapsulation dot1q en Gi0/1 y Gi0/2 (el 3560 la pide antes de switchport mode trunk)' + now(!enc.length, 'falta en ' + enc.join(' y '))]);
  out.push(...trunkChks(net, ['MLS', 'Gi0/1', 'S1', 'Gi0/1'], { allow: [10, 20, 99] }), ...trunkChks(net, ['MLS', 'Gi0/2', 'S2', 'Gi0/1'], { allow: [10, 20, 99] }));
  out.push(ipRtChk(net, 'MLS'), ...[10, 20, 99].map(v => sviChk(net, 'MLS', v)));
  for (const [s, ip] of [['S1', '192.168.99.2'], ['S2', '192.168.99.3']]) {
    const i = ifc(net, s, 'Vlan99'), gw = net.D[s].cfg.defGw;
    out.push([i.ip === ip && i.shut === false, `${s}: gestión en interface vlan 99 · ${ip}/24 · no shutdown`]);
    out.push([gw === '192.168.99.1', `${s}: ip default-gateway 192.168.99.1 (la SVI 99 del MLS)` + now(gw === '192.168.99.1', gw || 'sin gateway')]);
  }
  const pd = (s, ip, t) => { const p = net.pingDev(s, ip); return [p.ok, `Ping ${s} → ${ip} (${t})` + (p.ok ? '' : ': ' + p.why)]; };
  out.push(pingChk(net, 'PC1', 'PC3', 'VLAN 10 de S1 a S2, por el MLS'), pingChk(net, 'PC1', 'PC4', 'entre VLAN, enruta el MLS'), pingChk(net, 'PC2', 'PC3'),
    pd('S1', '192.168.20.12', 'S1 gestiona por la VLAN 99 y sale por su gateway'), pd('S2', '192.168.10.11', 'S2 hasta PC1'));
  return out;
}
// topología en estrella de los laboratorios con VTP (como el examen): R1 – S1 – S2 / S3
const STAR = {
  devices: () => ({ R1: { type: 'router', x: 500, y: 60 }, S1: { type: 'switch', x: 500, y: 250 }, S2: { type: 'switch', x: 250, y: 420 }, S3: { type: 'switch', x: 750, y: 420 } }),
  links: [['S1', 'Gi0/1', 'R1', 'Gi0/0'], ['S1', 'Gi0/2', 'S2', 'Gi0/1'], ['S1', 'Fa0/24', 'S3', 'Gi0/1']],
  pcs: { PC1: ['S2', 'Fa0/1', '192.168.10.11', 120], PC2: ['S2', 'Fa0/2', '192.168.20.11', 380], PC3: ['S3', 'Fa0/1', '192.168.10.12', 620], PC4: ['S3', 'Fa0/2', '192.168.30.11', 880] },
  labels: [[700, 150, 'troncal · S1 Gi0/1 ↔ R1 Gi0/0 (.10 .20 .30)'], [220, 340, 'troncal · S1 Gi0/2 ↔ S2 Gi0/1'], [780, 340, 'troncal · S1 Fa0/24 ↔ S3 Gi0/1'],
    [120, 545, 'Fa0/1 · VLAN 10'], [380, 545, 'Fa0/2 · VLAN 20'], [620, 545, 'Fa0/1 · VLAN 10'], [880, 545, 'Fa0/2 · VLAN 30']]
};
const starHosts = withIp => Object.fromEntries(Object.entries(STAR.pcs).map(([n, [s, p, ip, x]]) => [n, Object.assign({ kind: 'pc', x, y: 600, at: [s, p] }, withIp ? { ip, gw: ip.replace(/\d+$/, '1') } : {})]));
const STAR_PCTXT = Object.fromEntries(Object.entries(STAR.pcs).map(([n, [, , ip]]) => [n, `ip ${ip} 255.255.255.0\ngateway ${ip.replace(/\d+$/, '1')}`]));
const STAR_TR = '10,20,30,99', STAR_A = [10, 20, 30, 99];
const STAR_SOL = {
  S1: VTP_CFG('server') + '\n' + swBase(V4) + '\n' + trunkS('gi0/2', 99, STAR_TR, true) + '\n' + trunkS('fa0/24', 99, STAR_TR, true) + '\n' + trunkS('gi0/1', null, '10,20,30'),
  S2: VTP_CFG('client') + '\n' + acc('fa0/1', 10) + '\n' + acc('fa0/2', 20) + '\n' + trunkS('gi0/1', 99, STAR_TR, true),
  S3: VTP_CFG('client') + '\n' + acc('fa0/1', 10) + '\n' + acc('fa0/2', 30) + '\n' + trunkS('gi0/1', 99, STAR_TR, true),
  R1: roas([10, 20, 30])
};
const starPings = net => [pingChk(net, 'PC1', 'PC3', 'VLAN 10 de S2 a S3, pasando por S1'), pingChk(net, 'PC1', 'PC2', 'entre VLAN, por R1'), pingChk(net, 'PC4', 'PC1', 'VLAN 30 → VLAN 10'), pingChk(net, 'PC2', 'PC4', 'VLAN 20 → VLAN 30')];

const LABS = {
  rip: Object.assign({}, TRI, {
    traces: [['PCA', 'PCC'], ['PCA', 'PCB'], ['PCB', 'PCC']],
    sol: {
      R1: `router rip\n version 2\n no auto-summary\n network 10.0.0.0\n network 192.168.1.0\n passive-interface gi0/2`,
      R2: `router rip\n version 2\n no auto-summary\n network 10.0.0.0\n network 192.168.2.0\n passive-interface gi0/2`,
      R3: `router rip\n version 2\n no auto-summary\n network 10.0.0.0\n network 192.168.3.0\n passive-interface gi0/2`
    },
    // misiones: cada comprobación va a la primera misión cuya m (regex) coincide con su texto
    missions: [
      { t: 'Nombre e IP de los routers', m: /^R\d: (hostname|IP y no shutdown)/, k: K_IP('R\\d'), d: 'Los routers empiezan vacíos. En cada uno: hostname y, en cada interfaz, la IP de la topología y no shutdown.' },
      { t: 'RIP versión 2 sin resumen automático', m: /^R\d: (RIP versión 2|sin resumen)/, k: kx('R\\d', 'router rip > (?:version|no auto-summary)'), d: 'Activa RIP en los tres routers: versión 2 (envía la máscara) y sin resumir a la clase.' },
      { t: 'Redes anunciadas y LAN pasiva', m: /^R\d: (anuncia|Gi0\/2)/, k: kx('R\\d', 'router rip > (?:network|passive-interface)'), d: 'Anuncia la red de enlaces y la LAN de cada router. Detrás de la LAN no hay routers: hazla pasiva.' },
      { t: 'Ping y camino que elige RIP', m: /^(Ping|RIP elige)/, d: 'Prueba los ping arriba: ¿por qué enlace va PCA → PCC?', hint: '! RIP cuenta saltos: el enlace directo R1–R3 (Fa) es 1 salto; por R2 son 2' }
    ],
    verify: [vLearn('R1', 'R', ['192.168.2.0', '192.168.3.0'], 'show ip route rip'), vLearn('R2', 'R', ['192.168.1.0', '192.168.3.0'], 'show ip route rip'), vLearn('R3', 'R', ['192.168.1.0', '192.168.2.0'], 'show ip route rip'),
      ['R1', 'show ip protocols', net => { const r = net.D.R1.cfg.rip; return !!r && r.version === 2 && !r.auto && r.passive.has('Gi0/2'); }, 'RIP versión 2, sin resumen, redes 10.0.0.0 y 192.168.1.0 y Gi0/2 pasiva']],
    checks(net) {
      const out = [];
      for (const r of ['R1', 'R2', 'R3']) {
        const rip = net.D[r].cfg.rip, n = r.slice(1);
        out.push([!!rip && rip.version === 2, `${r}: RIP versión 2 (router rip · version 2)`]);
        out.push([!!rip && !rip.auto, `${r}: sin resumen automático (no auto-summary)`]);
        out.push([!!rip && rip.nets.includes('10.0.0.0') && rip.nets.includes(`192.168.${n}.0`), `${r}: anuncia 10.0.0.0 y 192.168.${n}.0`]);
        out.push([!!rip && rip.passive.has('Gi0/2'), `${r}: Gi0/2 (LAN) como passive-interface`]);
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
    missions: [
      { t: 'Nombre e IP de los routers', m: /^R\d: (hostname|IP y no shutdown)/, k: K_IP('R\\d'), d: 'Los routers empiezan vacíos. En cada uno: hostname y, en cada interfaz (también el serie), la IP de la topología y no shutdown.' },
      { t: 'Proceso OSPF, router-id y referencia', m: /^(R\d: (proceso|router-id|auto-cost)|Los router-id)/, k: kx('R\\d', 'router ospf \\d+ > (?:router-id|auto-cost)'), d: 'En cada router: proceso OSPF 1, router-id distinto y referencia 1000 para que Gi y Fa no cuesten lo mismo.' },
      { t: 'Redes en el área 0 y LAN pasiva', m: /^R\d: (anuncia|Gi0\/2)/, k: kx('R\\d', 'router ospf \\d+ > (?:network|passive-interface)'), d: 'Anuncia cada red del router con su wildcard en el área 0 y pon la LAN pasiva (detrás solo hay un PC).' },
      { t: 'Coste del enlace serie', m: /^R\d: enlace serie/, k: kx('R\\d', 'interface Serial\\S+ > ip ospf cost'), d: 'El serie costaría 647 (1544 kb/s con referencia 1000). Dale coste 20 en los dos extremos (R1 y R3) con ip ospf cost.' },
      { t: 'Ping y camino que elige OSPF', m: /^(Ping|OSPF elige)/, d: 'Mira el camino de PCA a PCC: OSPF suma los costes de las interfaces de salida.', hint: '! Gi = 1, Fa = 10, serie = 20: compara 1+1+1 con 10+1 y 20+1' }
    ],
    verify: [vNb('R1', 3), vNb('R2', 2), vNb('R3', 3), vLearn('R1', 'O', ['192.168.2.0', '192.168.3.0'], 'show ip route ospf'), vLearn('R2', 'O', ['192.168.1.0', '192.168.3.0'], 'show ip route ospf'),
      vLearn('R3', 'O', ['192.168.1.0', '192.168.2.0'], 'show ip route ospf'), ['R1', 'show ip ospf interface brief', net => (net.D.R1.l3.find(i => i.name === 'Se0/0/0') || {}).cost === 20, 'Se0/0/0 con coste 20, Gi0/0 con 1 y Fa0/1 con 10']],
    checks(net) {
      const out = [], rids = [];
      for (const r of ['R1', 'R2', 'R3']) {
        const o = net.D[r].cfg.ospf, n = r.slice(1);
        out.push([!!o, `${r}: proceso OSPF (router ospf 1)`]);
        out.push([!!o && !!o.rid, `${r}: router-id fijado (p. ej. ${n}.${n}.${n}.${n})`]);
        if (o && o.rid) rids.push(o.rid);
        out.push([!!o && o.ref === 1000, `${r}: auto-cost reference-bandwidth 1000 (Gi = 1, Fa = 10)`]);
        const l3 = net.D[r].l3, nn = r === 'R2' ? 3 : 4;
        out.push([!!o && l3.length === nn && l3.every(x => { const k = net.ospfOn(x); return k && k.area === '0'; }), `${r}: anuncia sus ${nn} redes en el área 0 (network … area 0)`]);
        if (r !== 'R2') {
          const se = net.D[r].l3.find(i => i.name === 'Se0/0/0');
          out.push([!!se && net.D[r].cfg.ifs['Se0/0/0'].cost === 20 && !!net.ospfOn(se), `${r}: enlace serie Se0/0/0 en OSPF con ip ospf cost 20 (en vez de 647)`]);
        }
        out.push([!!o && o.passive.has('Gi0/2'), `${r}: Gi0/2 (LAN) como passive-interface`]);
      }
      out.push([rids.length === 3 && new Set(rids).size === 3, 'Los router-id son distintos']);
      const p = net.ping('PCA', 'PCC');
      out.push([p.ok, 'Ping PCA → PCC' + (p.ok ? '' : ': ' + p.why)]);
      out.push([p.ok && pathTxt(p.go.path) === 'PCA → R1 → R2 → R3 → PCC', 'OSPF elige R1 → R2 → R3 (coste 1+1+1 = 3) y no el Fa directo (10+1 = 11) ni el serie (20+1 = 21)']);
      out.push([net.ping('PCA', 'PCB').ok && net.ping('PCB', 'PCC').ok, 'Ping PCA → PCB y PCB → PCC']);
      return out;
    }
  }),
  // OSPF 2: cuadrado de 4 routers en el área 0; lados Gi (coste 10 con referencia 10000) y una diagonal serie R1–R3 (6476 por defecto)
  ospf2: {
    devices: {
      R1: { type: 'router', x: 200, y: 130, base: `hostname R1\ninterface gi0/0\n ip address 10.0.12.1 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.14.1 255.255.255.252\n no shutdown\ninterface s0/0/0\n ip address 10.0.13.1 255.255.255.252\n clock rate 64000\n no shutdown\ninterface gi0/2\n ip address 192.168.1.1 255.255.255.0\n no shutdown` },
      R2: { type: 'router', x: 820, y: 130, base: `hostname R2\ninterface gi0/0\n ip address 10.0.12.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.23.1 255.255.255.252\n no shutdown` },
      R3: { type: 'router', x: 820, y: 520, base: `hostname R3\ninterface gi0/0\n ip address 10.0.34.1 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.23.2 255.255.255.252\n no shutdown\ninterface s0/0/0\n ip address 10.0.13.2 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.3.1 255.255.255.0\n no shutdown` },
      R4: { type: 'router', x: 200, y: 520, base: `hostname R4\ninterface gi0/0\n ip address 10.0.34.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.14.2 255.255.255.252\n no shutdown` }
    },
    hosts: {
      PC1: { x: 40, y: 10, ip: '192.168.1.10', gw: '192.168.1.1', at: ['R1', 'Gi0/2'] },
      PC3: { x: 980, y: 640, ip: '192.168.3.10', gw: '192.168.3.1', at: ['R3', 'Gi0/2'] }
    },
    links: [['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R2', 'Gi0/1', 'R3', 'Gi0/1'], ['R3', 'Gi0/0', 'R4', 'Gi0/0'], ['R4', 'Gi0/1', 'R1', 'Gi0/1'],
      ['R1', 'Se0/0/0', 'R3', 'Se0/0/0']],
    labels: [[510, 112, 'Gi · 10.0.12.0/30'], [930, 330, 'Gi · 10.0.23.0/30'], [510, 556, 'Gi · 10.0.34.0/30'], [90, 330, 'Gi · 10.0.14.0/30'],
      [650, 300, 'Serie · 10.0.13.0/30']],
    traces: [['PC1', 'PC3'], ['PC3', 'PC1']],
    // el serie (diagonal R1–R3) solo está en R1 y R3, los routers con LAN
    sol: Object.fromEntries([['R1', ['12', '14', '13'], 1], ['R2', ['12', '23']], ['R3', ['23', '34', '13'], 3], ['R4', ['34', '14']]].map(([r, nets, lan]) => {
      const n = r.slice(1);
      return [r, (lan ? `interface s0/0/0\n ip ospf cost 15\n` : '') + `router ospf 1\n router-id ${n}.${n}.${n}.${n}\n auto-cost reference-bandwidth 10000\n`
        + nets.map(x => ` network 10.0.${x}.0 0.0.0.3 area 0\n`).join('') + (lan ? ` network 192.168.${lan}.0 0.0.0.255 area 0\n passive-interface gi0/2` : '').trimEnd()];
    })),
    missions: [
      { t: 'Nombre e IP de los routers', m: /^R\d: (hostname|IP y no shutdown)/, k: kx('R\\d', 'hostname ', 'interface \\S+ > (?:ip address|(?:no )?shutdown|clock rate)'), d: 'Los cuatro routers empiezan vacíos: hostname y, en cada interfaz (también el serie), la IP de la topología y no shutdown. En R1 el serie es el DCE: clock rate 64000.' },
      { t: 'Proceso OSPF, router-id y referencia 10000', m: /^(R\d: (proceso|router-id|auto-cost)|Los router-id)/, k: kx('R\\d', 'router ospf \\d+ > (?:router-id|auto-cost)'), d: 'Proceso OSPF 1, router-id distinto y auto-cost reference-bandwidth 10000 (Gi = 10, serie = 6476) en los cuatro routers.' },
      { t: 'Redes en el área 0 y LAN pasiva', m: /^R\d: (anuncia|Gi0\/2)/, k: kx('R\\d', 'router ospf \\d+ > (?:network|passive-interface)'), d: 'Todas las redes de cada router en el área 0 y la LAN (Gi0/2 de R1 y R3) pasiva. Con el serie a 6476, PC1 → PC3 va por los lados Gi (dos caminos de igual coste, por R2 o por R4): pruébalo con ping antes de seguir.' },
      { t: 'Coste manual del serie', m: /^R\d: Se0\/0\/0/, k: kx('R\\d', 'interface Serial\\S+ > ip ospf cost'), d: 'Baja el coste del serie con ip ospf cost en sus dos extremos (Se0/0/0 de R1 y de R3). Propuesta: 15 (más que un Gi, menos que dos), y el tráfico pasa por la diagonal. Prueba también 20 (empate con los Gi) y 25 (vuelve a los lados Gi) y mira el recorrido del ping.' },
      { t: 'Recorrido del ping por la diagonal', m: /^(Ping|OSPF)/, d: 'Lanza el ping PC1 → PC3 desde el panel de arriba: la animación muestra la ida y la vuelta.', hint: '! O 192.168.3.0/24 [110/25] via 10.0.13.2, Serial0/0/0' }
    ],
    verify: [vNb('R1', 3), vNb('R2', 2), vNb('R3', 3), vNb('R4', 2),
      ['R1', 'show ip route ospf', net => net.routes.R1.some(r => r.t === 'O' && n2ip(r.net) === '192.168.3.0' && r.out === 'Se0/0/0'), '192.168.3.0/24 por la diagonal (Serial0/0/0)'],
      vLearn('R2', 'O', ['192.168.1.0', '192.168.3.0'], 'show ip route ospf'), vLearn('R4', 'O', ['192.168.1.0', '192.168.3.0'], 'show ip route ospf'),
      ['R3', 'show ip route ospf', net => net.routes.R3.some(r => r.t === 'O' && n2ip(r.net) === '192.168.1.0' && r.out === 'Se0/0/0'), '192.168.1.0/24 por la diagonal (Serial0/0/0)'],
      ['R1', 'show ip ospf interface brief', net => { const c = (net.D.R1.l3.find(i => i.name === 'Se0/0/0') || {}).cost; return c >= 10 && c < 20; }, 'Se0/0/0 con el coste manual (15) y los Gi con 10']],
    checks(net) {
      const out = [], rids = [];
      for (const r of ['R1', 'R2', 'R3', 'R4']) {
        const o = net.D[r].cfg.ospf, n = r.slice(1), lan = r === 'R1' || r === 'R3', l3 = net.D[r].l3;
        out.push([!!o, `${r}: proceso OSPF (router ospf 1)`]);
        out.push([!!o && !!o.rid, `${r}: router-id fijado (p. ej. ${n}.${n}.${n}.${n})`]);
        if (o && o.rid) rids.push(o.rid);
        out.push([!!o && o.ref === 10000, `${r}: auto-cost reference-bandwidth 10000 (Gi = 10, serie = 6476)`]);
        out.push([l3.length === (lan ? 4 : 2) && l3.every(i => { const x = net.ospfOn(i); return x && x.area === '0'; }), `${r}: anuncia sus ${lan ? 4 : 2} redes en el área 0`]);
        if (!lan) continue; // R2 y R4: solo los dos lados Gi
        out.push([!!o && o.passive.has('Gi0/2'), `${r}: Gi0/2 (LAN) como passive-interface`]);
        const c = (net.D[r].cfg.ifs['Se0/0/0'] || {}).cost;
        out.push([c >= 10 && c < 20, `${r}: Se0/0/0 con ip ospf cost entre 10 y 19 (propuesto 15; por defecto 6476)`]);
      }
      out.push([rids.length === 4 && new Set(rids).size === 4, 'Los router-id son distintos']);
      const p = net.ping('PC1', 'PC3');
      out.push([p.ok, 'Ping PC1 → PC3' + (p.ok ? '' : ': ' + p.why)]);
      out.push([p.ok && pathTxt(p.go.path) === 'PC1 → R1 → R3 → PC3' && pathTxt(p.back.path) === 'PC3 → R3 → R1 → PC1',
        'OSPF lleva PC1 → PC3 por la diagonal serie R1 → R3 (15 + 10 = 25 < 10 + 10 + 10 = 30), ida y vuelta']);
      return out;
    }
  },
  // OSPF 3: triángulo MLS–R1–R2 (todo Gi) con 2 VLAN en el MLS y un servidor detrás de R2; OSPF por defecto, sin tocar costes
  ospf3: {
    devices: {
      MLS: { type: 'mls', x: 250, y: 330, base: `hostname MLS\nvlan 10\n name VENTAS\nvlan 20\n name ADMIN\ninterface fa0/1\n switchport mode access\n switchport access vlan 10\ninterface fa0/2\n switchport mode access\n switchport access vlan 20` },
      R1: { type: 'router', x: 550, y: 110, base: `hostname R1\ninterface gi0/0\n ip address 10.0.1.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.12.1 255.255.255.252\n no shutdown` },
      R2: { type: 'router', x: 850, y: 330, base: `hostname R2\ninterface gi0/0\n ip address 10.0.2.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.12.2 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 172.16.0.1 255.255.255.0\n no shutdown` }
    },
    hosts: {
      PC10: { x: 130, y: 520, ip: '192.168.10.10', gw: '192.168.10.1', at: ['MLS', 'Fa0/1'] },
      PC20: { x: 370, y: 520, ip: '192.168.20.10', gw: '192.168.20.1', at: ['MLS', 'Fa0/2'] },
      SRV: { x: 1080, y: 330, ip: '172.16.0.10', gw: '172.16.0.1', at: ['R2', 'Gi0/2'] }
    },
    links: [['MLS', 'Gi0/1', 'R1', 'Gi0/0'], ['MLS', 'Gi0/2', 'R2', 'Gi0/0'], ['R1', 'Gi0/1', 'R2', 'Gi0/1']],
    labels: [[340, 195, 'Gi · 10.0.1.0/30'], [770, 195, 'Gi · 10.0.12.0/30'], [550, 365, 'Gi · 10.0.2.0/30'],
      [95, 425, 'Fa0/1 · VLAN 10'], [405, 425, 'Fa0/2 · VLAN 20']],
    traces: [['PC10', 'SRV'], ['PC10', 'PC20'], ['PC20', 'SRV']],
    sol: {
      MLS: `ip routing\ninterface vlan 10\n ip address 192.168.10.1 255.255.255.0\n no shutdown\ninterface vlan 20\n ip address 192.168.20.1 255.255.255.0\n no shutdown\ninterface gi0/1\n no switchport\n ip address 10.0.1.1 255.255.255.252\n no shutdown\ninterface gi0/2\n no switchport\n ip address 10.0.2.1 255.255.255.252\n no shutdown\nrouter ospf 1\n network 192.168.10.0 0.0.0.255 area 0\n network 192.168.20.0 0.0.0.255 area 0\n network 10.0.1.0 0.0.0.3 area 0\n network 10.0.2.0 0.0.0.3 area 0\n passive-interface vlan 10\n passive-interface vlan 20`,
      R1: `router ospf 1\n network 10.0.1.0 0.0.0.3 area 0\n network 10.0.12.0 0.0.0.3 area 0`,
      R2: `router ospf 1\n network 10.0.2.0 0.0.0.3 area 0\n network 10.0.12.0 0.0.0.3 area 0\n network 172.16.0.0 0.0.0.255 area 0\n passive-interface gi0/2`
    },
    missions: [
      { t: 'Capa 2 del MLS: VLAN y puertos', m: /^MLS: (hostname|VLAN|puertos)/, k: kx('MLS', 'hostname ', 'vlan \\d+', 'interface FastEthernet\\S+ > switchport (?:mode|access)'), d: 'Pon el nombre (hostname MLS), crea las VLAN 10 (VENTAS) y 20 (ADMIN) y pon Fa0/1 en la 10 y Fa0/2 en la 20.' },
      { t: 'Routers: nombre e IP', m: /^R\d: (hostname|IP y no shutdown)/, k: K_IP('R\\d'), d: 'En R1 y R2: hostname y la IP de cada interfaz (está en la topología) con no shutdown.' },
      { t: 'El MLS enruta: ip routing y SVI', m: /^MLS: (ip routing|SVI)/, k: kx('MLS', 'ip routing', 'interface Vlan\\S+ > (?:ip address|(?:no )?shutdown)'), d: 'Activa ip routing y crea una SVI por VLAN: serán las puertas de enlace de los PC.' },
      { t: 'Puertos enrutados hacia R1 y R2', m: /^MLS: Gi0\/\d/, k: kx('MLS', 'interface GigabitEthernet\\S+ > (?:no switchport|ip address|(?:no )?shutdown)'), d: 'Convierte Gi0/1 y Gi0/2 en puertos enrutados (no switchport) con la IP de cada enlace.' },
      { t: 'OSPF en el MLS', m: /^MLS: (OSPF|interfaces pasivas)/, k: kx('MLS', 'router ospf \\d+ > (?:network|passive-interface)'), d: 'router ospf 1 y un network por cada red del MLS en el área 0. Las SVI, pasivas: detrás solo hay PC.' },
      { t: 'OSPF en R1 y R2', m: /^R\d: (OSPF|interfaz pasiva)/, k: kx('R\\d', 'router ospf \\d+ > (?:network|passive-interface)'), d: 'router ospf 1 y un network por cada red de R1 y de R2 en el área 0. La LAN del servidor (Gi0/2 de R2), pasiva.' },
      { t: 'Comprueba con ping', m: /^Ping/, d: 'Prueba entre VLAN y hacia el servidor desde el panel de arriba y mira el recorrido.', hint: '! Si falla, lee el motivo que da el ping' }
    ],
    verify: [vNb('MLS', 2), vNb('R1', 2), vNb('R2', 2), vLearn('MLS', 'O', ['172.16.0.0']), vLearn('R1', 'O', ['192.168.10.0', '192.168.20.0', '172.16.0.0']), vLearn('R2', 'O', ['192.168.10.0', '192.168.20.0'])],
    checks(net) {
      const c = net.D.MLS.cfg, i = n => c.ifs[n] || {}, out = [];
      const svi = (v, ip) => i('Vlan' + v).ip === ip && i('Vlan' + v).len === 24 && i('Vlan' + v).shut === false;
      out.push([c.ipRouting, 'MLS: ip routing (enrutamiento activado)']);
      out.push([svi(10, '192.168.10.1') && svi(20, '192.168.20.1'), 'MLS: SVI vlan 10 · 192.168.10.1/24 y vlan 20 · 192.168.20.1/24 con no shutdown']);
      for (const [p, ip, r] of [['Gi0/1', '10.0.1.1', 'R1'], ['Gi0/2', '10.0.2.1', 'R2']])
        out.push([i(p).noSw && i(p).ip === ip && i(p).shut === false, `MLS: ${p} no switchport · ${ip}/30 hacia ${r}`]);
      const nets = { MLS: 4, R1: 2, R2: 3 };
      for (const d of ['MLS', 'R1', 'R2']) {
        const l3 = net.D[d].l3;
        out.push([!!net.D[d].cfg.ospf && l3.length === nets[d] && l3.every(x => { const n = net.ospfOn(x); return n && n.area === '0'; }), `${d}: OSPF 1 anuncia sus ${nets[d]} redes en el área 0`]);
      }
      const pas = (d, n) => !!net.D[d].cfg.ospf && net.D[d].cfg.ospf.passive.has(n);
      out.push([pas('MLS', 'Vlan10') && pas('MLS', 'Vlan20'), 'MLS: interfaces pasivas vlan 10 y vlan 20 (detrás solo hay PC)']);
      out.push([pas('R2', 'Gi0/2'), 'R2: interfaz pasiva Gi0/2 (LAN del servidor)']);
      for (const [a, b, t] of [['PC10', 'PC20', 'entre VLAN, dentro del MLS'], ['PC10', 'SRV', 'servidor remoto'], ['PC20', 'SRV', 'servidor remoto']]) {
        const p = net.ping(a, b); out.push([p.ok, `Ping ${a} → ${b} (${t})` + (p.ok ? '' : ': ' + p.why)]);
      }
      return out;
    }
  },
  // OSPF básico: triángulo de 3 routers todo Gi con un PC en cada LAN; solo activar OSPF (sin costes ni referencia)
  ospfbasico: {
    devices: {
      R1: { type: 'router', x: 210, y: 110, base: `hostname R1\ninterface gi0/0\n ip address 10.0.12.1 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.13.1 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.1.1 255.255.255.0\n no shutdown` },
      R2: { type: 'router', x: 500, y: 330, base: `hostname R2\ninterface gi0/0\n ip address 10.0.12.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.23.1 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.2.1 255.255.255.0\n no shutdown` },
      R3: { type: 'router', x: 790, y: 110, base: `hostname R3\ninterface gi0/0\n ip address 10.0.13.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.23.2 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.3.1 255.255.255.0\n no shutdown` }
    },
    hosts: {
      PC1: { x: 60, y: 270, ip: '192.168.1.10', gw: '192.168.1.1', at: ['R1', 'Gi0/2'] },
      PC2: { x: 500, y: 480, ip: '192.168.2.10', gw: '192.168.2.1', at: ['R2', 'Gi0/2'] },
      PC3: { x: 940, y: 270, ip: '192.168.3.10', gw: '192.168.3.1', at: ['R3', 'Gi0/2'] }
    },
    links: [['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R1', 'Gi0/1', 'R3', 'Gi0/0'], ['R2', 'Gi0/1', 'R3', 'Gi0/1']],
    labels: [[385, 192, 'Gi · 10.0.12.0/30'], [615, 192, 'Gi · 10.0.23.0/30'], [500, 95, 'Gi · 10.0.13.0/30']],
    traces: [['PC1', 'PC3'], ['PC1', 'PC2'], ['PC2', 'PC3']],
    sol: {
      R1: `router ospf 1\n network 10.0.12.0 0.0.0.3 area 0\n network 10.0.13.0 0.0.0.3 area 0\n network 192.168.1.0 0.0.0.255 area 0\n passive-interface gi0/2`,
      R2: `router ospf 1\n network 10.0.12.0 0.0.0.3 area 0\n network 10.0.23.0 0.0.0.3 area 0\n network 192.168.2.0 0.0.0.255 area 0\n passive-interface gi0/2`,
      R3: `router ospf 1\n network 10.0.13.0 0.0.0.3 area 0\n network 10.0.23.0 0.0.0.3 area 0\n network 192.168.3.0 0.0.0.255 area 0\n passive-interface gi0/2`
    },
    missions: [
      { t: 'Nombre e IP de los routers', m: /^R\d: (hostname|IP y no shutdown)/, k: K_IP('R\\d'), d: 'Los routers empiezan vacíos. En cada uno: hostname y, en cada interfaz, la IP de la topología y no shutdown.' },
      { t: 'OSPF en el área 0', m: /^R\d: (OSPF|Gi0\/2)/, k: kx('R\\d', 'router ospf \\d+ > (?:network|passive-interface)'), d: 'En cada router: router ospf 1 y un network por cada red suya, con su wildcard, en el área 0. La LAN (Gi0/2) pasiva: detrás solo hay un PC.' },
      { t: 'Comprueba con ping', m: /^Ping/, d: 'Prueba entre los tres PC desde el panel de arriba y mira el recorrido.', hint: '! Si falla, lee el motivo que da el ping' }
    ],
    verify: [vNb('R1', 2), vNb('R2', 2), vNb('R3', 2), vLearn('R1', 'O', ['192.168.2.0', '192.168.3.0']), vLearn('R2', 'O', ['192.168.1.0', '192.168.3.0']), vLearn('R3', 'O', ['192.168.1.0', '192.168.2.0'])],
    checks(net) {
      const out = [];
      for (const r of ['R1', 'R2', 'R3']) {
        const o = net.D[r].cfg.ospf, l3 = net.D[r].l3;
        out.push([!!o && l3.length === 3 && l3.every(x => { const k = net.ospfOn(x); return k && k.area === '0'; }), `${r}: OSPF 1 anuncia sus 3 redes en el área 0`]);
        out.push([!!o && o.passive.has('Gi0/2'), `${r}: Gi0/2 (LAN) como passive-interface`]);
      }
      for (const [a, b] of [['PC1', 'PC2'], ['PC1', 'PC3'], ['PC2', 'PC3']]) { const p = net.ping(a, b); out.push([p.ok, `Ping ${a} → ${b}` + (p.ok ? '' : ': ' + p.why)]); }
      return out;
    }
  },
  // OSPF con router de borde: R3 sale al ISP con una ruta por defecto y la reparte con default-information originate
  ospfborde: {
    devices: {
      R1: { type: 'router', x: 260, y: 90, base: `hostname R1\ninterface gi0/0\n ip address 10.0.12.1 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.13.1 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.1.1 255.255.255.0\n no shutdown` },
      R2: { type: 'router', x: 260, y: 430, base: `hostname R2\ninterface gi0/0\n ip address 10.0.12.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.23.1 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.2.1 255.255.255.0\n no shutdown` },
      R3: { type: 'router', x: 600, y: 260, base: `hostname R3\ninterface gi0/0\n ip address 203.0.113.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.13.2 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 10.0.23.2 255.255.255.252\n no shutdown` },
      ISP: { type: 'router', x: 960, y: 260, base: `hostname ISP\ninterface gi0/0\n ip address 203.0.113.1 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 198.51.100.1 255.255.255.0\n no shutdown\nip route 192.168.0.0 255.255.0.0 203.0.113.2` }
    },
    hosts: {
      PC1: { x: -70, y: 90, ip: '192.168.1.10', gw: '192.168.1.1', at: ['R1', 'Gi0/2'] },
      PC2: { x: -70, y: 430, ip: '192.168.2.10', gw: '192.168.2.1', at: ['R2', 'Gi0/2'] },
      SRV: { x: 1190, y: 260, ip: '198.51.100.10', gw: '198.51.100.1', at: ['ISP', 'Gi0/1'] }
    },
    links: [['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R1', 'Gi0/1', 'R3', 'Gi0/1'], ['R2', 'Gi0/1', 'R3', 'Gi0/2'], ['R3', 'Gi0/0', 'ISP', 'Gi0/0']],
    labels: [[165, 260, 'Gi · 10.0.12.0/30'], [520, 150, 'Gi · 10.0.13.0/30'], [500, 400, 'Gi · 10.0.23.0/30'], [780, 228, 'Internet · 203.0.113.0/30'], [600, 500, 'área 0 (OSPF): R1, R2 y R3 · el ISP no usa OSPF']],
    traces: [['PC1', 'SRV'], ['PC2', 'SRV'], ['PC1', 'PC2']],
    sol: {
      R1: `router ospf 1\n network 10.0.12.0 0.0.0.3 area 0\n network 10.0.13.0 0.0.0.3 area 0\n network 192.168.1.0 0.0.0.255 area 0\n passive-interface gi0/2`,
      R2: `router ospf 1\n network 10.0.12.0 0.0.0.3 area 0\n network 10.0.23.0 0.0.0.3 area 0\n network 192.168.2.0 0.0.0.255 area 0\n passive-interface gi0/2`,
      R3: `ip route 0.0.0.0 0.0.0.0 203.0.113.1\nrouter ospf 1\n network 10.0.13.0 0.0.0.3 area 0\n network 10.0.23.0 0.0.0.3 area 0\n default-information originate`
    },
    missions: [
      { t: 'Nombre e IP de los routers', m: /^(R\d|ISP): (hostname|IP y no shutdown)/, k: K_IP('R\\d|ISP'), d: 'Los cuatro routers empiezan vacíos: hostname y la IP de cada interfaz con no shutdown.' },
      { t: 'ISP: ruta de vuelta a la empresa', m: /^ISP:/, k: kx('ISP', 'ip route'), d: 'El ISP no usa OSPF: necesita una ruta estática hacia las LAN de la empresa (192.168.0.0/16) por R3.' },
      { t: 'OSPF en el área 0', m: /^R\d: (OSPF|Gi0\/2)/, k: kx('R\\d', 'router ospf \\d+ > (?:network|passive-interface)'), d: 'R1, R2 y R3: router ospf 1 con sus redes internas en el área 0 (el enlace con el ISP no) y las LAN pasivas.' },
      { t: 'Router de borde: salida por defecto', m: /^R3: (ruta por defecto|default-information)/, k: kx('R3', 'ip route 0\\.0\\.0\\.0 ', 'router ospf \\d+ > default-information'), d: 'R3 sale a Internet con una ruta por defecto hacia el ISP y la reparte por OSPF con default-information originate. R1 y R2 la recibirán como O*E2.' },
      { t: 'Ping al servidor exterior', m: /^Ping/, d: 'Prueba desde PC1 y PC2 hacia el servidor 198.51.100.10 y mira el recorrido: sale por R3.', hint: '! Sin default-information originate, R1 y R2 no tienen ruta hacia el servidor' }
    ],
    verify: [vNb('R1', 2), vNb('R2', 2), vNb('R3', 2),
      ['R1', 'show ip route', net => net.routes.R1.some(x => x.t === 'O' && x.len === 0 && x.e2) && has(net, 'R1', 'O', '192.168.2.0'), 'O*E2 0.0.0.0/0 (la reparte R3) y O 192.168.2.0/24'],
      ['R2', 'show ip route', net => net.routes.R2.some(x => x.t === 'O' && x.len === 0 && x.e2) && has(net, 'R2', 'O', '192.168.1.0'), 'O*E2 0.0.0.0/0 (la reparte R3) y O 192.168.1.0/24']],
    checks(net) {
      const out = [], nets = { R1: ['10.0.12.0', '10.0.13.0', '192.168.1.0'], R2: ['10.0.12.0', '10.0.23.0', '192.168.2.0'], R3: ['10.0.13.0', '10.0.23.0'] };
      for (const r of ['R1', 'R2', 'R3']) {
        const o = net.D[r].cfg.ospf, l3 = net.D[r].l3.filter(x => nets[r].includes(n2ip(x.net)));
        out.push([!!o && l3.length === nets[r].length && l3.every(x => { const k = net.ospfOn(x); return k && k.area === '0'; }), `${r}: OSPF 1 anuncia ${nets[r].join(', ')} en el área 0`]);
        if (r !== 'R3') out.push([!!o && o.passive.has('Gi0/2'), `${r}: Gi0/2 (LAN) como passive-interface`]);
      }
      out.push([net.routes.R3.some(r => r.t === 'S' && r.len === 0 && r.nh === '203.0.113.1'), 'R3: ruta por defecto hacia el ISP (ip route 0.0.0.0 0.0.0.0 203.0.113.1)']);
      out.push([!!(net.D.R3.cfg.ospf && net.D.R3.cfg.ospf.defOrig), 'R3: default-information originate en router ospf 1']);
      for (const [a, b, t] of [['PC1', 'SRV', 'servidor exterior'], ['PC2', 'SRV', 'servidor exterior'], ['PC1', 'PC2', 'dentro del área 0']]) { const p = net.ping(a, b); out.push([p.ok, `Ping ${a} → ${b} (${t})` + (p.ok ? '' : ': ' + p.why)]); }
      return out;
    }
  },
  // OSPF en anillo: 4 routers con un PC cada uno; tres lados Gi y un serie R1–R4 con coste fijado (ip ospf cost 2). Referencia por defecto (100): Gi = 1, serie = 64
  ospfanillo: {
    devices: {
      R1: { type: 'router', x: 220, y: 130, base: `hostname R1\ninterface gi0/0\n ip address 10.0.12.1 255.255.255.252\n no shutdown\ninterface s0/0/0\n ip address 10.0.14.1 255.255.255.252\n clock rate 64000\n no shutdown\ninterface gi0/2\n ip address 192.168.1.1 255.255.255.0\n no shutdown` },
      R2: { type: 'router', x: 780, y: 130, base: `hostname R2\ninterface gi0/0\n ip address 10.0.12.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.23.1 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.2.1 255.255.255.0\n no shutdown` },
      R3: { type: 'router', x: 780, y: 470, base: `hostname R3\ninterface gi0/0\n ip address 10.0.34.1 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.23.2 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.3.1 255.255.255.0\n no shutdown` },
      R4: { type: 'router', x: 220, y: 470, base: `hostname R4\ninterface gi0/0\n ip address 10.0.34.2 255.255.255.252\n no shutdown\ninterface s0/0/0\n ip address 10.0.14.2 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.4.1 255.255.255.0\n no shutdown` }
    },
    hosts: {
      PC1: { x: 60, y: 20, ip: '192.168.1.10', gw: '192.168.1.1', at: ['R1', 'Gi0/2'] },
      PC2: { x: 940, y: 20, ip: '192.168.2.10', gw: '192.168.2.1', at: ['R2', 'Gi0/2'] },
      PC3: { x: 940, y: 580, ip: '192.168.3.10', gw: '192.168.3.1', at: ['R3', 'Gi0/2'] },
      PC4: { x: 60, y: 580, ip: '192.168.4.10', gw: '192.168.4.1', at: ['R4', 'Gi0/2'] }
    },
    links: [['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R2', 'Gi0/1', 'R3', 'Gi0/1'], ['R3', 'Gi0/0', 'R4', 'Gi0/0'], ['R1', 'Se0/0/0', 'R4', 'Se0/0/0']],
    dce: ['R1|Se0/0/0'],
    labels: [[500, 112, 'Gi · 10.0.12.0/30'], [890, 300, 'Gi · 10.0.23.0/30'], [500, 506, 'Gi · 10.0.34.0/30'], [100, 300, 'Serie · 10.0.14.0/30']],
    traces: [['PC1', 'PC4'], ['PC1', 'PC3']],
    sol: Object.fromEntries([['R1', ['10.0.12.0', '10.0.14.0'], true], ['R2', ['10.0.12.0', '10.0.23.0']], ['R3', ['10.0.23.0', '10.0.34.0']], ['R4', ['10.0.34.0', '10.0.14.0'], true]].map(([r, nets, se]) =>
      [r, (se ? 'interface s0/0/0\n ip ospf cost 2\n' : '') + 'router ospf 1\n' + nets.map(x => ` network ${x} 0.0.0.3 area 0\n`).join('') + ` network 192.168.${r.slice(1)}.0 0.0.0.255 area 0\n passive-interface gi0/2`])),
    missions: [
      { t: 'Nombre e IP de los routers', m: /^R\d: (hostname|IP y no shutdown|clock rate)/, k: kx('R\\d', 'hostname ', 'interface \\S+ > (?:ip address|(?:no )?shutdown|clock rate)'), d: 'Los cuatro routers empiezan vacíos: hostname y la IP de cada interfaz con no shutdown, también el serie. R1 es el DCE del serie: clock rate 64000 (sin reloj, el enlace no se levanta).' },
      { t: 'OSPF en el área 0', m: /^R\d: (OSPF|Gi0\/2)/, k: kx('R\\d', 'router ospf \\d+ > (?:network|passive-interface)'), d: 'En cada router: router ospf 1, un network por cada red suya en el área 0 (también el serie) y la LAN (Gi0/2) pasiva. Haz ping de PC1 a PC4: con el coste por defecto del serie (64) el tráfico da la vuelta por R2 y R3.' },
      { t: 'Coste fijado en el serie', m: /^R\d: Se0\/0\/0/, k: kx('R\\d', 'interface Serial\\S+ > ip ospf cost'), d: 'Fija el coste del serie con ip ospf cost 2 en sus dos extremos (Se0/0/0 de R1 y de R4). PC1 → PC4 pasa a ir directo por el serie: 2 + 1 = 3 es menos que 1 + 1 + 1 + 1 = 4.' },
      { t: 'Ping y caminos que elige OSPF', m: /^(Ping|OSPF)/, d: 'Lanza los ping desde el panel de arriba y mira el recorrido: PC1 → PC4 por el serie, pero PC1 → PC3 por R2 (por el serie costaría 2 + 1 + 1 = 4).', hint: '! Referencia 100: Gi = 1 y serie = 64 por defecto. Con ip ospf cost 2, compara 2 + 1 con 1 + 1 + 1 + 1' }
    ],
    verify: [vNb('R1', 2), vNb('R2', 2), vNb('R3', 2), vNb('R4', 2),
      ['R1', 'show ip ospf interface brief', net => (net.D.R1.l3.find(i => i.name === 'Se0/0/0') || {}).cost === 2, 'Se0/0/0 con coste 2 y los Gi con 1'],
      ['R1', 'show ip route ospf', net => net.routes.R1.some(r => r.t === 'O' && n2ip(r.net) === '192.168.4.0' && r.out === 'Se0/0/0') && has(net, 'R1', 'O', '192.168.3.0'), '192.168.4.0/24 por el serie (Serial0/0/0) y 192.168.3.0/24 por R2']],
    checks(net) {
      const out = [clockChk(net, 'R1', ['Se0/0/0'])];
      for (const r of ['R1', 'R2', 'R3', 'R4']) {
        const o = net.D[r].cfg.ospf, l3 = net.D[r].l3;
        out.push([!!o && l3.length === 3 && l3.every(x => { const k = net.ospfOn(x); return k && k.area === '0'; }), `${r}: OSPF 1 anuncia sus 3 redes en el área 0`]);
        out.push([!!o && o.passive.has('Gi0/2'), `${r}: Gi0/2 (LAN) como passive-interface`]);
        if (r === 'R1' || r === 'R4') out.push([(net.D[r].cfg.ifs['Se0/0/0'] || {}).cost === 2, `${r}: Se0/0/0 con ip ospf cost 2 (por defecto 64)`]);
      }
      for (const [a, b] of [['PC1', 'PC2'], ['PC1', 'PC3'], ['PC1', 'PC4'], ['PC2', 'PC4']]) out.push(pingChk(net, a, b));
      const p = net.ping('PC1', 'PC4'), q = net.ping('PC1', 'PC3');
      out.push([p.ok && pathTxt(p.go.path) === 'PC1 → R1 → R4 → PC4' && pathTxt(p.back.path) === 'PC4 → R4 → R1 → PC1', 'OSPF lleva PC1 → PC4 por el serie (2 + 1 = 3 < 1 + 1 + 1 + 1 = 4), ida y vuelta']);
      out.push([q.ok && pathTxt(q.go.path) === 'PC1 → R1 → R2 → R3 → PC3', 'OSPF lleva PC1 → PC3 por R2 (1 + 1 + 1 = 3) y no por el serie (2 + 1 + 1 = 4)']);
      return out;
    }
  },
  // OSPF con router de borde al final de una cadena: R3 sale al ISP por un serie y la ruta por defecto llega a R2 y, a dos saltos, a R1
  ospfborde2: {
    devices: {
      R1: { type: 'router', x: 120, y: 250, base: `hostname R1\ninterface gi0/0\n ip address 10.0.12.1 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.1.1 255.255.255.0\n no shutdown` },
      R2: { type: 'router', x: 420, y: 250, base: `hostname R2\ninterface gi0/0\n ip address 10.0.12.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.23.1 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.2.1 255.255.255.0\n no shutdown` },
      R3: { type: 'router', x: 720, y: 250, base: `hostname R3\ninterface gi0/1\n ip address 10.0.23.2 255.255.255.252\n no shutdown\ninterface s0/0/0\n ip address 203.0.113.2 255.255.255.252\n no shutdown` },
      ISP: { type: 'router', x: 1100, y: 250, base: `hostname ISP\ninterface s0/0/0\n ip address 203.0.113.1 255.255.255.252\n clock rate 64000\n no shutdown\ninterface gi0/1\n ip address 198.51.100.1 255.255.255.0\n no shutdown\nip route 192.168.0.0 255.255.0.0 203.0.113.2` }
    },
    hosts: {
      PC1: { x: 120, y: 450, ip: '192.168.1.10', gw: '192.168.1.1', at: ['R1', 'Gi0/2'] },
      PC2: { x: 420, y: 450, ip: '192.168.2.10', gw: '192.168.2.1', at: ['R2', 'Gi0/2'] },
      SRV: { x: 1100, y: 450, ip: '198.51.100.10', gw: '198.51.100.1', at: ['ISP', 'Gi0/1'] }
    },
    links: [['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R2', 'Gi0/1', 'R3', 'Gi0/1'], ['R3', 'Se0/0/0', 'ISP', 'Se0/0/0']],
    dce: ['ISP|Se0/0/0'],
    labels: [[270, 226, 'Gi · 10.0.12.0/30'], [570, 226, 'Gi · 10.0.23.0/30'], [910, 226, 'Serie · 203.0.113.0/30'], [420, 120, 'área 0 (OSPF): R1, R2 y R3 · el ISP no usa OSPF']],
    traces: [['PC1', 'SRV'], ['PC2', 'SRV'], ['PC1', 'PC2']],
    sol: {
      R1: `router ospf 1\n router-id 1.1.1.1\n network 10.0.12.0 0.0.0.3 area 0\n network 192.168.1.0 0.0.0.255 area 0\n passive-interface gi0/2`,
      R2: `router ospf 1\n router-id 2.2.2.2\n network 10.0.12.0 0.0.0.3 area 0\n network 10.0.23.0 0.0.0.3 area 0\n network 192.168.2.0 0.0.0.255 area 0\n passive-interface gi0/2`,
      R3: `ip route 0.0.0.0 0.0.0.0 203.0.113.1\nrouter ospf 1\n router-id 3.3.3.3\n network 10.0.23.0 0.0.0.3 area 0\n default-information originate`
    },
    missions: [
      { t: 'Nombre e IP de los routers', m: /^(R\d|ISP): (hostname|IP y no shutdown|clock rate)/, k: kx('R\\d|ISP', 'hostname ', 'interface \\S+ > (?:ip address|(?:no )?shutdown|clock rate)'), d: 'Los cuatro routers empiezan vacíos: hostname y la IP de cada interfaz con no shutdown. En el serie R3–ISP el DCE es el ISP: clock rate 64000.' },
      { t: 'ISP: ruta de vuelta a la empresa', m: /^ISP:/, k: kx('ISP', 'ip route'), d: 'El ISP no usa OSPF: necesita una ruta estática hacia las LAN de la empresa (192.168.0.0/16) por R3.' },
      { t: 'OSPF: router-id, redes y LAN pasivas', m: /^(R\d: (OSPF|router-id|Gi0\/2|el serie)|Los router-id)/, k: kx('R\\d', 'router ospf \\d+ > (?:router-id|network|passive-interface)'), d: 'R1, R2 y R3: router ospf 1 con router-id 1.1.1.1, 2.2.2.2 y 3.3.3.3, sus redes internas en el área 0 y las LAN pasivas. El serie con el ISP no entra en OSPF.' },
      { t: 'Router de borde: salida por defecto', m: /^R3: (ruta por defecto|default-information)/, k: kx('R3', 'ip route 0\\.0\\.0\\.0 ', 'router ospf \\d+ > default-information'), d: 'R3 sale a Internet con una ruta por defecto hacia el ISP y la reparte por OSPF con default-information originate. R2 la recibe de R3 y R1 de R2: las dos como O*E2.' },
      { t: 'Ping al servidor exterior', m: /^Ping/, d: 'Prueba desde PC1 y PC2 hacia el servidor 198.51.100.10 y mira el recorrido: los dos salen por R3.', hint: '! Sin default-information originate, R1 y R2 no tienen ruta hacia el servidor' }
    ],
    verify: [vNb('R1', 1), vNb('R2', 2), vNb('R3', 1),
      ['R1', 'show ip route', net => net.routes.R1.some(x => x.t === 'O' && x.len === 0 && x.e2) && has(net, 'R1', 'O', '192.168.2.0'), 'O*E2 0.0.0.0/0 (la origina R3, a dos saltos) y O 192.168.2.0/24'],
      ['R2', 'show ip route', net => net.routes.R2.some(x => x.t === 'O' && x.len === 0 && x.e2) && has(net, 'R2', 'O', '192.168.1.0'), 'O*E2 0.0.0.0/0 (la reparte R3) y O 192.168.1.0/24'],
      ['R3', 'show ip route', net => sroute(net, 'R3', '0.0.0.0/0', '203.0.113.1') && has(net, 'R3', 'O', '192.168.1.0'), 'S* 0.0.0.0/0 hacia el ISP y O 192.168.1.0/24']],
    checks(net) {
      const out = [clockChk(net, 'ISP', ['Se0/0/0'])], rids = [], nets = { R1: ['10.0.12.0', '192.168.1.0'], R2: ['10.0.12.0', '10.0.23.0', '192.168.2.0'], R3: ['10.0.23.0'] };
      for (const r of ['R1', 'R2', 'R3']) {
        const o = net.D[r].cfg.ospf, n = r.slice(1), l3 = net.D[r].l3.filter(x => nets[r].includes(n2ip(x.net)));
        out.push([!!o && o.rid === `${n}.${n}.${n}.${n}`, `${r}: router-id ${n}.${n}.${n}.${n}`]);
        if (o && o.rid) rids.push(o.rid);
        out.push([!!o && l3.length === nets[r].length && l3.every(x => { const k = net.ospfOn(x); return k && k.area === '0'; }), `${r}: OSPF 1 anuncia ${nets[r].join(', ')} en el área 0`]);
        if (r !== 'R3') out.push([!!o && o.passive.has('Gi0/2'), `${r}: Gi0/2 (LAN) como passive-interface`]);
      }
      const se = net.D.R3.l3.find(x => x.name === 'Se0/0/0');
      out.push([!!net.D.R3.cfg.ospf && (!se || !net.ospfOn(se)), 'R3: el serie con el ISP (203.0.113.0/30) fuera de OSPF']);
      out.push(routeChk(net, 'R3', '0.0.0.0/0', '203.0.113.1', null, 'hacia el ISP (ip route 0.0.0.0 0.0.0.0 203.0.113.1)'));
      out.push([!!(net.D.R3.cfg.ospf && net.D.R3.cfg.ospf.defOrig), 'R3: default-information originate en router ospf 1']);
      out.push(pingChk(net, 'PC1', 'SRV', 'servidor exterior, a tres saltos de la salida'), pingChk(net, 'PC2', 'SRV', 'servidor exterior'), pingChk(net, 'PC1', 'PC2', 'dentro del área 0'));
      return out;
    }
  },
  multicapa: {
    devices: {
      MLS: { type: 'mls', x: 330, y: 140, base: `hostname MLS\nvlan 10\n name VENTAS\nvlan 20\n name ADMIN\ninterface fa0/1\n switchport mode access\n switchport access vlan 10\ninterface fa0/2\n switchport mode access\n switchport access vlan 20` },
      R1: { type: 'router', x: 700, y: 140, base: `hostname R1\ninterface gi0/0\n ip address 10.0.0.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 172.16.0.1 255.255.255.0\n no shutdown\nip route 192.168.10.0 255.255.255.0 10.0.0.1\nip route 192.168.20.0 255.255.255.0 10.0.0.1` }
    },
    hosts: {
      PC10: { x: 200, y: 300, ip: '192.168.10.10', gw: '192.168.10.1', at: ['MLS', 'Fa0/1'] },
      PC20: { x: 460, y: 300, ip: '192.168.20.10', gw: '192.168.20.1', at: ['MLS', 'Fa0/2'] },
      SRV: { x: 950, y: 140, ip: '172.16.0.10', gw: '172.16.0.1', at: ['R1', 'Gi0/1'] }
    },
    links: [['MLS', 'Gi0/1', 'R1', 'Gi0/0']],
    labels: [[550, 178, 'Gi0/1 ↔ Gi0/0 · 10.0.0.0/30'], [835, 118, '172.16.0.0/24'], [185, 215, 'Fa0/1 · VLAN 10'], [480, 215, 'Fa0/2 · VLAN 20']],
    traces: [['PC10', 'PC20'], ['PC10', 'SRV'], ['PC20', 'SRV']],
    sol: {
      MLS: `ip routing\ninterface vlan 10\n ip address 192.168.10.1 255.255.255.0\n no shutdown\ninterface vlan 20\n ip address 192.168.20.1 255.255.255.0\n no shutdown\ninterface gi0/1\n no switchport\n ip address 10.0.0.1 255.255.255.252\n no shutdown\nip route 0.0.0.0 0.0.0.0 10.0.0.2`
    },
    missions: [
      { t: 'Capa 2 del MLS: VLAN y puertos', m: /^MLS: (hostname|VLAN|puertos)/, k: kx('MLS', 'hostname ', 'vlan \\d+', 'interface FastEthernet\\S+ > switchport (?:mode|access)'), d: 'Pon el nombre (hostname MLS), crea las VLAN 10 (VENTAS) y 20 (ADMIN) y pon Fa0/1 en la 10 y Fa0/2 en la 20.' },
      { t: 'R1: nombre e IP', m: /^R1: (hostname|IP y no shutdown)/, k: K_IP('R1'), d: 'R1 da salida hacia el servidor: hostname y la IP de sus dos interfaces con no shutdown.' },
      { t: 'R1: rutas de vuelta a las VLAN', m: /^R1: rutas/, k: kx('R1', 'ip route'), d: 'R1 no conoce las VLAN del MLS: una ruta estática hacia cada una por el MLS (10.0.0.1).' },
      { t: 'Enrutamiento y SVI', m: /^(Enrutamiento|SVI)/, k: kx('MLS', 'ip routing', 'interface Vlan\\S+ > (?:ip address|(?:no )?shutdown)'), d: 'Activa el enrutamiento en el MLS y crea una SVI por VLAN: serán las puertas de enlace.' },
      { t: 'Puerto enrutado y ruta por defecto', m: /^(Gi0\/1 puerto|Ruta por defecto)/, k: kx('MLS', 'interface GigabitEthernet\\S+ > (?:no switchport|ip address|(?:no )?shutdown)', 'ip route'), d: 'Gi0/1 deja de ser puerto de switch y lleva la IP hacia R1; la ruta por defecto apunta a R1.' },
      { t: 'Comprueba con ping', m: /^Ping/, d: 'Prueba entre VLAN y hacia el servidor desde el panel de arriba.', hint: '! Si falla, lee el motivo que da el ping' }
    ],
    verify: [['MLS', 'show vlan brief', net => { const c = net.D.MLS.cfg.ifs; return (c['Fa0/1'] || {}).vlan === 10 && (c['Fa0/2'] || {}).vlan === 20; }, 'Fa0/1 en la VLAN 10 (VENTAS) y Fa0/2 en la 20 (ADMIN)'],
      ['MLS', 'show ip interface brief', net => ['Vlan10', 'Vlan20', 'Gi0/1'].every(n => net.D.MLS.l3.some(i => i.name === n)), 'Vlan10, Vlan20 y Gi0/1 con su IP y up/up'],
      vRoute('MLS', '0.0.0.0/0', '10.0.0.2'), vRoute('R1', '192.168.10.0/24', '10.0.0.1')],
    checks(net) {
      const c = net.D.MLS.cfg, i = n => c.ifs[n] || {};
      const svi = (v, ip) => i('Vlan' + v).ip === ip && i('Vlan' + v).len === 24 && i('Vlan' + v).shut === false;
      const p1 = net.ping('PC10', 'PC20'), p2 = net.ping('PC10', 'SRV');
      return [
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
      MLS1: { type: 'mls', x: 380, y: 100, base: `hostname MLS1\nvlan 10\n name VENTAS\nvlan 20\n name ADMIN\nvlan 99\n name SERVIDORES\ninterface fa0/1\n switchport mode access\n switchport access vlan 10\ninterface fa0/3\n switchport mode access\n switchport access vlan 99` },
      MLS2: { type: 'mls', x: 380, y: 290, base: `hostname MLS2\nvlan 10\n name VENTAS\nvlan 20\n name ADMIN\ninterface fa0/1\n switchport mode access\n switchport access vlan 10\ninterface fa0/2\n switchport mode access\n switchport access vlan 20` },
      R1: { type: 'router', x: 720, y: 100, base: `hostname R1\ninterface gi0/0\n ip address 10.0.0.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 172.16.0.1 255.255.255.0\n no shutdown\nip route 192.168.10.0 255.255.255.0 10.0.0.1\nip route 192.168.20.0 255.255.255.0 10.0.0.1\nip route 192.168.99.0 255.255.255.0 10.0.0.1` }
    },
    hosts: {
      PC1: { x: 150, y: 70, ip: '192.168.10.11', gw: '192.168.10.1', at: ['MLS1', 'Fa0/1'] },
      SRV99: { x: 150, y: 190, ip: '192.168.99.10', gw: '192.168.99.1', at: ['MLS1', 'Fa0/3'] },
      PC2: { x: 250, y: 390, ip: '192.168.10.12', gw: '192.168.10.1', at: ['MLS2', 'Fa0/1'] },
      PC3: { x: 510, y: 390, ip: '192.168.20.12', gw: '192.168.20.1', at: ['MLS2', 'Fa0/2'] },
      INET: { x: 970, y: 100, ip: '172.16.0.10', gw: '172.16.0.1', at: ['R1', 'Gi0/1'] }
    },
    links: [['MLS1', 'Gi0/1', 'MLS2', 'Gi0/1'], ['MLS1', 'Gi0/2', 'R1', 'Gi0/0']],
    labels: [[575, 60, 'Gi0/2 no switchport · 10.0.0.0/30'], [855, 78, '172.16.0.0/24'], [530, 200, 'troncal 802.1Q · Gi0/1 ↔ Gi0/1'],
      [255, 62, 'Fa0/1 · VLAN 10'], [300, 190, 'Fa0/3 · VLAN 99'], [222, 352, 'Fa0/1 · VLAN 10'], [545, 352, 'Fa0/2 · VLAN 20']],
    traces: [['PC3', 'PC1'], ['PC2', 'PC1'], ['PC3', 'SRV99'], ['PC2', 'INET']],
    sol: {
      MLS1: `interface gi0/1\n switchport trunk encapsulation dot1q\n switchport mode trunk\nip routing\ninterface vlan 10\n ip address 192.168.10.1 255.255.255.0\n no shutdown\ninterface vlan 20\n ip address 192.168.20.1 255.255.255.0\n no shutdown\ninterface vlan 99\n ip address 192.168.99.1 255.255.255.0\n no shutdown\ninterface gi0/2\n no switchport\n ip address 10.0.0.1 255.255.255.252\n no shutdown\nip route 0.0.0.0 0.0.0.0 10.0.0.2`,
      MLS2: `interface gi0/1\n switchport trunk encapsulation dot1q\n switchport mode trunk`
    },
    missions: [
      { t: 'MLS1: VLAN y puertos access', m: /^MLS1: (hostname|VLAN|puertos)/, k: kx('MLS1', 'hostname ', 'vlan \\d+', 'interface FastEthernet\\S+ > switchport (?:mode|access)'), d: 'hostname MLS1, VLAN 10 (VENTAS), 20 (ADMIN) y 99 (SERVIDORES); Fa0/1 en la 10 y Fa0/3 en la 99.' },
      { t: 'MLS2: VLAN y puertos access', m: /^MLS2: (hostname|VLAN|puertos)/, k: kx('MLS2', 'hostname ', 'vlan \\d+', 'interface FastEthernet\\S+ > switchport (?:mode|access)'), d: 'hostname MLS2, VLAN 10 (VENTAS) y 20 (ADMIN); Fa0/1 en la 10 y Fa0/2 en la 20.' },
      { t: 'R1: nombre e IP', m: /^R1: (hostname|IP y no shutdown)/, k: K_IP('R1'), d: 'R1 da salida a Internet: hostname y la IP de sus dos interfaces con no shutdown.' },
      { t: 'R1: rutas de vuelta a las VLAN', m: /^R1: rutas/, k: kx('R1', 'ip route'), d: 'Una ruta estática hacia cada una de las tres VLAN por MLS1 (10.0.0.1).' },
      { t: 'Troncal entre MLS1 y MLS2', m: /^Gi0\/1 troncal/, k: kx('MLS\\d', 'interface GigabitEthernet0/1 > switchport (?:trunk|mode)'), d: 'Gi0/1 troncal en los dos switches. En un 3560, la encapsulación va antes del modo.' },
      { t: 'MLS1 enruta: ip routing y SVI', m: /^MLS1: (ip routing|SVI)/, k: kx('MLS1', 'ip routing', 'interface Vlan\\S+ > (?:ip address|(?:no )?shutdown)'), d: 'MLS1 activa el enrutamiento y crea las SVI de las tres VLAN (puertas de enlace .1).' },
      { t: 'MLS1: salida hacia R1', m: /^MLS1: (Gi0\/2|ruta)/, k: kx('MLS1', 'interface GigabitEthernet0/2 > (?:no switchport|ip address|(?:no )?shutdown)', 'ip route'), d: 'Gi0/2 de MLS1 como puerto enrutado hacia R1 y ruta por defecto hacia 10.0.0.2.' },
      { t: 'Comprueba con ping', m: /^Ping/, d: 'Prueba la misma VLAN por el troncal, entre VLAN y hacia Internet desde el panel de arriba.', hint: '! Si falla, lee el motivo que da el ping' }
    ],
    verify: [['MLS1', 'show interfaces trunk', net => net.trunks.length > 0, 'Gi0/1 en estado trunking (802.1q)'], ['MLS2', 'show interfaces trunk', net => net.trunks.length > 0, 'Gi0/1 en estado trunking (802.1q)'],
      ['MLS1', 'show ip route', net => ['192.168.10.0', '192.168.20.0', '192.168.99.0'].every(x => has(net, 'MLS1', 'C', x)) && net.routes.MLS1.some(r => r.t === 'S' && r.len === 0), 'C de las VLAN 10, 20 y 99 y S* 0.0.0.0/0 via 10.0.0.2'],
      vRoute('R1', '192.168.99.0/24', '10.0.0.1')],
    checks(net) {
      const c1 = net.D.MLS1.cfg, c2 = net.D.MLS2.cfg;
      const i1 = n => c1.ifs[n] || {}, i2 = n => c2.ifs[n] || {};
      const trunk = i => i.encap && i.mode === 'trunk' && !i.noSw;
      const svi = (v, ip) => i1('Vlan' + v).ip === ip && i1('Vlan' + v).len === 24 && i1('Vlan' + v).shut === false;
      const pings = [['PC2', 'PC1', 'misma VLAN 10 a través del troncal'], ['PC3', 'PC1', 'VLAN 20 → VLAN 10, enrutado en MLS1'],
        ['PC3', 'SRV99', 'VLAN 20 → VLAN 99'], ['PC2', 'INET', 'sale a Internet por el puerto enrutado de MLS1']];
      return [
        [trunk(i1('Gi0/1')) && trunk(i2('Gi0/1')), 'Gi0/1 troncal en los dos: switchport trunk encapsulation dot1q + switchport mode trunk'],
        [c1.ipRouting, 'MLS1: ip routing'],
        [svi(10, '192.168.10.1') && svi(20, '192.168.20.1') && svi(99, '192.168.99.1'), 'MLS1: SVI vlan 10, 20 y 99 (.1/24) con no shutdown'],
        [i1('Gi0/2').noSw && i1('Gi0/2').ip === '10.0.0.1', 'MLS1: Gi0/2 no switchport · 10.0.0.1/30 hacia R1'],
        [net.routes.MLS1.some(r => r.t === 'S' && r.len === 0 && r.nh === '10.0.0.2'), 'MLS1: ruta por defecto hacia R1 (10.0.0.2)'],
        ...pings.map(([a, b, t]) => { const p = net.ping(a, b); return [p.ok, `Ping ${a} → ${b} (${t})` + (p.ok ? '' : ': ' + p.why)]; })
      ];
    }
  },
  // RIP 1: dos routers y un PC en cada LAN; RIP versión 2 con sus dos redes
  ripbasico: {
    devices: {
      R1: { type: 'router', x: 250, y: 200, base: rb('R1', [['gi0/0', '10.0.12.1/30'], ['gi0/2', '192.168.1.1/24']]) },
      R2: { type: 'router', x: 750, y: 200, base: rb('R2', [['gi0/0', '10.0.12.2/30'], ['gi0/2', '192.168.2.1/24']]) }
    },
    hosts: { PC1: { x: 250, y: 400, ip: '192.168.1.10', gw: '192.168.1.1', at: ['R1', 'Gi0/2'] }, PC2: { x: 750, y: 400, ip: '192.168.2.10', gw: '192.168.2.1', at: ['R2', 'Gi0/2'] } },
    links: [['R1', 'Gi0/0', 'R2', 'Gi0/0']],
    labels: [[500, 176, 'Gi · 10.0.12.0/30']],
    traces: [['PC1', 'PC2']],
    sol: { R1: RIP_V2(['10.0.0.0', '192.168.1.0']), R2: RIP_V2(['10.0.0.0', '192.168.2.0']) },
    missions: [M_RIPIP('R1 y R2'), M_RIPV2, M_RIPNET('Cada router anuncia la red del enlace (10.0.0.0) y la de su LAN. Detrás de Gi0/2 solo hay un PC: hazla pasiva.'), M_PING],
    verify: [vLearn('R1', 'R', ['192.168.2.0'], 'show ip route rip'), vLearn('R2', 'R', ['192.168.1.0'], 'show ip route rip'), ['R1', 'show ip protocols', net => ripProto(net, 'R1'), 'RIP versión 2, sin resumen y Gi0/2 pasiva']],
    checks: net => [...ripChks(net, 'R1', ['10.0.0.0', '192.168.1.0']), ...ripChks(net, 'R2', ['10.0.0.0', '192.168.2.0']), pingChk(net, 'PC1', 'PC2', 'cada LAN aprendida por RIP')]
  },
  // RIP 2: cadena de cuatro routers; la métrica es el número de saltos (R1 ve la LAN de R4 a 3 saltos)
  ripcadena: {
    devices: Object.fromEntries([1, 2, 3, 4].map(k => ['R' + k, { type: 'router', x: 120 + (k - 1) * 300, y: 200, base: rb('R' + k, [
      k > 1 && [k === 4 ? 'gi0/0' : 'gi0/0', `10.0.${k - 1}${k}.2/30`], k < 4 && [k === 1 ? 'gi0/0' : 'gi0/1', `10.0.${k}${k + 1}.1/30`], ['gi0/2', `192.168.${k}.1/24`]].filter(Boolean)) }])),
    hosts: Object.fromEntries([1, 2, 3, 4].map(k => ['PC' + k, { x: 120 + (k - 1) * 300, y: 400, ip: `192.168.${k}.10`, gw: `192.168.${k}.1`, at: ['R' + k, 'Gi0/2'] }])),
    links: [['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R2', 'Gi0/1', 'R3', 'Gi0/0'], ['R3', 'Gi0/1', 'R4', 'Gi0/0']],
    labels: [[270, 176, 'Gi · 10.0.12.0/30'], [570, 176, 'Gi · 10.0.23.0/30'], [870, 176, 'Gi · 10.0.34.0/30']],
    traces: [['PC1', 'PC4'], ['PC4', 'PC2']],
    sol: Object.fromEntries([1, 2, 3, 4].map(k => ['R' + k, RIP_V2(['10.0.0.0', `192.168.${k}.0`])])),
    missions: [M_RIPIP('los cuatro routers'), M_RIPV2, M_RIPNET('Cada router anuncia 10.0.0.0 (todos los enlaces son de esa red con clase) y su LAN, que va pasiva.'),
      { t: 'Métrica: saltos', m: /^R1: (llega|métrica)/, d: 'show ip route rip en R1: el número tras la barra de [120/N] son los saltos hasta cada red.', hint: '! R1: show ip route rip\n!   R 192.168.2.0/24 [120/1] · 192.168.3.0/24 [120/2] · 192.168.4.0/24 [120/3]' }, M_PING],
    verify: [vLearn('R1', 'R', ['192.168.2.0', '192.168.3.0', '192.168.4.0'], 'show ip route rip'), vLearn('R4', 'R', ['192.168.1.0', '192.168.2.0', '192.168.3.0'], 'show ip route rip')],
    checks(net) {
      const out = [1, 2, 3, 4].flatMap(k => ripChks(net, 'R' + k, ['10.0.0.0', `192.168.${k}.0`]));
      const m = n => (net.routes.R1.find(r => r.t === 'R' && n2ip(r.net) === `192.168.${n}.0`) || {}).metric;
      out.push([m(2) === 1 && m(3) === 2 && m(4) === 3, `R1: llega a las LAN de R2, R3 y R4 con métrica 1, 2 y 3 saltos` + now(m(4) === 3, `${m(2) || '-'}, ${m(3) || '-'}, ${m(4) || '-'}`)]);
      out.push(pingChk(net, 'PC1', 'PC4', '3 routers de distancia'), pingChk(net, 'PC4', 'PC2'));
      return out;
    }
  },
  // RIP 4: anillo de cuatro routers con un serie R1–R4: RIP elige el serie (1 salto) aunque sea lento, y reparte la carga entre dos caminos de 2 saltos
  ripserie: {
    devices: {
      R1: { type: 'router', x: 220, y: 130, base: rb('R1', [['gi0/0', '10.0.12.1/30'], ['s0/0/0', '10.0.14.1/30'], ['gi0/2', '192.168.1.1/24']]).replace('10.0.14.1 255.255.255.252', '10.0.14.1 255.255.255.252\n clock rate 64000') },
      R2: { type: 'router', x: 780, y: 130, base: rb('R2', [['gi0/0', '10.0.12.2/30'], ['gi0/1', '10.0.23.1/30'], ['gi0/2', '192.168.2.1/24']]) },
      R3: { type: 'router', x: 780, y: 470, base: rb('R3', [['gi0/0', '10.0.34.1/30'], ['gi0/1', '10.0.23.2/30'], ['gi0/2', '192.168.3.1/24']]) },
      R4: { type: 'router', x: 220, y: 470, base: rb('R4', [['gi0/0', '10.0.34.2/30'], ['s0/0/0', '10.0.14.2/30'], ['gi0/2', '192.168.4.1/24']]) }
    },
    hosts: Object.fromEntries([[1, 60, 20], [2, 940, 20], [3, 940, 580], [4, 60, 580]].map(([k, x, y]) => ['PC' + k, { x, y, ip: `192.168.${k}.10`, gw: `192.168.${k}.1`, at: ['R' + k, 'Gi0/2'] }])),
    links: [['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R2', 'Gi0/1', 'R3', 'Gi0/1'], ['R3', 'Gi0/0', 'R4', 'Gi0/0'], ['R1', 'Se0/0/0', 'R4', 'Se0/0/0']],
    dce: ['R1|Se0/0/0'],
    labels: [[500, 112, 'Gi · 10.0.12.0/30'], [890, 300, 'Gi · 10.0.23.0/30'], [500, 506, 'Gi · 10.0.34.0/30'], [100, 300, 'Serie · 10.0.14.0/30']],
    traces: [['PC1', 'PC4'], ['PC2', 'PC4']],
    sol: Object.fromEntries([1, 2, 3, 4].map(k => ['R' + k, RIP_V2(['10.0.0.0', `192.168.${k}.0`])])),
    missions: [M_RIPIP('los cuatro routers', ' R1 es el DCE del serie: clock rate 64000.'), M_RIPV2, M_RIPNET('Cada router anuncia 10.0.0.0 y su LAN (pasiva). Una sola línea network 10.0.0.0 cubre los enlaces Gi y el serie.'),
      { t: 'Qué camino elige RIP', m: /^(RIP elige|R1: dos rutas)/, d: 'RIP solo cuenta saltos: no sabe que el serie es lento. Mira el recorrido de PC1 → PC4 y show ip route rip en R1.', hint: '! R1: show ip route rip\n! 192.168.3.0/24 aparece dos veces [120/2]: por R2 y por R4' }, M_PING],
    verify: [vLearn('R1', 'R', ['192.168.2.0', '192.168.3.0', '192.168.4.0'], 'show ip route rip'), ['R1', 'show ip interface brief', net => net.serial['R1|Se0/0/0'] === 'up', 'Serial0/0/0 up/up']],
    checks(net) {
      const out = [clockChk(net, 'R1', ['Se0/0/0']), ...[1, 2, 3, 4].flatMap(k => ripChks(net, 'R' + k, ['10.0.0.0', `192.168.${k}.0`]))];
      const p = net.ping('PC1', 'PC4'), two = net.routes.R1.filter(r => r.t === 'R' && n2ip(r.net) === '192.168.3.0').map(r => r.nh).sort();
      out.push([p.ok && pathTxt(p.go.path) === 'PC1 → R1 → R4 → PC4', 'RIP elige R1 → R4 por el serie (1 salto) y no la vuelta por R2 y R3 (3 saltos Gi)']);
      out.push([two.join() === '10.0.12.2,10.0.14.2', 'R1: dos rutas R a 192.168.3.0/24 (por R2 y por R4): los dos caminos tienen 2 saltos y reparte la carga' + now(two.length === 2, two.join(', ') || 'ninguna')]);
      out.push(pingChk(net, 'PC1', 'PC3'), pingChk(net, 'PC2', 'PC4'));
      return out;
    }
  },
  // RIP 5: router de borde: R3 sale al ISP con una ruta por defecto y la reparte por RIP con default-information originate
  ripborde: {
    devices: RIPB,
    hosts: RIPB_HOSTS,
    links: RIPB_LINKS,
    dce: ['ISP|Se0/0/0'],
    labels: RIPB_LABELS,
    traces: [['PC1', 'SRV'], ['PC2', 'SRV']],
    sol: RIPB_SOL,
    missions: [M_RIPIP('los cuatro routers', ' En el serie R3–ISP el DCE es el ISP: clock rate 64000. El ISP necesita una ruta estática a la empresa (192.168.0.0/16 por R3).'), M_RIPV2,
      M_RIPNET('R1 y R2 anuncian 10.0.0.0 y su LAN (pasiva). R3 solo anuncia 10.0.0.0: la red pública del serie no entra en RIP.'),
      { t: 'Router de borde: salida por defecto', m: /^(R3: (ruta por defecto|default-information|el serie)|R[12]: recibe)/, k: kx('R3', 'ip route 0\\.0\\.0\\.0 ', 'router rip > default-information'), d: 'R3: ruta por defecto hacia el ISP (203.0.113.1) y default-information originate en router rip. R2 y R1 la reciben como R* 0.0.0.0/0.' },
      M_PING],
    verify: [vLearn('R1', 'R', ['0.0.0.0', '192.168.2.0'], 'show ip route rip'), vLearn('R2', 'R', ['0.0.0.0', '192.168.1.0'], 'show ip route rip'), vRoute('R3', '0.0.0.0/0', '203.0.113.1')],
    checks: net => ripbChecks(net)
  },
  // RIP 6, reto: la red del laboratorio 5 con cinco fallos (passive-interface, network, IP, clock rate y default-information). Empieza cargada
  ripreto: {
    devices: Object.fromEntries(Object.entries(RIPB).map(([n, { base, ...d }]) => [n, d])),
    hosts: RIPB_HOSTS,
    links: RIPB_LINKS,
    dce: ['ISP|Se0/0/0'],
    labels: RIPB_LABELS,
    traces: [['PC1', 'SRV'], ['PC1', 'PC2']],
    sol: RIPB_FULL,
    start: {
      R1: RIPB_FULL.R1.replace('passive-interface gi0/2', 'passive-interface gi0/0'),
      R2: RIPB_FULL.R2.replace(' network 192.168.2.0\n', '').replace('10.0.23.1 255.255.255.252', '10.0.23.5 255.255.255.252'),
      R3: RIPB_FULL.R3.replace('\n default-information originate', ''),
      ISP: RIPB_FULL.ISP.replace('\n clock rate 64000', '')
    },
    missions: [
      { t: 'Revisa R1 y R2', m: /^R[12]: (?!recibe)/, k: kx('R[12]', 'router rip > (?:network|passive-interface)', 'interface \\S+ > (?:ip address|(?:no )?shutdown)'), d: 'Hay tres fallos entre R1 y R2: show ip protocols (redes y pasivas), show ip interface brief y show ip route en cada uno. ¿Quién no recibe a quién?' },
      { t: 'Revisa la salida a Internet', m: /^((R3|ISP): |R[12]: recibe)/, k: kx('R3|ISP', 'router rip > default-information', 'interface \\S+ > clock rate', 'ip route'), d: 'Hay dos fallos entre R3 y el ISP: show ip interface brief (¿serie up/up?) y show ip route en R2 (¿hay R* 0.0.0.0/0?).' },
      M_PING
    ],
    verify: [vLearn('R1', 'R', ['0.0.0.0', '192.168.2.0'], 'show ip route rip')],
    checks: net => [...Object.entries(RIPB).flatMap(([n, d]) => baseChecks(net, n, d.base)), ...ripbChecks(net)]
  },
  // Multicapa 1: un solo MLS con tres VLAN; ip routing y una SVI por VLAN, sin router
  mlsbasico: {
    devices: { MLS: { type: 'mls', x: 500, y: 140, base: 'hostname MLS\n' + swBase(V3, [acc('fa0/1', 10), acc('fa0/2', 20), acc('fa0/3', 30)].join('\n')) } },
    hosts: Object.fromEntries([1, 2, 3].map(k => ['PC' + k, { x: 200 + (k - 1) * 300, y: 380, ip: `192.168.${k}0.11`, gw: `192.168.${k}0.1`, at: ['MLS', 'Fa0/' + k] }])),
    links: [],
    labels: [[500, 50, 'un switch multicapa (3560): enruta entre sus VLAN sin router']],
    traces: [['PC1', 'PC2'], ['PC1', 'PC3']],
    sol: { MLS: 'ip routing\n' + [10, 20, 30].map(v => sviS(v)).join('\n') },
    missions: [
      { t: 'Capa 2: VLAN y puertos', m: /^MLS: (hostname|VLAN|puertos)/, k: kx('MLS', 'hostname ', 'vlan \\d+', 'interface FastEthernet\\S+ > switchport (?:mode|access)'), d: 'hostname MLS, VLAN 10 (VENTAS), 20 (ADMIN) y 30 (INVITADOS), y Fa0/1, Fa0/2 y Fa0/3 en cada una. Igual que en un 2960.' },
      { t: 'Una SVI por VLAN', m: /^MLS: SVI/, k: kx('MLS', 'interface Vlan\\S+ > (?:ip address|(?:no )?shutdown)'), d: 'interface vlan 10, 20 y 30 con la IP .1 de su red y no shutdown: serán las puertas de enlace de los PC.' },
      { t: 'Enrutamiento entre VLAN', m: /^MLS: ip routing/, k: kx('MLS', 'ip routing'), d: 'Sin ip routing cada PC llega a su SVI, pero el switch no pasa tráfico de una VLAN a otra. Pruébalo antes con ping.' },
      M_PING
    ],
    verify: [['MLS', 'show ip interface brief', net => [10, 20, 30].every(v => net.D.MLS.l3.some(i => i.name === 'Vlan' + v)), 'Vlan10, Vlan20 y Vlan30 con su IP y up/up'],
      vLearn('MLS', 'C', ['192.168.10.0', '192.168.20.0', '192.168.30.0'])],
    checks: net => [...[10, 20, 30].map(v => sviChk(net, 'MLS', v)), ipRtChk(net, 'MLS'),
      pingChk(net, 'PC1', 'PC2', 'VLAN 10 → VLAN 20'), pingChk(net, 'PC1', 'PC3', 'VLAN 10 → VLAN 30'), pingChk(net, 'PC2', 'PC3', 'VLAN 20 → VLAN 30')]
  },
  // Multicapa 3: MLS de núcleo con dos 2960 de acceso por troncal (en el 3560, encapsulation dot1q) y VLAN 99 de gestión para los 2960
  mlsacceso: {
    devices: {
      MLS: { type: 'mls', x: 500, y: 90, base: 'hostname MLS\n' + swBase(VG) },
      S1: { type: 'switch', x: 250, y: 280, base: 'hostname S1\n' + swBase(VG, [acc('fa0/1', 10), acc('fa0/2', 20)].join('\n')) },
      S2: { type: 'switch', x: 750, y: 280, base: 'hostname S2\n' + swBase(VG, [acc('fa0/1', 10), acc('fa0/2', 20)].join('\n')) }
    },
    hosts: ACC_HOSTS,
    links: [['MLS', 'Gi0/1', 'S1', 'Gi0/1'], ['MLS', 'Gi0/2', 'S2', 'Gi0/1']],
    labels: [[240, 160, 'troncal · MLS Gi0/1 ↔ S1 Gi0/1'], [760, 160, 'troncal · MLS Gi0/2 ↔ S2 Gi0/1']],
    traces: [['PC1', 'PC4'], ['PC1', 'PC3']],
    sol: ACC_SOL,
    missions: [
      { t: 'Capa 2: VLAN y puertos', m: /^(MLS|S\d): (hostname|VLAN|puertos)/, k: kx('MLS|S\\d', 'hostname ', 'vlan \\d+', 'interface FastEthernet\\S+ > switchport (?:mode|access)'), d: 'En los tres switches: hostname y las VLAN 10 (VENTAS), 20 (ADMIN) y 99 (GESTION). En S1 y S2, Fa0/1 en la 10 y Fa0/2 en la 20.' },
      { t: 'Troncales hacia S1 y S2', m: /^(Troncal|MLS: encapsulation)/, k: kx('MLS|S\\d', 'interface GigabitEthernet\\S+ > switchport'), d: 'MLS Gi0/1 y Gi0/2, S1 Gi0/1 y S2 Gi0/1 en modo trunk con solo las VLAN 10, 20 y 99. En el 3560, switchport trunk encapsulation dot1q antes de switchport mode trunk.' },
      { t: 'El MLS enruta: ip routing y SVI', m: /^MLS: (ip routing|SVI)/, k: kx('MLS', 'ip routing', 'interface Vlan\\S+ > (?:ip address|(?:no )?shutdown)'), d: 'ip routing y una SVI .1 por VLAN (10, 20 y 99): puertas de enlace de los PC y de los switches de acceso.' },
      { t: 'Gestión de S1 y S2', m: /^S\d: (gestión|ip default-gateway)/, k: kx('S\\d', 'interface Vlan\\S+ > (?:ip address|(?:no )?shutdown)', 'ip default-gateway'), d: 'Un 2960 no enruta, pero se gestiona por IP: interface vlan 99 con 192.168.99.2 (S1) o .3 (S2) y ip default-gateway 192.168.99.1 para llegar a otras redes.' },
      M_PING
    ],
    verify: [['MLS', 'show interfaces trunk', net => trk(net, 'MLS', 'Gi0/1') && trk(net, 'MLS', 'Gi0/2'), 'Gi0/1 y Gi0/2 trunking con 802.1q y las VLAN 10,20,99'],
      ['S1', 'show interfaces trunk', net => trk(net, 'S1', 'Gi0/1'), 'Gi0/1 trunking'], vLearn('MLS', 'C', ['192.168.10.0', '192.168.20.0', '192.168.99.0'])],
    checks: net => accChecks(net)
  },
  // Multicapa 5: el MLS reparte IP por DHCP a sus VLAN (pool por VLAN y excluded-address) y sale a R1 por un puerto enrutado
  mlsdhcp: {
    endCfg: true,
    devices: {
      MLS: { type: 'mls', x: 450, y: 110, base: 'hostname MLS\n' + swBase([[10, 'VENTAS'], [20, 'ADMIN'], [30, 'SERVIDORES']], acc('fa0/24', 30)) },
      S1: { type: 'switch', x: 450, y: 300, base: 'hostname S1\n' + swBase([[10, 'VENTAS'], [20, 'ADMIN']], [acc('fa0/1', 10), acc('fa0/2', 20)].join('\n')) },
      R1: { type: 'router', x: 850, y: 110, base: rb('R1', [['gi0/0', '10.0.0.2/30'], ['gi0/1', '172.16.0.1/24']]) + '\nip route 192.168.0.0 255.255.0.0 10.0.0.1' }
    },
    hosts: {
      PC1: { kind: 'pc', x: 300, y: 480, at: ['S1', 'Fa0/1'], dhcp: true, range: ['192.168.10.21', '192.168.10.254'], gw: '192.168.10.1', dns: '192.168.30.10' },
      PC2: { kind: 'pc', x: 600, y: 480, at: ['S1', 'Fa0/2'], dhcp: true, range: ['192.168.20.21', '192.168.20.254'], gw: '192.168.20.1', dns: '192.168.30.10' },
      SRV: { kind: 'server', x: 150, y: 300, at: ['MLS', 'Fa0/24'] },
      INET: { kind: 'server', x: 1150, y: 110, at: ['R1', 'Gi0/1'] }
    },
    links: [['MLS', 'Gi0/1', 'S1', 'Gi0/1'], ['MLS', 'Gi0/2', 'R1', 'Gi0/0']],
    labels: [[650, 75, 'Gi0/2 no switchport · 10.0.0.0/30'], [1000, 75, '172.16.0.0/24'], [600, 210, 'troncal · MLS Gi0/1 ↔ S1 Gi0/1'], [110, 245, 'Fa0/24 · VLAN 30']],
    traces: [['PC1', 'INET'], ['PC2', 'SRV']],
    sol: {
      MLS: 'interface gi0/1\n switchport trunk encapsulation dot1q\n switchport mode trunk\nip routing\n' + [10, 20, 30].map(v => sviS(v)).join('\n') +
        '\ninterface gi0/2\n no switchport\n ip address 10.0.0.1 255.255.255.252\n no shutdown\nip route 0.0.0.0 0.0.0.0 10.0.0.2\n' +
        [[10, 'VENTAS'], [20, 'ADMIN']].map(([v, n]) => `ip dhcp excluded-address 192.168.${v}.1 192.168.${v}.20\nip dhcp pool ${n}\n network 192.168.${v}.0 255.255.255.0\n default-router 192.168.${v}.1\n dns-server 192.168.30.10`).join('\n'),
      S1: 'interface gi0/1\n switchport mode trunk',
      PC1: 'dhcp', PC2: 'dhcp', SRV: pcCfg('192.168.30.10/24', '192.168.30.1'), INET: pcCfg('172.16.0.10/24', '172.16.0.1')
    },
    missions: [
      { t: 'Capa 2: VLAN y puertos', m: /^(MLS|S1): (hostname|VLAN|puertos)/, k: kx('MLS|S1', 'hostname ', 'vlan \\d+', 'interface FastEthernet\\S+ > switchport (?:mode|access)'), d: 'MLS: VLAN 10 (VENTAS), 20 (ADMIN) y 30 (SERVIDORES), con Fa0/24 en la 30. S1: VLAN 10 y 20, con Fa0/1 en la 10 y Fa0/2 en la 20.' },
      { t: 'Troncal MLS – S1', m: /^Troncal/, k: kx('MLS|S1', 'interface GigabitEthernet0/1 > switchport'), d: 'Gi0/1 de los dos en modo trunk (en el MLS, con encapsulation dot1q antes).' },
      { t: 'R1 y los servidores', m: /^(R1|SRV|INET): /, k: kx('R1', 'hostname ', 'interface \\S+ > (?:ip address|(?:no )?shutdown)', 'ip route'), g: /^(SRV|INET)$/, f: 'ip', d: 'R1: hostname, sus dos IP y una sola ruta de vuelta que cubre todas las VLAN: ip route 192.168.0.0 255.255.0.0 10.0.0.1. SRV (192.168.30.10, gateway .30.1) e INET (172.16.0.10, gateway 172.16.0.1) con IP fija.' },
      { t: 'El MLS enruta y sale a R1', m: /^MLS: (ip routing|SVI|Gi0\/2|ruta)/, k: kx('MLS', 'ip routing', 'interface Vlan\\S+ > (?:ip address|(?:no )?shutdown)', 'interface GigabitEthernet0/2 > (?:no switchport|ip address|(?:no )?shutdown)', 'ip route'), d: 'ip routing, SVI .1 de las VLAN 10, 20 y 30, Gi0/2 como puerto enrutado (10.0.0.1/30) y ruta por defecto hacia R1.' },
      { t: 'DHCP en el MLS', m: /^(MLS: (pool|excluded)|PC\d: recibe)/, k: kx('MLS', 'ip dhcp'), g: /^PC\d$/, f: 'ip', d: 'Un pool por VLAN (VENTAS y ADMIN) con su red, default-router (la SVI) y dns-server 192.168.30.10. Excluye de la .1 a la .20 de cada red. En PC1 y PC2, elige DHCP.' },
      M_PING
    ],
    verify: [['MLS', 'show ip dhcp binding', net => (net.leases || []).filter(l => l.server === 'MLS').length >= 2, 'las IP dadas a PC1 (VLAN 10) y PC2 (VLAN 20)'],
      vRoute('MLS', '0.0.0.0/0', '10.0.0.2'), vRoute('R1', '192.168.0.0/16', '10.0.0.1')],
    checks: net => [...trunkChks(net, ['MLS', 'Gi0/1', 'S1', 'Gi0/1']), ipRtChk(net, 'MLS'), ...[10, 20, 30].map(v => sviChk(net, 'MLS', v)), rtdChk(net, 'MLS', 'Gi0/2', '10.0.0.1', 'R1'),
      routeChk(net, 'MLS', '0.0.0.0/0', '10.0.0.2', null, 'hacia R1 (10.0.0.2)'),
      poolChk(net, 'MLS', '192.168.10.0/24', '192.168.10.1', '192.168.30.10'), exclChk(net, 'MLS', '192.168.10.0/24', '192.168.10.21', '192.168.10.254'),
      poolChk(net, 'MLS', '192.168.20.0/24', '192.168.20.1', '192.168.30.10'), exclChk(net, 'MLS', '192.168.20.0/24', '192.168.20.21', '192.168.20.254'),
      pingChk(net, 'PC1', 'PC2', 'entre VLAN'), pingChk(net, 'PC2', 'SRV', 'servidor DNS en la VLAN 30'), pingChk(net, 'PC1', 'INET', 'sale por el puerto enrutado')]
  },
  // Multicapa 6: dos MLS de distribución con sus VLAN, unidos entre sí y a R1 por puertos enrutados; OSPF con router-id y passive-interface default
  mlsospf: {
    devices: {
      R1: { type: 'router', x: 500, y: 90, base: rb('R1', [['gi0/0', '10.0.1.2/30'], ['gi0/1', '10.0.2.2/30'], ['gi0/2', '172.16.0.1/24']]) },
      MLS1: { type: 'mls', x: 250, y: 290, base: 'hostname MLS1\n' + swBase([[10, 'VENTAS'], [20, 'ADMIN']], [acc('fa0/1', 10), acc('fa0/2', 20)].join('\n')) },
      MLS2: { type: 'mls', x: 750, y: 290, base: 'hostname MLS2\n' + swBase([[30, 'TALLER'], [40, 'ALMACEN']], [acc('fa0/1', 30), acc('fa0/2', 40)].join('\n')) }
    },
    hosts: Object.assign(Object.fromEntries([['PC1', 'MLS1', 1, 10, 130], ['PC2', 'MLS1', 2, 20, 370], ['PC3', 'MLS2', 1, 30, 630], ['PC4', 'MLS2', 2, 40, 870]]
      .map(([n, d, p, v, x]) => [n, { x, y: 470, ip: `192.168.${v}.11`, gw: `192.168.${v}.1`, at: [d, 'Fa0/' + p] }])),
    { SRV: { x: 900, y: 90, ip: '172.16.0.10', gw: '172.16.0.1', at: ['R1', 'Gi0/2'] } }),
    links: [['MLS1', 'Gi0/1', 'R1', 'Gi0/0'], ['MLS2', 'Gi0/1', 'R1', 'Gi0/1'], ['MLS1', 'Gi0/2', 'MLS2', 'Gi0/2']],
    labels: [[260, 170, 'Gi · 10.0.1.0/30'], [740, 170, 'Gi · 10.0.2.0/30'], [500, 330, 'Gi · 10.0.12.0/30'], [720, 60, '172.16.0.0/24']],
    traces: [['PC1', 'PC4'], ['PC2', 'SRV']],
    sol: {
      MLS1: MLS_OSPF('1.1.1.1', [10, 20], '10.0.1.1', '10.0.12.1'),
      MLS2: MLS_OSPF('2.2.2.2', [30, 40], '10.0.2.1', '10.0.12.2'),
      R1: 'router ospf 1\n router-id 3.3.3.3\n network 10.0.1.0 0.0.0.3 area 0\n network 10.0.2.0 0.0.0.3 area 0\n network 172.16.0.0 0.0.0.255 area 0\n passive-interface gi0/2'
    },
    missions: [
      { t: 'Capa 2 de los MLS', m: /^MLS\d: (hostname|VLAN|puertos)/, k: kx('MLS\\d', 'hostname ', 'vlan \\d+', 'interface FastEthernet\\S+ > switchport (?:mode|access)'), d: 'MLS1: VLAN 10 (VENTAS) y 20 (ADMIN). MLS2: VLAN 30 (TALLER) y 40 (ALMACEN). Fa0/1 y Fa0/2 en cada una.' },
      { t: 'R1: nombre e IP', m: /^R1: (hostname|IP y no shutdown)/, k: K_IP('R1'), d: 'hostname R1 y la IP de sus tres interfaces con no shutdown.' },
      { t: 'Los MLS enrutan: SVI y puertos enrutados', m: /^MLS\d: (ip routing|SVI|Gi0\/\d)/, k: kx('MLS\\d', 'ip routing', 'interface (?:Vlan|GigabitEthernet)\\S+ > (?:no switchport|ip address|(?:no )?shutdown)'), d: 'En cada MLS: ip routing, una SVI .1 por VLAN y Gi0/1 y Gi0/2 como puertos enrutados (no switchport) con la IP de cada enlace.' },
      { t: 'OSPF en los MLS', m: /^MLS\d: (OSPF|router-id|pasivas)/, k: kx('MLS\\d', 'router ospf \\d+ > (?:router-id|network|(?:no )?passive-interface)'), d: 'router ospf 1 con router-id 1.1.1.1 (MLS1) y 2.2.2.2 (MLS2) y un network por red en el área 0. Con passive-interface default todas quedan pasivas: activa solo Gi0/1 y Gi0/2 con no passive-interface.' },
      { t: 'OSPF en R1', m: /^R1: (OSPF|router-id|interfaz pasiva)/, k: kx('R1', 'router ospf \\d+ > (?:router-id|network|passive-interface)'), d: 'router ospf 1, router-id 3.3.3.3, sus tres redes en el área 0 y Gi0/2 (LAN del servidor) pasiva.' },
      M_PING
    ],
    verify: [vNb('MLS1', 2), vNb('MLS2', 2), vNb('R1', 2), vLearn('MLS1', 'O', ['192.168.30.0', '192.168.40.0', '172.16.0.0']), vLearn('R1', 'O', ['192.168.10.0', '192.168.20.0', '192.168.30.0', '192.168.40.0'])],
    checks(net) {
      const out = [], pas = (d, n) => !!net.D[d].cfg.ospf && net.D[d].cfg.ospf.passive.has(n);
      for (const [d, vs, ip1, ip2, id] of [['MLS1', [10, 20], '10.0.1.1', '10.0.12.1', '1.1.1.1'], ['MLS2', [30, 40], '10.0.2.1', '10.0.12.2', '2.2.2.2']]) {
        out.push(ipRtChk(net, d), ...vs.map(v => sviChk(net, d, v)), rtdChk(net, d, 'Gi0/1', ip1, 'R1'), rtdChk(net, d, 'Gi0/2', ip2, d === 'MLS1' ? 'MLS2' : 'MLS1'));
        out.push(ospfNets(net, d, 4), ridChk(net, d, id));
        out.push([vs.every(v => pas(d, 'Vlan' + v)) && !pas(d, 'Gi0/1') && !pas(d, 'Gi0/2'), `${d}: pasivas las SVI (passive-interface default) y activas Gi0/1 y Gi0/2 (no passive-interface)`]);
      }
      out.push(ospfNets(net, 'R1', 3), ridChk(net, 'R1', '3.3.3.3'), [pas('R1', 'Gi0/2') && !pas('R1', 'Gi0/0'), 'R1: interfaz pasiva Gi0/2 (LAN del servidor)']);
      out.push(pingChk(net, 'PC1', 'PC4', 'de MLS1 a MLS2 por el enlace directo'), pingChk(net, 'PC2', 'SRV', 'servidor detrás de R1'), pingChk(net, 'PC3', 'PC2'));
      return out;
    }
  },
  // Multicapa 7, reto: la red del laboratorio 3 (MLS + dos 2960) con cinco fallos. Empieza cargada
  mlsreto: {
    devices: {
      MLS: { type: 'mls', x: 500, y: 90 }, S1: { type: 'switch', x: 250, y: 280 }, S2: { type: 'switch', x: 750, y: 280 }
    },
    hosts: ACC_HOSTS,
    links: [['MLS', 'Gi0/1', 'S1', 'Gi0/1'], ['MLS', 'Gi0/2', 'S2', 'Gi0/1']],
    labels: [[240, 160, 'troncal · MLS Gi0/1 ↔ S1 Gi0/1'], [760, 160, 'troncal · MLS Gi0/2 ↔ S2 Gi0/1']],
    traces: [['PC1', 'PC4'], ['PC2', 'PC3']],
    sol: ACC_FULL,
    start: {
      MLS: ACC_FULL.MLS.replace('ip routing\n', '').replace('interface gi0/2\n switchport trunk encapsulation dot1q\n switchport mode trunk', 'interface gi0/2\n switchport mode access')
        .replace('192.168.20.1 255.255.255.0\n no shutdown', '192.168.20.1 255.255.255.0\n shutdown'),
      S1: ACC_FULL.S1.replace('allowed vlan 10,20,99', 'allowed vlan 10,99'),
      S2: ACC_FULL.S2.replace('ip default-gateway 192.168.99.1', 'ip default-gateway 192.168.99.254')
    },
    missions: [
      { t: 'Revisa los troncales', m: /^(Troncal|MLS: encapsulation)/, k: kx('MLS|S\\d', 'interface GigabitEthernet\\S+ > switchport'), d: 'Hay dos fallos en los troncales: show interfaces trunk en el MLS, S1 y S2. ¿Están los tres enlaces en trunking? ¿Pasan las VLAN 10, 20 y 99?' },
      { t: 'Revisa el enrutamiento del MLS', m: /^MLS: /, k: kx('MLS', 'ip routing', 'interface Vlan\\S+ > (?:ip address|(?:no )?shutdown)'), d: 'Hay dos fallos en el MLS: show ip interface brief (¿alguna SVI administratively down?) y show ip route (¿enruta?).' },
      { t: 'Revisa la gestión de S1 y S2', m: /^S\d: /, k: kx('S\\d', 'interface Vlan\\S+ > (?:ip address|(?:no )?shutdown)', 'ip default-gateway'), d: 'Hay un fallo en un 2960: show running-config | include default-gateway, y ping desde S1 y S2 a un PC de otra VLAN.' },
      M_PING
    ],
    verify: [['MLS', 'show interfaces trunk', net => trk(net, 'MLS', 'Gi0/1') && trk(net, 'MLS', 'Gi0/2'), 'Gi0/1 y Gi0/2 trunking con 802.1q'], ['MLS', 'show ip interface brief', net => [10, 20, 99].every(v => net.D.MLS.l3.some(i => i.name === 'Vlan' + v)), 'Vlan10, Vlan20 y Vlan99 up/up']],
    checks: net => accChecks(net)
  },
  // VLAN: la red de laboratorio.html, configurada desde cero paso a paso
  vlan: {
    devices: Object.assign(VLAN_DEV(), { S1: Object.assign(VLAN_DEV().S1, { base: VLAN_SW }), S2: Object.assign(VLAN_DEV().S2, { base: VLAN_SW }) }),
    hosts: vlanHosts(true),
    links: VLAN_LINKS,
    labels: VLAN_LABELS,
    traces: [['PC1', 'PC4'], ['PC1', 'PC3']],
    sol: { S1: VLAN_TR('gi0/2') + '\ninterface gi0/1\n switchport mode trunk', S2: VLAN_TR('gi0/1'), R1: VLAN_R1() },
    missions: [
      { t: 'Crea las VLAN 10, 20 y 99 en S1 y S2', m: /^S\d: VLAN/, k: kx('S1|S2', 'vlan \\d+'), d: 'Cada switch tiene su propia lista de VLAN: créalas en los dos, cada una con su nombre (10 VENTAS, 20 ADMIN y 99 NATIVA).' },
      { t: 'Puertos de acceso', m: /^S\d: puertos access/, k: kx('S1|S2', 'interface FastEthernet\\S+ > switchport (?:mode|access)'), d: 'PC1 y PC3 (Fa0/1) en la VLAN 10; PC2 y PC4 (Fa0/2) en la VLAN 20: modo access y su VLAN.' },
      { t: 'Troncal entre S1 y S2', m: /^Troncal S1–S2: (S\d Gi0\/\d en modo trunk|el enlace)/, k: TRK('switchport mode'), d: 'S1 Gi0/2 ↔ S2 Gi0/1. Los dos están en dynamic auto y así no negocian el troncal: ponlos en modo trunk.' },
      { t: 'VLAN nativa 99 en los dos extremos', m: /^Troncal S1–S2: nativa/, k: TRK('switchport trunk native'), d: 'Cambia la nativa del troncal a 99 en S1 y en S2. Si solo lo haces en un lado, show interfaces trunk muestra el aviso de CDP (native VLAN mismatch).' },
      { t: 'Limita las VLAN permitidas: 10, 20 y 99', m: /^Troncal S1–S2: solo/, k: TRK('switchport trunk allowed'), d: 'Que por el troncal solo viajen las VLAN necesarias, en los dos extremos.' },
      { t: 'Troncal hacia el router', m: /^S1 Gi0\/1/, k: /^S1: interface GigabitEthernet0\/1 > switchport mode/, d: 'S1 Gi0/1 va a R1 Gi0/0. El router no negocia DTP: el puerto del switch va en modo trunk.' },
      { t: 'R1: subinterfaces (router-on-a-stick)', m: /^R1: /, k: kx('R1', 'interface \\S+ > (?:encapsulation|ip address|(?:no )?shutdown)'), d: 'La interfaz física solo necesita no shutdown. Cada subinterfaz: encapsulation dot1Q N y la puerta de enlace de su VLAN (.1/24).' },
      VLAN_PING
    ],
    verify: VLAN_VERIFY,
    checks(net) {
      const ends = [['S1', 'Gi0/2'], ['S2', 'Gi0/1']], I = (d, n) => ifc(net, d, n);
      return [
        ...ends.map(([d, n]) => [I(d, n).mode === 'trunk', `Troncal S1–S2: ${d} ${n} en modo trunk` + now(I(d, n).mode === 'trunk', modeTxt(I(d, n)))]),
        [trk(net, 'S1', 'Gi0/2'), 'Troncal S1–S2: el enlace funciona como troncal (trunking)'],
        ...ends.map(([d, n]) => { const v = I(d, n).native || 1; return [v === 99, `Troncal S1–S2: nativa 99 en ${d} ${n}` + now(v === 99, v)]; }),
        ...ends.map(([d, n]) => { const a = I(d, n).allowed, ok = !!a && a.size === 3 && [10, 20, 99].every(v => a.has(v)); return [ok, `Troncal S1–S2: solo VLAN 10,20,99 en ${d} ${n}` + now(ok, vlist(a))]; }),
        [I('S1', 'Gi0/1').mode === 'trunk', 'S1 Gi0/1 (hacia R1) en modo trunk' + now(I('S1', 'Gi0/1').mode === 'trunk', modeTxt(I('S1', 'Gi0/1')))],
        [I('R1', 'Gi0/0').shut === false, 'R1: Gi0/0 con no shutdown'],
        ...[10, 20].map(v => [subOk(net, v), `R1: Gi0/0.${v} con encapsulation dot1Q ${v} e IP 192.168.${v}.1/24`]),
        ...vlanPings(net)
      ];
    }
  },
  // VLAN, reto final: la misma red bien configurada pero con cinco fallos (S2, R1 y un PC). Empieza cargada (start)
  vlanreto: {
    endCfg: true,
    devices: VLAN_DEV(),
    hosts: vlanHosts(false),
    links: VLAN_LINKS,
    labels: VLAN_LABELS,
    traces: [['PC1', 'PC4'], ['PC1', 'PC3']],
    sol: Object.assign({ S1: VLAN_SW + '\n' + VLAN_TR('gi0/2') + '\ninterface gi0/1\n switchport mode trunk', S2: VLAN_SW + '\n' + VLAN_TR('gi0/1'), R1: VLAN_R1() }, VLAN_PCTXT),
    start: Object.assign({ S1: VLAN_SW + '\n' + VLAN_TR('gi0/2') + '\ninterface gi0/1\n switchport mode trunk',
      S2: VLAN_SW.replace('access vlan 10', 'access vlan 20') + '\n' + VLAN_TR('gi0/1', null, '10,99'), R1: VLAN_R1(30) }, VLAN_PCTXT, { PC4: VLAN_PCTXT.PC4.replace(/\.1$/, '.254') }),
    missions: [
      { t: 'Revisa S2: VLAN de los puertos y troncal', m: /^S2 /, k: kx('S2', 'interface \\S+ > switchport'), d: 'Hay tres fallos en S2. Compara show vlan brief y show interfaces trunk de S2 con los de S1.' },
      { t: 'Revisa R1: subinterfaces', m: /^R1: /, k: kx('R1', 'interface \\S+ > (?:encapsulation|ip address|(?:no )?shutdown)'), d: 'Hay un fallo en R1: show ip interface brief y show running-config.' },
      { t: 'Revisa la configuración IP de los PC', m: /^PC\d: IP/, g: /^PC\d$/, f: 'ip', d: 'Hay un fallo en un PC: ipconfig en el símbolo del sistema de cada uno (la puerta de enlace es la .1 de su VLAN).' },
      VLAN_PING
    ],
    verify: VLAN_VERIFY,
    checks(net) {
      const I = (d, n) => ifc(net, d, n), a = I('S2', 'Gi0/1').allowed, nat = [I('S1', 'Gi0/2').native || 1, I('S2', 'Gi0/1').native || 1], sub = I('R1', 'Gi0/0.20');
      const okA = !a || [10, 20, 99].every(v => a.has(v));
      return [
        [I('S2', 'Fa0/1').vlan === 10, 'S2 Fa0/1: PC3 en la VLAN 10' + now(I('S2', 'Fa0/1').vlan === 10, 'VLAN ' + I('S2', 'Fa0/1').vlan)],
        [okA, 'S2 Gi0/1: el troncal permite las VLAN 10, 20 y 99' + now(okA, vlist(a))],
        [nat[0] === 99 && nat[1] === 99, 'S2 Gi0/1: nativa 99, igual que S1 Gi0/2' + now(nat[1] === 99, nat[1])],
        [subOk(net, 10) && subOk(net, 20), 'R1: Gi0/0.10 y Gi0/0.20 con su dot1Q y su IP .1' + now(subOk(net, 20), 'Gi0/0.20 con dot1Q ' + sub.dot1q)],
        ...vlanPings(net)
      ];
    }
  },
  // VLAN 1: un switch y dos VLAN; los cuatro PC en la misma red IP, pero VENTAS y ADMIN quedan aisladas
  vlan1sw: {
    devices: { S1: { type: 'switch', x: 500, y: 200, base: swBase([[10, 'VENTAS'], [20, 'ADMIN']], acc('range fa0/1 - 2', 10) + '\n' + acc('range fa0/3 - 4', 20)) } },
    hosts: Object.fromEntries([1, 2, 3, 4].map(k => ['PC' + k, { kind: 'pc', x: 140 + (k - 1) * 240, y: 420, ip: '192.168.1.1' + k, gw: '192.168.1.1', at: ['S1', 'Fa0/' + k] }])),
    links: [],
    labels: [[230, 195, 'Fa0/1–2 · VLAN 10 VENTAS'], [790, 195, 'Fa0/3–4 · VLAN 20 ADMIN'], [500, 80, 'los cuatro PC en la misma red: 192.168.1.0/24']],
    traces: [['PC1', 'PC2'], ['PC3', 'PC4']],
    sol: {},
    missions: [
      { t: 'Crea las VLAN 10 y 20', m: /^S1: VLAN/, k: kx('S1', 'vlan \\d+'), d: 'vlan 10 con el nombre VENTAS y vlan 20 con el nombre ADMIN. Comprueba con show vlan brief: aún no tienen puertos.' },
      { t: 'Asigna los puertos a su VLAN', m: /^S1: puertos access/, k: kx('S1', 'interface .* > switchport (?:mode|access)'), d: 'Fa0/1 y Fa0/2 a la VLAN 10; Fa0/3 y Fa0/4 a la VLAN 20: switchport mode access y switchport access vlan N. Con interface range fa0/1 - 2 configuras los dos de una vez.' },
      { t: 'Comprueba el aislamiento', m: /^Ping/, d: 'Ping de PC1 a PC2 (misma VLAN) y de PC1 a PC3. Antes de crear las VLAN, PC1 llega a PC3; ahora no: están en la misma red IP, pero en otro dominio de broadcast.', hint: '! Sin VLAN todo está en la VLAN 1 y PC1 llega a PC3\n! Con VLAN, el switch no pasa tramas de la 10 a la 20' }
    ],
    verify: [['S1', 'show vlan brief', net => ifc(net, 'S1', 'Fa0/2').vlan === 10 && ifc(net, 'S1', 'Fa0/4').vlan === 20, 'Fa0/1 y Fa0/2 en VENTAS (10); Fa0/3 y Fa0/4 en ADMIN (20)']],
    checks: net => [pingChk(net, 'PC1', 'PC2', 'VLAN 10'), pingChk(net, 'PC3', 'PC4', 'VLAN 20'),
      [!net.ping('PC1', 'PC3').ok && !net.ping('PC2', 'PC4').ok, 'Ping PC1 → PC3 y PC2 → PC4 fallan: misma red IP, pero VLAN distintas']]
  },
  // VLAN 2: dos switches con un troncal y sin router; la misma VLAN cruza el troncal, entre VLAN no hay comunicación
  vlan2sw: {
    devices: { S1: { type: 'switch', x: 320, y: 280, base: swBase([[10, 'VENTAS'], [20, 'ADMIN']], acc('fa0/1', 10) + '\n' + acc('fa0/2', 20)) },
      S2: { type: 'switch', x: 740, y: 280, base: swBase([[10, 'VENTAS'], [20, 'ADMIN']], acc('fa0/1', 10) + '\n' + acc('fa0/2', 20)) } },
    hosts: vlanHosts(true),
    links: [['S1', 'Gi0/1', 'S2', 'Gi0/1']],
    labels: [[530, 245, 'troncal 802.1Q · S1 Gi0/1 ↔ S2 Gi0/1']].concat(VLAN_LABELS.slice(2)),
    traces: [['PC1', 'PC3']],
    sol: { S1: trunkS('gi0/1', null, '10,20'), S2: trunkS('gi0/1', null, '10,20') },
    missions: [
      { t: 'Crea las VLAN 10 y 20 en S1 y S2', m: /^S\d: VLAN/, k: kx('S1|S2', 'vlan \\d+'), d: 'Cada switch tiene su propia lista de VLAN: créalas en los dos, con su nombre (10 VENTAS, 20 ADMIN).' },
      { t: 'Puertos de acceso', m: /^S\d: puertos access/, k: kx('S1|S2', 'interface FastEthernet\\S+ > switchport (?:mode|access)'), d: 'Fa0/1 (PC1 y PC3) en la VLAN 10 y Fa0/2 (PC2 y PC4) en la VLAN 20.' },
      { t: 'Troncal entre S1 y S2', m: /^Troncal S1–S2: (S1|el enlace)/, k: kx('S1|S2', 'interface GigabitEthernet0/1 > switchport mode'), d: 'Gi0/1 de los dos switches en modo trunk: por un solo cable viajan las dos VLAN, cada trama con su etiqueta 802.1Q.' },
      { t: 'Solo las VLAN 10 y 20 por el troncal', m: /^Troncal S1–S2: solo/, k: kx('S1|S2', 'interface GigabitEthernet0/1 > switchport trunk allowed'), d: 'switchport trunk allowed vlan 10,20 en los dos extremos.' },
      { t: 'Comprueba con ping', m: /^Ping/, d: 'PC1 → PC3 y PC2 → PC4 cruzan el troncal. PC1 → PC4 falla: sin router no hay comunicación entre VLAN (lo arreglarás en el laboratorio 3).', hint: '! show interfaces trunk en S1: Gi0/1 trunking, VLAN 10,20' }
    ],
    verify: [['S1', 'show interfaces trunk', net => trk(net, 'S1', 'Gi0/1') && vlist(ifc(net, 'S1', 'Gi0/1').allowed) === '10,20', 'Gi0/1 en trunking con las VLAN 10,20'], ['S2', 'show vlan brief', net => ifc(net, 'S2', 'Fa0/1').vlan === 10 && ifc(net, 'S2', 'Fa0/2').vlan === 20, 'Fa0/1 en VENTAS y Fa0/2 en ADMIN']],
    checks: net => [...trunkChks(net, ['S1', 'Gi0/1', 'S2', 'Gi0/1'], { allow: [10, 20] }), pingChk(net, 'PC1', 'PC3', 'VLAN 10 por el troncal'), pingChk(net, 'PC2', 'PC4', 'VLAN 20 por el troncal')]
  },
  // VLAN 4: tres switches en cadena y router-on-a-stick; S1 y S2 llevan VLAN de paso sin puertos en ellas
  vlan3sw: {
    devices: { R1: { type: 'router', x: 220, y: 70 }, S1: { type: 'switch', x: 220, y: 280, base: swBase(V4) },
      S2: { type: 'switch', x: 560, y: 280, base: swBase(V4, acc('fa0/1', 10) + '\n' + acc('fa0/2', 20)) },
      S3: { type: 'switch', x: 900, y: 280, base: swBase(V4, acc('fa0/1', 10) + '\n' + acc('fa0/2', 30)) } },
    hosts: Object.fromEntries([['PC1', 'S2', 'Fa0/1', '192.168.10.11', 470], ['PC2', 'S2', 'Fa0/2', '192.168.20.11', 650], ['PC3', 'S3', 'Fa0/1', '192.168.10.12', 810], ['PC4', 'S3', 'Fa0/2', '192.168.30.11', 990]]
      .map(([n, sw, p, ip, x]) => [n, { kind: 'pc', x, y: 470, ip, gw: ip.replace(/\d+$/, '1'), at: [sw, p] }])),
    links: [['S1', 'Gi0/1', 'R1', 'Gi0/0'], ['S1', 'Gi0/2', 'S2', 'Gi0/1'], ['S2', 'Gi0/2', 'S3', 'Gi0/1']],
    labels: [[360, 175, 'troncal · S1 Gi0/1 ↔ R1 Gi0/0'], [390, 245, 'troncal · S1 Gi0/2 ↔ S2 Gi0/1'], [730, 245, 'troncal · S2 Gi0/2 ↔ S3 Gi0/1'],
      [470, 430, 'Fa0/1 · VLAN 10'], [650, 430, 'Fa0/2 · VLAN 20'], [810, 430, 'Fa0/1 · VLAN 10'], [990, 430, 'Fa0/2 · VLAN 30']],
    traces: [['PC4', 'PC1'], ['PC1', 'PC3']],
    sol: { S1: trunkS('gi0/2', 99, STAR_TR, true) + '\n' + trunkS('gi0/1', null, '10,20,30'), S2: trunkS('gi0/1', 99, STAR_TR, true) + '\n' + trunkS('gi0/2', 99, STAR_TR, true),
      S3: trunkS('gi0/1', 99, STAR_TR, true), R1: roas([10, 20, 30]) },
    missions: [
      { t: 'Crea las VLAN en los tres switches', m: /^S\d: VLAN/, k: kx('S\\d', 'vlan \\d+'), d: '10 VENTAS, 20 ADMIN, 30 INVITADOS y 99 NATIVA en S1, S2 y S3. También en S1, que no tiene PC, y la 30 en S2, que no tiene puertos en ella: un switch solo pasa por sus troncales las VLAN que tiene creadas.' },
      { t: 'Puertos de acceso', m: /^S\d: puertos access/, k: kx('S\\d', 'interface FastEthernet\\S+ > switchport (?:mode|access)'), d: 'S2: Fa0/1 en la 10 y Fa0/2 en la 20. S3: Fa0/1 en la 10 y Fa0/2 en la 30.' },
      { t: 'Troncales S1–S2 y S2–S3, sin DTP', m: /^Troncal S\d–S\d: (S\d|el enlace|switchport nonegotiate)/, k: /^S\d: interface GigabitEthernet0\/[12] > switchport (?:mode|nonegotiate)/, d: 'Modo trunk en los cuatro extremos y switchport nonegotiate: el troncal queda fijo y el puerto no envía tramas DTP.' },
      { t: 'Nativa 99 y VLAN permitidas', m: /^Troncal S\d–S\d: (nativa|solo)/, k: /^S\d: interface GigabitEthernet0\/[12] > switchport trunk/, d: 'En los troncales entre switches: nativa 99 en los dos extremos y solo las VLAN 10, 20, 30 y 99.' },
      { t: 'Troncal hacia R1 y subinterfaces', m: /^(Troncal S1–R1|R1: )/, k: /^(?:S1: interface GigabitEthernet0\/1 > switchport|R1: interface)/, d: 'S1 Gi0/1 en modo trunk con las VLAN 10, 20 y 30. R1: Gi0/0 con no shutdown y una subinterfaz por VLAN (.10, .20 y .30) con su dot1Q y la IP .1.' },
      { t: 'Comprueba con ping', m: /^Ping/, d: 'PC1 → PC3 (VLAN 10) cruza S2 y S3 sin subir al router. PC4 → PC1 (de la 30 a la 10) sube por los dos troncales hasta R1 y vuelve.', hint: '! Si la VLAN 30 falla: show vlan brief en S2 y en S1 (¿existe la 30?) y show interfaces trunk' }
    ],
    verify: [['S2', 'show vlan brief', net => STAR_A.every(v => net.D.S2.cfg.vlans.has(v)), 'las VLAN 10, 20, 30 y 99 (la 30 sin puertos)'],
      ['S2', 'show interfaces trunk', net => trk(net, 'S2', 'Gi0/1') && trk(net, 'S2', 'Gi0/2') && ifc(net, 'S2', 'Gi0/2').native === 99, 'Gi0/1 y Gi0/2 en trunking, nativa 99, VLAN 10,20,30,99'],
      ['R1', 'show ip interface brief', net => [10, 20, 30].every(v => net.D.R1.l3.some(i => i.name === 'Gi0/0.' + v)), 'Gi0/0.10, .20 y .30 up / up']],
    checks: net => [...trunkChks(net, ['S1', 'Gi0/2', 'S2', 'Gi0/1'], { nat: 99, allow: STAR_A, noneg: true }), ...trunkChks(net, ['S2', 'Gi0/2', 'S3', 'Gi0/1'], { nat: 99, allow: STAR_A, noneg: true }),
      ...trunkChks(net, ['S1', 'Gi0/1', 'R1', 'Gi0/0'], { allow: [10, 20, 30] }), [ifc(net, 'R1', 'Gi0/0').shut === false, 'R1: Gi0/0 con no shutdown'],
      ...[10, 20, 30].map(v => [subOk(net, v), `R1: Gi0/0.${v} con encapsulation dot1Q ${v} e IP 192.168.${v}.1/24`]),
      pingChk(net, 'PC1', 'PC3', 'VLAN 10, de S2 a S3'), pingChk(net, 'PC4', 'PC1', 'VLAN 30 → VLAN 10'), pingChk(net, 'PC2', 'PC4', 'VLAN 20 → VLAN 30'), pingChk(net, 'PC4', 'PC3', 'VLAN 30 → VLAN 10, en el mismo switch')]
  },
  // VLAN 5: VTP en estrella (como el examen): las VLAN se crean solo en S1 (server) y S2 y S3 (client) las aprenden por los troncales
  vlanvtp: {
    devices: STAR.devices(),
    hosts: starHosts(true),
    links: STAR.links,
    labels: STAR.labels.concat([[215, 250, 'VTP dominio ASIR · S1 server · S2 y S3 client']]),
    traces: [['PC4', 'PC1'], ['PC1', 'PC3']],
    sol: STAR_SOL,
    missions: [
      { t: 'S1: VTP server y las VLAN', m: /^S1: (VTP|VLAN)/, k: kx('S1', 'vtp ', 'vlan \\d+'), d: 'S1 es el VTP server del dominio ASIR (contraseña cisco): vtp mode server, vtp domain ASIR y vtp password cisco. Crea aquí, y solo aquí, las VLAN 10 VENTAS, 20 ADMIN, 30 INVITADOS y 99 NATIVA.' },
      { t: 'S2 y S3: VTP client', m: /^S[23]: VTP/, k: kx('S2|S3', 'vtp '), d: 'vtp mode client con el mismo dominio y la misma contraseña. En modo client, vlan N da error: las VLAN llegan de S1.' },
      { t: 'Troncales S1–S2 y S1–S3', m: /^Troncal S\d–S\d/, k: /^(?:S1: interface (?:GigabitEthernet0\/2|FastEthernet0\/24)|S[23]: interface GigabitEthernet0\/1) > switchport (?:mode|trunk|nonegotiate)/, d: 'VTP solo viaja por troncales. Modo trunk manual con switchport nonegotiate, nativa 99 y solo las VLAN 10, 20, 30 y 99, en los dos extremos.' },
      { t: 'Comprueba que S2 y S3 tienen las VLAN', m: /^S[23]: tiene las VLAN/, d: 'Con los troncales activos, show vlan brief en S2 y S3 muestra las VLAN de S1, y show vtp status la misma revisión.', hint: 'S2# show vtp status\nS2# show vlan brief' },
      { t: 'Puertos de acceso', m: /^S\d: puertos access/, k: kx('S2|S3', 'interface FastEthernet\\S+ > switchport (?:mode|access)'), d: 'Los puertos sí se configuran en cada switch: S2 Fa0/1 → 10, Fa0/2 → 20; S3 Fa0/1 → 10, Fa0/2 → 30.' },
      { t: 'Troncal hacia R1 y subinterfaces', m: /^(Troncal S1–R1|R1: )/, k: /^(?:S1: interface GigabitEthernet0\/1 > switchport|R1: interface)/, d: 'S1 Gi0/1 en modo trunk con las VLAN 10, 20 y 30. R1: Gi0/0 con no shutdown y las subinterfaces .10, .20 y .30.' },
      { t: 'Comprueba con ping', m: /^Ping/, d: 'Entre los cuatro PC: la misma VLAN de S2 a S3 pasa por S1; entre VLAN sube hasta R1.', hint: '! Si un switch no tiene las VLAN: show vtp status (dominio, modo y contraseña) y show interfaces trunk' }
    ],
    verify: [['S1', 'show vtp status', net => net.D.S1.cfg.vtp.mode === 'server' && net.D.S1.cfg.vtp.domain === 'ASIR', 'VTP Operating Mode: Server, dominio ASIR'],
      ['S2', 'show vtp status', net => net.D.S2.cfg.vtp.mode === 'client' && net.D.S2.vtpRev === net.D.S1.vtpRev, 'Client, dominio ASIR y la misma revisión que S1'],
      ['S3', 'show vlan brief', net => STAR_A.every(v => net.D.S3.cfg.vlans.has(v)), 'las VLAN 10, 20, 30 y 99 aprendidas de S1']],
    checks: net => [vtpChk(net, 'S1', 'server'), vlanChk(net, 'S1', V4), vtpChk(net, 'S2', 'client'), vtpChk(net, 'S3', 'client'),
      accChk(net, 'S2', [['Fa0/1', 10], ['Fa0/2', 20]]), accChk(net, 'S3', [['Fa0/1', 10], ['Fa0/2', 30]]),
      ...trunkChks(net, ['S1', 'Gi0/2', 'S2', 'Gi0/1'], { nat: 99, allow: STAR_A, noneg: true }), ...trunkChks(net, ['S1', 'Fa0/24', 'S3', 'Gi0/1'], { nat: 99, allow: STAR_A, noneg: true }),
      learned(net, 'S2', STAR_A), learned(net, 'S3', STAR_A),
      ...trunkChks(net, ['S1', 'Gi0/1', 'R1', 'Gi0/0'], { allow: [10, 20, 30] }), [ifc(net, 'R1', 'Gi0/0').shut === false, 'R1: Gi0/0 con no shutdown'],
      ...[10, 20, 30].map(v => [subOk(net, v), `R1: Gi0/0.${v} con encapsulation dot1Q ${v} e IP 192.168.${v}.1/24`]), ...starPings(net)]
  },
  // VLAN 7, reto: la red con VTP del laboratorio 5 con cinco fallos (VTP, DTP, VLAN permitidas, R1 y un PC). Empieza cargada
  vlanreto2: {
    endCfg: true,
    devices: STAR.devices(),
    hosts: starHosts(false),
    links: STAR.links,
    labels: STAR.labels,
    traces: [['PC4', 'PC1'], ['PC1', 'PC3']],
    sol: Object.assign({}, STAR_SOL, STAR_PCTXT),
    start: Object.assign({}, STAR_SOL, STAR_PCTXT, {
      S1: STAR_SOL.S1.replace(trunkS('gi0/2', 99, STAR_TR, true), 'interface gi0/2\n switchport mode dynamic auto\n switchport trunk native vlan 99\n switchport trunk allowed vlan ' + STAR_TR)
        .replace(trunkS('fa0/24', 99, STAR_TR, true), trunkS('fa0/24', 99, '10,20,99', true)),
      S2: STAR_SOL.S2.replace(trunkS('gi0/1', 99, STAR_TR, true), 'interface gi0/1\n switchport mode dynamic auto\n switchport trunk native vlan 99\n switchport trunk allowed vlan ' + STAR_TR),
      S3: STAR_SOL.S3.replace('vtp domain ASIR', 'vtp domain asir'),
      R1: STAR_SOL.R1.replace('ip address 192.168.20.1', 'ip address 192.168.21.1'),
      PC2: STAR_PCTXT.PC2.replace('gateway 192.168.20.1', 'gateway 192.168.10.1') }),
    missions: [
      { t: 'Revisa VTP: ¿todos tienen las VLAN?', m: /^S\d: (VTP|tiene las VLAN)/, k: kx('S\\d', 'vtp '), d: 'Un switch no recibe las VLAN de S1. Compara show vtp status de los tres: el dominio distingue mayúsculas.' },
      { t: 'Revisa los troncales', m: /^Troncal S\d–S\d/, k: /^S\d: interface \S+ > switchport (?:mode|trunk|nonegotiate)/, d: 'Hay dos fallos: un enlace no llega a ser troncal (dos puertos en dynamic auto no lo negocian) y otro no deja pasar una VLAN. show interfaces trunk en S1.' },
      { t: 'Revisa R1', m: /^(Troncal S1–R1|R1: )/, k: kx('R1', 'interface \\S+ > (?:encapsulation|ip address|(?:no )?shutdown)'), d: 'Un fallo en R1: show ip interface brief. Cada subinterfaz lleva la .1 de su VLAN.' },
      { t: 'Revisa la configuración IP de los PC', m: /^PC\d: IP/, g: /^PC\d$/, f: 'ip', d: 'Un PC tiene mal la puerta de enlace: ipconfig en cada uno.' },
      { t: 'Comprueba con ping', m: /^Ping/, d: 'Cuando todo esté bien, los cuatro PC se hacen ping entre sí. «↺ Reiniciar» vuelve a la red averiada.', hint: '! show vtp status · show vlan brief · show interfaces trunk · show ip interface brief' }
    ],
    verify: [['S3', 'show vtp status', net => net.D.S3.cfg.vtp.domain === 'ASIR' && net.D.S3.vtpRev === net.D.S1.vtpRev, 'dominio ASIR y la misma revisión que S1'],
      ['S1', 'show interfaces trunk', net => trk(net, 'S1', 'Gi0/2') && trk(net, 'S1', 'Fa0/24') && vlist(ifc(net, 'S1', 'Fa0/24').allowed) === STAR_TR, 'Gi0/2 y Fa0/24 en trunking con las VLAN 10,20,30,99']],
    checks: net => [vtpChk(net, 'S3', 'client'), learned(net, 'S3', STAR_A),
      ...trunkChks(net, ['S1', 'Gi0/2', 'S2', 'Gi0/1'], { nat: 99, allow: STAR_A }), ...trunkChks(net, ['S1', 'Fa0/24', 'S3', 'Gi0/1'], { nat: 99, allow: STAR_A }),
      ...[10, 20, 30].map(v => [subOk(net, v), `R1: Gi0/0.${v} con encapsulation dot1Q ${v} e IP 192.168.${v}.1/24` + now(subOk(net, v), (ifc(net, 'R1', 'Gi0/0.' + v).ip || 'sin IP'))]), ...starPings(net)]
  },
  /* ===================== RETO 1 (Packet Tracer): de más fácil a más difícil ===================== */
  // Reto 2, simulacro del examen 2025-2026: VLAN con VTP y router-on-a-stick en R1, LAN ROUTERS (S5) con OSPF área 0 entre R1, R2 y R3,
  // red pública serie R3–R4 con rutas por defecto y default-information originate, LAN SERVIDORES con web y DNS. Todo /29 de 192.168.10.X
  r2examen: {
    endCfg: true,
    dce: ['R3|Se0/0/0'],
    devices: {
      S4: { type: 'switch', x: 250, y: 110, base: 'hostname S4' },
      R2: { type: 'router', x: 560, y: 110, base: rb('R2', [['gi0/0', '192.168.10.26/29'], ['gi0/1', '192.168.10.33/29']]) },
      S5: { type: 'switch', x: 560, y: 290, base: 'hostname S5' },
      R3: { type: 'router', x: 860, y: 290, base: rb('R3', [['gi0/0', '192.168.10.27/29'], ['s0/0/0', '52.52.52.1/30']]).replace('52.52.52.1 255.255.255.252', '52.52.52.1 255.255.255.252\n clock rate 64000') },
      R4: { type: 'router', x: 1240, y: 290, base: rb('R4', [['s0/0/0', '52.52.52.2/30'], ['gi0/0', '192.168.10.41/29']]) },
      S6: { type: 'switch', x: 1500, y: 290, base: 'hostname S6' },
      R1: { type: 'router', x: 400, y: 460, base: rb('R1', [['gi0/1', '192.168.10.25/29']]) },
      S1: { type: 'switch', x: 400, y: 640, base: 'hostname S1' },
      S2: { type: 'switch', x: 160, y: 640, base: 'hostname S2' },
      S3: { type: 'switch', x: 640, y: 640, base: 'hostname S3' }
    },
    hosts: {
      Server1: { kind: 'server', x: 60, y: 40, at: ['S4', 'Fa0/2'] }, Server0: { kind: 'server', x: 60, y: 210, at: ['S4', 'Fa0/1'] },
      PC0: { kind: 'pc', x: 1500, y: 100, at: ['S6', 'Fa0/1'] }, HTTP: { kind: 'server', x: 1740, y: 290, at: ['S6', 'Fa0/2'] }, DNS: { kind: 'server', x: 1500, y: 480, at: ['S6', 'Fa0/3'] },
      PC1: { kind: 'pc', x: 70, y: 820, at: ['S2', 'Fa0/1'] }, PC2: { kind: 'pc', x: 250, y: 820, at: ['S2', 'Fa0/2'] },
      PC3: { kind: 'pc', x: 550, y: 820, at: ['S3', 'Fa0/1'] }, PC4: { kind: 'pc', x: 730, y: 820, at: ['S3', 'Fa0/2'] }
    },
    links: [['S4', 'Gi0/1', 'R2', 'Gi0/1'], ['R2', 'Gi0/0', 'S5', 'Fa0/2'], ['R1', 'Gi0/1', 'S5', 'Fa0/1'], ['R3', 'Gi0/0', 'S5', 'Fa0/3'],
      ['R3', 'Se0/0/0', 'R4', 'Se0/0/0'], ['R4', 'Gi0/0', 'S6', 'Gi0/1'], ['R1', 'Gi0/0', 'S1', 'Gi0/1'], ['S1', 'Gi0/2', 'S2', 'Gi0/1'], ['S1', 'Fa0/24', 'S3', 'Gi0/1']],
    labels: [[250, 20, 'LAN BACKUP · 192.168.10.32/29'], [760, 380, 'LAN ROUTERS · 192.168.10.24/29 · OSPF área 0'], [1050, 250, 'Red pública · 52.52.52.0/30'],
      [1300, 470, 'LAN SERVIDORES · 192.168.10.40/29'], [160, 940, 'VLAN 10 ADMIN · 192.168.10.0/29'], [640, 940, 'VLAN 20 BULEGOA · 192.168.10.8/29'], [880, 640, 'VTP: S1 server · S2 y S3 client']],
    traces: [['PC1', 'HTTP'], ['PC3', 'Server0'], ['PC2', 'PC4']],
    sol: (() => {
      const h = (ip, gw, more) => pcCfg(ip + '/29', gw, '192.168.10.44', more);
      return {
        S1: VTP_CFG('server') + '\n' + swBase(R2X_V) + '\n' + trunkS('gi0/2', 99, '10,20,99', true) + '\n' + trunkS('fa0/24', 99, '10,20,99', true) + '\n' + trunkS('gi0/1', null, '10,20,99'),
        S2: VTP_CFG('client') + '\n' + acc('range fa0/1 - 2', 10) + '\n' + trunkS('gi0/1', 99, '10,20,99', true),
        S3: VTP_CFG('client') + '\n' + acc('range fa0/1 - 2', 20) + '\n' + trunkS('gi0/1', 99, '10,20,99', true),
        R1: 'interface gi0/0\n no shutdown\ninterface gi0/0.10\n encapsulation dot1Q 10\n ip address 192.168.10.1 255.255.255.248\ninterface gi0/0.20\n encapsulation dot1Q 20\n ip address 192.168.10.9 255.255.255.248\n' +
          'router ospf 1\n network 192.168.10.0 0.0.0.7 area 0\n network 192.168.10.8 0.0.0.7 area 0\n network 192.168.10.24 0.0.0.7 area 0\n passive-interface gi0/0.10\n passive-interface gi0/0.20',
        R2: 'router ospf 1\n network 192.168.10.24 0.0.0.7 area 0\n network 192.168.10.32 0.0.0.7 area 0\n passive-interface gi0/1',
        R3: 'ip route 0.0.0.0 0.0.0.0 52.52.52.2\nrouter ospf 1\n network 192.168.10.24 0.0.0.7 area 0\n default-information originate',
        R4: 'ip route 0.0.0.0 0.0.0.0 52.52.52.1',
        Server0: h('192.168.10.34', '192.168.10.33'), Server1: h('192.168.10.35', '192.168.10.33'),
        PC0: h('192.168.10.42', '192.168.10.41'), HTTP: h('192.168.10.43', '192.168.10.41', 'index Web de nombre-alumno'),
        DNS: h('192.168.10.44', '192.168.10.41', 'dns-service on\n' + R2X_DNS.map(([n, ip]) => `record ${n} ${ip}`).join('\n')),
        PC1: h('192.168.10.2', '192.168.10.1'), PC2: h('192.168.10.3', '192.168.10.1'), PC3: h('192.168.10.10', '192.168.10.9'), PC4: h('192.168.10.11', '192.168.10.9')
      };
    })(),
    missions: [
      { t: '1a · Nombre e IP de routers y switches', m: /^(R\d|S\d): (hostname|IP y no shutdown|clock rate)/, k: kx('R\\d|S\\d', 'hostname ', 'interface (?:GigabitEthernet\\d/\\d|Serial\\S+) > (?:ip address|(?:no )?shutdown|clock rate)'), d: 'Hostname de todos (en el examen, RouterX-nombre) y la IP /29 de cada interfaz con no shutdown. La red pública es 52.52.52.0/30; R3 es el DCE del serie: clock rate 64000.' },
      { t: '1b · IP de PC y servidores', m: /^(PC\d|Server\d|HTTP|DNS): IP/, g: /^(PC\d|Server\d|HTTP|DNS)$/, f: 'ip', d: 'IP /29 (255.255.255.248), gateway (la IP del router en su red) y DNS 192.168.10.44 en todos los equipos finales.' },
      { t: '1c · Servidor web y registros DNS', m: /^(HTTP: index|DNS: servicio)/, g: /^(HTTP|DNS)$/, f: 'srv', d: 'HTTP: index.html con «Web de nombre-alumno». DNS: servicio activo y un registro A para cada servidor (server0, server1, http y dns de nombre-alumno.com) y para www.nombre-alumno.com → 192.168.10.43.' },
      { t: '2a · S1: VTP server y las VLAN', m: /^S1: (VTP|VLAN)/, k: kx('S1', 'vtp ', 'vlan \\d+'), d: 'S1: vtp mode server, dominio ASIR y contraseña cisco. Crea aquí las tres VLAN: 10 ADMIN, 20 BULEGOA y 99 NATIVA.' },
      { t: '2b · S2 y S3: VTP client', m: /^S[23]: VTP/, k: kx('S2|S3', 'vtp '), d: 'vtp mode client con el mismo dominio y contraseña.' },
      { t: '2c · Troncales manuales con las VLAN existentes', m: /^Troncal S\d–S\d/, k: /^(?:S1: interface (?:GigabitEthernet0\/2|FastEthernet0\/24)|S[23]: interface GigabitEthernet0\/1) > switchport (?:mode|trunk|nonegotiate)/, d: 'switchport mode trunk y switchport nonegotiate (manual, sin DTP), nativa 99 y switchport trunk allowed vlan 10,20,99 en los dos extremos.' },
      { t: '2d · Comprueba que S2 y S3 tienen las VLAN', m: /^S[23]: tiene las VLAN/, d: 'show vlan brief en S2 (es una captura del examen) y show vtp status.', hint: 'S2# show vlan brief\nS2# show vtp status' },
      { t: '2e · Puertos de acceso', m: /^S\d: puertos access/, k: kx('S2|S3', 'interface FastEthernet\\S+ > switchport (?:mode|access)'), d: 'S2: Fa0/1 y Fa0/2 en la VLAN 10 (ADMIN). S3: Fa0/1 y Fa0/2 en la VLAN 20 (BULEGOA).' },
      { t: '2f · Troncal hacia R1 y subinterfaces', m: /^(Troncal S1–R1|R1: (Gi0\/0|subinterfaz))/, k: /^(?:S1: interface GigabitEthernet0\/1 > switchport|R1: interface GigabitEthernet0\/0(?:\.\d+)? >)/, d: 'S1 Gi0/1 en trunk con las VLAN 10, 20 y 99. R1: Gi0/0 con no shutdown y subinterfaces .10 (192.168.10.1/29) y .20 (192.168.10.9/29).' },
      { t: '3a · OSPF área 0 y pasivas', m: /^R\d: (OSPF|pasivas)/, k: kx('R[123]', 'router ospf \\d+ > (?:network|passive-interface)'), d: 'R1, R2 y R3: router ospf 1 con sus redes privadas /29 (wildcard 0.0.0.7) en el área 0. R3 no anuncia la red pública. Pasivas las interfaces sin routers detrás: así solo hay mensajes OSPF en la LAN ROUTERS.' },
      { t: '3b · Rutas por defecto y default-information originate', m: /^(R[34]: ruta por defecto|R3: default-information|R[12]: recibe)/, k: kx('R[34]', 'ip route 0\\.0\\.0\\.0 ', 'router ospf \\d+ > default-information'), d: 'R3 y R4: ruta por defecto hacia el otro extremo de la red pública. R3 la comparte en el área 0 con default-information originate: R1 y R2 la reciben como O*E2.' },
      { t: '4 · Navegador web por nombre', m: /^PC1: (nslookup|navegador)/, d: 'Desde PC1: nslookup www.nombre-alumno.com y, en el navegador, http://www.nombre-alumno.com. Es una captura del examen.', hint: 'PC1> nslookup www.nombre-alumno.com\n! Si no responde: ping 192.168.10.44 y revisa las rutas por defecto' },
      { t: 'Conectividad total', m: /^(Ping|Conectividad)/, d: 'Para aprobar, toda la topología tiene que tener conectividad: todos los equipos se hacen ping entre sí.', hint: '! Si un ping falla, el motivo dice en qué router se pierde: show ip route en ese router' }
    ],
    verify: [['S2', 'show vlan brief', net => [10, 20, 99].every(v => net.D.S2.cfg.vlans.has(v)) && ifc(net, 'S2', 'Fa0/1').vlan === 10, 'VLAN 10 ADMIN con Fa0/1 y Fa0/2, 20 BULEGOA y 99 NATIVA'],
      vNb('R1', 2), vNb('R3', 2), ['R3', 'show ip route', net => has(net, 'R3', 'O', '192.168.10.0') && has(net, 'R3', 'O', '192.168.10.32') && net.routes.R3.some(r => r.t === 'S' && r.len === 0), 'O hacia ADMIN, BULEGOA y BACKUP y S* 0.0.0.0/0 via 52.52.52.2'],
      vRoute('R1', '0.0.0.0/0', '192.168.10.27')],
    checks: net => {
      const hs = Object.keys(net.hosts), bad = [];
      for (const a of hs) for (const b of hs) if (a !== b && !net.ping(a, b).ok) bad.push(a + ' → ' + b);
      const sub = (v, ip) => { const i = ifc(net, 'R1', 'Gi0/0.' + v), ok = i.dot1q === v && i.ip === ip && i.len === 29; return [ok, `R1: subinterfaz Gi0/0.${v} con encapsulation dot1Q ${v} e IP ${ip}/29`]; };
      const on = d => net.D[d].l3.filter(x => net.ospfOn(x)), area0 = d => !!net.D[d].cfg.ospf && on(d).every(x => net.ospfOn(x).area === '0');
      const ospf = (d, names, txt) => { const ok = area0(d) && on(d).map(x => x.name).sort().join() === names.slice().sort().join(); return [ok, `${d}: OSPF área 0 ${txt}` + now(ok, on(d).map(x => x.name).join(', ') || 'ninguna')]; };
      const pas = (d, yes, no) => { const p = net.D[d].cfg.ospf && net.D[d].cfg.ospf.passive, ok = !!p && yes.every(n => p.has(n)) && !p.has(no); return [ok, `${d}: pasivas ${yes.join(' y ')}; ${no} (LAN ROUTERS) envía hellos`]; };
      const R = R2X_V.map(v => v[0]);
      return [webChk(net, 'HTTP', 'Web de nombre-alumno'), dnsChk(net, 'DNS', R2X_DNS),
        vtpChk(net, 'S1', 'server'), vlanChk(net, 'S1', R2X_V), vtpChk(net, 'S2', 'client'), vtpChk(net, 'S3', 'client'),
        ...trunkChks(net, ['S1', 'Gi0/2', 'S2', 'Gi0/1'], { nat: 99, allow: R, noneg: true }), ...trunkChks(net, ['S1', 'Fa0/24', 'S3', 'Gi0/1'], { nat: 99, allow: R, noneg: true }),
        learned(net, 'S2', R), learned(net, 'S3', R), accChk(net, 'S2', [['Fa0/1', 10], ['Fa0/2', 10]]), accChk(net, 'S3', [['Fa0/1', 20], ['Fa0/2', 20]]),
        ...trunkChks(net, ['S1', 'Gi0/1', 'R1', 'Gi0/0'], { allow: R }), [ifc(net, 'R1', 'Gi0/0').shut === false, 'R1: Gi0/0 con no shutdown'], sub(10, '192.168.10.1'), sub(20, '192.168.10.9'),
        ospf('R1', ['Gi0/0.10', 'Gi0/0.20', 'Gi0/1'], 'con ADMIN, BULEGOA y LAN ROUTERS'), ospf('R2', ['Gi0/0', 'Gi0/1'], 'con LAN ROUTERS y BACKUP'), ospf('R3', ['Gi0/0'], 'solo con LAN ROUTERS: la red pública no se anuncia'),
        pas('R1', ['Gi0/0.10', 'Gi0/0.20'], 'Gi0/1'), pas('R2', ['Gi0/1'], 'Gi0/0'),
        routeChk(net, 'R3', '0.0.0.0/0', '52.52.52.2', null, 'hacia la red pública (52.52.52.2)'), routeChk(net, 'R4', '0.0.0.0/0', '52.52.52.1', null, 'hacia la red pública (52.52.52.1)'),
        [!!(net.D.R3.cfg.ospf && net.D.R3.cfg.ospf.defOrig), 'R3: default-information originate en router ospf 1'],
        ...['R1', 'R2'].map(r => [has(net, r, 'O', '0.0.0.0'), `${r}: recibe de R3 la ruta por defecto (O*E2 0.0.0.0/0)`]),
        nsChk(net, 'PC1', 'www.nombre-alumno.com', '192.168.10.43'), webGetChk(net, 'PC1', 'www.nombre-alumno.com', 'Web de nombre-alumno'),
        pingChk(net, 'PC1', 'HTTP', 'ADMIN → LAN SERVIDORES, por la red pública'), pingChk(net, 'PC3', 'Server0', 'BULEGOA → LAN BACKUP'),
        [!bad.length, 'Conectividad total: todos los equipos se hacen ping entre sí' + (bad.length ? ` (fallan ${bad.length}, p. ej. ${bad[0]})` : '')]];
    }
  },
  // R1-1: dos routers, IP de PC y rutas estáticas
  r1rutas: {
    endCfg: true,
    devices: {
      R1: { type: 'router', x: 330, y: 130, base: rb('R1', [['gi0/0', '10.0.0.1/30'], ['gi0/1', '192.168.10.1/24']]) },
      R2: { type: 'router', x: 780, y: 130, base: rb('R2', [['gi0/0', '10.0.0.2/30'], ['gi0/1', '192.168.20.1/24']]) },
      SW1: { type: 'switch', x: 330, y: 330 },
      SW2: { type: 'switch', x: 780, y: 330 }
    },
    hosts: {
      PC1: { kind: 'pc', x: 190, y: 520, at: ['SW1', 'Fa0/1'] },
      PC2: { kind: 'pc', x: 470, y: 520, at: ['SW1', 'Fa0/2'] },
      PC3: { kind: 'pc', x: 780, y: 520, at: ['SW2', 'Fa0/1'] }
    },
    links: [['R1', 'Gi0/1', 'SW1', 'Gi0/1'], ['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R2', 'Gi0/1', 'SW2', 'Gi0/1']],
    labels: [[555, 100, 'Gi · 10.0.0.0/30'], [120, 330, 'LAN A · 192.168.10.0/24'], [1000, 330, 'LAN B · 192.168.20.0/24']],
    traces: [['PC1', 'PC3'], ['PC1', 'PC2'], ['PC3', 'PC2']],
    sol: {
      R1: 'ip route 192.168.20.0 255.255.255.0 10.0.0.2',
      R2: 'ip route 192.168.10.0 255.255.255.0 10.0.0.1',
      PC1: pcCfg('192.168.10.10/24', '192.168.10.1'), PC2: pcCfg('192.168.10.11/24', '192.168.10.1'), PC3: pcCfg('192.168.20.10/24', '192.168.20.1')
    },
    missions: [
      { t: 'Nombre e IP de los routers', m: /^R\d: (hostname|IP y no shutdown)/, k: K_IP('R\\d'), d: 'Los routers empiezan vacíos. En cada uno: hostname y, en cada interfaz, la IP de la topología y no shutdown. Los switches 2960 funcionan sin configurar.' },
      { t: 'IP de los PC', m: /^(PC\d): IP/, g: /^(PC\d)$/, f: 'ip', d: 'En cada PC (pestaña del PC → Configuración IP): Estática, su IP, la máscara y la puerta de enlace (la IP del router en su LAN).' },
      { t: 'Rutas estáticas', m: /^R\d: (ruta|sin ruta)/, k: kx('R\\d', 'ip route'), d: 'Cada router conoce solo sus redes conectadas. Añade en cada uno una ruta estática hacia la LAN del otro, por la IP del vecino.' },
      M_PING
    ],
    verify: [['R1', 'show ip interface brief', net => ['Gi0/0', 'Gi0/1'].every(n => net.D.R1.l3.some(i => i.name === n)), 'Gi0/0 y Gi0/1 con su IP y up/up'],
      vRoute('R1', '192.168.20.0/24', '10.0.0.2'), vRoute('R2', '192.168.10.0/24', '10.0.0.1')],
    checks: net => [routeChk(net, 'R1', '192.168.20.0/24', '10.0.0.2', 'Gi0/0', 'hacia la LAN B por R2 (10.0.0.2)'), routeChk(net, 'R2', '192.168.10.0/24', '10.0.0.1', 'Gi0/0', 'hacia la LAN A por R1 (10.0.0.1)'),
      pingChk(net, 'PC1', 'PC2', 'misma LAN, por el switch'), pingChk(net, 'PC1', 'PC3', 'de la LAN A a la LAN B'), pingChk(net, 'PC3', 'PC2')]
  },
  // R1-2: tres routers, ruta por defecto en el router de la punta, ruta por defecto hacia Internet y ruta de vuelta en el ISP
  r1defecto: {
    endCfg: true,
    devices: {
      R1: { type: 'router', x: 230, y: 130, base: rb('R1', [['gi0/0', '10.0.12.1/30'], ['gi0/1', '192.168.1.1/24']]) },
      R2: { type: 'router', x: 620, y: 130, base: rb('R2', [['gi0/0', '10.0.12.2/30'], ['gi0/1', '192.168.2.1/24'], ['gi0/2', '1.1.1.2/30']]) },
      ISP: { type: 'router', x: 1010, y: 130, base: rb('ISP', [['gi0/0', '1.1.1.1/30'], ['gi0/1', '200.100.50.1/24']]) },
      SW1: { type: 'switch', x: 230, y: 330 },
      SW2: { type: 'switch', x: 620, y: 330 }
    },
    hosts: {
      PC1: { kind: 'pc', x: 230, y: 510, at: ['SW1', 'Fa0/1'] },
      PC2: { kind: 'pc', x: 620, y: 510, at: ['SW2', 'Fa0/1'] },
      SRV: { kind: 'server', x: 1010, y: 360, at: ['ISP', 'Gi0/1'] }
    },
    links: [['R1', 'Gi0/1', 'SW1', 'Gi0/1'], ['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R2', 'Gi0/1', 'SW2', 'Gi0/1'], ['R2', 'Gi0/2', 'ISP', 'Gi0/0']],
    labels: [[425, 100, 'Gi · 10.0.12.0/30'], [815, 100, 'Internet · 1.1.1.0/30'], [1010, 560, 'Internet · 200.100.50.0/24']],
    traces: [['PC1', 'SRV'], ['PC2', 'SRV'], ['PC1', 'PC2']],
    sol: {
      R1: 'ip route 0.0.0.0 0.0.0.0 10.0.12.2',
      R2: 'ip route 0.0.0.0 0.0.0.0 1.1.1.1\nip route 192.168.1.0 255.255.255.0 10.0.12.1',
      ISP: 'ip route 192.168.0.0 255.255.0.0 1.1.1.2',
      PC1: pcCfg('192.168.1.10/24', '192.168.1.1'), PC2: pcCfg('192.168.2.10/24', '192.168.2.1'), SRV: pcCfg('200.100.50.10/24', '200.100.50.1')
    },
    missions: [
      M_RED('R1, R2 e ISP'),
      { t: 'IP de los PC y del servidor', m: /^(PC\d|SRV): IP/, g: /^(PC\d|SRV)$/, f: 'ip', d: 'Configuración IP estática en PC1, PC2 y el servidor de Internet (SRV): IP, máscara y puerta de enlace.' },
      { t: 'R1: ruta por defecto', m: /^R1: (ruta|sin ruta)/, k: kx('R1', 'ip route'), d: 'R1 es un router «de punta»: todo lo que no es suyo sale por R2. Basta una ruta por defecto (0.0.0.0/0).' },
      { t: 'R2: salida a Internet y ruta a la LAN de R1', m: /^R2: (ruta|sin ruta)/, k: kx('R2', 'ip route'), d: 'R2 sale a Internet con una ruta por defecto hacia el ISP. Para llegar a la LAN de R1 necesita además una ruta estática concreta: la ruta por defecto apunta al ISP.' },
      { t: 'ISP: ruta de vuelta', m: /^ISP: (ruta|sin ruta)/, k: kx('ISP', 'ip route'), d: 'El ISP no conoce las redes de la empresa: añade una ruta resumida 192.168.0.0/16 hacia R2 (1.1.1.2). Cubre las dos LAN.' },
      M_PING
    ],
    verify: [vRoute('R1', '0.0.0.0/0', '10.0.12.2'), ['R2', 'show ip route', net => sroute(net, 'R2', '0.0.0.0/0', '1.1.1.1') && sroute(net, 'R2', '192.168.1.0/24', '10.0.12.1'), 'S* 0.0.0.0/0 via 1.1.1.1 y S 192.168.1.0/24 via 10.0.12.1'],
      vRoute('ISP', '192.168.0.0/16', '1.1.1.2')],
    checks: net => {
      const back = ['192.168.1.10', '192.168.2.10'].every(ip => { const r = net.routes.ISP.filter(r => inNet(ip, r.net, r.len)).sort((a, b) => b.len - a.len)[0]; return r && r.nh === '1.1.1.2'; });
      return [routeChk(net, 'R1', '0.0.0.0/0', '10.0.12.2', 'Gi0/0', 'hacia R2 (10.0.12.2)'), routeChk(net, 'R2', '0.0.0.0/0', '1.1.1.1', 'Gi0/2', 'hacia el ISP (1.1.1.1)'),
        routeChk(net, 'R2', '192.168.1.0/24', '10.0.12.1', 'Gi0/0', 'hacia la LAN de R1 por 10.0.12.1'),
        [back, 'ISP: ruta de vuelta hacia las LAN de la empresa por R2 (ip route 192.168.0.0 255.255.0.0 1.1.1.2)'],
        pingChk(net, 'PC1', 'SRV', 'a Internet'), pingChk(net, 'PC2', 'SRV', 'a Internet'), pingChk(net, 'PC1', 'PC2')];
    }
  },
  // R1-3: DHCP en los dos routers con un rango limitado por excluded-address
  r1dhcp: {
    endCfg: true,
    devices: {
      R1: { type: 'router', x: 300, y: 130, base: rb('R1', [['gi0/0', '10.0.0.1/30'], ['gi0/1', '172.16.10.254/24']]) },
      R2: { type: 'router', x: 780, y: 130, base: rb('R2', [['gi0/0', '10.0.0.2/30'], ['gi0/1', '172.16.20.254/24']]) },
      SW1: { type: 'switch', x: 300, y: 330 },
      SW2: { type: 'switch', x: 780, y: 330 }
    },
    hosts: {
      PC1: { kind: 'pc', x: 160, y: 520, at: ['SW1', 'Fa0/1'], dhcp: true, range: ['172.16.10.100', '172.16.10.149'], gw: '172.16.10.254', dns: '172.16.20.10' },
      PC2: { kind: 'pc', x: 440, y: 520, at: ['SW1', 'Fa0/2'], dhcp: true, range: ['172.16.10.100', '172.16.10.149'], gw: '172.16.10.254', dns: '172.16.20.10' },
      PC3: { kind: 'pc', x: 680, y: 520, at: ['SW2', 'Fa0/2'], dhcp: true, range: ['172.16.20.50', '172.16.20.59'], gw: '172.16.20.254', dns: '172.16.20.10' },
      SRV: { kind: 'server', x: 920, y: 520, at: ['SW2', 'Fa0/1'] }
    },
    links: [['R1', 'Gi0/1', 'SW1', 'Gi0/1'], ['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R2', 'Gi0/1', 'SW2', 'Gi0/1']],
    labels: [[540, 100, 'Gi · 10.0.0.0/30'], [95, 330, '172.16.10.0/24'], [1000, 330, '172.16.20.0/24']],
    traces: [['PC1', 'SRV'], ['PC3', 'PC1'], ['PC2', 'PC3']],
    sol: {
      R1: 'ip dhcp excluded-address 172.16.10.1 172.16.10.99\nip dhcp excluded-address 172.16.10.150 172.16.10.254\nip dhcp pool LAN10\n network 172.16.10.0 255.255.255.0\n default-router 172.16.10.254\n dns-server 172.16.20.10\nip route 172.16.20.0 255.255.255.0 10.0.0.2',
      R2: 'ip dhcp excluded-address 172.16.20.1 172.16.20.49\nip dhcp excluded-address 172.16.20.60 172.16.20.254\nip dhcp pool LAN20\n network 172.16.20.0 255.255.255.0\n default-router 172.16.20.254\n dns-server 172.16.20.10\nip route 172.16.10.0 255.255.255.0 10.0.0.1',
      PC1: 'dhcp', PC2: 'dhcp', PC3: 'dhcp', SRV: pcCfg('172.16.20.10/24', '172.16.20.254')
    },
    missions: [
      { t: 'Nombre e IP de los routers', m: /^R\d: (hostname|IP y no shutdown)/, k: K_IP('R\\d'), d: 'En R1 y R2: hostname y la IP de cada interfaz con no shutdown. La puerta de enlace de cada LAN es la .254.' },
      { t: 'Servidor con IP estática', m: /^(SRV): IP/, g: /^(SRV)$/, f: 'ip', d: 'El servidor no usa DHCP: IP 172.16.20.10/24 y gateway 172.16.20.254. Es la dirección que los pool darán como DNS.' },
      { t: 'DHCP en R1: de .100 a .149', m: /^(R1: (pool|excluded)|PC[12]: recibe)/, k: kx('R1', 'ip dhcp'), g: /^PC[12]$/, f: 'ip', d: 'R1 reparte IP a su LAN, pero solo de la .100 a la .149: excluye el resto (también la .254 del router). El pool da la puerta de enlace y el DNS. En PC1 y PC2 elige DHCP y comprueba con ipconfig en el símbolo del sistema.' },
      { t: 'DHCP en R2: de .50 a .59', m: /^(R2: (pool|excluded)|PC3: recibe)/, k: kx('R2', 'ip dhcp'), g: /^PC3$/, f: 'ip', d: 'R2 hace lo mismo en su LAN con el rango .50 – .59. El servidor (.10) queda fuera del rango.' },
      { t: 'Rutas estáticas', m: /^R\d: (ruta|sin ruta)/, k: kx('R\\d', 'ip route'), d: 'Cada router necesita una ruta hacia la LAN del otro.' },
      M_PING
    ],
    verify: [['R1', 'show ip dhcp binding', net => (net.leases || []).filter(l => l.server === 'R1').length >= 2, 'las IP dadas a PC1 y PC2 (entre .100 y .149)'],
      ['R2', 'show ip dhcp binding', net => (net.leases || []).some(l => l.server === 'R2'), 'la IP dada a PC3 (entre .50 y .59)'],
      vRoute('R1', '172.16.20.0/24', '10.0.0.2'), vRoute('R2', '172.16.10.0/24', '10.0.0.1')],
    checks: net => [poolChk(net, 'R1', '172.16.10.0/24', '172.16.10.254', '172.16.20.10'), exclChk(net, 'R1', '172.16.10.0/24', '172.16.10.100', '172.16.10.149'),
      poolChk(net, 'R2', '172.16.20.0/24', '172.16.20.254', '172.16.20.10'), exclChk(net, 'R2', '172.16.20.0/24', '172.16.20.50', '172.16.20.59'),
      routeChk(net, 'R1', '172.16.20.0/24', '10.0.0.2', 'Gi0/0'), routeChk(net, 'R2', '172.16.10.0/24', '10.0.0.1', 'Gi0/0'),
      pingChk(net, 'PC1', 'SRV'), pingChk(net, 'PC3', 'PC1'), pingChk(net, 'PC2', 'PC3')]
  },
  // R1-4: punto de acceso configurado en su ventana, portátiles por Wi-Fi y DHCP en el rango .150–.179 (como en el examen)
  r1wifi: {
    endCfg: true,
    devices: {
      R1: { type: 'router', x: 250, y: 130, base: rb('R1', [['gi0/0', '10.10.10.1/30'], ['gi0/1', '172.26.44.254/24']]) },
      R2: { type: 'router', x: 680, y: 130, base: rb('R2', [['gi0/0', '10.10.10.2/30'], ['gi0/1', '172.26.42.254/24']]) },
      SW1: { type: 'switch', x: 250, y: 330 },
      SW2: { type: 'switch', x: 680, y: 330 },
      AP1: { type: 'ap', x: 960, y: 330 }
    },
    hosts: {
      PC0: { kind: 'pc', x: 250, y: 520, at: ['SW1', 'Fa0/1'] },
      PC1: { kind: 'pc', x: 540, y: 520, at: ['SW2', 'Fa0/1'] },
      PC2: { kind: 'pc', x: 760, y: 520, at: ['SW2', 'Fa0/2'] },
      Laptop1: { kind: 'laptop', x: 960, y: 520, at: ['AP1', 'wifi'], dhcp: true, range: ['172.26.42.150', '172.26.42.179'], gw: '172.26.42.254' },
      Laptop2: { kind: 'laptop', x: 1180, y: 470, at: ['AP1', 'wifi'], dhcp: true, range: ['172.26.42.150', '172.26.42.179'], gw: '172.26.42.254' }
    },
    links: [['R1', 'Gi0/1', 'SW1', 'Gi0/1'], ['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R2', 'Gi0/1', 'SW2', 'Gi0/1'], ['SW2', 'Fa0/3', 'AP1', 'Port0']],
    labels: [[465, 100, 'Gi · 10.10.10.0/30'], [60, 330, '172.26.44.0/24'], [930, 120, 'LAN CLIENTES2 · 172.26.42.0/24']],
    traces: [['Laptop1', 'PC0'], ['Laptop2', 'PC1'], ['PC0', 'Laptop2']],
    sol: {
      R1: 'ip route 172.26.42.0 255.255.255.0 10.10.10.2',
      R2: 'ip dhcp excluded-address 172.26.42.1 172.26.42.149\nip dhcp excluded-address 172.26.42.180 172.26.42.254\nip dhcp pool WIFI\n network 172.26.42.0 255.255.255.0\n default-router 172.26.42.254\nip route 172.26.44.0 255.255.255.0 10.10.10.1',
      AP1: 'ssid ASIR-WIFI\nsecurity wpa2\nkey Sanluis123',
      PC0: pcCfg('172.26.44.1/24', '172.26.44.254'), PC1: pcCfg('172.26.42.1/24', '172.26.42.254'), PC2: pcCfg('172.26.42.2/24', '172.26.42.254'),
      Laptop1: 'dhcp\nssid ASIR-WIFI\nsecurity wpa2\nkey Sanluis123', Laptop2: 'dhcp\nssid ASIR-WIFI\nsecurity wpa2\nkey Sanluis123'
    },
    missions: [
      { t: 'Nombre e IP de los routers', m: /^R\d: (hostname|IP y no shutdown)/, k: K_IP('R\\d'), d: 'En R1 y R2: hostname y la IP de cada interfaz con no shutdown. La puerta de enlace de cada LAN es la .254.' },
      { t: 'IP estática de los PC', m: /^(PC\d): IP/, g: /^(PC\d)$/, f: 'ip', d: 'Los PC de sobremesa tienen IP fija (las .1 y .2 quedan fuera del rango DHCP).' },
      { t: 'Punto de acceso y Wi-Fi de los portátiles', m: /^(AP1|Laptop\d): (Wi-Fi|conectado)/, g: /^(AP1|Laptop\d)$/, f: 'wifi', d: 'AP1 (pestaña AP1 → Puerto 1): SSID ASIR-WIFI, WPA2-PSK, clave Sanluis123. En cada portátil (Inalámbrico): el mismo SSID, WPA2-PSK y la misma clave. En Packet Tracer, antes hay que cambiar la tarjeta del portátil por una inalámbrica (WPC300N) con el equipo apagado.' },
      { t: 'DHCP en R2 para los portátiles: de .150 a .179', m: /^(R2: (pool|excluded)|Laptop\d: recibe)/, k: kx('R2', 'ip dhcp'), g: /^Laptop\d$/, f: 'ip', d: 'R2 reparte solo de la .150 a la .179 (excluye 1–149 y 180–254). Los portátiles en DHCP: comprueba con ipconfig que la IP está en el rango.' },
      { t: 'Rutas estáticas', m: /^R\d: (ruta|sin ruta)/, k: kx('R\\d', 'ip route'), d: 'Cada router necesita una ruta hacia la LAN del otro.' },
      M_PING
    ],
    verify: [['R2', 'show ip dhcp binding', net => (net.leases || []).filter(l => l.server === 'R2').length >= 2, 'las IP dadas a Laptop1 y Laptop2 (entre .150 y .179)'],
      vRoute('R1', '172.26.42.0/24', '10.10.10.2'), vRoute('R2', '172.26.44.0/24', '10.10.10.1')],
    checks: net => [poolChk(net, 'R2', '172.26.42.0/24', '172.26.42.254'), exclChk(net, 'R2', '172.26.42.0/24', '172.26.42.150', '172.26.42.179'),
      routeChk(net, 'R1', '172.26.42.0/24', '10.10.10.2', 'Gi0/0'), routeChk(net, 'R2', '172.26.44.0/24', '10.10.10.1', 'Gi0/0'),
      pingChk(net, 'Laptop1', 'PC0', 'Wi-Fi → otra LAN'), pingChk(net, 'Laptop2', 'PC1', 'Wi-Fi → cable, misma LAN'), pingChk(net, 'PC0', 'Laptop2')]
  },
  // R1-5: gestión remota: Telnet al switch 2960 (SVI y default-gateway) y SSH a un router lejano; enable secret
  r1remoto: {
    endCfg: true,
    devices: {
      R1: { type: 'router', x: 230, y: 130, base: rb('R1', [['gi0/0', '10.0.12.1/30'], ['gi0/1', '192.168.1.254/24']]) },
      R2: { type: 'router', x: 590, y: 130, base: rb('R2', [['gi0/0', '10.0.12.2/30'], ['gi0/1', '10.0.23.1/30']]) },
      R3: { type: 'router', x: 950, y: 130, base: rb('R3', [['gi0/0', '10.0.23.2/30'], ['gi0/1', '192.168.3.254/24']]) },
      SW1: { type: 'switch', x: 230, y: 330 },
      SW3: { type: 'switch', x: 950, y: 330, base: rb('SW3', [['vlan 1', '192.168.3.253/24']]) }
    },
    hosts: {
      PC1: { kind: 'pc', x: 100, y: 520, at: ['SW1', 'Fa0/1'] },
      Laptop0: { kind: 'laptop', x: 360, y: 520, at: ['SW1', 'Fa0/2'] },
      SRV: { kind: 'server', x: 950, y: 520, at: ['SW3', 'Fa0/2'] }
    },
    links: [['R1', 'Gi0/1', 'SW1', 'Gi0/1'], ['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R2', 'Gi0/1', 'R3', 'Gi0/0'], ['R3', 'Gi0/1', 'SW3', 'Gi0/1']],
    labels: [[410, 100, 'Gi · 10.0.12.0/30'], [770, 100, 'Gi · 10.0.23.0/30'], [45, 330, '192.168.1.0/24'], [1150, 330, '192.168.3.0/24']],
    traces: [['PC1', 'SRV'], ['Laptop0', 'SRV']],
    sol: {
      R1: 'ip route 0.0.0.0 0.0.0.0 10.0.12.2',
      R2: 'ip route 192.168.1.0 255.255.255.0 10.0.12.1\nip route 192.168.3.0 255.255.255.0 10.0.23.2',
      R3: 'ip route 0.0.0.0 0.0.0.0 10.0.23.1\nenable secret enable\nip domain-name alumno.com\ncrypto key generate rsa modulus 1024\nusername ssh-user secret Sanluis123\nip ssh version 2\nline vty 0 4\n login local\n transport input ssh',
      SW3: 'ip default-gateway 192.168.3.254\nenable secret enable\nusername telnet-user secret Sanluis123\nline vty 0 4\n password telnet\n login local\n transport input telnet',
      PC1: pcCfg('192.168.1.10/24', '192.168.1.254'), Laptop0: pcCfg('192.168.1.11/24', '192.168.1.254'), SRV: pcCfg('192.168.3.10/24', '192.168.3.254')
    },
    missions: [
      M_RED('R1, R2, R3 y SW3 (el switch lleva la IP en interface vlan 1 y su ip default-gateway: un 2960 no enruta y sin ella no responde a otra red)'),
      { t: 'IP de los PC y del servidor', m: /^(PC\d|Laptop\d|SRV): IP/, g: /^(PC\d|Laptop\d|SRV)$/, f: 'ip', d: 'IP estática, máscara y puerta de enlace (.254 en cada LAN).' },
      { t: 'Rutas: por defecto en las puntas, estáticas en el centro', m: /^R\d: (ruta|sin ruta)/, k: kx('R\\d', 'ip route'), d: 'R1 y R3 salen por R2 con una ruta por defecto. R2 no tiene ruta por defecto: necesita una ruta estática hacia cada LAN.' },
      { t: 'Telnet al switch SW3', m: /^(SW3: (enable|usuario)|Telnet)/, k: kx('SW3', 'enable secret', 'username', 'line vty'), d: 'enable secret y las vty con usuario local y Telnet. Prueba desde PC1 (símbolo del sistema): telnet 192.168.3.253.' },
      { t: 'SSH en R3: dominio y claves RSA', m: /^R3: (enable|dominio)/, k: kx('R3', 'enable secret', 'ip domain-name', 'crypto key', 'ip ssh'), d: 'SSH cifra la sesión: necesita hostname, dominio y claves RSA de 1024 bits (por eso el dominio va antes de crypto key). Además, enable secret.' },
      { t: 'SSH en R3: usuario y líneas vty', m: /^(R3: (usuario|solo)|SSH|R3 rechaza)/, k: kx('R3', 'username', 'line vty'), d: 'Un usuario local y las vty con login local y solo SSH. Prueba desde PC1: ssh -l ssh-user 10.0.23.2 (Telnet debe fallar).' },
      M_PING
    ],
    verify: [['R2', 'show ip route', net => sroute(net, 'R2', '192.168.1.0/24', '10.0.12.1') && sroute(net, 'R2', '192.168.3.0/24', '10.0.23.2') && !net.routes.R2.some(r => r.len === 0), 'S 192.168.1.0/24 y S 192.168.3.0/24, sin ruta por defecto'],
      ['R3', 'show ip ssh', net => net.D.R3.cfg.rsa >= 768 && net.D.R3.cfg.sshVer === 2, 'SSH Enabled - version 2.0'],
      ['SW3', 'show ip interface brief', net => net.D.SW3.l3.some(i => i.name === 'Vlan1'), 'Vlan1 192.168.3.253 up/up']],
    checks: net => [routeChk(net, 'R1', '0.0.0.0/0', '10.0.12.2', 'Gi0/0'), routeChk(net, 'R3', '0.0.0.0/0', '10.0.23.1', 'Gi0/0'),
      routeChk(net, 'R2', '192.168.1.0/24', '10.0.12.1', 'Gi0/0'), routeChk(net, 'R2', '192.168.3.0/24', '10.0.23.2', 'Gi0/1'),
      [net.D.R2.cfg.statics.length > 0 && !net.D.R2.cfg.statics.some(s => s.len === 0), 'R2: sin ruta por defecto (solo rutas estáticas concretas)'],
      [net.D.SW3.cfg.defGw === '192.168.3.254', 'SW3: ip default-gateway 192.168.3.254'],
      enableChk(net, ['SW3'], 'enable'), ...telnetChks(net, 'SW3', 'telnet-user'),
      remoteChk(net, 'telnet', 'PC1', '192.168.3.253', 'SW3', 'telnet-user', 'Sanluis123'), remoteChk(net, 'telnet', 'Laptop0', '192.168.3.253', 'SW3', 'telnet-user', 'Sanluis123'),
      enableChk(net, ['R3'], 'enable'), ...sshChks(net, 'R3', 'alumno.com', 1024, 'ssh-user'),
      remoteChk(net, 'ssh', 'PC1', '10.0.23.2', 'R3', 'ssh-user', 'Sanluis123'), remoteChk(net, 'ssh', 'Laptop0', '10.0.23.2', 'R3', 'ssh-user', 'Sanluis123'),
      [!!vtyOpen(net, 'PC1', '10.0.23.2', 'telnet').err && !!net.D.R3.cfg.lines.vty, 'R3 rechaza Telnet (con transport input ssh solo se entra por SSH)'],
      pingChk(net, 'PC1', 'SRV'), pingChk(net, 'Laptop0', 'SRV')]
  },
  // R1-6: LAN de servidores con tres switches en triángulo: STP (SW3 raíz), DNS y servidores web
  r1stp: {
    endCfg: true,
    devices: {
      R1: { type: 'router', x: 160, y: 130, base: rb('R1', [['gi0/0', '10.0.0.1/30'], ['gi0/1', '192.168.1.254/24']]) },
      R2: { type: 'router', x: 520, y: 130, base: rb('R2', [['gi0/0', '10.0.0.2/30'], ['gi0/1', '172.16.200.254/24']]) },
      SW4: { type: 'switch', x: 160, y: 330, base: rb('SW4') },
      SW3: { type: 'switch', x: 780, y: 300, mac: '000D.BD33.3333', base: rb('SW3', [['vlan 1', '172.16.200.253/24']]) },
      SW1: { type: 'switch', x: 640, y: 520, mac: '0001.4311.1111', base: rb('SW1') },
      SW2: { type: 'switch', x: 960, y: 520, mac: '0001.4322.2222', base: rb('SW2') }
    },
    hosts: {
      PC1: { kind: 'pc', x: 160, y: 510, at: ['SW4', 'Fa0/1'] },
      PC0: { kind: 'pc', x: 1060, y: 190, at: ['SW3', 'Fa0/2'] },
      WEB1: { kind: 'server', x: 1110, y: 360, at: ['SW3', 'Fa0/3'] },
      WEB2: { kind: 'server', x: 640, y: 700, at: ['SW1', 'Fa0/1'] },
      DNS: { kind: 'server', x: 960, y: 700, at: ['SW2', 'Fa0/1'] }
    },
    links: [['R1', 'Gi0/1', 'SW4', 'Gi0/1'], ['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R2', 'Gi0/1', 'SW3', 'Fa0/1'],
      ['SW3', 'Gi0/1', 'SW1', 'Gi0/1'], ['SW3', 'Gi0/2', 'SW2', 'Gi0/1'], ['SW1', 'Gi0/2', 'SW2', 'Gi0/2']],
    labels: [[340, 100, 'Gi · 10.0.0.0/30'], [-10, 330, '192.168.1.0/24'], [1180, 560, 'LAN SERVIDORES · 172.16.200.0/24']],
    traces: [['PC1', 'DNS'], ['PC1', 'WEB2'], ['PC0', 'DNS']],
    sol: {
      R1: 'ip route 172.16.200.0 255.255.255.0 10.0.0.2',
      R2: 'ip route 192.168.1.0 255.255.255.0 10.0.0.1',
      SW3: 'ip default-gateway 172.16.200.254\nspanning-tree vlan 1 root primary',
      PC1: pcCfg('192.168.1.10/24', '192.168.1.254', '172.16.200.12'), PC0: pcCfg('172.16.200.1/24', '172.16.200.254', '172.16.200.12'),
      WEB1: pcCfg('172.16.200.10/24', '172.16.200.254', '172.16.200.12', 'index WEB1 de alumno'),
      WEB2: pcCfg('172.16.200.11/24', '172.16.200.254', '172.16.200.12', 'index WEB2 de alumno'),
      DNS: pcCfg('172.16.200.12/24', '172.16.200.254', '172.16.200.12', 'dns-service on\nrecord web1.alumno.com 172.16.200.10\nrecord web2.alumno.com 172.16.200.11\nrecord r2.alumno.com 10.0.0.2\nrecord sw3.alumno.com 172.16.200.253')
    },
    missions: [
      M_RED('R1, R2 y los cuatro switches (SW3 lleva la IP de gestión en interface vlan 1 y su ip default-gateway)'),
      { t: 'IP, gateway y DNS de PC y servidores', m: /^(PC\d|WEB\d|DNS): IP/, g: /^(PC\d|WEB\d|DNS)$/, f: 'ip', d: 'Todos con IP estática, puerta de enlace .254 de su LAN y servidor DNS 172.16.200.12.' },
      { t: 'Rutas estáticas', m: /^R\d: (ruta|sin ruta)/, k: kx('R\\d', 'ip route'), d: 'Cada router necesita una ruta hacia la LAN del otro.' },
      { t: 'STP: SW3 switch raíz', m: /^SW3: raíz/, k: kx('SW3', 'spanning-tree vlan'), d: 'Los tres switches forman un bucle: STP bloquea un puerto. Sin configurar, la raíz es el switch de MAC más baja (SW1). Haz raíz a SW3 por comando y mira cómo cambia el recorrido del ping.' },
      { t: 'Servidores web', m: /^WEB\d: index/, g: /^WEB\d$/, f: 'srv', d: 'WEB1 y WEB2: en Servicios → HTTP, el index.html con «WEB1 de alumno» y «WEB2 de alumno».' },
      { t: 'Servidor DNS', m: /^(DNS: |PC1: (nslookup|navegador))/, g: /^DNS$/, f: 'srv', d: 'DNS: activa el servicio y crea los registros A de web1, web2, r2 (IP del enlace) y sw3 en alumno.com. Prueba desde PC1: nslookup web1.alumno.com y el navegador con http://web2.alumno.com.' },
      M_PING
    ],
    verify: [['SW3', 'show spanning-tree', net => net.stp(1).root.SW3 === 'SW3', 'This bridge is the root (Root ID = Bridge ID)'],
      ['SW2', 'show spanning-tree', net => net.stp(1).roles['SW2|Gi0/2'] === 'Altn', 'Gi0/2 Altn BLK: el enlace SW1–SW2 queda bloqueado'],
      vRoute('R1', '172.16.200.0/24', '10.0.0.2')],
    checks: net => {
      return [routeChk(net, 'R1', '172.16.200.0/24', '10.0.0.2', 'Gi0/0'), routeChk(net, 'R2', '192.168.1.0/24', '10.0.0.1', 'Gi0/0'),
        [net.D.SW3.cfg.defGw === '172.16.200.254', 'SW3: ip default-gateway 172.16.200.254'],
        stpRootChk(net, 'SW3', 1),
        webChk(net, 'WEB1', 'WEB1 de alumno'), webChk(net, 'WEB2', 'WEB2 de alumno'),
        dnsChk(net, 'DNS', [['web1.alumno.com', '172.16.200.10'], ['web2.alumno.com', '172.16.200.11'], ['r2.alumno.com', '10.0.0.2'], ['sw3.alumno.com', '172.16.200.253']]),
        nsChk(net, 'PC1', 'web1.alumno.com', '172.16.200.10'), webGetChk(net, 'PC1', 'web2.alumno.com', 'WEB2 de alumno'),
        pingChk(net, 'PC1', 'DNS'), pingChk(net, 'PC1', 'WEB2'), pingChk(net, 'PC0', 'DNS', 'dentro de la LAN, por STP')];
    }
  },
  // R1-7: estrella de enlaces serie con PPP y CHAP; R2 es el DCE y no tiene ruta por defecto
  r1ppp: {
    endCfg: true,
    dce: ['R2|Se0/0/0', 'R2|Se0/0/1', 'R2|Se0/1/0'],
    devices: {
      R4: { type: 'router', x: 620, y: 40, base: rb('R4', [['s0/0/0', '1.1.1.1/30'], ['gi0/0', '8.8.8.1/24']]) },
      R1: { type: 'router', x: 240, y: 250, base: rb('R1', [['s0/0/0', '10.1.12.1/30'], ['gi0/0', '172.26.44.254/24']]) },
      R2: { type: 'router', x: 620, y: 300, base: rb('R2', [['s0/0/0', '10.1.12.2/30'], ['s0/0/1', '10.1.23.1/30'], ['s0/1/0', '1.1.1.2/30']]) },
      R3: { type: 'router', x: 1000, y: 250, base: rb('R3', [['s0/0/0', '10.1.23.2/30'], ['gi0/0', '172.16.200.254/24']]) },
      SW1: { type: 'switch', x: 240, y: 450 },
      SW3: { type: 'switch', x: 1000, y: 450 }
    },
    hosts: {
      PC1: { kind: 'pc', x: 240, y: 620, at: ['SW1', 'Fa0/1'] },
      SRV: { kind: 'server', x: 1000, y: 620, at: ['SW3', 'Fa0/1'] },
      INET: { kind: 'server', x: 960, y: 40, at: ['R4', 'Gi0/0'] }
    },
    links: [['R1', 'Se0/0/0', 'R2', 'Se0/0/0'], ['R2', 'Se0/0/1', 'R3', 'Se0/0/0'], ['R2', 'Se0/1/0', 'R4', 'Se0/0/0'],
      ['R1', 'Gi0/0', 'SW1', 'Gi0/1'], ['R3', 'Gi0/0', 'SW3', 'Gi0/1']],
    labels: [[400, 330, 'Serie · 10.1.12.0/30'], [840, 330, 'Serie · 10.1.23.0/30'], [470, 160, 'Serie · 1.1.1.0/30'],
      [60, 450, '172.26.44.0/24'], [1190, 450, '172.16.200.0/24'], [960, 140, 'Internet · 8.8.8.0/24']],
    traces: [['PC1', 'SRV'], ['PC1', 'INET'], ['SRV', 'INET']],
    sol: (() => {
      const ppp = ports => 'username ppp-user password ppp1asir\n' + ports.map(p => `interface ${p}${p.clock ? '\n clock rate 64000' : ''}\n encapsulation ppp\n ppp authentication chap\n ppp chap hostname ppp-user`).join('\n');
      const dce = p => Object.assign(new String(p), { clock: true });
      return {
        R1: ppp(['s0/0/0']) + '\nip route 0.0.0.0 0.0.0.0 10.1.12.2',
        R2: ppp([dce('s0/0/0'), dce('s0/0/1'), dce('s0/1/0')]) + '\nip route 172.26.44.0 255.255.255.0 10.1.12.1\nip route 172.16.200.0 255.255.255.0 10.1.23.2\nip route 8.8.8.0 255.255.255.0 1.1.1.1',
        R3: ppp(['s0/0/0']) + '\nip route 0.0.0.0 0.0.0.0 10.1.23.1',
        R4: ppp(['s0/0/0']) + '\nip route 0.0.0.0 0.0.0.0 1.1.1.2',
        PC1: pcCfg('172.26.44.10/24', '172.26.44.254'), SRV: pcCfg('172.16.200.10/24', '172.16.200.254'), INET: pcCfg('8.8.8.8/24', '8.8.8.1')
      };
    })(),
    missions: [
      M_RED('los cuatro routers (también los serie)'),
      { t: 'IP de los equipos finales', m: /^(PC\d|SRV|INET): IP/, g: /^(PC\d|SRV|INET)$/, f: 'ip', d: 'IP estática, máscara y puerta de enlace en PC1, SRV e INET.' },
      { t: 'R2 es el DCE: reloj de los enlaces serie', m: /^R2: clock/, k: kx('R2', 'interface Serial\\S+ > clock rate'), d: 'En un enlace serie, el extremo DCE marca el sincronismo. Sin clock rate en R2, el protocolo de los tres serie queda caído.' },
      { t: 'PPP con CHAP: enlace R1–R2', m: /^PPP R1–R2/, k: /^(?:R[12]: (?:username ppp|interface Serial0\/0\/0 > (?:encapsulation|ppp)))/, d: 'En los dos extremos de cada serie: encapsulation ppp y ppp authentication chap. Usuario PPP ppp-user con contraseña ppp1asir: cada router se presenta como ppp-user (ppp chap hostname) y tiene ese usuario. Si un lado no coincide, el enlace cae: compruébalo con show interfaces serial.' },
      { t: 'PPP con CHAP: enlaces R2–R3 y R2–R4', m: /^PPP R2–R[34]/, k: /^(?:R2: interface Serial0\/(?:0\/1|1\/0) > (?:encapsulation|ppp)|R[34]: (?:username ppp|interface Serial0\/0\/0 > (?:encapsulation|ppp)))/, d: 'Lo mismo en los otros dos serie de R2 y en R3 y R4.' },
      { t: 'R1, R3 y R4: ruta por defecto', m: /^R[134]: (ruta|sin ruta)/, k: kx('R[134]', 'ip route'), d: 'Los routers de las puntas (R1, R3 y R4, que hace de Internet) salen por R2 con una ruta por defecto.' },
      { t: 'R2: una ruta estática a cada red', m: /^R2: (ruta|sin ruta)/, k: kx('R2', 'ip route'), d: 'Como en el examen: R2 no puede tener ruta por defecto. Necesita una ruta estática hacia cada LAN que no tiene conectada.' },
      M_PING
    ],
    verify: [['R2', 'show interfaces serial 0/0/0', net => net.serial['R2|Se0/0/0'] === 'up' && (net.D.R2.cfg.ifs['Se0/0/0'] || {}).encapS === 'ppp', 'Encapsulation PPP, LCP Open (enlace con R1 levantado)'],
      ['R2', 'show controllers serial 0/0/0', net => +(net.D.R2.cfg.ifs['Se0/0/0'] || {}).clock > 0, 'DCE V.35, clock rate 64000'],
      ['R2', 'show ip route', net => ['172.26.44.0/24', '172.16.200.0/24', '8.8.8.0/24'].every(x => net.routes.R2.some(r => r.t === 'S' && `${n2ip(r.net)}/${r.len}` === x)) && !net.routes.R2.some(r => r.len === 0), 'S hacia 172.26.44.0, 172.16.200.0 y 8.8.8.0, sin S*']],
    checks: net => [clockChk(net, 'R2', ['Se0/0/0', 'Se0/0/1', 'Se0/1/0']),
      pppChk(net, 'R1', 'Se0/0/0', 'R2', 'Se0/0/0'), pppChk(net, 'R2', 'Se0/0/1', 'R3', 'Se0/0/0'), pppChk(net, 'R2', 'Se0/1/0', 'R4', 'Se0/0/0'),
      routeChk(net, 'R1', '0.0.0.0/0', '10.1.12.2', 'Se0/0/0'), routeChk(net, 'R3', '0.0.0.0/0', '10.1.23.1', 'Se0/0/0'), routeChk(net, 'R4', '0.0.0.0/0', '1.1.1.2', 'Se0/0/0'),
      routeChk(net, 'R2', '172.26.44.0/24', '10.1.12.1', 'Se0/0/0'), routeChk(net, 'R2', '172.16.200.0/24', '10.1.23.2', 'Se0/0/1'), routeChk(net, 'R2', '8.8.8.0/24', '1.1.1.1', 'Se0/1/0'),
      [net.D.R2.cfg.statics.length > 0 && !net.D.R2.cfg.statics.some(s => s.len === 0), 'R2: sin ruta por defecto (lo pide el examen)'],
      pingChk(net, 'PC1', 'SRV'), pingChk(net, 'PC1', 'INET', 'a Internet'), pingChk(net, 'SRV', 'INET', 'a Internet')]
  },
  // R1-2B: triángulo de tres routers con una LAN cada uno; rutas estáticas a cada LAN y rutas flotantes de respaldo (distancia 5)
  r1rutas2: {
    endCfg: true,
    devices: {
      R1: { type: 'router', x: 220, y: 130, base: rb('R1', [['gi0/0', '10.0.12.1/30'], ['gi0/1', '10.0.13.1/30'], ['gi0/2', '192.168.1.254/24']]) },
      R2: { type: 'router', x: 780, y: 130, base: rb('R2', [['gi0/0', '10.0.12.2/30'], ['gi0/1', '10.0.23.1/30'], ['gi0/2', '192.168.2.254/24']]) },
      R3: { type: 'router', x: 500, y: 420, base: rb('R3', [['gi0/0', '10.0.13.2/30'], ['gi0/1', '10.0.23.2/30'], ['gi0/2', '192.168.3.254/24']]) }
    },
    hosts: { PC1: { kind: 'pc', x: 40, y: 330, at: ['R1', 'Gi0/2'] }, PC2: { kind: 'pc', x: 960, y: 330, at: ['R2', 'Gi0/2'] }, PC3: { kind: 'pc', x: 500, y: 620, at: ['R3', 'Gi0/2'] } },
    links: [['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R1', 'Gi0/1', 'R3', 'Gi0/0'], ['R2', 'Gi0/1', 'R3', 'Gi0/1']],
    labels: [[500, 100, 'Gi · 10.0.12.0/30'], [250, 300, 'Gi · 10.0.13.0/30'], [750, 300, 'Gi · 10.0.23.0/30']],
    traces: [['PC1', 'PC3'], ['PC2', 'PC1'], ['PC3', 'PC2']],
    sol: {
      R1: 'ip route 192.168.2.0 255.255.255.0 10.0.12.2\nip route 192.168.3.0 255.255.255.0 10.0.13.2\nip route 192.168.3.0 255.255.255.0 10.0.12.2 5',
      R2: 'ip route 192.168.1.0 255.255.255.0 10.0.12.1\nip route 192.168.3.0 255.255.255.0 10.0.23.2',
      R3: 'ip route 192.168.1.0 255.255.255.0 10.0.13.1\nip route 192.168.2.0 255.255.255.0 10.0.23.1\nip route 192.168.1.0 255.255.255.0 10.0.23.1 5',
      PC1: pcCfg('192.168.1.10/24', '192.168.1.254'), PC2: pcCfg('192.168.2.10/24', '192.168.2.254'), PC3: pcCfg('192.168.3.10/24', '192.168.3.254')
    },
    missions: [
      { t: 'Nombre e IP de los routers', m: /^R\d: (hostname|IP y no shutdown)/, k: K_IP('R\\d'), d: 'Los tres routers empiezan vacíos: hostname y la IP de sus tres interfaces con no shutdown. La puerta de enlace de cada LAN es la .254.' },
      { t: 'IP de los PC', m: /^PC\d: IP/, g: /^PC\d$/, f: 'ip', d: 'Configuración IP estática en cada PC: IP, máscara y puerta de enlace.' },
      { t: 'Rutas estáticas por el camino directo', m: /^R\d: ruta estática/, k: kx('R\\d', 'ip route \\S+ \\S+ \\S+$'), d: 'Cada router necesita una ruta hacia cada LAN que no tiene conectada (dos por router), por el router vecino que la tiene.' },
      { t: 'Rutas flotantes de respaldo', m: /^R\d: ruta flotante/, k: kx('R[13]', 'ip route \\S+ \\S+ \\S+ \\d+$'), d: 'Si cae el enlace R1–R3, que el tráfico entre LAN1 y LAN3 dé la vuelta por R2. En R1 hacia LAN3 y en R3 hacia LAN1: una segunda ruta por R2 con distancia administrativa 5. No se usa mientras la principal (distancia 1) funcione.' },
      M_PING
    ],
    verify: [['R1', 'show ip route', net => sroute(net, 'R1', '192.168.3.0/24', '10.0.13.2') && sroute(net, 'R1', '192.168.2.0/24', '10.0.12.2'), 'S 192.168.2.0/24 via 10.0.12.2 y S 192.168.3.0/24 via 10.0.13.2 (la flotante no aparece)'],
      ['R1', 'show running-config', net => !!floatOf(net, 'R1', '192.168.3.0', '10.0.12.2'), 'ip route 192.168.3.0 255.255.255.0 10.0.12.2 5']],
    checks: net => [routeChk(net, 'R1', '192.168.2.0/24', '10.0.12.2', 'Gi0/0'), routeChk(net, 'R1', '192.168.3.0/24', '10.0.13.2', 'Gi0/1'),
      routeChk(net, 'R2', '192.168.1.0/24', '10.0.12.1', 'Gi0/0'), routeChk(net, 'R2', '192.168.3.0/24', '10.0.23.2', 'Gi0/1'),
      routeChk(net, 'R3', '192.168.1.0/24', '10.0.13.1', 'Gi0/0'), routeChk(net, 'R3', '192.168.2.0/24', '10.0.23.1', 'Gi0/1'),
      [!!floatOf(net, 'R1', '192.168.3.0', '10.0.12.2'), 'R1: ruta flotante a 192.168.3.0/24 por R2 (10.0.12.2) con distancia mayor que 1 (p. ej. 5)'],
      [!!floatOf(net, 'R3', '192.168.1.0', '10.0.23.1'), 'R3: ruta flotante a 192.168.1.0/24 por R2 (10.0.23.1) con distancia mayor que 1 (p. ej. 5)'],
      pingChk(net, 'PC1', 'PC3', 'por el enlace directo R1–R3'), pingChk(net, 'PC2', 'PC1'), pingChk(net, 'PC3', 'PC2')]
  },
  // R1-3B: un solo servidor DHCP (R2) para las dos LAN; R1 reenvía las peticiones de su LAN con ip helper-address
  r1dhcp2: {
    endCfg: true,
    devices: {
      R1: { type: 'router', x: 300, y: 130, base: rb('R1', [['gi0/0', '10.0.0.1/30'], ['gi0/1', '192.168.10.254/24']]) },
      R2: { type: 'router', x: 780, y: 130, base: rb('R2', [['gi0/0', '10.0.0.2/30'], ['gi0/1', '192.168.20.254/24']]) },
      SW1: { type: 'switch', x: 300, y: 330 }, SW2: { type: 'switch', x: 780, y: 330 }
    },
    hosts: {
      PC1: { kind: 'pc', x: 160, y: 520, at: ['SW1', 'Fa0/1'], dhcp: true, range: ['192.168.10.50', '192.168.10.99'], gw: '192.168.10.254', dns: '192.168.20.10' },
      PC2: { kind: 'pc', x: 440, y: 520, at: ['SW1', 'Fa0/2'], dhcp: true, range: ['192.168.10.50', '192.168.10.99'], gw: '192.168.10.254', dns: '192.168.20.10' },
      PC3: { kind: 'pc', x: 680, y: 520, at: ['SW2', 'Fa0/1'], dhcp: true, range: ['192.168.20.50', '192.168.20.99'], gw: '192.168.20.254', dns: '192.168.20.10' },
      SRV: { kind: 'server', x: 920, y: 520, at: ['SW2', 'Fa0/2'] }
    },
    links: [['R1', 'Gi0/1', 'SW1', 'Gi0/1'], ['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R2', 'Gi0/1', 'SW2', 'Gi0/1']],
    labels: [[540, 100, 'Gi · 10.0.0.0/30'], [95, 330, '192.168.10.0/24'], [1000, 330, '192.168.20.0/24']],
    traces: [['PC1', 'SRV'], ['PC3', 'PC2']],
    sol: {
      R1: 'interface gi0/1\n ip helper-address 10.0.0.2\nip route 192.168.20.0 255.255.255.0 10.0.0.2',
      R2: [10, 20].map(v => `ip dhcp excluded-address 192.168.${v}.1 192.168.${v}.49\nip dhcp excluded-address 192.168.${v}.100 192.168.${v}.254\nip dhcp pool LAN${v}\n network 192.168.${v}.0 255.255.255.0\n default-router 192.168.${v}.254\n dns-server 192.168.20.10`).join('\n') + '\nip route 192.168.10.0 255.255.255.0 10.0.0.1',
      PC1: 'dhcp', PC2: 'dhcp', PC3: 'dhcp', SRV: pcCfg('192.168.20.10/24', '192.168.20.254')
    },
    missions: [
      { t: 'Nombre e IP de los routers', m: /^R\d: (hostname|IP y no shutdown)/, k: K_IP('R\\d'), d: 'En R1 y R2: hostname y la IP de cada interfaz con no shutdown. La puerta de enlace de cada LAN es la .254.' },
      { t: 'Servidor con IP estática', m: /^SRV: IP/, g: /^SRV$/, f: 'ip', d: 'SRV: 192.168.20.10/24, gateway 192.168.20.254. Será el DNS que repartan los pool.' },
      { t: 'Rutas estáticas', m: /^R\d: ruta/, k: kx('R\\d', 'ip route'), d: 'Cada router, una ruta hacia la LAN del otro. Hacen falta también para el DHCP: R2 responde a la LAN de R1 a través de R1.' },
      { t: 'DHCP en R2 para su LAN: de .50 a .99', m: /^(R2: (pool DHCP de 192\.168\.20|excluded-address para que el pool solo reparta de 192\.168\.20)|PC3: recibe)/, k: kx('R2', 'ip dhcp excluded-address 192\\.168\\.20', 'ip dhcp pool LAN20'), g: /^PC3$/, f: 'ip', d: 'Pool LAN20 con su red, default-router y dns-server 192.168.20.10; excluye todo menos la .50 – .99. PC3 en DHCP.' },
      { t: 'DHCP de la LAN de R1, servido por R2', m: /^(R2: (pool|excluded)|DHCP|PC[12]: recibe)/, k: /^(?:R2: ip dhcp|R1: interface GigabitEthernet0\/1 > ip helper-address)/, g: /^PC[12]$/, f: 'ip', d: 'R2 tiene también el pool de 192.168.10.0/24. El Discover de PC1 es broadcast y no cruza R1: en la Gi0/1 de R1, ip helper-address 10.0.0.2 lo reenvía a R2 como unicast.' },
      M_PING
    ],
    verify: [['R2', 'show ip dhcp binding', net => (net.leases || []).filter(l => l.server === 'R2').length >= 3, 'las IP de PC1, PC2 (192.168.10.x) y PC3 (192.168.20.x)'], vRoute('R2', '192.168.10.0/24', '10.0.0.1')],
    checks: net => { const l = net.hosts.PC1.lease;
      return [poolChk(net, 'R2', '192.168.20.0/24', '192.168.20.254', '192.168.20.10'), exclChk(net, 'R2', '192.168.20.0/24', '192.168.20.50', '192.168.20.99'),
        poolChk(net, 'R2', '192.168.10.0/24', '192.168.10.254', '192.168.20.10'), exclChk(net, 'R2', '192.168.10.0/24', '192.168.10.50', '192.168.10.99'),
        [!!l && l.server === 'R2' && l.relay === 'R1', 'DHCP: PC1 recibe la IP de R2, reenviada por R1 (ip helper-address 10.0.0.2 en Gi0/1)'],
        routeChk(net, 'R1', '192.168.20.0/24', '10.0.0.2', 'Gi0/0'), routeChk(net, 'R2', '192.168.10.0/24', '10.0.0.1', 'Gi0/0'),
        pingChk(net, 'PC1', 'SRV'), pingChk(net, 'PC3', 'PC2')]; }
  },
  // R1-4B: dos redes Wi-Fi en un router: PLANTILLA con WPA2 e INVITADOS abierta, cada una con su pool DHCP (.100–.149)
  r1wifi2: {
    endCfg: true,
    devices: {
      R1: { type: 'router', x: 500, y: 100, base: rb('R1', [['gi0/0', '192.168.50.254/24'], ['gi0/1', '192.168.60.254/24']]) },
      SW1: { type: 'switch', x: 250, y: 280 }, SW2: { type: 'switch', x: 750, y: 280 },
      AP1: { type: 'ap', x: 330, y: 460 }, AP2: { type: 'ap', x: 750, y: 460 }
    },
    hosts: {
      PC0: { kind: 'pc', x: 90, y: 460, at: ['SW1', 'Fa0/1'] },
      Laptop1: { kind: 'laptop', x: 230, y: 640, at: ['AP1', 'wifi'], dhcp: true, range: ['192.168.50.100', '192.168.50.149'], gw: '192.168.50.254' },
      Laptop2: { kind: 'laptop', x: 430, y: 640, at: ['AP1', 'wifi'], dhcp: true, range: ['192.168.50.100', '192.168.50.149'], gw: '192.168.50.254' },
      Laptop3: { kind: 'laptop', x: 750, y: 640, at: ['AP2', 'wifi'], dhcp: true, range: ['192.168.60.100', '192.168.60.149'], gw: '192.168.60.254' }
    },
    links: [['R1', 'Gi0/0', 'SW1', 'Gi0/1'], ['R1', 'Gi0/1', 'SW2', 'Gi0/1'], ['SW1', 'Fa0/3', 'AP1', 'Port0'], ['SW2', 'Fa0/3', 'AP2', 'Port0']],
    labels: [[110, 195, 'PLANTILLA · 192.168.50.0/24'], [900, 195, 'INVITADOS · 192.168.60.0/24']],
    traces: [['Laptop1', 'PC0'], ['Laptop3', 'PC0']],
    sol: {
      R1: [[50, 'PLANTILLA'], [60, 'INVITADOS']].map(([v, n]) => `ip dhcp excluded-address 192.168.${v}.1 192.168.${v}.99\nip dhcp excluded-address 192.168.${v}.150 192.168.${v}.254\nip dhcp pool ${n}\n network 192.168.${v}.0 255.255.255.0\n default-router 192.168.${v}.254`).join('\n'),
      AP1: 'ssid PLANTILLA\nsecurity wpa2\nkey Asir2026!', AP2: 'ssid INVITADOS',
      PC0: pcCfg('192.168.50.10/24', '192.168.50.254'),
      Laptop1: 'dhcp\nssid PLANTILLA\nsecurity wpa2\nkey Asir2026!', Laptop2: 'dhcp\nssid PLANTILLA\nsecurity wpa2\nkey Asir2026!', Laptop3: 'dhcp\nssid INVITADOS'
    },
    missions: [
      { t: 'Nombre e IP del router', m: /^R1: (hostname|IP y no shutdown)/, k: K_IP('R1'), d: 'R1: hostname y la IP .254 de cada LAN con no shutdown.' },
      { t: 'IP estática de PC0', m: /^PC0: IP/, g: /^PC0$/, f: 'ip', d: 'PC0: 192.168.50.10/24, gateway 192.168.50.254 (fuera del rango DHCP).' },
      { t: 'Dos redes Wi-Fi', m: /^(AP\d|Laptop\d): (Wi-Fi|conectado)/, g: /^(AP\d|Laptop\d)$/, f: 'wifi', d: 'AP1: SSID PLANTILLA con WPA2-PSK y clave Asir2026!. AP2: SSID INVITADOS abierta (sin seguridad). Laptop1 y Laptop2 a PLANTILLA y Laptop3 a INVITADOS, con el mismo SSID, seguridad y clave que su AP.' },
      { t: 'Dos pool DHCP en R1: de .100 a .149', m: /^(R1: (pool|excluded)|Laptop\d: recibe)/, k: kx('R1', 'ip dhcp'), g: /^Laptop\d$/, f: 'ip', d: 'Un pool por LAN con su red y su default-router; en cada una, excluye 1–99 y 150–254. R1 elige el pool por la red de la interfaz que recibe la petición. Portátiles en DHCP.' },
      M_PING
    ],
    verify: [['R1', 'show ip dhcp binding', net => (net.leases || []).filter(l => l.server === 'R1').length >= 3, 'las IP de los tres portátiles: dos en 192.168.50.x y una en 192.168.60.x']],
    checks: net => [poolChk(net, 'R1', '192.168.50.0/24', '192.168.50.254'), exclChk(net, 'R1', '192.168.50.0/24', '192.168.50.100', '192.168.50.149'),
      poolChk(net, 'R1', '192.168.60.0/24', '192.168.60.254'), exclChk(net, 'R1', '192.168.60.0/24', '192.168.60.100', '192.168.60.149'),
      pingChk(net, 'Laptop1', 'PC0', 'Wi-Fi → cable, misma LAN'), pingChk(net, 'Laptop3', 'PC0', 'de INVITADOS a PLANTILLA, por R1'), pingChk(net, 'Laptop3', 'Laptop2')]
  },
  // R1-5B: SSH a un switch 2960 (dominio, claves, usuario) y Telnet a un router con contraseña de línea (login, sin usuarios)
  r1remoto2: {
    endCfg: true,
    devices: {
      R1: { type: 'router', x: 300, y: 130, base: rb('R1', [['gi0/0', '10.0.0.1/30'], ['gi0/1', '192.168.1.254/24']]) },
      R2: { type: 'router', x: 780, y: 130, base: rb('R2', [['gi0/0', '10.0.0.2/30'], ['gi0/1', '192.168.2.254/24']]) },
      SW1: { type: 'switch', x: 300, y: 330, base: rb('SW1', [['vlan 1', '192.168.1.253/24']]) },
      SW2: { type: 'switch', x: 780, y: 330 }
    },
    hosts: { PC1: { kind: 'pc', x: 300, y: 520, at: ['SW1', 'Fa0/1'] }, PC2: { kind: 'pc', x: 680, y: 520, at: ['SW2', 'Fa0/1'] }, Laptop0: { kind: 'laptop', x: 900, y: 520, at: ['SW2', 'Fa0/2'] } },
    links: [['R1', 'Gi0/1', 'SW1', 'Gi0/1'], ['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R2', 'Gi0/1', 'SW2', 'Gi0/1']],
    labels: [[540, 100, 'Gi · 10.0.0.0/30'], [95, 330, '192.168.1.0/24'], [1000, 330, '192.168.2.0/24']],
    traces: [['PC2', 'PC1']],
    sol: {
      R1: 'ip route 192.168.2.0 255.255.255.0 10.0.0.2',
      R2: 'ip route 192.168.1.0 255.255.255.0 10.0.0.1\nenable secret enable\nline vty 0 4\n password cisco\n login\n transport input telnet',
      SW1: 'ip default-gateway 192.168.1.254\nenable secret enable\nip domain-name asir.local\ncrypto key generate rsa modulus 1024\nusername admin secret Sanluis123\nip ssh version 2\nline vty 0 4\n login local\n transport input ssh',
      PC1: pcCfg('192.168.1.10/24', '192.168.1.254'), PC2: pcCfg('192.168.2.10/24', '192.168.2.254'), Laptop0: pcCfg('192.168.2.11/24', '192.168.2.254')
    },
    missions: [
      M_RED('R1, R2 y SW1 (SW1: IP de gestión en interface vlan 1 e ip default-gateway 192.168.1.254)'),
      { t: 'IP de los PC', m: /^(PC\d|Laptop\d): IP/, g: /^(PC\d|Laptop\d)$/, f: 'ip', d: 'IP estática, máscara y puerta de enlace (.254 de su LAN).' },
      { t: 'Rutas estáticas', m: /^R\d: ruta/, k: kx('R\\d', 'ip route'), d: 'Cada router, una ruta hacia la LAN del otro. Sin ellas no hay gestión remota desde la otra LAN.' },
      { t: 'SSH en SW1: dominio y claves', m: /^SW1: (enable|dominio)/, k: kx('SW1', 'enable secret', 'ip domain-name', 'crypto key', 'ip ssh'), d: 'Un 2960 también admite SSH: enable secret enable, ip domain-name asir.local y crypto key generate rsa con 1024 bits.' },
      { t: 'SSH en SW1: usuario y vty', m: /^(SW1: (usuario|solo)|SSH|SW1 rechaza)/, k: kx('SW1', 'username', 'line vty'), d: 'username admin secret Sanluis123 y line vty 0 4 con login local y transport input ssh. Prueba desde PC2: ssh -l admin 192.168.1.253.' },
      { t: 'Telnet a R2 con contraseña de línea', m: /^(R2: (enable|line)|Telnet)/, k: kx('R2', 'enable secret', 'line vty'), d: 'Sin usuarios: line vty 0 4 con password cisco y login (sin local), solo Telnet. Prueba desde PC1: telnet 10.0.0.2; pide solo la contraseña.' },
      M_PING
    ],
    verify: [['SW1', 'show ip ssh', net => net.D.SW1.cfg.rsa >= 768 && net.D.SW1.cfg.sshVer === 2, 'SSH Enabled - version 2.0'], ['SW1', 'show ip interface brief', net => net.D.SW1.l3.some(i => i.name === 'Vlan1'), 'Vlan1 192.168.1.253 up/up']],
    checks: net => { const v = net.D.R2.cfg.lines.vty || {}, t = remoteOk(net, 'PC1', '10.0.0.2', 'telnet', '', 'cisco');
      return [routeChk(net, 'R1', '192.168.2.0/24', '10.0.0.2', 'Gi0/0'), routeChk(net, 'R2', '192.168.1.0/24', '10.0.0.1', 'Gi0/0'),
        [net.D.SW1.cfg.defGw === '192.168.1.254', 'SW1: ip default-gateway 192.168.1.254'],
        enableChk(net, ['SW1'], 'enable'), ...sshChks(net, 'SW1', 'asir.local', 1024, 'admin'),
        remoteChk(net, 'ssh', 'PC2', '192.168.1.253', 'SW1', 'admin', 'Sanluis123'), remoteChk(net, 'ssh', 'Laptop0', '192.168.1.253', 'SW1', 'admin', 'Sanluis123'),
        [!!vtyOpen(net, 'PC2', '192.168.1.253', 'telnet').err && !!net.D.SW1.cfg.lines.vty, 'SW1 rechaza Telnet (transport input ssh)'],
        enableChk(net, ['R2'], 'enable'),
        [v.login === 'line' && v.pass === 'cisco' && (v.input || ['all']).some(x => x === 'telnet' || x === 'all'), 'R2: line vty 0 4 con password cisco y login (contraseña de línea, sin usuarios)'],
        [!t, 'Telnet PC1 → R2 (telnet 10.0.0.2 · contraseña cisco)' + (t ? ': ' + t : '')],
        pingChk(net, 'PC2', 'PC1')]; }
  },
  // R1-6B: cuatro switches en cuadrado: SW4 raíz primaria, SW2 raíz secundaria; STP bloquea SW2 Gi0/2. Web y DNS en la LAN
  r1stp2: {
    endCfg: true,
    devices: {
      R1: { type: 'router', x: 500, y: 60, base: rb('R1', [['gi0/0', '172.16.10.254/24'], ['gi0/1', '192.168.1.254/24']]) },
      SW1: { type: 'switch', x: 300, y: 240, mac: '0001.1111.1111', base: rb('SW1') },
      SW2: { type: 'switch', x: 700, y: 240, mac: '0001.2222.2222', base: rb('SW2') },
      SW3: { type: 'switch', x: 700, y: 480, mac: '0001.3333.3333', base: rb('SW3') },
      SW4: { type: 'switch', x: 300, y: 480, mac: '0001.4444.4444', base: rb('SW4', [['vlan 1', '172.16.10.253/24']]) }
    },
    hosts: {
      PC0: { kind: 'pc', x: 850, y: 60, at: ['R1', 'Gi0/1'] },
      PC1: { kind: 'pc', x: 920, y: 240, at: ['SW2', 'Fa0/1'] }, PC2: { kind: 'pc', x: 920, y: 480, at: ['SW3', 'Fa0/1'] },
      WEB: { kind: 'server', x: 180, y: 660, at: ['SW4', 'Fa0/1'] }, DNS: { kind: 'server', x: 420, y: 660, at: ['SW4', 'Fa0/2'] }
    },
    links: [['R1', 'Gi0/0', 'SW1', 'Fa0/24'], ['SW1', 'Gi0/1', 'SW2', 'Gi0/1'], ['SW2', 'Gi0/2', 'SW3', 'Gi0/2'], ['SW3', 'Gi0/1', 'SW4', 'Gi0/1'], ['SW4', 'Gi0/2', 'SW1', 'Gi0/2']],
    labels: [[90, 360, 'LAN SERVIDORES · 172.16.10.0/24']],
    traces: [['PC1', 'WEB'], ['PC0', 'DNS']],
    sol: {
      SW4: 'ip default-gateway 172.16.10.254\nspanning-tree vlan 1 root primary',
      SW2: 'spanning-tree vlan 1 root secondary',
      PC0: pcCfg('192.168.1.10/24', '192.168.1.254', '172.16.10.12'), PC1: pcCfg('172.16.10.1/24', '172.16.10.254', '172.16.10.12'), PC2: pcCfg('172.16.10.2/24', '172.16.10.254', '172.16.10.12'),
      WEB: pcCfg('172.16.10.10/24', '172.16.10.254', '172.16.10.12', 'index Web de alumno'),
      DNS: pcCfg('172.16.10.12/24', '172.16.10.254', '172.16.10.12', 'dns-service on\nrecord www.alumno.com 172.16.10.10\nrecord sw4.alumno.com 172.16.10.253')
    },
    missions: [
      M_RED('R1 y los cuatro switches (SW4: IP de gestión en interface vlan 1 e ip default-gateway)'),
      { t: 'IP, gateway y DNS de PC y servidores', m: /^(PC\d|WEB|DNS): IP/, g: /^(PC\d|WEB|DNS)$/, f: 'ip', d: 'Todos con IP estática, puerta de enlace .254 de su LAN y DNS 172.16.10.12.' },
      { t: 'STP: SW4 raíz primaria', m: /^SW4: raíz/, k: kx('SW4', 'spanning-tree vlan'), d: 'Sin configurar, la raíz es SW1 (MAC más baja). Haz raíz a SW4 con spanning-tree vlan 1 root primary.' },
      { t: 'STP: SW2 raíz secundaria', m: /^(SW2: raíz secundaria|STP: )/, k: kx('SW2', 'spanning-tree vlan'), d: 'Si SW4 cae, la raíz debe ser SW2: spanning-tree vlan 1 root secondary (prioridad 28672). Mira en show spanning-tree de SW2 qué puerto queda bloqueado (Altn).' },
      { t: 'Web y DNS', m: /^(WEB: index|DNS: |PC0: (nslookup|navegador))/, g: /^(WEB|DNS)$/, f: 'srv', d: 'WEB: index.html con «Web de alumno». DNS: servicio activo con www.alumno.com y sw4.alumno.com. Prueba desde PC0 el navegador con http://www.alumno.com.' },
      M_PING
    ],
    verify: [['SW4', 'show spanning-tree', net => net.stp(1).root.SW4 === 'SW4', 'This bridge is the root'], ['SW2', 'show spanning-tree', net => net.stp(1).roles['SW2|Gi0/2'] === 'Altn', 'Gi0/2 Altn BLK y Bridge ID Priority 28673']],
    checks: net => [[net.D.SW4.cfg.defGw === '172.16.10.254', 'SW4: ip default-gateway 172.16.10.254'], stpRootChk(net, 'SW4', 1),
      [net.D.SW2.cfg.stp.prio[1] === 28672, 'SW2: raíz secundaria (spanning-tree vlan 1 root secondary, prioridad 28672)'],
      [net.stp(1).roles['SW2|Gi0/2'] === 'Altn', 'STP: queda bloqueado SW2 Gi0/2 (hacia SW3); el resto de enlaces del cuadrado reenvía'],
      webChk(net, 'WEB', 'Web de alumno'), dnsChk(net, 'DNS', [['www.alumno.com', '172.16.10.10'], ['sw4.alumno.com', '172.16.10.253']]),
      nsChk(net, 'PC0', 'www.alumno.com', '172.16.10.10'), webGetChk(net, 'PC0', 'www.alumno.com', 'Web de alumno'),
      pingChk(net, 'PC1', 'WEB'), pingChk(net, 'PC2', 'PC1'), pingChk(net, 'PC0', 'DNS')]
  },
  // R1-7B: cadena de tres routers: R1–R2 con CHAP usando los hostname (username del vecino) y R2–R3 con PAP
  r1ppp2: {
    endCfg: true,
    dce: ['R2|Se0/0/0', 'R2|Se0/0/1'],
    devices: {
      R1: { type: 'router', x: 200, y: 160, base: rb('R1', [['s0/0/0', '10.2.12.1/30'], ['gi0/0', '192.168.1.254/24']]) },
      R2: { type: 'router', x: 600, y: 160, base: rb('R2', [['s0/0/0', '10.2.12.2/30'], ['s0/0/1', '10.2.23.1/30']]) },
      R3: { type: 'router', x: 1000, y: 160, base: rb('R3', [['s0/0/0', '10.2.23.2/30'], ['gi0/0', '192.168.3.254/24']]) },
      SW1: { type: 'switch', x: 200, y: 360 }, SW3: { type: 'switch', x: 1000, y: 360 }
    },
    hosts: { PC1: { kind: 'pc', x: 200, y: 540, at: ['SW1', 'Fa0/1'] }, SRV: { kind: 'server', x: 1000, y: 540, at: ['SW3', 'Fa0/1'] } },
    links: [['R1', 'Se0/0/0', 'R2', 'Se0/0/0'], ['R2', 'Se0/0/1', 'R3', 'Se0/0/0'], ['R1', 'Gi0/0', 'SW1', 'Gi0/1'], ['R3', 'Gi0/0', 'SW3', 'Gi0/1']],
    labels: [[400, 130, 'Serie CHAP · 10.2.12.0/30'], [800, 130, 'Serie PAP · 10.2.23.0/30'], [20, 360, '192.168.1.0/24'], [1180, 360, '192.168.3.0/24']],
    traces: [['PC1', 'SRV']],
    sol: {
      R1: 'username R2 password cisco\ninterface s0/0/0\n encapsulation ppp\n ppp authentication chap\nip route 0.0.0.0 0.0.0.0 10.2.12.2',
      R2: 'username R1 password cisco\nusername R3 password asir\ninterface s0/0/0\n clock rate 64000\n encapsulation ppp\n ppp authentication chap\ninterface s0/0/1\n clock rate 64000\n encapsulation ppp\n ppp authentication pap\n ppp pap sent-username R2 password asir\nip route 192.168.1.0 255.255.255.0 10.2.12.1\nip route 192.168.3.0 255.255.255.0 10.2.23.2',
      R3: 'username R2 password asir\ninterface s0/0/0\n encapsulation ppp\n ppp authentication pap\n ppp pap sent-username R3 password asir\nip route 0.0.0.0 0.0.0.0 10.2.23.1',
      PC1: pcCfg('192.168.1.10/24', '192.168.1.254'), SRV: pcCfg('192.168.3.10/24', '192.168.3.254')
    },
    missions: [
      M_RED('R1, R2 y R3 (también los serie)'),
      { t: 'IP de PC1 y del servidor', m: /^(PC1|SRV): IP/, g: /^(PC1|SRV)$/, f: 'ip', d: 'IP estática, máscara y puerta de enlace .254.' },
      { t: 'R2 es el DCE de los dos serie', m: /^R2: clock/, k: kx('R2', 'interface Serial\\S+ > clock rate'), d: 'clock rate 64000 en Se0/0/0 y Se0/0/1 de R2.' },
      { t: 'CHAP R1–R2 con los hostname', m: /^PPP R1–R2/, k: /^(?:R1: (?:username R2|interface Serial0\/0\/0 > (?:encapsulation|ppp))|R2: (?:username R1|interface Serial0\/0\/0 > (?:encapsulation|ppp)))/, d: 'Sin ppp chap hostname, cada router se presenta con su hostname: R1 necesita username R2 password cisco y R2, username R1 password cisco (la misma contraseña). encapsulation ppp y ppp authentication chap en los dos.' },
      { t: 'PAP R2–R3', m: /^PAP R2–R3/, k: /^(?:R2: (?:username R3|interface Serial0\/0\/1 > (?:encapsulation|ppp))|R3: (?:username R2|interface Serial0\/0\/0 > (?:encapsulation|ppp)))/, d: 'PAP envía usuario y contraseña en claro: cada extremo, ppp authentication pap, ppp pap sent-username SU_NOMBRE password asir y el username del vecino con esa contraseña.' },
      { t: 'Rutas', m: /^R\d: (ruta|sin ruta)/, k: kx('R\\d', 'ip route'), d: 'R1 y R3 con ruta por defecto hacia R2; R2 con una ruta estática a cada LAN.' },
      M_PING
    ],
    verify: [['R2', 'show interfaces serial 0/0/1', net => net.serial['R2|Se0/0/1'] === 'up', 'Encapsulation PPP, LCP Open (PAP)'], ['R1', 'show ip interface brief', net => net.serial['R1|Se0/0/0'] === 'up', 'Serial0/0/0 up/up']],
    checks: net => { const i = (d, p) => net.D[d].cfg.ifs[p] || {}, pap = (d, p) => i(d, p).encapS === 'ppp' && (i(d, p).ppp || [])[0] === 'pap' && !!i(d, p).papSent, st = net.serial['R2|Se0/0/1'];
      return [clockChk(net, 'R2', ['Se0/0/0', 'Se0/0/1']), pppChk(net, 'R1', 'Se0/0/0', 'R2', 'Se0/0/0'),
        [pap('R2', 'Se0/0/1') && pap('R3', 'Se0/0/0') && st === 'up', 'PAP R2–R3: encapsulation ppp, ppp authentication pap y ppp pap sent-username en los dos extremos, enlace up' + (st !== 'up' ? ` (ahora: ${st})` : '')],
        routeChk(net, 'R1', '0.0.0.0/0', '10.2.12.2', 'Se0/0/0'), routeChk(net, 'R3', '0.0.0.0/0', '10.2.23.1', 'Se0/0/0'),
        routeChk(net, 'R2', '192.168.1.0/24', '10.2.12.1', 'Se0/0/0'), routeChk(net, 'R2', '192.168.3.0/24', '10.2.23.2', 'Se0/0/1'),
        pingChk(net, 'PC1', 'SRV')]; }
  },
  // R1-8: simulacro del examen: la misma estructura que el reto 1 con otras direcciones
  r1examen: {
    endCfg: true,
    dce: ['R2|Se0/0/0', 'R2|Se0/0/1', 'R2|Se0/1/0'],
    devices: {
      R4: { type: 'router', x: 700, y: 40, base: rb('R4', [['s0/0/0', '1.1.1.1/30'], ['gi0/0', '8.8.8.1/24']]) },
      R1: { type: 'router', x: 280, y: 200, base: rb('R1', [['s0/0/0', '10.20.20.1/30'], ['gi0/0', '172.30.44.254/24']]) },
      R2: { type: 'router', x: 700, y: 250, base: rb('R2', [['s0/0/0', '10.20.20.2/30'], ['s0/0/1', '62.62.62.1/30'], ['s0/1/0', '1.1.1.2/30'], ['gi0/0', '172.30.42.254/24']]) },
      R3: { type: 'router', x: 1150, y: 250, base: rb('R3', [['s0/0/0', '62.62.62.2/30'], ['gi0/0', '172.20.200.254/24']]) },
      SW5: { type: 'switch', x: 280, y: 400, base: rb('SW5') },
      SW4: { type: 'switch', x: 700, y: 440, base: rb('SW4') },
      AP1: { type: 'ap', x: 930, y: 540 },
      SW3: { type: 'switch', x: 1330, y: 390, mac: '000D.BD33.3333', base: rb('SW3', [['vlan 1', '172.20.200.253/24']]) },
      SW1: { type: 'switch', x: 1230, y: 580, mac: '0001.4311.1111', base: rb('SW1') },
      SW2: { type: 'switch', x: 1500, y: 580, mac: '0001.4322.2222', base: rb('SW2') }
    },
    hosts: {
      Laptop0: { kind: 'laptop', x: 280, y: 580, at: ['SW5', 'Fa0/1'] },
      PC1: { kind: 'pc', x: 560, y: 620, at: ['SW4', 'Fa0/1'] },
      PC2: { kind: 'pc', x: 760, y: 640, at: ['SW4', 'Fa0/2'] },
      Laptop1: { kind: 'laptop', x: 900, y: 730, at: ['AP1', 'wifi'], dhcp: true, range: ['172.30.42.150', '172.30.42.179'], gw: '172.30.42.254', dns: '172.20.200.12' },
      Laptop2: { kind: 'laptop', x: 1080, y: 700, at: ['AP1', 'wifi'], dhcp: true, range: ['172.30.42.150', '172.30.42.179'], gw: '172.30.42.254', dns: '172.20.200.12' },
      PC0: { kind: 'pc', x: 1560, y: 250, at: ['SW3', 'Fa0/1'] },
      WEB1: { kind: 'server', x: 1600, y: 410, at: ['SW3', 'Fa0/2'] },
      WEB2: { kind: 'server', x: 1230, y: 760, at: ['SW1', 'Fa0/1'] },
      DNS: { kind: 'server', x: 1500, y: 760, at: ['SW2', 'Fa0/1'] },
      INET: { kind: 'server', x: 1030, y: 40, at: ['R4', 'Gi0/0'] }
    },
    links: [['R1', 'Se0/0/0', 'R2', 'Se0/0/0'], ['R2', 'Se0/0/1', 'R3', 'Se0/0/0'], ['R2', 'Se0/1/0', 'R4', 'Se0/0/0'],
      ['R1', 'Gi0/0', 'SW5', 'Gi0/1'], ['R2', 'Gi0/0', 'SW4', 'Gi0/1'], ['SW4', 'Fa0/3', 'AP1', 'Port0'], ['R3', 'Gi0/0', 'SW3', 'Fa0/24'],
      ['SW3', 'Gi0/1', 'SW1', 'Gi0/1'], ['SW3', 'Gi0/2', 'SW2', 'Gi0/1'], ['SW1', 'Gi0/2', 'SW2', 'Gi0/2']],
    labels: [[470, 190, 'Serie · 10.20.20.0/30'], [930, 215, 'Serie · 62.62.62.0/30'], [560, 140, 'Serie · 1.1.1.0/30'],
      [90, 400, 'LAN CLIENTES · 172.30.44.0/24'], [470, 470, 'LAN CLIENTES2 · 172.30.42.0/24'], [1390, 880, 'LAN SERVIDORES · 172.20.200.0/24'], [1030, 140, 'Internet · 8.8.8.0/24']],
    traces: [['Laptop0', 'WEB1'], ['PC1', 'WEB2'], ['Laptop1', 'INET']],
    sol: (() => {
      const ppp = ports => 'enable secret enable\nusername ppp-user password ppp1asir\n' + ports.map(([p, clock]) => `interface ${p}${clock ? '\n clock rate 64000' : ''}\n encapsulation ppp\n ppp authentication chap\n ppp chap hostname ppp-user`).join('\n');
      const srv = (ip, more) => pcCfg(ip + '/24', '172.20.200.254', '172.20.200.12', more);
      return {
        R1: ppp([['s0/0/0']]) + '\nip dhcp excluded-address 172.30.42.1 172.30.42.149\nip dhcp excluded-address 172.30.42.180 172.30.42.254\nip dhcp pool CLIENTES2\n network 172.30.42.0 255.255.255.0\n default-router 172.30.42.254\n dns-server 172.20.200.12\nip route 0.0.0.0 0.0.0.0 10.20.20.2',
        R2: ppp([['s0/0/0', 1], ['s0/0/1', 1], ['s0/1/0', 1]]) + '\ninterface gi0/0\n ip helper-address 10.20.20.1\nip route 172.30.44.0 255.255.255.0 10.20.20.1\nip route 172.20.200.0 255.255.255.0 62.62.62.2\nip route 8.8.8.0 255.255.255.0 1.1.1.1',
        R3: ppp([['s0/0/0']]) + '\nip route 0.0.0.0 0.0.0.0 62.62.62.1\nip domain-name alumno.com\ncrypto key generate rsa modulus 1024\nusername ssh-user secret Sanluis123\nip ssh version 2\nline vty 0 4\n login local\n transport input ssh',
        R4: ppp([['s0/0/0']]) + '\nip route 0.0.0.0 0.0.0.0 1.1.1.2',
        SW3: 'ip default-gateway 172.20.200.254\nenable secret enable\nusername telnet-user secret Sanluis123\nline vty 0 4\n password telnet\n login local\n transport input telnet\nspanning-tree vlan 1 root primary',
        AP1: 'ssid alumno\nsecurity wpa2\nkey Sanluis123',
        Laptop0: pcCfg('172.30.44.1/24', '172.30.44.254', '172.20.200.12'), PC1: pcCfg('172.30.42.1/24', '172.30.42.254', '172.20.200.12'), PC2: pcCfg('172.30.42.2/24', '172.30.42.254', '172.20.200.12'),
        Laptop1: 'dhcp\nssid alumno\nsecurity wpa2\nkey Sanluis123', Laptop2: 'dhcp\nssid alumno\nsecurity wpa2\nkey Sanluis123',
        PC0: srv('172.20.200.1'), WEB1: srv('172.20.200.10', 'index WEB1 de alumno'), WEB2: srv('172.20.200.11', 'index WEB2 de alumno'),
        DNS: srv('172.20.200.12', 'dns-service on\nrecord web1.alumno.com 172.20.200.10\nrecord web2.alumno.com 172.20.200.11\nrecord r3.alumno.com 62.62.62.2\nrecord sw3.alumno.com 172.20.200.253'),
        INET: pcCfg('8.8.8.8/24', '8.8.8.1')
      };
    })(),
    missions: [
      M_RED('los cuatro routers y los switches (SW3: IP de gestión en interface vlan 1 e ip default-gateway)'),
      { t: '1 · IP estáticas de PC y servidores', m: /^(Laptop0|PC\d|WEB\d|DNS|INET): IP/, g: /^(Laptop0|PC\d|WEB\d|DNS|INET)$/, f: 'ip', d: 'IP, máscara, gateway y DNS (172.20.200.12) de todos los equipos con IP fija. En el examen además se etiquetan en el pkt.' },
      { t: '2a · Servidores web', m: /^WEB\d: index/, g: /^WEB\d$/, f: 'srv', d: 'index.html de WEB1 y WEB2 con «WEB1 de alumno» y «WEB2 de alumno».' },
      { t: '2b · Servidor DNS', m: /^DNS: /, g: /^DNS$/, f: 'srv', d: 'DNS: activa el servicio y crea los registros A de web1, web2, r3 (IP de su enlace serie) y sw3 en alumno.com.' },
      { t: '3 · STP: SW3 switch raíz', m: /^SW3: raíz/, k: kx('SW3', 'spanning-tree vlan'), d: 'Por comando en SW3. Captura de show spanning-tree: «This bridge is the root» y Root ID igual al Bridge ID.' },
      { t: '4a · Wi-Fi: punto de acceso y portátiles', m: /^(AP1|Laptop[12]): (Wi-Fi|conectado)/, g: /^(AP1|Laptop[12])$/, f: 'wifi', d: 'AP1: SSID alumno, WPA2-PSK, clave Sanluis123; los portátiles con el mismo SSID, seguridad y clave.' },
      { t: '4b · DHCP en R1 (rango .150 a .179) con relay en R2', m: /^R1: (pool|excluded)/, k: /^(?:R1: ip dhcp|R2: interface \S+ > ip helper-address)/, d: 'El servidor DHCP está en R1, pero la LAN CLIENTES2 cuelga de R2: R2 reenvía las peticiones con ip helper-address hacia R1. Los portátiles recibirán IP cuando haya enrutamiento (misión 4c).' },
      { t: '5a · R2 es el DCE: clock rate', m: /^R2: clock/, k: kx('R2', 'interface Serial\\S+ > clock rate'), d: 'clock rate 64000 en los tres serie de R2.' },
      { t: '5b · PPP con CHAP: enlace R1–R2', m: /^PPP R1–R2/, k: /^(?:R[12]: (?:username ppp|interface Serial0\/0\/0 > (?:encapsulation|ppp)))/, d: 'En los dos extremos: encapsulation ppp, ppp authentication chap, usuario ppp-user y contraseña ppp1asir. Captura: show interfaces serial en R2 (LCP Open).' },
      { t: '5c · PPP con CHAP: enlaces R2–R3 y R2–R4', m: /^PPP R2–R[34]/, k: /^(?:R2: interface Serial0\/(?:0\/1|1\/0) > (?:encapsulation|ppp)|R[34]: (?:username ppp|interface Serial0\/0\/0 > (?:encapsulation|ppp)))/, d: 'Lo mismo en los otros dos serie de R2 y en R3 y R4.' },
      { t: '6 · Enrutamiento estático', m: /^R\d: (ruta|sin ruta)/, k: kx('R\\d', 'ip route'), d: 'R1, R3 y R4 con ruta por defecto hacia R2; R2 sin ruta por defecto, con una estática a cada red que no tiene conectada. Captura: show ip route de cada router.' },
      { t: '2c · Prueba el DNS y la web desde Laptop0', m: /^Laptop0: (nslookup|navegador)/, d: 'Con el enrutamiento hecho, Laptop0 ya llega al servidor DNS. En su símbolo del sistema: nslookup web1.alumno.com; y en el navegador, http://web2.alumno.com.', hint: 'Laptop0> nslookup web1.alumno.com\n! Si no responde: ping 172.20.200.12 y revisa las rutas' },
      { t: '4c · Los portátiles reciben IP por DHCP', m: /^(DHCP|Laptop[12]: recibe)/, g: /^Laptop[12]$/, f: 'ip', d: 'Con el enrutamiento hecho, la petición reenviada por R2 llega a R1 y vuelve. En cada portátil, Configuración IP → DHCP. Captura: ipconfig /all.' },
      { t: '7a · enable secret en todos y Telnet a SW3', m: /^(Telnet|(R|SW)\d(, (R|SW)\d)*: enable|SW3: (usuario|line))/, k: /^(?:(?:R\d|SW3): enable secret|SW3: (?:username|line vty))/, d: 'enable secret enable en todos. SW3: vty con password telnet, usuario telnet-user (Sanluis123) y login local. Prueba desde Laptop0 y PC1: telnet 172.20.200.253.' },
      { t: '7b · SSH a R3', m: /^(SSH|R3: (dominio|usuario|solo))/, k: kx('R3', 'ip domain-name', 'crypto key', 'ip ssh', 'username ssh', 'line vty'), d: 'R3: dominio alumno.com, claves de 1024 bits, usuario ssh-user y solo SSH. Prueba desde Laptop0 y PC1: ssh -l ssh-user 62.62.62.2.' },
      { t: 'Conectividad total: todos con todos', m: /^(Ping|Conectividad)/, d: 'Todos los equipos deben hacerse ping entre sí. Capturas: ping de Laptop0 a WEB1 y de PC1 a WEB2.', hint: '! Si un ping falla, el motivo dice en qué router se pierde: show ip route en ese router' }
    ],
    verify: [['R2', 'show ip route', net => ['172.30.44.0/24', '172.20.200.0/24', '8.8.8.0/24'].every(x => net.routes.R2.some(r => r.t === 'S' && `${n2ip(r.net)}/${r.len}` === x)) && !net.routes.R2.some(r => r.len === 0), 'S hacia 172.30.44.0, 172.20.200.0 y 8.8.8.0, sin S*'],
      ['R2', 'show interfaces serial 0/0/0', net => net.serial['R2|Se0/0/0'] === 'up' && (net.D.R2.cfg.ifs['Se0/0/0'] || {}).encapS === 'ppp', 'Encapsulation PPP, LCP Open'],
      ['SW3', 'show spanning-tree', net => net.stp(1).root.SW3 === 'SW3', 'This bridge is the root'],
      ['R1', 'show ip dhcp binding', net => (net.leases || []).filter(l => l.server === 'R1').length >= 2, 'las IP dadas a Laptop1 y Laptop2 (entre .150 y .179)'],
      ['R3', 'show ip ssh', net => net.D.R3.cfg.rsa >= 768 && net.D.R3.cfg.sshVer === 2, 'SSH Enabled - version 2.0']],
    checks: net => {
      const hs = Object.keys(net.hosts), bad = [];
      for (const a of hs) for (const b of hs) if (a !== b && !net.ping(a, b).ok) bad.push(a + ' → ' + b);
      const l = net.hosts.Laptop1.lease;
      return [webChk(net, 'WEB1', 'WEB1 de alumno'), webChk(net, 'WEB2', 'WEB2 de alumno'),
        dnsChk(net, 'DNS', [['web1.alumno.com', '172.20.200.10'], ['web2.alumno.com', '172.20.200.11'], ['r3.alumno.com', '62.62.62.2'], ['sw3.alumno.com', '172.20.200.253']]),
        nsChk(net, 'Laptop0', 'web1.alumno.com', '172.20.200.10'), webGetChk(net, 'Laptop0', 'web2.alumno.com', 'WEB2 de alumno'),
        stpRootChk(net, 'SW3', 1),
        poolChk(net, 'R1', '172.30.42.0/24', '172.30.42.254', '172.20.200.12'), exclChk(net, 'R1', '172.30.42.0/24', '172.30.42.150', '172.30.42.179'),
        [!!l && l.server === 'R1' && l.relay === 'R2', 'DHCP: los portátiles reciben la IP de R1, reenviada por R2 (ip helper-address 10.20.20.1 en gi0/0)'],
        clockChk(net, 'R2', ['Se0/0/0', 'Se0/0/1', 'Se0/1/0']),
        pppChk(net, 'R1', 'Se0/0/0', 'R2', 'Se0/0/0'), pppChk(net, 'R2', 'Se0/0/1', 'R3', 'Se0/0/0'), pppChk(net, 'R2', 'Se0/1/0', 'R4', 'Se0/0/0'),
        routeChk(net, 'R1', '0.0.0.0/0', '10.20.20.2', 'Se0/0/0'), routeChk(net, 'R3', '0.0.0.0/0', '62.62.62.1', 'Se0/0/0'), routeChk(net, 'R4', '0.0.0.0/0', '1.1.1.2', 'Se0/0/0'),
        routeChk(net, 'R2', '172.30.44.0/24', '10.20.20.1', 'Se0/0/0'), routeChk(net, 'R2', '172.20.200.0/24', '62.62.62.2', 'Se0/0/1'), routeChk(net, 'R2', '8.8.8.0/24', '1.1.1.1', 'Se0/1/0'),
        [net.D.R2.cfg.statics.length > 0 && !net.D.R2.cfg.statics.some(s => s.len === 0), 'R2: sin ruta por defecto (lo pide el examen)'],
        pingChk(net, 'Laptop0', 'WEB1'), pingChk(net, 'PC1', 'WEB2'),
        [!bad.length, 'Conectividad total: todos los equipos se hacen ping entre sí' + (bad.length ? ` (fallan ${bad.length}, p. ej. ${bad[0]})` : '')],
        enableChk(net, ['R1', 'R2', 'R3', 'R4', 'SW3'], 'enable'),
        ...telnetChks(net, 'SW3', 'telnet-user'), ...sshChks(net, 'R3', 'alumno.com', 1024, 'ssh-user'),
        remoteChk(net, 'telnet', 'Laptop0', '172.20.200.253', 'SW3', 'telnet-user', 'Sanluis123'), remoteChk(net, 'telnet', 'PC1', '172.20.200.253', 'SW3', 'telnet-user', 'Sanluis123'),
        remoteChk(net, 'ssh', 'Laptop0', '62.62.62.2', 'R3', 'ssh-user', 'Sanluis123'), remoteChk(net, 'ssh', 'PC1', '62.62.62.2', 'R3', 'ssh-user', 'Sanluis123')];
    }
  },
  // R1-8B: segundo simulacro sin STP: cadena de serie PPP R1–R2–R3–R4 (R4 es Internet); DHCP de CLIENTES2 en R3 con relay en R2; R3 sin ruta por defecto
  r1examen2: {
    endCfg: true,
    dce: ['R2|Se0/0/0', 'R2|Se0/0/1', 'R3|Se0/0/1'],
    devices: {
      R1: { type: 'router', x: 220, y: 200, base: rb('R1', [['s0/0/0', '10.30.12.1/30'], ['gi0/0', '172.31.10.254/24']]) },
      R2: { type: 'router', x: 620, y: 200, base: rb('R2', [['s0/0/0', '10.30.12.2/30'], ['s0/0/1', '10.30.23.1/30'], ['gi0/0', '172.31.20.254/24']]) },
      R3: { type: 'router', x: 1020, y: 200, base: rb('R3', [['s0/0/0', '10.30.23.2/30'], ['s0/0/1', '85.85.85.1/30'], ['gi0/0', '172.31.30.254/24']]) },
      R4: { type: 'router', x: 1420, y: 200, base: rb('R4', [['s0/0/0', '85.85.85.2/30'], ['gi0/0', '8.8.8.1/24']]) },
      SW1: { type: 'switch', x: 220, y: 400, base: rb('SW1') },
      SW2: { type: 'switch', x: 620, y: 400, base: rb('SW2') },
      AP1: { type: 'ap', x: 760, y: 580 },
      SW3: { type: 'switch', x: 1020, y: 400, base: rb('SW3', [['vlan 1', '172.31.30.253/24']]) }
    },
    hosts: {
      PC1: { kind: 'pc', x: 120, y: 580, at: ['SW1', 'Fa0/1'] }, Laptop0: { kind: 'laptop', x: 320, y: 580, at: ['SW1', 'Fa0/2'] },
      PC2: { kind: 'pc', x: 520, y: 580, at: ['SW2', 'Fa0/1'] },
      Laptop1: { kind: 'laptop', x: 680, y: 760, at: ['AP1', 'wifi'], dhcp: true, range: ['172.31.20.150', '172.31.20.179'], gw: '172.31.20.254', dns: '172.31.30.12' },
      Laptop2: { kind: 'laptop', x: 860, y: 760, at: ['AP1', 'wifi'], dhcp: true, range: ['172.31.20.150', '172.31.20.179'], gw: '172.31.20.254', dns: '172.31.30.12' },
      PC0: { kind: 'pc', x: 960, y: 580, at: ['SW3', 'Fa0/1'] }, WEB1: { kind: 'server', x: 1110, y: 600, at: ['SW3', 'Fa0/2'] }, DNS: { kind: 'server', x: 1260, y: 580, at: ['SW3', 'Fa0/3'] },
      INET: { kind: 'server', x: 1700, y: 200, at: ['R4', 'Gi0/0'] }
    },
    links: [['R1', 'Se0/0/0', 'R2', 'Se0/0/0'], ['R2', 'Se0/0/1', 'R3', 'Se0/0/0'], ['R3', 'Se0/0/1', 'R4', 'Se0/0/0'],
      ['R1', 'Gi0/0', 'SW1', 'Gi0/1'], ['R2', 'Gi0/0', 'SW2', 'Gi0/1'], ['SW2', 'Fa0/3', 'AP1', 'Port0'], ['R3', 'Gi0/0', 'SW3', 'Gi0/1']],
    labels: [[420, 170, 'Serie · 10.30.12.0/30'], [820, 170, 'Serie · 10.30.23.0/30'], [1220, 170, 'Serie · 85.85.85.0/30'],
      [220, 715, 'LAN CLIENTES · 172.31.10.0/24'], [520, 680, 'LAN CLIENTES2 · 172.31.20.0/24'], [1110, 730, 'LAN SERVIDORES · 172.31.30.0/24'], [1700, 340, 'Internet · 8.8.8.0/24']],
    traces: [['Laptop0', 'WEB1'], ['PC2', 'INET'], ['Laptop1', 'PC1']],
    sol: (() => {
      const ppp = ports => 'enable secret enable\nusername ppp-user password ppp1asir\n' + ports.map(([p, clock]) => `interface ${p}${clock ? '\n clock rate 64000' : ''}\n encapsulation ppp\n ppp authentication chap\n ppp chap hostname ppp-user`).join('\n');
      const h = (ip, more) => pcCfg(ip + '/24', ip.replace(/\d+$/, '254'), '172.31.30.12', more);
      return {
        R1: ppp([['s0/0/0']]) + '\nip route 0.0.0.0 0.0.0.0 10.30.12.2',
        R2: ppp([['s0/0/0', 1], ['s0/0/1', 1]]) + '\ninterface gi0/0\n ip helper-address 10.30.23.2\nip route 172.31.10.0 255.255.255.0 10.30.12.1\nip route 0.0.0.0 0.0.0.0 10.30.23.2' +
          '\nip domain-name alumno.com\ncrypto key generate rsa modulus 1024\nusername ssh-user secret Sanluis123\nip ssh version 2\nline vty 0 4\n login local\n transport input ssh',
        R3: ppp([['s0/0/0'], ['s0/0/1', 1]]) + '\nip dhcp excluded-address 172.31.20.1 172.31.20.149\nip dhcp excluded-address 172.31.20.180 172.31.20.254\nip dhcp pool CLIENTES2\n network 172.31.20.0 255.255.255.0\n default-router 172.31.20.254\n dns-server 172.31.30.12' +
          '\nip route 172.31.10.0 255.255.255.0 10.30.23.1\nip route 172.31.20.0 255.255.255.0 10.30.23.1\nip route 8.8.8.0 255.255.255.0 85.85.85.2',
        R4: ppp([['s0/0/0']]) + '\nip route 0.0.0.0 0.0.0.0 85.85.85.1',
        SW3: 'ip default-gateway 172.31.30.254\nenable secret enable\nusername telnet-user secret Sanluis123\nline vty 0 4\n password telnet\n login local\n transport input telnet',
        AP1: 'ssid alumno2\nsecurity wpa2\nkey Sanluis123',
        PC1: h('172.31.10.1'), Laptop0: h('172.31.10.2'), PC2: h('172.31.20.1'),
        Laptop1: 'dhcp\nssid alumno2\nsecurity wpa2\nkey Sanluis123', Laptop2: 'dhcp\nssid alumno2\nsecurity wpa2\nkey Sanluis123',
        PC0: h('172.31.30.1'), WEB1: h('172.31.30.10', 'index WEB1 de alumno'),
        DNS: h('172.31.30.12', 'dns-service on\nrecord web1.alumno.com 172.31.30.10\nrecord r2.alumno.com 10.30.12.2\nrecord sw3.alumno.com 172.31.30.253'),
        INET: pcCfg('8.8.8.8/24', '8.8.8.1')
      };
    })(),
    missions: [
      M_RED('los cuatro routers y los switches (SW3: IP de gestión en interface vlan 1 e ip default-gateway)'),
      { t: '1 · IP estáticas de PC y servidores', m: /^(Laptop0|PC\d|WEB1|DNS|INET): IP/, g: /^(Laptop0|PC\d|WEB1|DNS|INET)$/, f: 'ip', d: 'IP, máscara, gateway (.254 de su LAN) y DNS 172.31.30.12 en todos los equipos con IP fija.' },
      { t: '2a · Servidor web', m: /^WEB1: index/, g: /^WEB1$/, f: 'srv', d: 'index.html de WEB1 con «WEB1 de alumno».' },
      { t: '2b · Servidor DNS', m: /^DNS: /, g: /^DNS$/, f: 'srv', d: 'DNS: servicio activo y registros A de web1, r2 (IP de R2 en el serie con R1, 10.30.12.2) y sw3 en alumno.com.' },
      { t: '3a · Wi-Fi: punto de acceso y portátiles', m: /^(AP1|Laptop[12]): (Wi-Fi|conectado)/, g: /^(AP1|Laptop[12])$/, f: 'wifi', d: 'AP1: SSID alumno2, WPA2-PSK, clave Sanluis123; los portátiles con los mismos datos.' },
      { t: '3b · DHCP en R3 (rango .150 a .179) con relay en R2', m: /^R3: (pool|excluded)/, k: /^(?:R3: ip dhcp|R2: interface GigabitEthernet0\/0 > ip helper-address)/, d: 'El pool de la LAN CLIENTES2 está en R3, a dos saltos: R2 reenvía las peticiones con ip helper-address 10.30.23.2 (IP de R3 en su serie).' },
      { t: '4a · DCE: clock rate en R2 y R3', m: /^R[23]: clock/, k: kx('R[23]', 'interface Serial\\S+ > clock rate'), d: 'R2 es el DCE de sus dos serie y R3 del serie con R4: clock rate 64000.' },
      { t: '4b · PPP con CHAP: R1–R2 y R2–R3', m: /^PPP R(1–R2|2–R3)/, k: /^(?:R[12]: (?:username ppp|interface Serial0\/0\/[01] > (?:encapsulation|ppp))|R3: (?:username ppp|interface Serial0\/0\/0 > (?:encapsulation|ppp)))/, d: 'encapsulation ppp, ppp authentication chap, ppp chap hostname ppp-user y username ppp-user password ppp1asir en los extremos.' },
      { t: '4c · PPP con CHAP: R3–R4', m: /^PPP R3–R4/, k: /^(?:R3: interface Serial0\/0\/1 > (?:encapsulation|ppp)|R4: (?:username ppp|interface Serial0\/0\/0 > (?:encapsulation|ppp)))/, d: 'Lo mismo en el serie hacia Internet.' },
      { t: '5 · Enrutamiento estático', m: /^R\d: (ruta|sin ruta)/, k: kx('R\\d', 'ip route'), d: 'R1 y R4 con ruta por defecto; R2 con ruta por defecto hacia R3 y una estática a CLIENTES; R3 sin ruta por defecto: una estática a cada red que no tiene conectada (CLIENTES, CLIENTES2 e Internet).' },
      { t: '2c · Prueba el DNS y la web desde Laptop0', m: /^Laptop0: (nslookup|navegador)/, d: 'En Laptop0: nslookup web1.alumno.com y el navegador con http://web1.alumno.com.', hint: 'Laptop0> nslookup web1.alumno.com\n! Si no responde: ping 172.31.30.12 y revisa las rutas' },
      { t: '3c · Los portátiles reciben IP por DHCP', m: /^(DHCP|Laptop[12]: recibe)/, g: /^Laptop[12]$/, f: 'ip', d: 'Con el enrutamiento hecho, la petición reenviada por R2 llega a R3 y vuelve. Portátiles en DHCP y ipconfig /all.' },
      { t: '6a · enable secret en todos y Telnet a SW3', m: /^(Telnet|(R|SW)\d(, (R|SW)\d)*: enable|SW3: (usuario|line))/, k: /^(?:(?:R\d|SW3): enable secret|SW3: (?:username|line vty))/, d: 'enable secret enable en todos. SW3: usuario telnet-user (Sanluis123), login local y transport input telnet. Prueba desde PC1: telnet 172.31.30.253.' },
      { t: '6b · SSH a R2', m: /^(SSH|R2: (dominio|usuario|solo))/, k: kx('R2', 'ip domain-name', 'crypto key', 'ip ssh', 'username ssh', 'line vty'), d: 'R2: dominio alumno.com, claves de 1024 bits, usuario ssh-user y solo SSH. Prueba desde Laptop0 y PC2: ssh -l ssh-user 10.30.12.2.' },
      { t: 'Conectividad total: todos con todos', m: /^(Ping|Conectividad)/, d: 'Todos los equipos deben hacerse ping entre sí.', hint: '! Si un ping falla, el motivo dice en qué router se pierde: show ip route en ese router' }
    ],
    verify: [['R3', 'show ip route', net => ['172.31.10.0/24', '172.31.20.0/24', '8.8.8.0/24'].every(x => net.routes.R3.some(r => r.t === 'S' && `${n2ip(r.net)}/${r.len}` === x)) && !net.routes.R3.some(r => r.len === 0), 'S hacia 172.31.10.0, 172.31.20.0 y 8.8.8.0, sin S*'],
      ['R2', 'show interfaces serial 0/0/1', net => net.serial['R2|Se0/0/1'] === 'up' && (net.D.R2.cfg.ifs['Se0/0/1'] || {}).encapS === 'ppp', 'Encapsulation PPP, LCP Open'],
      ['R3', 'show ip dhcp binding', net => (net.leases || []).filter(l => l.server === 'R3').length >= 2, 'las IP de Laptop1 y Laptop2 (entre .150 y .179)']],
    checks: net => {
      const hs = Object.keys(net.hosts), bad = [];
      for (const a of hs) for (const b of hs) if (a !== b && !net.ping(a, b).ok) bad.push(a + ' → ' + b);
      const l = net.hosts.Laptop1.lease;
      return [webChk(net, 'WEB1', 'WEB1 de alumno'), dnsChk(net, 'DNS', [['web1.alumno.com', '172.31.30.10'], ['r2.alumno.com', '10.30.12.2'], ['sw3.alumno.com', '172.31.30.253']]),
        nsChk(net, 'Laptop0', 'web1.alumno.com', '172.31.30.10'), webGetChk(net, 'Laptop0', 'web1.alumno.com', 'WEB1 de alumno'),
        poolChk(net, 'R3', '172.31.20.0/24', '172.31.20.254', '172.31.30.12'), exclChk(net, 'R3', '172.31.20.0/24', '172.31.20.150', '172.31.20.179'),
        [!!l && l.server === 'R3' && l.relay === 'R2', 'DHCP: los portátiles reciben la IP de R3, reenviada por R2 (ip helper-address 10.30.23.2 en gi0/0)'],
        clockChk(net, 'R2', ['Se0/0/0', 'Se0/0/1']), clockChk(net, 'R3', ['Se0/0/1']),
        pppChk(net, 'R1', 'Se0/0/0', 'R2', 'Se0/0/0'), pppChk(net, 'R2', 'Se0/0/1', 'R3', 'Se0/0/0'), pppChk(net, 'R3', 'Se0/0/1', 'R4', 'Se0/0/0'),
        routeChk(net, 'R1', '0.0.0.0/0', '10.30.12.2', 'Se0/0/0'), routeChk(net, 'R4', '0.0.0.0/0', '85.85.85.1', 'Se0/0/0'),
        routeChk(net, 'R2', '0.0.0.0/0', '10.30.23.2', 'Se0/0/1'), routeChk(net, 'R2', '172.31.10.0/24', '10.30.12.1', 'Se0/0/0'),
        routeChk(net, 'R3', '172.31.10.0/24', '10.30.23.1', 'Se0/0/0'), routeChk(net, 'R3', '172.31.20.0/24', '10.30.23.1', 'Se0/0/0'), routeChk(net, 'R3', '8.8.8.0/24', '85.85.85.2', 'Se0/0/1'),
        [net.D.R3.cfg.statics.length > 0 && !net.D.R3.cfg.statics.some(s => s.len === 0), 'R3: sin ruta por defecto (lo pide el simulacro)'],
        pingChk(net, 'Laptop0', 'WEB1'), pingChk(net, 'PC2', 'INET'),
        [!bad.length, 'Conectividad total: todos los equipos se hacen ping entre sí' + (bad.length ? ` (fallan ${bad.length}, p. ej. ${bad[0]})` : '')],
        enableChk(net, ['R1', 'R2', 'R3', 'R4', 'SW3'], 'enable'),
        ...telnetChks(net, 'SW3', 'telnet-user'), ...sshChks(net, 'R2', 'alumno.com', 1024, 'ssh-user'),
        remoteChk(net, 'telnet', 'PC1', '172.31.30.253', 'SW3', 'telnet-user', 'Sanluis123'), remoteChk(net, 'telnet', 'Laptop0', '172.31.30.253', 'SW3', 'telnet-user', 'Sanluis123'),
        remoteChk(net, 'ssh', 'Laptop0', '10.30.12.2', 'R2', 'ssh-user', 'Sanluis123'), remoteChk(net, 'ssh', 'PC2', '10.30.12.2', 'R2', 'ssh-user', 'Sanluis123')];
    }
  }

};

/* La configuración de partida (base) ya no viene cargada: la escribe el alumno. La solución es base + lo del tema,
   y las tareas de la base (IP, VLAN, puertos access, rutas estáticas) se generan a partir de ella. */
// reparte las comprobaciones [ok, texto] en las misiones del laboratorio (la última recoge las que no encajan)
function missionsOf(lab, res) {
  const ms = lab.missions.map(m => ({ ...m, c: [] }));
  for (const r of res) (ms.find(m => m.first && m.m.test(r[1])) || ms.find(m => m.m.test(r[1])) || ms[ms.length - 1]).c.push(r);
  return ms.filter(m => m.c.length).map(m => ({ ...m, done: m.c.every(c => c[0]) }));
}
// tracert entre parejas de equipos (lab.traces): debe llegar, responder cada salto y pasar por los mismos routers que con la solución
const M_TRACE = { t: 'Comprueba el camino con tracert', m: /^Tracert /, d: 'Lanza tracert desde el panel de arriba (botón Tracert) o desde el símbolo del sistema de un PC; en un router, traceroute IP. Cada línea es un router del camino, con la IP de la interfaz por la que entra el paquete. Un * significa que ese router no sabe devolver la respuesta: le falta la ruta de vuelta.', hint: '! En un PC (símbolo del sistema):\ntracert 192.168.20.10\n! En un router (modo privilegiado):\ntraceroute 192.168.20.10\n! Si un salto sale con *: show ip route en ese router' };
function traceChecks(net, lab) {
  if (!lab._trExp) { const s = build(lab, lab.sol); lab._trExp = lab.traces.map(([a, b]) => s.trace(a, s.hosts[b].ip).hops.map(h => h.dev)); }
  return lab.traces.map(([a, b], k) => {
    const exp = lab._trExp[k], txt = `Tracert ${a} → ${b}: ${exp.join(' → ')}`, ip = net.hosts[b] && net.hosts[b].ip;
    if (!ip) return [false, `${txt}: ${b} no tiene IP`];
    const t = net.trace(a, ip), got = t.hops.map(h => h.dev);
    if (!t.ok) return [false, `${txt}: ${t.why}`];
    return got.join() === exp.join() ? [true, txt] : [false, `${txt}: ahora va por ${got.join(' → ')}`];
  });
}
/* ---------- misiones: pista exacta, comprobación y aplicación de una sola misión ----------
   m.k: /^EQUIPO: línea/ sobre los comandos de la solución en forma canónica («interface GigabitEthernet0/0 > ip address …», «ip route …»);
   m.g + m.f: equipos de ventana gráfica (PC, servidores, AP) y grupo de campos (ip, wifi, srv). */
// comandos de un equipo por bloques, como en show running-config pero tal como se escriben
function cmdPaths(lab, dev, text, k) {
  const out = [];
  let h = null;
  for (const l of runningConfig(lab, dev, text || '', true).split('\n')) {
    if (!l.trim() || /^(!|Building |Current configuration|version |end$)/.test(l)) continue;
    if (/^ /.test(l)) { if (h && k.test(`${dev}: ${h} > ${l.trim()}`)) out.push([h, l.trim()]); continue; }
    h = l;
    if (k.test(`${dev}: ${l}`)) out.push([l, null]);
  }
  return out;
}
// [[cabecera, hija|null]] → texto de configuración con sangría (una cabecera por grupo)
function script(ps) {
  const L = [], seen = new Map();
  for (const [h, x] of ps) {
    if (x === null) { L.push([h]); continue; }
    if (!seen.has(h)) { seen.set(h, []); L.push([h, seen.get(h)]); }
    seen.get(h).push(' ' + x);
  }
  return L.flatMap(([h, kids]) => kids ? [h, ...kids] : [h]).join('\n');
}
// qué falta y qué sobra (o está mal) en un equipo respecto a la solución, y los comandos para dejarlo bien
function cmdDiff(lab, dev, text, k) {
  const sol = cmdPaths(lab, dev, lab.sol[dev], k), mine = cmdPaths(lab, dev, text, k), key = p => p.join('\n');
  const S = new Set(sol.map(key)), M = new Set(mine.map(key)), heads = new Set(sol.filter(p => p[1] !== null).map(p => p[0]));
  const solHead = new Set(sol.map(p => p[0]));
  const miss = sol.filter(p => !M.has(key(p)));
  // un bloque vacío que la solución también tiene, o un «no shutdown» de más, no estorban
  const extra = mine.filter(p => !S.has(key(p)) && !(p[1] === null && heads.has(p[0])) && p[1] !== 'no shutdown');
  const neg = x => /^no /.test(x) ? x.slice(3) : 'no ' + x;
  const ops = [], gone = new Set();
  for (const [h, x] of extra) {
    if (x !== null && /^router /.test(h) && !solHead.has(h)) { if (!gone.has(h)) { gone.add(h); ops.push(['no ' + h, null]); } continue; } // proceso de otro número: fuera entero
    if (x === null && /^hostname /.test(h)) continue; // el hostname nuevo sustituye al viejo
    ops.push(x === null ? [neg(h), null] : [h, neg(x)]);
  }
  // un «no …» que el simulador no admite se omite: el valor nuevo sustituye al anterior
  let t = (text || '') + '\nend';
  const fix = ops.filter(([h, x]) => {
    const add = x === null ? h : h + '\n ' + x, w0 = parse(t).warn.length;
    if (parse(t + '\n' + add).warn.length > w0) return false;
    t += '\n' + add + '\nend'; return true;
  }).concat(miss);
  return { miss, extra, fix: script(fix) };
}
// ventana gráfica: campos de cada grupo y cómo se leen
const GF = { ip: ['mode', 'ip', 'gw', 'dns'], wifi: ['ssid', 'sec', 'key'], srv: ['index', 'dnsOn', 'records'] };
const GL = { mode: 'Configuración IP', ip: 'IP y máscara', gw: 'Puerta de enlace', dns: 'Servidor DNS', ssid: 'SSID', sec: 'Seguridad', key: 'Clave WPA2', index: 'index.html', dnsOn: 'Servicio DNS', records: 'Registros A' };
function gval(e, k) {
  if (k === 'mode') return e.dhcp ? 'DHCP' : 'Estática';
  if (k === 'ip') return e.ip ? `${e.ip} ${n2ip(lenMask(e.len))}` : '';
  if (k === 'sec') return e.sec === 'wpa2' ? 'WPA2-PSK' : 'abierta';
  if (k === 'dnsOn') return e.dnsOn ? 'On' : 'Off';
  if (k === 'records') return e.records.map(r => `${r.name} ${r.ip}`).sort().join(', ');
  return e[k] || '';
}
const gkeys = (e, f) => GF[f].filter(k => f === 'ip' ? (e.dhcp ? k === 'mode' : k !== 'dns' || !!e.dns) : f === 'srv' ? (k === 'index' ? !!e.index : e.dnsOn) : true);
const guiTxt = (lab, n, f) => { const e = parseEnd(lab.sol[n]); return `${n} → ${f === 'wifi' && lab.devices[n] ? 'Puerto 1' : f === 'wifi' ? 'Inalámbrico' : f === 'srv' ? 'Servicios' : 'Configuración IP'}: ` + gkeys(e, f).map(k => k === 'mode' ? gval(e, k) : `${GL[k]} ${gval(e, k) || '(vacío)'}`).join(' · '); };
function guiDiff(lab, n, text, f) {
  const s = parseEnd(lab.sol[n]), e = parseEnd(text);
  return gkeys(s, f).filter(k => gval(s, k) !== gval(e, k)).map(k => `${GL[k]}: ${gval(e, k) || '(vacío)'} → debe ser ${gval(s, k)}`);
}
function guiApply(lab, n, text, f) {
  const s = parseEnd(lab.sol[n]), e = parseEnd(text);
  ({ ip: ['dhcp', 'ip', 'len', 'gw', 'dns'], wifi: ['ssid', 'sec', 'key'], srv: ['httpOn', 'index', 'dnsOn', 'records'] })[f].forEach(k => { e[k] = s[k]; });
  return endText(e);
}
const guiNames = lab => Object.keys(lab.devices).filter(d => lab.devices[d].type === 'ap').concat(lab.endCfg ? Object.keys(lab.hosts) : []);
// pista: los comandos exactos de la solución para esta misión, equipo a equipo
function hintOf(lab, m) {
  const P = [];
  if (m.k) for (const d of iosDevs(lab)) { const s = script(cmdPaths(lab, d, lab.sol[d], m.k)); if (s) P.push(`! ${d}${lab.devices[d].type === 'router' ? '' : ' (' + KIND[lab.devices[d].type] + ')'}\n${s}`); }
  if (m.g) P.push(guiNames(lab).filter(n => m.g.test(n) && lab.sol[n]).map(n => guiTxt(lab, n, m.f)).join('\n'));
  if (m.v) { const by = {}; m.v.forEach(([d, c]) => (by[d] = by[d] || []).push(c)); P.push('! En modo privilegiado (en modo configuración: do show …)\n' + Object.entries(by).map(([d, cs]) => `! ${d}\n${cs.join('\n')}`).join('\n')); }
  if (m.hint) P.push(m.hint);
  return P.filter(Boolean).join('\n\n');
}
// comprobación de una misión: por equipo, lo que falta, lo que sobra o está mal y cómo corregirlo
function diagOf(lab, m, texts) {
  const out = [];
  if (m.k) for (const d of iosDevs(lab)) {
    if (!cmdPaths(lab, d, lab.sol[d], m.k).length) continue;
    const r = cmdDiff(lab, d, texts[d], m.k);
    if (!r.miss.length && !r.extra.length) { out.push({ dev: d, ok: true }); continue; }
    const at = ([h, x]) => x === null ? h : `${h} › ${x}`;
    if (!cmdPaths(lab, d, texts[d], m.k).length) { out.push({ dev: d, ok: false, lines: ['✘ todavía no tiene nada de esta misión'], fix: r.fix }); continue; }
    out.push({ dev: d, ok: false, lines: [...r.extra.map(p => p[1] === 'shutdown' ? `✘ ${p[0]} está apagada (shutdown)` : `✘ sobra o está mal: ${at(p)}`), ...r.miss.map(p => `✘ falta: ${at(p)}`)], fix: r.fix });
  }
  if (m.g) for (const n of guiNames(lab).filter(n => m.g.test(n) && lab.sol[n])) {
    const L = guiDiff(lab, n, texts[n], m.f);
    out.push(L.length ? { dev: n, ok: false, lines: L.map(x => '✘ ' + x) } : { dev: n, ok: true });
  }
  return out;
}
// aplica solo esta misión: devuelve { equipo: líneas añadidas } (IOS) o el texto nuevo de la ventana gráfica
function applyOf(lab, m, texts) {
  const res = {};
  if (m.k) for (const d of iosDevs(lab)) { if (!cmdPaths(lab, d, lab.sol[d], m.k).length) continue; const f = cmdDiff(lab, d, texts[d], m.k).fix; if (f) res[d] = { add: f }; }
  if (m.g) for (const n of guiNames(lab).filter(n => m.g.test(n) && lab.sol[n])) if (guiDiff(lab, n, texts[n], m.f).length) res[n] = { text: guiApply(lab, n, texts[n], m.f) };
  return res;
}
// show que el alumno ha lanzado: forma canónica para reconocer abreviaturas (sh ip os nei = show ip ospf neighbor)
const SHOW_KEYS = ['running-config', 'ip ospf neighbor', 'ip ospf interface', 'ip route', 'ip interface brief', 'ip protocols', 'ip rip database', 'ip dhcp binding', 'ip dhcp pool',
  'ip nat translations', 'ip ssh', 'interfaces trunk', 'vlan', 'vtp status', 'spanning-tree', 'controllers', 'interfaces', 'access-lists', 'cdp neighbors'].map(k => k.split(' '));
function showKey(line) {
  const w = String(line).trim().toLowerCase().split(/\s+/);
  if (w[0] === 'do') w.shift();
  if (!is(w[0], 'show', 2)) return null;
  const k = SHOW_KEYS.find(k => k.every((x, i) => w[i + 1] && x.startsWith(w[i + 1])));
  return k ? k.join(' ') : null;
}
// verificación con show: [equipo, show, condición(net), lo que debe verse]. net.shown = { equipo: [show lanzados] } (sin net.shown, en los tests, se dan por lanzados)
function verifyChecks(net, lab) {
  return (lab.verify || []).map(([d, cmd, ok, txt]) => {
    const good = !!ok(net), ran = !net.shown || (net.shown[d] || []).includes(showKey(cmd));
    return [good && ran, `${d}: ${cmd} → ${txt}` + (!good ? ' (aún no se ve: revisa las misiones anteriores)' : !ran ? ` (escríbelo en la terminal de ${d})` : '')];
  });
}
// un show cuenta para la verificación si, al lanzarlo, ya muestra lo esperado; después no se pierde al seguir configurando
function markShown(lab, net, shown, d, k) {
  const v = (lab.verify || []).filter(x => x[0] === d && showKey(x[1]) === k);
  if (!v.length || !v.every(x => x[2](net)) || (shown[d] || []).includes(k)) return false;
  shown[d] = (shown[d] || []).concat(k); return true;
}
const reEsc = x => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
// misiones de verificación: una si hay pocas comprobaciones; si no, una por show (los show sueltos van con el anterior)
function verifyMissions(lab) {
  const v = lab.verify, groups = [];
  if (v.length <= 6) groups.push(v);
  else for (const c of [...new Set(v.map(x => showKey(x[1])))]) { const g = v.filter(x => showKey(x[1]) === c); if (g.length === 1 && groups.length) groups[groups.length - 1].push(...g); else groups.push(g); }
  return groups.map(g => ({ first: true, v: g, m: new RegExp('^(?:' + g.map(([d, c]) => reEsc(`${d}: ${c} →`)).join('|') + ')'),
    t: (c => c.length > 3 ? 'Verifica con los show más representativos' : 'Verifica con ' + c.join(' · '))([...new Set(g.map(x => x[1].replace(/ (serial )?\d\S*$/, '')))]),
    d: 'Con la configuración terminada, escribe cada show en la terminal de su equipo (en modo privilegiado, o do show … en configuración) y lee la salida: la tarea se marca si, al lanzarlo, ya muestra lo esperado. Si lo lanzaste antes de terminar, vuelve a lanzarlo.' }));
}
function baseChecks(net, dev, base) {
  const b = parse(base), c = net.D[dev].cfg, out = [];
  if (b.hostname) out.push([c.hostSet && c.hostname === b.hostname, `${dev}: hostname ${b.hostname}`]);
  const ips = Object.values(b.ifs).filter(i => i.ip);
  if (ips.length) out.push([ips.every(i => { const x = c.ifs[i.name] || {}; return x.ip === i.ip && x.len === i.len && x.shut === false; }),
    `${dev}: IP y no shutdown en ${ips.map(i => `${i.name} ${i.ip}/${i.len}`).join(', ')}`]);
  const vl = Object.keys(b.vlanNames).map(Number);
  if (vl.length) out.push([vl.every(v => c.vlans.has(v) && c.vlanNames[v] === b.vlanNames[v]), `${dev}: VLAN ${vl.map(v => `${v} (${b.vlanNames[v]})`).join(', ')}`]);
  const acc = Object.values(b.ifs).filter(i => i.mode === 'access');
  if (acc.length) out.push([acc.every(i => { const x = c.ifs[i.name] || {}; return x.mode !== 'trunk' && !x.noSw && x.vlan === i.vlan; }), `${dev}: puertos access ${acc.map(i => `${i.name} → VLAN ${i.vlan}`).join(', ')}`]);
  if (b.statics.length) out.push([b.statics.every(r => c.statics.some(x => x.net === r.net && x.len === r.len && x.nh === r.nh)), `${dev}: rutas estáticas de vuelta (${b.statics.map(r => n2ip(r.net) + '/' + r.len).join(', ')} → ${b.statics[0].nh})`]);
  return out;
}
for (const lab of Object.values(LABS)) {
  const own = lab.checks, bases = Object.entries(lab.devices).filter(([, d]) => d.base).map(([n, d]) => [n, d.base]);
  lab.sol = Object.assign({}, lab.sol);
  lab.devices = Object.fromEntries(Object.entries(lab.devices).map(([n, d]) => { const { base, ...rest } = d; return [n, rest]; }));
  for (const [n, base] of bases) lab.sol[n] = base + (lab.sol[n] ? '\n' + lab.sol[n] : '');
  const tr = lab.traces ? net => traceChecks(net, lab) : () => [];
  lab.checks = net => bases.flatMap(([n, base]) => baseChecks(net, n, base)).concat(lab.endCfg ? endChecks(net, lab) : [], own(net), verifyChecks(net, lab), tr(net));
  // orden: configuración → verificación con show → ping → tracert
  if (lab.verify) { const last = lab.missions.map(m => !!(m.k || m.g)).lastIndexOf(true); lab.missions.splice(last + 1, 0, ...verifyMissions(lab)); }
  if (lab.traces) lab.missions = lab.missions.concat(M_TRACE);
}

/* ---------- terminal IOS (sin DOM, para poder probarla): modos user > priv # config (config-if)... ---------- */
const PR = { g: '(config)', if: '(config-if)', subif: '(config-subif)', ifrange: '(config-if-range)', rip: '(config-router)', ospf: '(config-router)', vlan: '(config-vlan)',
  line: '(config-line)', stdacl: '(config-std-nacl)', extacl: '(config-ext-nacl)', dhcp: '(dhcp-config)' };
const HELP = {
  user: 'enable · show … · exit',
  priv: 'configure terminal · show … · write · copy running-config startup-config · disable',
  g: 'hostname · interface X · ip routing · ip route … · router rip · router ospf N · vlan N · vtp mode server|client|transparent · vtp domain NOMBRE · vtp password P · vtp version 2 · access-list N … · ip access-list standard|extended NOMBRE · ip nat inside source … · ip nat pool … · ip dhcp excluded-address … · ip dhcp pool NOMBRE · ip domain-name · crypto key generate rsa [modulus N] · ip ssh version 2 · username U secret P · username U privilege N secret P · enable secret · service password-encryption · banner motd #…# · line console 0 · line vty 0 4 · ip default-gateway IP · spanning-tree mode pvst|rapid-pvst · spanning-tree vlan N root primary|secondary · spanning-tree vlan N priority N · do show … · end',
  if: 'ip address IP MÁSCARA | dhcp · no shutdown · description · encapsulation ppp|hdlc · encapsulation dot1Q N [native] · clock rate N · ppp authentication chap|pap · ppp chap hostname NOMBRE · ppp chap password P · ppp pap sent-username U password P · bandwidth · ip ospf cost · ip access-group ACL in|out · ip nat inside|outside · ip helper-address IP · switchport mode access|trunk · switchport mode dynamic auto|desirable · switchport nonegotiate · switchport access vlan N · switchport trunk native vlan N · switchport trunk allowed vlan LISTA|all|none · switchport trunk allowed vlan add|remove|except LISTA · switchport trunk encapsulation dot1q · switchport port-security … · channel-group N mode … · spanning-tree portfast|bpduguard enable · standby N ip|priority|preempt · no switchport · exit',
  rip: 'version 2 · no auto-summary · network RED · passive-interface X|default · redistribute static · default-information originate · exit',
  ospf: 'router-id · network RED WILDCARD area N · passive-interface · auto-cost reference-bandwidth N · redistribute static subnets · default-information originate · exit',
  vlan: 'name NOMBRE · exit',
  line: 'password P · login [local] · transport input ssh|telnet|all|none · access-class ACL in · exec-timeout M S · logging synchronous · exit',
  stdacl: '[seq] permit|deny ORIGEN [wildcard] | host IP | any · remark … · no SEQ · exit',
  extacl: '[seq] permit|deny ip|icmp|tcp|udp ORIGEN DESTINO [eq PUERTO] [echo|echo-reply] · remark … · no SEQ · exit',
  dhcp: 'network RED MÁSCARA · default-router IP · dns-server IP · domain-name NOMBRE · lease DÍAS · exit'
};
HELP.subif = HELP.ifrange = HELP.if;
const promptOf = (dev, st) => dev + (st.mode === 'user' ? '>' : st.mode === 'priv' ? '#' : PR[parse(st.text).ctx] + '#');
// st = { text, mode }: text son solo las líneas de configuración aceptadas. Devuelve [[línea, clase]] con la respuesta.
/* Tab: completa la última palabra si solo hay un comando posible (como IOS / Packet Tracer). El vocabulario sale de la ayuda y de SHOWS:
   palabras en minúscula = palabras clave; A|B = alternativas; [..] = opcional; MAYÚSCULAS, … = parámetro libre; X = interfaz */
const VOCAB = (() => {
  const expand = str => { const m = /\[([^\[\]]*)\]/.exec(str); return m ? ['', ...m[1].split('|')].flatMap(o => expand(str.slice(0, m.index) + o.trim() + str.slice(m.index + m[0].length))) : [str]; };
  const phrases = txt => txt.split(' · ').flatMap(e => {
    const [main, ...alts] = e.split(' | '), w = main.trim().split(/\s+/), lit = w.slice(0, w.findIndex(x => !/[a-z]/.test(x)) >>> 0);
    return [main, ...alts.map(a => lit.join(' ') + ' ' + a)].flatMap(expand).map(p => p.trim().split(/\s+/).filter(Boolean)
      .map(x => x === 'X' ? 'IF' : /[a-z]/.test(x) ? x.replace(/[#…]/g, '').split('|') : '*'));
  });
  const exec = phrases(SHOWS + ' · show interfaces X switchport · show running-config · ping IP · traceroute IP');
  const cfg = phrases(HELP.g + ' · ip domain-lookup · no · exit');
  const V = { user: [...phrases(HELP.user), ...exec], priv: [...phrases(HELP.priv + ' · enable · write memory · reload'), ...exec], g: cfg };
  for (const k of Object.keys(HELP)) if (!V[k]) V[k] = [...phrases(HELP[k] + (k === 'if' ? ' · shutdown · speed auto · duplex auto · interface X' : '')), ...cfg];
  return V;
})();
const IFTYPES = ['GigabitEthernet', 'FastEthernet', 'Serial', 'Vlan', 'Loopback'];
// devuelve { line } con la palabra completada, { list } si es ambigua, o null si no hay nada que completar
function complete(st, line) {
  if (!/\S$/.test(line)) return null;
  const ctx = st.mode === 'cfg' ? parse(st.text).ctx : st.mode, toks = line.trim().split(/\s+/), last = toks.pop().toLowerCase();
  let vocab = VOCAB[/if/.test(ctx) && !VOCAB[ctx] ? 'if' : ctx] || VOCAB.g, done = toks;
  if (st.mode === 'cfg' && done[0] && done[0].toLowerCase() === 'do') { vocab = VOCAB.priv; done = done.slice(1); }
  const no = done[0] && done[0].toLowerCase() === 'no' && st.mode === 'cfg';
  const cand = new Set(), types = new Set();
  for (const [skip, d] of no ? [[0, done], [1, done.slice(1)]] : [[0, done]]) for (const p of vocab) {
    if (p.length <= d.length) continue;
    if (!d.every((w, i) => p[i] === '*' || p[i] === 'IF' || p[i].some(k => k.toLowerCase().startsWith(w.toLowerCase())))) continue;
    const nx = p[d.length];
    if (nx === 'IF') IFTYPES.filter(k => /^[a-z]+$/.test(last) && k.toLowerCase().startsWith(last)).forEach(k => types.add(k));
    else if (nx !== '*') nx.filter(k => k.toLowerCase().startsWith(last)).forEach(k => cand.add(k));
  }
  const all = [...cand, ...types], keep = line.slice(0, line.length - last.length);
  if (all.length === 1) return { line: keep + all[0] + (types.size ? '' : ' ') };
  const exact = all.find(k => k.toLowerCase() === last); // la palabra ya está completa: solo añade el espacio
  if (exact) return { line: keep + exact + ' ' };
  return all.length ? { list: all.sort() } : null;
}
function cliLine(lab, dev, st, line, getNet) {
  const t = line.trim().split(/\s+/).map(x => x.toLowerCase()), out = [], say = (x, c) => out.push([x, c || '']);
  const bad = hint => { say("% Invalid input detected at '^' marker.", 'err'); if (hint) say('  ' + hint, 'info'); };
  if (!t[0]) return out;
  if (t[0] === '?' || line.trim().endsWith('?')) { say('Comandos habituales: ' + HELP[st.mode === 'cfg' ? parse(st.text).ctx : st.mode], 'info'); say('Show disponibles: ' + SHOWS, 'info'); return out; }
  const cfgMode = st.mode === 'cfg', ex = cfgMode && t[0] === 'do' ? t.slice(1) : t;
  if (is(ex[0], 'show', 2)) {
    if (cfgMode && t[0] !== 'do') { bad('En modo configuración: do show …'); return out; }
    say(runShow(getNet(), lab, dev, line.trim().replace(/^do\s+/i, ''), st.text), 'o'); return out;
  }
  if ((is(ex[0], 'ping', 2) || is(ex[0], 'traceroute', 3)) && (st.mode === 'user' || st.mode === 'priv' || t[0] === 'do')) {
    const ip = ex[1];
    if (!ip || ip2n(ip) === null) { say(ip ? '% Unrecognized host or address, or protocol not running.' : '% Incomplete command.', 'err'); return out; }
    const net = getNet();
    if (is(ex[0], 'ping', 2)) {
      const p = net.pingDev(dev, ip);
      say(`Type escape sequence to abort.\nSending 5, 100-byte ICMP Echos to ${ip}, timeout is 2 seconds:\n${p.ok ? '!!!!!' : '.....'}\n` + (p.ok ? 'Success rate is 100 percent (5/5), round-trip min/avg/max = 0/0/1 ms' : 'Success rate is 0 percent (0/5)'), 'o');
      if (!p.ok) say('  Motivo (simulador): ' + p.why, 'info');
      out.ping = { dev, ip };
    } else {
      say(`Type escape sequence to abort.\nTracing the route to ${ip}\n`, 'o');
      traceLines(net.traceDev(dev, ip), false).forEach(l => out.push(l));
      out.trace = { dev, ip };
    }
    return out;
  }
  if (cfgMode && (is(t[0], 'ping', 2) || is(t[0], 'traceroute', 3))) { bad('En modo configuración: do ' + t[0] + ' …'); return out; }
  if (is(ex[0], 'write', 2) || is(ex[0], 'copy', 2)) { say('Building configuration...\n[OK]'); return out; }
  if (st.mode === 'user') {
    if (is(t[0], 'enable', 2)) st.mode = 'priv';
    else if (!is(t[0], 'exit', 2) && !is(t[0], 'logout', 4)) bad('Escribe enable para pasar al modo privilegiado.');
    return out;
  }
  if (st.mode === 'priv') {
    if (is(t[0], 'configure', 4) && (!t[1] || is(t[1], 'terminal', 1))) {
      if (parse(st.text).ctx !== 'g') st.text += (st.text ? '\n' : '') + 'end';
      st.mode = 'cfg'; say('Enter configuration commands, one per line.  End with CNTL/Z.');
    } else if (is(t[0], 'disable', 4) || is(t[0], 'exit', 2)) st.mode = 'user';
    else if (!is(t[0], 'clear', 3) && !is(t[0], 'reload', 3) && !is(t[0], 'debug', 3) && !is(t[0], 'undebug', 2) && !is(t[0], 'terminal', 3)) bad('Para configurar: configure terminal');
    return out;
  }
  if (t[0] === 'do') { if (!is(ex[0], 'clear', 3)) bad(); return out; }
  if (is(t[0], 'end', 3) || (is(t[0], 'exit', 2) && parse(st.text).ctx === 'g')) { st.text += (st.text ? '\n' : '') + 'end'; st.mode = 'priv'; return out; }
  // comandos de otro tipo de equipo: el 2960 no enruta; el router no tiene puertos de switch
  const typ = (lab.devices[dev] || {}).type, w1 = t[0] === 'no' ? t.slice(1) : t;
  if (typ === 'switch' && ((w1[0] === 'ip' && (is(w1[1], 'routing', 4) || is(w1[1], 'route', 5))) || is(w1[0], 'router', 3) || (t[0] === 'no' && is(w1[0], 'switchport', 2) && t.length === 2)
    || (is(w1[0], 'switchport', 2) && is(w1[1], 'trunk', 2) && is(w1[2], 'encapsulation', 2)))) { bad('El 2960 es un switch de capa 2: no enruta (sin ip routing, ip route, router ni no switchport) y su troncal es siempre 802.1Q.'); return out; }
  if (typ === 'router' && (is(w1[0], 'switchport', 2) || (is(w1[0], 'vlan', 2) && /^\d/.test(w1[1] || '')) || is(w1[0], 'spanning-tree', 3))) { bad('Comando de switch: un router no tiene VLAN ni puertos de switch.'); return out; }
  // línea de configuración: se acepta solo si el analizador la reconoce en el modo actual
  const next = (st.text ? st.text + '\n' : '') + line.trim(), w0 = parse(st.text).warn.length, w = parse(next).warn;
  if (w.length > w0) { bad('El simulador no la reconoce en este modo: ' + w[w.length - 1]); return out; }
  st.text = next;
  if (is(t[0], 'crypto', 3) && is(t[2], 'generate', 2)) { // respuesta de IOS al crear las claves
    const c = parse(next);
    say(`The name for the keys will be: ${c.hostname || dev}.${c.domain}\n% The key modulus size is ${c.rsa} bits\n% Generating ${c.rsa} bit RSA keys, keys will be non-exportable...[OK]`);
  }
  return out;
}

/* ---------- interfaz: como el laboratorio VLAN (arriba topología y ping; abajo tareas y terminal) ---------- */
const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

// ventana gráfica de un equipo final o punto de acceso (como en Packet Tracer): Configuración IP, Inalámbrico, Servicios y Puerto 1 del AP
const KIND = { router: 'router', mls: 'switch multicapa', switch: 'switch 2960', ap: 'punto de acceso', pc: 'PC', laptop: 'portátil', server: 'servidor' };
function guiForm(lab, n, uid) {
  const ap = !!lab.devices[n], h = lab.hosts[n], f = (k, lbl, v, ph) => `<label>${lbl} <input data-g="${k}" value="${esc(v || '')}" placeholder="${ph || ''}" autocomplete="off" spellcheck="false"></label>`;
  const sec = v => `<label>Seguridad <select data-g="sec"><option value="open"${v !== 'wpa2' ? ' selected' : ''}>Disabled (abierta)</option><option value="wpa2"${v === 'wpa2' ? ' selected' : ''}>WPA2-PSK</option></select></label>`;
  return e => {
    if (ap) return `<fieldset><legend>${n} · Puerto 1 (inalámbrico)</legend>${f('ssid', 'SSID', e.ssid)}${sec(e.sec)}${f('key', 'Clave WPA2 (PSK)', e.key, '8 caracteres o más')}
      <label>Canal <select data-g="channel">${[1, 6, 11].map(c => `<option${e.channel === c ? ' selected' : ''}>${c}</option>`).join('')}</select></label></fieldset>`;
    let s = `<fieldset><legend>Configuración IP</legend><span class="lr-radio"><label><input type="radio" name="${uid}" data-g="mode" value="dhcp"${e.dhcp ? ' checked' : ''}> DHCP</label>
      <label><input type="radio" name="${uid}" data-g="mode" value="static"${e.dhcp ? '' : ' checked'}> Estática</label></span>
      ${f('ip', 'Dirección IP', e.ip)}${f('mask', 'Máscara', e.ip && e.len !== null ? n2ip(lenMask(e.len)) : '')}${f('gw', 'Puerta de enlace', e.gw)}${f('dns', 'Servidor DNS', e.dns)}<span class="lr-gst"></span></fieldset>`;
    if (h.at[1] === 'wifi') s += `<fieldset><legend>Inalámbrico (tarjeta WPC300N)</legend>${f('ssid', 'SSID', e.ssid)}${sec(e.sec)}${f('key', 'Clave WPA2 (PSK)', e.key)}<span class="lr-wst"></span></fieldset>`;
    if (h.kind === 'server') s += `<fieldset><legend>Servicios</legend><label><input type="checkbox" data-g="httpOn"${e.httpOn ? ' checked' : ''}> HTTP</label>
      <label class="lr-wide">index.html <input data-g="index" value="${esc(e.index || '')}" placeholder="${esc(DEF_INDEX)}"></label>
      <label><input type="checkbox" data-g="dnsOn"${e.dnsOn ? ' checked' : ''}> DNS</label>
      <span class="lr-recs">${e.records.map((r, k) => `<span class="lr-rec">${esc(r.name)} · A · ${esc(r.ip)} <button type="button" class="btn" data-del="${k}" aria-label="Borrar registro">✕</button></span>`).join('')}</span>
      <span class="lr-recadd"><input data-r="name" placeholder="nombre (web1.alumno.com)"><input data-r="ip" placeholder="dirección IP"><button type="button" class="btn" data-add>Añadir registro A</button></span></fieldset>`;
    return s;
  };
}
// lee la ventana gráfica y la guarda con el formato de parseEnd (la máscara por defecto es la de su clase, como en Packet Tracer)
function guiRead(box, old) {
  const g = k => box.querySelector(`[data-g="${k}"]`), v = k => (g(k) ? g(k).value.trim() : ''), L = [];
  if (!g('mode')) return endText(Object.assign(parseEnd(''), { ssid: v('ssid') || null, sec: v('sec'), key: v('key') || null, channel: +v('channel') || 1 }));
  const dhcp = box.querySelector('[data-g="mode"][value="dhcp"]').checked;
  if (!dhcp && v('ip') && !v('mask') && ip2n(v('ip')) !== null) { const a = +v('ip').split('.')[0]; g('mask').value = n2ip(lenMask(a < 128 ? 8 : a < 192 ? 16 : 24)); }
  if (dhcp) L.push('dhcp'); else { if (v('ip')) L.push(`ip ${v('ip')} ${v('mask')}`); if (v('gw')) L.push('gateway ' + v('gw')); if (v('dns')) L.push('dns ' + v('dns')); }
  if (g('ssid')) { if (v('ssid')) L.push('ssid ' + v('ssid')); if (v('sec') === 'wpa2') L.push('security wpa2'); if (v('key')) L.push('key ' + v('key')); }
  if (g('httpOn')) {
    if (g('dnsOn').checked) L.push('dns-service on');
    old.records.forEach(r => L.push(`record ${r.name} ${r.ip}`));
    if (!g('httpOn').checked) L.push('http off');
    if (v('index')) L.push('index ' + v('index'));
  }
  return L.join('\n');
}

function mount(el, id) {
  const lab = LABS[id], devs = iosDevs(lab), hosts = Object.keys(lab.hosts), key = 'lab-red:' + id;
  const gui = Object.keys(lab.devices).filter(d => lab.devices[d].type === 'ap').concat(lab.endCfg ? hosts : []), all = devs.concat(gui);
  const isHost = d => !!lab.hosts[d], uid = 'lr' + Math.random().toString(36).slice(2, 8);
  let saved = {};
  try { saved = JSON.parse(localStorage.getItem(key) || '{}'); } catch (e) { saved = {}; }
  const start = d => (lab.start || {})[d] || ''; // laboratorio de averías: la red empieza con la configuración estropeada
  const ST = Object.fromEntries(all.map(d => [d, { text: d in saved ? saved[d] : start(d), mode: 'user', out: [], hist: [], hi: 0 }]));
  const PS = Object.fromEntries(hosts.map(h => [h, { sess: null, wait: null }])); // símbolo del sistema de cada equipo final
  let SHOWN = saved._shown || {}; // show lanzados por equipo cuando ya mostraban lo esperado (misión «Verifica con show»)
  let cur = devs.find(d => lab.sol[d]) || devs[0], net = null, path = null, last = null;
  const kind = d => KIND[lab.devices[d] ? lab.devices[d].type : lab.hosts[d].kind || 'pc'];
  const hasSe = lab.links.some(l => l[1].startsWith('Se')), hasWl = hosts.some(h => lab.hosts[h].at[1] === 'wifi');
  const solV = [...new Set(devs.flatMap(d => lab.sol[d] ? [...parse(lab.sol[d]).vlans] : []))].filter(v => v > 1).sort((a, b) => a - b);
  const vLeg = solV.length ? solV.map(v => `<span><i style="border-top-color:${vcol(v)}"></i>VLAN ${v}</span>`).join('') + '<span><i class="tr"></i>Troncal 802.1Q</span>' : '';
  const forms = Object.fromEntries(gui.map(d => [d, guiForm(lab, d, uid + d)]));
  // título dentro del laboratorio (también con la terminal ampliada): tema de la página y laboratorio del enunciado
  const sec = el.closest('section'), kick = sec && sec.querySelector('.lab-intro .kicker'), h2 = sec && sec.querySelector('.lab-intro h2');
  const tema = document.title.split(' · ')[0].replace(/^Laboratorios /, ''), labN = kick ? kick.textContent.replace(/^Reto \d+ · /, '') : '';
  if (kick && !kick.textContent.includes(tema)) kick.textContent = tema + ' · ' + kick.textContent; // también en la cabecera del enunciado, lo primero que se ve
  el.classList.add('lab-red');
  el.innerHTML = `<div class="lr-row lr-top">
      <section class="lr-card lr-net"><h3>${esc(tema)}${labN ? ' · ' + esc(labN) : ''}${h2 ? `<small>${esc(h2.textContent)}</small>` : ''}</h3><div class="lab-topo"></div>
        <p class="lr-legend"><span><i class="gi"></i>Gigabit</span><span><i class="fa"></i>FastEthernet</span>${hasSe ? '<span><i class="se"></i>Serie</span>' : ''}${hasWl ? '<span><i class="wl"></i>Wi-Fi</span>' : ''}${vLeg}<span><i class="ok"></i>Ida del ping</span><span><i class="bk"></i>Vuelta (si va por otro camino)</span><span>🔍 clic en la red para ampliarla</span><span>✥ arrastra los textos para recolocarlos</span><button type="button" class="btn lr-etq">↺ Colocar textos</button></p></section>
      <section class="lr-card lr-pcard"><details class="lr-pdet" open><summary><h3>Ping y tracert</h3></summary>
        <div class="lr-ping"><label>Desde <select data-p="a">${hosts.map(h => `<option>${h}</option>`).join('')}</select></label>
          <label>Destino <select data-p="b">${hosts.map(h => `<option>${h}</option>`).join('')}</select></label>
          <button type="button" class="btn primary" data-a="ping">▶ Ping</button><button type="button" class="btn" data-a="trace">⇢ Tracert</button>
          <label>Animación <select class="lr-spd"><option value="0.5">0.5×</option><option value="1" selected>1×</option><option value="2">2×</option></select></label>
          <label>Veces <select class="lr-rep"><option>1</option><option>2</option><option>4</option><option value="indefinite">sin fin</option></select></label><button type="button" class="btn" data-a="stop">■ Parar</button></div>
        <pre class="lr-pout" aria-live="polite">Elige origen y destino y pulsa Ping (camino de ida y vuelta) o Tracert (routers que atraviesa, salto a salto).</pre>
        <table class="lr-hosts"></table></details></section>
    </div>
    <div class="lr-row lr-bottom">
      <section class="lr-card"><div class="lr-head"><h3>Misiones</h3><span class="lr-count"></span></div>
        <p class="lr-lead">Abre una misión y configura los equipos: las comprobaciones se marcan solas. En cada misión: <b>Pista</b> (comandos exactos de ese paso), <b>Comprobar</b> (qué falta o está mal en cada equipo) y <b>Aplicar</b> (solo ese paso).</p>
        <div class="lr-bar"><i></i></div>
        <div class="lr-ms"></div><p class="warnings" hidden></p>
        <div class="lab-actions"><button type="button" class="btn" data-a="sol">Solución completa</button><button type="button" class="btn" data-a="clear">↺ Reiniciar</button></div>
        <div class="lr-sol" hidden>${all.filter(d => lab.sol[d]).map(d => `<p><b>${d}</b> ${isHost(d) || !devs.includes(d) ? '(en su ventana gráfica)' : '(configuración completa, en modo configuración)'}:</p><pre>${esc(lab.sol[d])}</pre>`).join('')}
          <button type="button" class="btn primary" data-a="apply">Aplicar la solución</button></div>
</section>
      <section class="lr-card lr-term"><div class="lr-head"><h3>Terminal IOS${gui.length ? ' y equipos' : ''}</h3><button type="button" class="btn" data-zoom-term aria-pressed="false">⛶ Ampliar terminal</button></div>
        ${gui.length ? '<p class="lr-lead">Los routers y switches se configuran en la terminal; los PC, portátiles, servidores y puntos de acceso, en su pestaña <b>▣</b> con la ventana gráfica (como en Packet Tracer). Cada equipo final tiene también un <b>símbolo del sistema</b> con <code>ipconfig</code>, <code>ping</code>, <code>tracert</code>, <code>nslookup</code>, <code>telnet</code> y <code>ssh -l</code>.</p>' : ''}
        <div class="lab-tabs" role="tablist">${all.map(d => `<button type="button" role="tab" data-d="${d}"${gui.includes(d) ? ' class="gui"' : ''}>${d}</button>`).join('')}</div>
        <div class="lr-gui" hidden></div>
        <pre class="lr-screen" aria-live="polite"></pre>
        <div class="lr-in"><span class="lr-prompt"></span><input aria-label="Comando" autocomplete="off" spellcheck="false" autocapitalize="off"></div>
        <p class="lr-next"></p></section>
    </div>`;
  const $ = s => el.querySelector(s), screen = $('.lr-screen'), input = $('.lr-in input'), gbox = $('.lr-gui');
  const OPEN = new Set(), HINT = new Set(), CHK = new Set(), NOTE = {}; let ms = [], prevDone = null;
  const texts = () => Object.fromEntries(all.map(d => [d, ST[d].text]));
  const [selA, selB] = [$('[data-p=a]'), $('[data-p=b]')];
  [selA.value, selB.value] = lab.traces[0];
  const print = (d, x, c) => { ST[d].out.push([x, c || '']); if (ST[d].out.length > 600) ST[d].out.shift(); };
  const intro = d => {
    if (lab.devices[d] && lab.devices[d].type === 'ap') return;
    if (isHost(d)) { const h = lab.hosts[d]; print(d, `${d} · ${kind(d)} (simulado). Arriba, su ventana gráfica: Configuración IP${h.at[1] === 'wifi' ? ', Inalámbrico' : ''}${h.kind === 'server' ? ', Servicios (HTTP y DNS)' : ''}. Aquí, el símbolo del sistema: ${PC_HELP}.`, 'info'); return; }
    const mine = ST[d].text && ST[d].text !== start(d);
    print(d, `${d} · ${kind(d)} (simulado), ${start(d) ? 'con la configuración de partida (averiada): encuentra los fallos con show' : 'sin configurar'}. Escribe "enable" para empezar; "?" muestra ayuda.`, 'info');
    if (mine) print(d, 'Recuperada la configuración que escribiste antes en este navegador.', 'info');
    // trabajos guardados cuando la configuración básica venía cargada: avisar de que ahora la escribe el alumno
    if (mine && /hostname/.test(lab.sol[d] || '') && !/hostname/i.test(ST[d].text)) print(d, 'Ahora la configuración básica (hostname, IP, VLAN…) también la escribes tú: mira la misión 1.', 'info');
  };
  devs.concat(lab.endCfg ? hosts : []).forEach(intro);
  function save() { try { localStorage.setItem(key, JSON.stringify(Object.assign(Object.fromEntries(all.map(d => [d, ST[d].text])), { _shown: SHOWN }))); } catch (e) { /* almacenamiento no disponible: se pierde al recargar */ } }
  const prompt = () => isHost(cur) ? pcPrompt(PS[cur]) : promptOf(cur, ST[cur]);
  function renderTerm() {
    const g = gui.includes(cur), apTab = g && !isHost(cur);
    gbox.hidden = !g; screen.hidden = apTab; $('.lr-in').hidden = apTab;
    if (g && gbox.dataset.d !== cur) { gbox.dataset.d = cur; gbox.innerHTML = forms[cur](parseEnd(ST[cur].text)); guiStatus(); }
    screen.innerHTML = ST[cur].out.map(([x, c]) => c ? `<span class="${c}">${esc(x)}</span>` : esc(x)).join('\n');
    screen.scrollTop = screen.scrollHeight;
    $('.lr-prompt').textContent = prompt();
    input.type = isHost(cur) && PS[cur].wait && /Password/.test(PS[cur].wait.prompt) ? 'password' : 'text';
    el.querySelectorAll('[role=tab]').forEach(b => b.setAttribute('aria-selected', b.dataset.d === cur));
  }
  // estado de la ventana gráfica: lo que da el DHCP y si el portátil está conectado a la Wi-Fi
  function guiStatus() {
    if (!isHost(cur) || gbox.hidden || !net) return;
    const H = net.hosts[cur], st = gbox.querySelector('.lr-gst'), ws = gbox.querySelector('.lr-wst');
    if (H.dhcp) {
      ['ip', 'mask', 'gw', 'dns'].forEach(k => { const i = gbox.querySelector(`[data-g="${k}"]`); i.disabled = true; i.value = k === 'ip' ? H.ip || '' : k === 'mask' ? (H.ip ? n2ip(lenMask(H.len)) : '') : k === 'gw' ? H.gw || '' : H.dns || ''; });
      st.textContent = H.lease ? `✔ DHCP: IP recibida de ${H.lease.server}${H.lease.relay ? ' (reenviada por ' + H.lease.relay + ')' : ''}` : '✘ DHCP request failed: ' + (H.dhcpWhy || 'sin respuesta');
      st.className = 'lr-gst ' + (H.lease ? 'ok' : 'ko');
    } else { ['ip', 'mask', 'gw', 'dns'].forEach(k => { gbox.querySelector(`[data-g="${k}"]`).disabled = false; }); st.textContent = ''; }
    if (ws) { const a = net.assoc(cur); ws.textContent = a.ok ? '✔ Conectado al punto de acceso' : '✘ Sin conexión: ' + a.why; ws.className = 'lr-wst ' + (a.ok ? 'ok' : 'ko'); }
  }
  function hostTable() {
    $('.lr-hosts').innerHTML = '<tr><th>Equipo</th><th>IP</th><th>Gateway</th></tr>' + hosts.map(h => { const H = net.hosts[h];
      return `<tr><th>${h}</th><td>${H.ip ? H.ip + (H.dhcp ? ' (DHCP)' : '') : H.dhcp ? 'DHCP: sin IP' : 'sin IP'}</td><td>${H.gw || '-'}</td></tr>`; }).join('');
  }
  function refresh() {
    net = build(lab, Object.fromEntries(all.map(d => [d, ST[d].text])));
    net.shown = SHOWN;
    const warns = devs.flatMap(d => net.D[d].cfg.warn.map(w => `${d}: ${w}`));
    ms = missionsOf(lab, lab.checks(net));
    const done = ms.map(m => m.done), k = done.indexOf(false);
    // al completar una misión se cierra y se abre la siguiente pendiente
    if (!prevDone) { if (k >= 0) OPEN.add(k); } else if (done.some((d, i) => d && !prevDone[i])) { done.forEach((d, i) => d && OPEN.delete(i)); if (k >= 0) OPEN.add(k); }
    prevDone = done;
    const w = $('.warnings'); w.hidden = !warns.length; w.textContent = 'Líneas guardadas que el simulador no reconoce: ' + warns.join(' · ');
    if (last) showPing();
    hostTable(); guiStatus();
    drawMissions(); drawTopo($('.lab-topo'), lab, path, net);
  }
  // el último ping se repite al cambiar la configuración: así se ve cómo cambia el recorrido (por ejemplo, con ip ospf cost)
  // last = [origen (equipo final o router), destino (equipo final o IP), 'ping' | 'trace']
  function showPing() {
    const [a, b, mode] = last, dev = !lab.hosts[a], ip = lab.hosts[b] ? net.hosts[b].ip : b, po = $('.lr-pout');
    const head = `${a}${dev ? '#' : '>'} ${mode === 'trace' ? (dev ? 'traceroute' : 'tracert') : 'ping'} ${ip || b}\n`;
    if (mode === 'trace') {
      if (!ip) { path = null; po.innerHTML = esc(head) + `<span class="badd">${esc(b)} no tiene dirección IP</span>`; return; }
      const t = dev ? net.traceDev(a, ip) : net.trace(a, ip);
      path = { ok: t.ok, go: t.go, back: t.go, hops: t.hops };
      po.innerHTML = esc(head) + t.hops.map((h, k) => `<span class="${h.ok ? 'okk' : 'badd'}">${String(k + 1).padStart(2)}  ${h.ok ? esc(h.ip.padEnd(15)) : '*  *  *        '}</span>  ${esc(h.dev)}`).join('\n')
        + (t.go.ok ? '' : `\n<span class="badd">${String(t.hops.length + 1).padStart(2)}  *  *  *</span>`)
        + (t.ok ? '\n<span class="okk">Trace complete.</span>' : `\n <span class="diag">${esc(t.why)}</span>`);
      return;
    }
    const q = path = dev ? net.pingDev(a, ip) : ip ? net.pingIp(a, ip) : net.ping(a, b);
    po.innerHTML = esc(head) + (q.ok ? `<span class="okk">!!!!!  éxito</span>\n ida:    ${esc(pathTxt(q.go.path))}\n vuelta: ${esc(pathTxt(q.back.path))}`
      : `<span class="badd">.....  falla</span>\n ida: ${esc(pathTxt(q.go.path))}\n <span class="diag">${esc(q.why)}</span>`);
  }
  // nuevo ping o tracert (o cambio de velocidad o de veces): vuelve a animarse aunque se hubiera parado
  function play(again) { if (again && !last) return; delete $('.lab-topo').dataset.stop; if (last) showPing(); drawTopo($('.lab-topo'), lab, path, net); }
  function drawMissions() {
    const n = ms.filter(m => m.done).length, k = ms.findIndex(m => !m.done);
    $('.lr-count').textContent = `${n}/${ms.length}`;
    $('.lr-bar i').style.width = (100 * n / ms.length) + '%';
    $('.lr-ms').innerHTML = ms.map((m, i) => `<div class="ms${m.done ? ' done' : ''}"><button type="button" class="mh" data-m="${i}" aria-expanded="${OPEN.has(i)}"><span class="n">${m.done ? '✔' : i + 1}</span>${esc(m.t)}<span class="tag">${m.done ? 'completada' : m.c.filter(c => c[0]).length + '/' + m.c.length}</span></button>`
      + (OPEN.has(i) ? `<div class="mb"><p>${esc(m.d)}</p><ul>${m.c.map(([ok, t]) => `<li class="${ok ? 'ok' : 'ko'}">${ok ? '✔' : '✘'} ${esc(t)}</li>`).join('')}</ul>`
        + `<div class="lr-mact"><button type="button" class="btn" data-h="${i}">${HINT.has(i) ? 'Ocultar pista' : 'Pista'}</button>`
        + (m.k || m.g ? `<button type="button" class="btn" data-c="${i}">${CHK.has(i) ? 'Ocultar comprobación' : '🔍 Comprobar mis comandos'}</button>` : '')
        + (m.k || m.g || m.v ? `<button type="button" class="btn" data-ap="${i}">${m.v ? 'Lanzar estos show' : 'Aplicar esta misión'}</button>` : '') + '</div>'
        + (NOTE[i] ? `<p class="lr-note">${esc(NOTE[i])}</p>` : '')
        + (HINT.has(i) ? `<pre class="lr-hint">${esc(hintOf(lab, m))}</pre>` : '') + (CHK.has(i) ? diagHtml(m) : '') + '</div>' : '') + '</div>').join('');
    $('.lr-next').innerHTML = k < 0 ? '🎉 <b>¡Laboratorio superado!</b> Todas las misiones están completadas.'
      : `<b>Misión ${k + 1}:</b> ${esc(ms[k].t)} — falta: <span class="falta">${esc(ms[k].c.find(c => !c[0])[1])}</span>`;
  }
  // comprobación de la misión: por equipo, qué comando falta, cuál sobra o está mal y cómo corregirlo
  function diagHtml(m) {
    const D = diagOf(lab, m, texts()), bad = D.filter(x => !x.ok);
    const head = !bad.length ? `<p class="lr-note">${m.done ? 'Todo coincide con la solución.' : 'Los comandos de esta misión coinciden con la solución: lo que falta depende de otra misión o de otro equipo (' + esc((m.c.find(c => !c[0]) || ['', ''])[1]) + ').'}</p>` : '';
    return head + D.map(x => x.ok ? `<div class="lr-diag ok">✔ ${esc(x.dev)}: bien</div>`
      : `<div class="lr-diag"><b>${esc(x.dev)}</b><ul>${x.lines.map(l => `<li class="ko">${esc(l)}</li>`).join('')}</ul>${x.fix ? `<p>Comandos para dejarlo bien (en modo configuración):</p><pre class="lr-hint">${esc(x.fix)}</pre>` : ''}</div>`).join('');
  }
  // aplica solo esta misión (corrige lo que está mal y añade lo que falta) o, en la de verificación, lanza sus show
  function applyMission(i) {
    const m = ms[i];
    if (m.v) {
      for (const [d, cmd] of m.v) { print(d, promptOf(d, { mode: 'priv' }) + ' ' + cmd, 'echo'); print(d, runShow(net, lab, d, cmd, ST[d].text), 'o'); markShown(lab, net, SHOWN, d, showKey(cmd)); }
      NOTE[i] = 'Lanzados los show en la terminal de cada equipo: léelos allí.';
    } else {
      const r = applyOf(lab, m, texts());
      for (const [d, x] of Object.entries(r)) {
        if (x.text !== undefined) { ST[d].text = x.text; continue; }
        const st = ST[d];
        st.text = (st.text ? st.text + '\n' : '') + (parse(st.text).ctx !== 'g' ? 'end\n' : '') + x.add + '\nend';
        if (st.mode === 'cfg') st.mode = 'priv';
        print(d, `! Misión ${i + 1} aplicada (${m.t}). Comandos ejecutados:`, 'lab'); x.add.split('\n').forEach(l => print(d, l, 'echo'));
      }
      NOTE[i] = Object.keys(r).length ? 'Aplicada en: ' + Object.keys(r).join(', ') + '. Los comandos aparecen en la terminal de cada equipo.' : 'Esta misión ya coincide con la solución en todos los equipos.';
    }
    gbox.dataset.d = ''; save(); refresh(); renderTerm();
  }
  $('.lr-ms').onclick = e => {
    const b = e.target.closest('[data-m],[data-h],[data-c],[data-ap]'); if (!b) return;
    if (b.dataset.ap !== undefined) { applyMission(+b.dataset.ap); return; }
    const [set, i] = b.dataset.m !== undefined ? [OPEN, +b.dataset.m] : b.dataset.h !== undefined ? [HINT, +b.dataset.h] : [CHK, +b.dataset.c];
    set.has(i) ? set.delete(i) : set.add(i); drawMissions();
  };
  // ventana gráfica: cada cambio se guarda y se vuelve a comprobar todo
  const guiSave = () => { ST[cur].text = guiRead(gbox, parseEnd(ST[cur].text)); save(); refresh(); };
  gbox.addEventListener('change', e => { if (e.target.closest('[data-g]')) guiSave(); });
  gbox.addEventListener('click', e => {
    const del = e.target.closest('[data-del]'), addB = e.target.closest('[data-add]');
    if (!del && !addB) return;
    const E = parseEnd(ST[cur].text);
    if (del) E.records.splice(+del.dataset.del, 1);
    else { const nm = gbox.querySelector('[data-r=name]').value.trim().toLowerCase(), ip = gbox.querySelector('[data-r=ip]').value.trim(); if (!nm || ip2n(ip) === null) return; E.records = E.records.filter(r => r.name !== nm).concat({ name: nm, ip }); }
    ST[cur].text = guiRead(gbox, E); gbox.dataset.d = ''; save(); refresh(); renderTerm();
  });
  function exec(line) {
    const st = ST[cur], before = st.text;
    if (isHost(cur)) {
      const ps = PS[cur], pw = ps.wait && /Password/.test(ps.wait.prompt);
      print(cur, prompt() + (pw ? '' : ' ' + line), 'echo');
      if (line.trim() && !ps.wait) { st.hist.push(line); st.hi = st.hist.length; }
      const out = pcLine(lab, cur, ps, line, () => net, d => ST[d]);
      out.forEach(([x, c]) => print(cur, x, c));
      if (out.changed) { save(); refresh(); }
      if (out.ping || out.trace) { last = [cur, out.ping || out.trace, out.trace ? 'trace' : 'ping']; play(); }
      renderTerm(); return;
    }
    print(cur, prompt() + ' ' + line, 'echo');
    if (line.trim()) { st.hist.push(line); st.hi = st.hist.length; }
    const res = cliLine(lab, cur, st, line, () => net);
    for (const [x, c] of res) print(cur, x, c);
    const sk = showKey(line); // un show bien escrito cuenta para la misión de verificación
    if (st.text !== before) { save(); refresh(); }
    else if (sk && !res.some(x => x[1] === 'err') && markShown(lab, net, SHOWN, cur, sk)) { save(); refresh(); }
    const pr = res.ping || res.trace; // ping o traceroute desde el router: también en el panel y en la topología
    if (pr) { last = [cur, pr.ip, res.trace ? 'trace' : 'ping']; play(); }
    renderTerm();
  }
  input.onkeydown = e => {
    const st = ST[cur];
    if (e.key === 'Tab' && !e.shiftKey && input.value.trim() && !isHost(cur)) {
      e.preventDefault();
      const c = complete(st, input.value);
      if (c && c.line) input.value = c.line;
      else if (c) { print(cur, prompt() + ' ' + input.value, 'echo'); print(cur, c.list.join('  '), 'info'); renderTerm(); }
    } else if (e.key === 'Enter') { exec(input.value); input.value = ''; }
    else if (e.key === 'ArrowUp' && st.hi > 0) { input.value = st.hist[--st.hi]; e.preventDefault(); }
    else if (e.key === 'ArrowDown' && st.hi < st.hist.length) { input.value = st.hist[++st.hi] || ''; e.preventDefault(); }
  };
  screen.onclick = () => input.focus();
  el.querySelectorAll('[role=tab]').forEach(b => b.onclick = () => { cur = b.dataset.d; renderTerm(); if (!gui.includes(cur) || isHost(cur)) input.focus(); });
  $('[data-a=ping]').onclick = () => { last = [selA.value, selB.value, 'ping']; play(); };
  $('.lr-spd').onchange = e => { $('.lab-topo').dataset.spd = e.target.value; play(true); };
  $('.lr-rep').onchange = e => { $('.lab-topo').dataset.rep = e.target.value; play(true); };
  $('[data-a=stop]').onclick = () => { $('.lab-topo').dataset.stop = '1'; drawTopo($('.lab-topo'), lab, path, net); };
  $('[data-a=trace]').onclick = () => { last = [selA.value, selB.value, 'trace']; play(); };
  $('[data-a=sol]').onclick = e => { const s = $('.lr-sol'); s.hidden = !s.hidden; e.target.textContent = s.hidden ? 'Solución completa' : 'Ocultar solución'; };
  $('[data-a=apply]').onclick = () => {
    all.filter(d => lab.sol[d]).forEach(d => { ST[d].text = lab.sol[d]; ST[d].mode = 'priv'; if (devs.includes(d)) print(d, '! Solución aplicada: compruébala con show running-config', 'lab'); });
    gbox.dataset.d = ''; save(); refresh(); renderTerm();
  };
  $('[data-a=clear]').onclick = () => {
    if (!confirm(lab.start ? '¿Volver a la red averiada del principio? Se pierde lo que has cambiado.' : '¿Borrar todo lo que has configurado en este laboratorio?')) return;
    all.forEach(d => { Object.assign(ST[d], { text: start(d), mode: 'user', out: [], hist: [], hi: 0 }); intro(d); });
    hosts.forEach(h => { PS[h] = { sess: null, wait: null }; });
    path = last = null; $('.lr-pout').textContent = 'Elige origen y destino y pulsa Ping.'; OPEN.clear(); HINT.clear(); CHK.clear(); Object.keys(NOTE).forEach(k => delete NOTE[k]); SHOWN = {}; prevDone = null; gbox.dataset.d = '';
    save(); refresh(); renderTerm();
  };
  $('.lab-topo').dataset.k = 'lab-red-textos:' + id;
  $('.lr-etq').onclick = () => { try { localStorage.removeItem('lab-red-textos:' + id); } catch (e) { /* sin almacenamiento */ } drawTopo($('.lab-topo'), lab, path, net); };
  refresh(); renderTerm();
  // pantalla grande (proyector): los 4 paneles llenan lo que queda de ventana bajo la barra, las pestañas y el enunciado
  const fit = () => {
    if (!el.offsetParent || innerWidth < 1000 || innerHeight < 650) { el.style.height = ''; return; }
    el.style.height = Math.max(520, innerHeight - (el.getBoundingClientRect().top + scrollY) - 14) + 'px';
  };
  const later = () => requestAnimationFrame(fit);
  addEventListener('resize', later); addEventListener('hashchange', later);
  document.addEventListener('click', later); document.addEventListener('toggle', later, true);
  later();
}

/* topología (SVG claro) con el recorrido del último ping: ida en verde, vuelta en naranja si va por otro camino, y un paquete animado */
// color de cada VLAN en la topología y en la leyenda (las de los laboratorios fijas; el resto, por tono)
const VCOL = { 1: '#64748b', 10: '#2563eb', 20: '#16a34a', 30: '#d97706', 40: '#db2777', 50: '#0891b2', 99: '#9333ea' };
const vcol = v => VCOL[v] || `hsl(${v * 47 % 360},65%,42%)`;
function drawTopo(box, lab, q, net) {
  const NSs = 'http://www.w3.org/2000/svg';
  const mk = (tag, a, p, txt) => { const e = document.createElementNS(NSs, tag); for (const k in a) e.setAttribute(k, a[k]); if (txt !== undefined) e.textContent = txt; p.appendChild(e); return e; };
  box.innerHTML = '';
  const go = q ? q.go.path : null, back = q && q.ok && !q.hops ? q.back.path : null;
  const backOwn = !!back && pathTxt(back) !== pathTxt(go.slice().reverse());
  const pos = n => lab.devices[n] || lab.hosts[n];
  const P = Object.values(lab.devices).concat(Object.values(lab.hosts)).map(d => [d.x, d.y]).concat((lab.labels || []).map(([x, y]) => [x, y]));
  const X = P.map(p => p[0]), Y = P.map(p => p[1]), x0 = Math.min(...X) - 150, y0 = Math.min(...Y) - (q ? (backOwn ? 130 : 100) : 45);
  // el recuadro de SVI va abajo a la derecha; si ahí hay un equipo, se aparta a la derecha
  const crowd = Object.values(lab.sol).some(t => /interface vlan/i.test(t)) && Object.values(lab.devices).concat(Object.values(lab.hosts)).some(d => d.x > Math.max(...X) - 260 && d.y > Math.max(...Y) - 160) ? 250 : 0;
  const svg = mk('svg', { viewBox: `${x0} ${y0} ${Math.max(...X) + 150 + crowd - x0} ${Math.max(...Y) + 80 - y0}`, class: 'svg', role: 'img', 'aria-label': 'Topología del laboratorio' }, box);
  // el enlace a–b está en el recorrido seq; si hay dos enlaces entre los mismos equipos, vale el que anotó el reenvío
  const twin = (a, b) => lab.links.filter(l => (l[0] === a && l[2] === b) || (l[0] === b && l[2] === a)).length > 1;
  const onSeq = (seq, used, a, pa, b, pb) => !!seq && seq.some((x, k) => (x === a && seq[k + 1] === b) || (x === b && seq[k + 1] === a))
    && (!pa || !twin(a, b) || (used || []).some(u => u === a + '|' + pa || u === b + '|' + pb));
  const edges = lab.links.map(([a, pa, b, pb, bend]) => [a, b, pa.slice(0, 2), bend || 0, pa, pb]).concat(Object.entries(lab.hosts).map(([h, x]) => [h, x.at[0], x.at[1] === 'wifi' ? (net && !net.assoc(h).ok ? 'WX' : 'WL') : 'LAN', 0]));
  const STY = { Fa: ['#a06600', 3, '8 5'], Se: ['#c0267a', 3, '14 4 3 4'], Gi: ['#0769ad', 5, 'none'], LAN: ['#0769ad', 5, 'none'], WL: ['#7c3aed', 4, '3 9'], WX: ['#9aa7b4', 3, '3 9'] };
  // VLAN (si algún switch tiene VLAN creadas): enlace access del color de su VLAN; troncal 802.1Q gris grueso, rojo si las nativas no coinciden
  const swk = d => !!lab.devices[d] && /^(switch|mls)$/.test(lab.devices[d].type);
  const ifc = (d, p) => (net && net.D[d] && net.D[d].cfg.ifs[p]) || {};
  const vmode = !!net && Object.keys(lab.devices).some(d => swk(d) && net.D[d].cfg.vlans.size > 1);
  const l2 = (a, pa, b, pb) => {
    if (!vmode) return null;
    const E = lab.hosts[a] ? [[b, lab.hosts[a].at[1]]] : [[a, pa], [b, pb]];
    const sw = E.filter(([d, p]) => p && swk(d) && !ifc(d, p).noSw);
    if (!sw.length) return null;
    const trunk = net.trunks.some(l => (l[0] === a && l[1] === pa) || (l[2] === a && l[3] === pa)) || sw.some(([d, p]) => ifc(d, p).mode === 'trunk');
    if (!trunk) return { v: ifc(...sw[0]).vlan || 1 };
    const n = sw.map(([d, p]) => ifc(d, p).native || 1);
    return { trunk, nat: n[0], bad: n.length > 1 && n[0] !== n[1] };
  };
  // lo que ya ocupa sitio (cajas de equipos, PCs y textos; puntos de las líneas), para buscar huecos a los textos
  const boxes = [], pts = [], W = Math.max(...X) + 150 - x0, H = Math.max(...Y) + 80 - y0;
  const curve = (A, B, bend) => {
    const len = Math.hypot(B.x - A.x, B.y - A.y), nx = -(B.y - A.y) / len, ny = (B.x - A.x) / len;
    const C = { x: (A.x + B.x) / 2 + nx * bend * 2, y: (A.y + B.y) / 2 + ny * bend * 2 };
    return { len, nx, ny, C, at: t => ({ x: (1 - t) ** 2 * A.x + 2 * (1 - t) * t * C.x + t * t * B.x, y: (1 - t) ** 2 * A.y + 2 * (1 - t) * t * C.y + t * t * B.y }) };
  };
  for (const [a, b, t, bend, pa, pb] of edges) {
    const A = pos(a), B = pos(b), [col, w, dash] = STY[t] || STY.Gi, k = curve(A, B, bend);
    const hl = onSeq(go, q && q.go.used, a, pa, b, pb), hb = !hl && !!back && onSeq(back, q.back.used, a, pa, b, pb);
    const L = l2(a, pa, b, pb), vc = L && (L.trunk ? (L.bad ? '#c62828' : '#475569') : L.v > 1 ? vcol(L.v) : null);
    // enlace paralelo (bend): curva para que no tape al otro enlace entre los mismos equipos
    const d = `M${A.x},${A.y} Q${k.C.x},${k.C.y} ${B.x},${B.y}`;
    // con VLAN el enlace conserva su color y el camino del ping va debajo como un halo
    if (vc && (hl || hb)) mk('path', { d, fill: 'none', stroke: hl ? '#0b8763' : '#d9700a', 'stroke-width': 18, opacity: 0.45, 'stroke-linecap': 'round' }, svg);
    if (vc) mk('path', { d, fill: 'none', stroke: vc, 'stroke-width': L.trunk ? 9 : 6, 'stroke-linecap': 'round' }, svg);
    else mk('path', { d, fill: 'none', stroke: hl ? '#0b8763' : hb ? '#d9700a' : col, 'stroke-width': hl ? 7 : hb ? 6 : w, 'stroke-dasharray': hl || hb ? 'none' : dash, 'stroke-linecap': 'round' }, svg);
    for (let i = 0, n = Math.ceil(k.len / 12); i <= n; i++) { const p = k.at(i / n); pts.push([p.x, p.y]); }
  }
  for (const [n, d] of Object.entries(lab.devices)) {
    const hw = { mls: 96, switch: 78, ap: 62 }[d.type] || 40;
    boxes.push([d.x - hw, d.y - 36, d.x + hw, d.y + 36]);
    const g = mk('g', { transform: `translate(${d.x},${d.y})` }, svg);
    if (d.type === 'router') mk('circle', { r: 36, fill: '#0769ad' }, g);
    else if (d.type === 'ap') { mk('rect', { x: -58, y: -26, width: 116, height: 52, rx: 14, fill: '#6b3fa0' }, g); [14, 24].forEach(r => mk('path', { d: `M${-r * 0.7},${-30 - r * 0.45} A${r},${r} 0 0 1 ${r * 0.7},${-30 - r * 0.45}`, fill: 'none', stroke: '#6b3fa0', 'stroke-width': 4, 'stroke-linecap': 'round' }, g)); }
    else mk('rect', { x: -hw + 4, y: -32, width: 2 * hw - 8, height: 64, rx: 6, fill: d.type === 'mls' ? '#054a7a' : '#1f5f7a' }, g);
    mk('text', { y: d.type === 'router' || d.type === 'ap' ? 8 : -2, 'text-anchor': 'middle', class: 't', style: 'fill:#fff' }, g, n);
    if (d.type === 'mls' || d.type === 'switch') mk('text', { y: 21, 'text-anchor': 'middle', class: 'xs', style: 'fill:#cfe6f5' }, g, d.type === 'mls' ? 'switch multicapa' : '2960');
  }
  for (const [n, h] of Object.entries(lab.hosts)) {
    boxes.push([h.x - 72, h.y - 20, h.x + 72, h.y + 76]);
    const g = mk('g', { transform: `translate(${h.x},${h.y})` }, svg), ln = { fill: '#fff', stroke: '#0b2742', 'stroke-width': 2 };
    if (h.kind === 'server') { mk('rect', Object.assign({ x: -16, y: -24, width: 32, height: 44, rx: 3 }, ln), g); [-12, -4, 4].forEach(y => mk('line', { x1: -9, x2: 9, y1: y, y2: y, stroke: '#0b2742', 'stroke-width': 2 }, g)); }
    else if (h.kind === 'laptop') { mk('rect', Object.assign({ x: -20, y: -18, width: 40, height: 26, rx: 3 }, ln), g); mk('path', Object.assign({ d: 'M-28,14 L28,14 L22,8 L-22,8 Z' }, ln), g); }
    else mk('rect', Object.assign({ x: -22, y: -16, width: 44, height: 30, rx: 4 }, ln), g);
    mk('text', { y: 40, 'text-anchor': 'middle', class: 't sm' }, g, n);
    const hip = lab.endCfg ? (h.dhcp ? 'DHCP' : parseEnd(lab.sol[n]).ip) : h.ip;
    mk('text', { y: 62, 'text-anchor': 'middle', class: 'tm xs mono' }, g, hip || '');
  }
  // textos movibles con el ratón: su desplazamiento se guarda por laboratorio en este navegador
  let moved = {};
  try { moved = JSON.parse(localStorage.getItem(box.dataset.k) || '{}'); } catch (e) { moved = {}; }
  const grp = k => { const o = moved[k] || [0, 0]; return mk('g', { class: 'mv', 'data-k': k, 'data-o': o, transform: `translate(${o})` }, svg); };
  const tw = (s, fs) => s.length * fs * 0.6;
  // etiquetas de enlace encima de todo, con halo del color del fondo para que las líneas no las crucen
  (lab.labels || []).forEach(([x, y, t], i) => { boxes.push([x - tw(t, 20) / 2, y - 20, x + tw(t, 20) / 2, y + 6]); mk('text', { x, y, 'text-anchor': 'middle', class: 'tm lk' }, grp('red' + i), t); });
  // el rótulo del recorrido del ping (arriba a la izquierda) también ocupa sitio
  if (q) { const t = 'Ida y vuelta: ' + pathTxt(go) + '  ✗ falla'; boxes.push([x0, y0, x0 + 20 + tw(t, 23) * 0.92, y0 + (backOwn ? 72 : 40)]); }
  const ov = (b, c) => Math.max(0, Math.min(b[2], c[2]) - Math.max(b[0], c[0])) * Math.max(0, Math.min(b[3], c[3]) - Math.max(b[1], c[1]));
  const cost = b => boxes.reduce((s, c) => s + ov(b, c), 0) * 4 + pts.filter(([x, y]) => x > b[0] && x < b[2] && y > b[1] && y < b[3]).length * 120
    + ((b[2] - b[0]) * (b[3] - b[1]) - ov(b, [x0, y0, x0 + W, y0 + H])) * 8;
  // prueba varias posiciones a lo largo del enlace y a los dos lados, y se queda con la que menos pisa
  const place = (k, cv, ts, pref, lines) => {
    let best = null;
    ts.forEach((t, i) => [pref, -pref].forEach((s, j) => [0, 14].forEach(ex => {
      const P = cv.at(t), kk = s * cv.nx, anchor = kk > 0.35 ? 'start' : kk < -0.35 ? 'end' : 'middle', off = (anchor === 'middle' ? 30 : 16) + ex;
      const x = P.x + s * cv.nx * off, y = P.y + s * cv.ny * off + (anchor === 'middle' ? 0 : 6) - 3;
      const w = Math.max(...lines.map(([tx, , fs]) => tw(tx, fs))), bx = anchor === 'start' ? x : anchor === 'end' ? x - w : x - w / 2;
      const b = [bx - 10, y - 0.8 * lines[0][2] - 6, bx + w + 10, y + 20 * (lines.length - 1) + 11];
      const c = cost(b) + i * 40 + j * 90 + ex * 2;
      if (!best || c < best.c) best = { c, x, y, anchor, b };
    })));
    boxes.push(best.b);
    const g = grp(k), [p, q, r, u] = best.b;
    mk('rect', { x: p + 6, y: q + 4, width: r - p - 12, height: u - q - 8, fill: 'transparent' }, g); // se agarra también entre las dos líneas
    lines.forEach(([tx, cl], i) => mk('text', { x: best.x, y: best.y + 20 * i, 'text-anchor': best.anchor, class: cl }, g, tx));
  };
  // interfaz e IP a configurar en cada extremo de enlace, sacadas de la solución (así coinciden con lo que se corrige)
  const cfgs = lab._cfgs || (lab._cfgs = Object.fromEntries(iosDevs(lab).filter(n => lab.sol[n]).map(n => [n, parse(lab.sol[n])])));
  const ifOf = (d, p) => cfgs[d] && cfgs[d].ifs[p];
  const ends = lab.links.map(([a, pa, b, pb, bend]) => [a, pa, b, pb, bend || 0])
    .concat(Object.entries(lab.hosts).map(([h, x]) => [x.at[0], x.at[1], h, null, 0]));
  for (const [a, pa, b, pb, bend] of ends) {
    const cv = curve(pos(a), pos(b), bend), { nx, ny } = cv;
    // lado preferido: contrario a la etiqueta de red del enlace (si la hay); si no, hacia arriba
    const M = cv.at(0.5), near = (lab.labels || []).map(l => [Math.hypot(l[0] - M.x, l[1] - M.y), l]).filter(([d]) => d < 110).sort((p, q) => p[0] - q[0]);
    const L = near.length ? near[0][1] : null;
    const side = bend ? Math.sign(bend) : L ? -Math.sign(nx * (L[0] - M.x) + ny * (L[1] - M.y)) || 1 : ny > 0 ? -1 : 1;
    const gap = d => (lab.devices[d] ? { mls: 135, switch: 118, ap: 100 }[lab.devices[d].type] || 92 : 92);
    const along = (d, rev) => [0, 30, 60, 95, 140, 190].map(e => Math.min(0.45, (gap(d) + e) / cv.len)).map(t => rev ? 1 - t : t);
    const put = (dev, port, ts) => {
      const i = ifOf(dev, port); if (!i || !i.ip) return null;
      place(`${dev}.${port}`, cv, ts, side, [[port, 't ep', 17], [i.ip, 'tm ep mono', 17]]);
      return i;
    };
    const sw2 = pb && [a, b].every(x => lab.devices[x] && /^(switch|mls)$/.test(lab.devices[x].type)) && !(ifOf(a, pa) || {}).ip; // entre switches: solo el puerto (lo usa STP)
    if (sw2) { place(`${a}.${pa}`, cv, along(a, false), side, [[pa, 't ep', 17]]); place(`${b}.${pb}`, cv, along(b, true), side, [[pb, 't ep', 17]]); continue; }
    const ia = put(a, pa, along(a, false));
    if (pb) put(b, pb, along(b, true));
    if (!pb && ia && !L) place('red.' + b, cv, [0.7, 0.6, 0.8, 0.5], -side, [[`${n2ip(netOf(ia.ip, ia.len))}/${ia.len}`, 'tm lk', 20]]);
  }
  // SVI de cada switch multicapa (puertas de enlace de las VLAN), en un recuadro abajo a la derecha
  const svis = Object.keys(lab.devices).flatMap(d => Object.values((cfgs[d] || { ifs: {} }).ifs).filter(i => i.name.startsWith('Vlan') && i.ip).map(i => `${d} ${i.name}: ${i.ip}/${i.len}`));
  if (svis.length) {
    const xr = Math.max(...X) + 140 + crowd, yb = Math.max(...Y) + 60 - 24 * svis.length, g = grp('svi');
    mk('text', { x: xr, y: yb - 26, 'text-anchor': 'end', class: 't ep' }, g, 'SVI · gestión y puertas de enlace');
    svis.forEach((t, k) => mk('text', { x: xr, y: yb + 24 * k, 'text-anchor': 'end', class: 'tm ep mono' }, g, t));
  }
  if (q) {
    mk('text', { x: x0 + 14, y: y0 + 28, class: 't sm', style: 'fill:' + (q.ok ? '#0b8763' : '#c62828') }, svg, q.hops ? 'Tracert: ' + q.hops.map((h, k) => `${k + 1} ${h.dev}`).join(' → ') + (q.ok ? '' : '  ✗ falla')
      : (back && !backOwn ? 'Ida y vuelta: ' : 'Ida: ') + pathTxt(go) + (q.ok ? '' : '  ✗ falla'));
    // tracert: número de salto junto a cada equipo que responde (rojo si su respuesta no vuelve)
    if (q.hops) q.hops.forEach((h, k) => { const P = pos(h.dev); if (!P) return;
      mk('circle', { cx: P.x - 34, cy: P.y - 34, r: 17, fill: h.ok ? '#0b8763' : '#c62828', stroke: '#fff', 'stroke-width': 3 }, svg);
      mk('text', { x: P.x - 34, y: P.y - 27, 'text-anchor': 'middle', class: 't', style: 'fill:#fff;font-size:20px' }, svg, h.ok ? k + 1 : '*'); });
    if (backOwn) mk('text', { x: x0 + 14, y: y0 + 60, class: 't sm', style: 'fill:#d9700a' }, svg, 'Vuelta: ' + pathTxt(back));
    if (!q.ok) { const P = pos(go[go.length - 1]); mk('text', { x: P.x + 26, y: P.y - 26, class: 't', style: 'fill:#c62828' }, svg, '✗'); }
  }
  // el paquete recorre el camino: ida en verde, vuelta en naranja; si falla, se queda (en rojo) donde se pierde
  const seg = (seq, used) => {
    let d = '', len = 0;
    seq.forEach((x, k) => {
      const P = pos(x); if (!k) { d = `M${P.x},${P.y}`; return; }
      const Q = pos(seq[k - 1]), e = edges.find(([a, b, , , pa, pb]) => onSeq([seq[k - 1], x], used, a, pa, b, pb));
      const C = e ? curve(pos(e[0]), pos(e[1]), e[3]).C : P;
      d += ` Q${C.x},${C.y} ${P.x},${P.y}`; len += Math.hypot(P.x - Q.x, P.y - Q.y);
    });
    return [d, len];
  };
  if (q && !box.dataset.stop && !(root.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches)) {
    const [dg, lg] = seg(go, q.go.used), [db, lb] = back ? seg(back, q.back.used) : ['', 0];
    const dur = (Math.max(2, (lg + lb) / 300) / (+box.dataset.spd || 1)).toFixed(1) + 's', path = dg + db.replace(/^M\S+/, ''), rep = box.dataset.rep || 1;
    const dot = mk('circle', { r: 13, fill: q.ok ? '#0b8763' : '#c62828', stroke: '#fff', 'stroke-width': 4 }, svg);
    mk('animateMotion', { dur, repeatCount: rep, fill: 'freeze', path }, dot);
    const disc = (el, attr, vals, kt) => mk('animate', { attributeName: attr, values: vals.join(';'), keyTimes: kt.join(';'), calcMode: 'discrete', dur, repeatCount: rep, fill: 'freeze' }, el);
    const H = vmode ? vlanHops(go, q.go.used, false).concat(back ? vlanHops(back, q.back.used, true) : []) : [];
    if (H.length && H.some(h => h.v)) {
      // con VLAN: el paquete lleva el color de la VLAN de cada tramo y, en los troncales, la etiqueta 802.1Q (no en la nativa)
      const tot = H.reduce((t, h) => t + h.len, 0) || 1; let acc = 0;
      const kt = H.map(h => { const t = (acc / tot).toFixed(3); acc += h.len; return t; });
      disc(dot, 'fill', H.map(h => h.v ? vcol(h.v) : h.back ? '#d9700a' : '#0b8763'), kt);
      if (!q.ok) dot.setAttribute('stroke', '#c62828');
      for (const t of new Set(H.filter(h => h.tag).map(h => h.v))) {
        const g = mk('g', { opacity: 0 }, svg), lbl = '802.1Q · VLAN ' + t, w = lbl.length * 8.4 + 16;
        mk('rect', { x: -w / 2, y: -50, width: w, height: 24, rx: 12, fill: vcol(t), stroke: '#fff', 'stroke-width': 2 }, g);
        mk('text', { y: -33, 'text-anchor': 'middle', class: 't', style: 'fill:#fff;font-size:15px' }, g, lbl);
        mk('animateMotion', { dur, repeatCount: rep, fill: 'freeze', path }, g);
        disc(g, 'opacity', H.map(h => h.tag && h.v === t ? 1 : 0), kt);
      }
    } else if (back) disc(dot, 'fill', ['#0b8763', '#d9700a'], ['0', (lg / (lg + lb)).toFixed(3)]);
  }
  // VLAN de cada tramo del recorrido: la del puerto access; en un troncal, la de los puertos access del mismo tramo de capa 2
  // (entre routers, equipos finales o multicapa con ip routing). Etiqueta 802.1Q si va por un troncal y no es la nativa
  function vlanHops(seq, used, isBack) {
    const H = seq.slice(1).map((y, k) => {
      const x = seq[k], e = edges.find(([a, b, , , pa, pb]) => onSeq([x, y], used, a, pa, b, pb)), L = e ? l2(e[0], e[4], e[1], e[5]) : null;
      return { x, y, L, v: L && !L.trunk ? L.v : null, len: Math.hypot(pos(y).x - pos(x).x, pos(y).y - pos(x).y), back: isBack };
    });
    const l3 = n => !swk(n) || (net.D[n].type === 'mls' && net.D[n].cfg.ipRouting);
    for (let i = 0; i < H.length;) {
      let j = i; while (j < H.length - 1 && !l3(H[j].y)) j++;
      const run = H.slice(i, j + 1), v = (run.find(h => h.v) || {}).v;
      run.forEach(h => { if (h.L && h.L.trunk && v) { h.v = v; h.tag = v !== h.L.nat; } });
      i = j + 1;
    }
    return H;
  }
  if (box._mv) return;
  // arrastre (una sola vez por contenedor): mover un texto no amplía la topología
  box._mv = true;
  let drag = null, dragged = false;
  box.addEventListener('pointerdown', e => {
    const g = e.target.closest('.mv'); if (!g) return;
    drag = { g, s: g.ownerSVGElement.getScreenCTM().a, x: e.clientX, y: e.clientY, o: g.dataset.o.split(',').map(Number) };
    dragged = false; g.setPointerCapture(e.pointerId); e.preventDefault();
  });
  box.addEventListener('pointermove', e => {
    if (!drag) return;
    const dx = (e.clientX - drag.x) / drag.s, dy = (e.clientY - drag.y) / drag.s;
    if (Math.abs(dx) + Math.abs(dy) > 3) dragged = true;
    drag.g.dataset.o = [Math.round(drag.o[0] + dx), Math.round(drag.o[1] + dy)];
    drag.g.setAttribute('transform', `translate(${drag.g.dataset.o})`);
  });
  box.addEventListener('pointerup', () => {
    if (!drag) return;
    if (dragged) {
      const all = {}; box.querySelectorAll('.mv').forEach(g => { if (g.dataset.o !== '0,0') all[g.dataset.k] = g.dataset.o.split(',').map(Number); });
      try { localStorage.setItem(box.dataset.k, JSON.stringify(all)); } catch (e) { /* sin almacenamiento: vale hasta recargar */ }
    }
    drag = null;
  });
  box.addEventListener('click', e => { if (dragged) { dragged = false; e.stopPropagation(); } }, true);
}

// equipos con terminal IOS (routers y switches; no el punto de acceso ni los equipos finales)
const iosDevs = lab => Object.keys(lab.devices).filter(d => lab.devices[d].type !== 'ap');
const api = { hintOf, diagOf, applyOf, showKey, markShown, verifyChecks, iosDevs, parseEnd, endText, pcLine, pcPrompt, vtyOpen, remoteOk, resolve, browse, showStp, complete, parse, build, showRoute, showOspfIf, showOspfNb, runShow, cliLine, promptOf, LABS, mount, missionsOf, normIf, classful };
if (typeof module !== 'undefined' && module.exports) module.exports = api;
else {
  root.LabRed = api;
  document.addEventListener('DOMContentLoaded', () => document.querySelectorAll('[data-lab]').forEach(el => mount(el, el.dataset.lab)));
}
})(typeof window !== 'undefined' ? window : globalThis);
