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

/* ---------- analizador ---------- */
function newCfg() {
  return { ipRouting: false, vlans: new Set([1]), vlanNames: {}, ifs: {}, rip: null, ospf: null, statics: [], shows: [], warn: [],
    hostname: null, domain: null, rsa: 0, sshVer: null, users: {}, enable: null, encrypt: false, banner: null, lines: {},
    acls: {}, nat: { rules: [], pools: {} }, dhcp: { excl: [], pools: {} }, stp: { mode: 'pvst', prio: {} } };
}
function iface(cfg, name) {
  return cfg.ifs[name] || (cfg.ifs[name] = { name, ip: null, len: null, shut: null, noSw: false, mode: null, vlan: 1, cost: null, bw: null, encap: false, allowed: null,
    encapS: null, clock: null, ppp: null, papSent: null, aclIn: null, aclOut: null, nat: null, helper: null, dhcpCl: false, dot1q: null,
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
  if (w[0] === 'ip' && w[1] && ['domain-lookup', 'ssh', 'default-gateway', 'helper-address', 'http', 'name-server', 'cef', 'classless', 'subnet-zero'].some(k => is(w[1], k, k === 'domain-lookup' ? 8 : 3))) return true; // «ip dom» es ambiguo en IOS: no se acepta en silencio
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
    if (is(t[0], 'vlan', 2) && t[1] && /^[\d,\s-]+$/.test(t.slice(1).join(''))) {
      curV = [];
      for (const part of t.slice(1).join('').split(',')) {
        const [a, b] = part.split('-').map(Number);
        for (let v = a; v <= (b || a); v++) if (v >= 1 && v <= 4094) { cfg.vlans.add(v); curV.push(v); }
      }
      ctx = 'vlan'; return true;
    }
    if (t[0] === 'no' && is(t[1], 'vlan', 2) && +t[2]) { cfg.vlans.delete(+t[2]); ctx = 'g'; return true; }
    if (is(t[0], 'router', 3) && is(t[1], 'rip', 2)) { cfg.rip = cfg.rip || { version: 1, nets: [], auto: true, passive: passiveSet() }; ctx = 'rip'; return true; }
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
    if (is(w[0], 'crypto', 3) && is(w[1], 'key', 2) && is(w[2], 'zeroize', 2)) { cfg.rsa = 0; return true; }
    if (is(w[0], 'crypto', 3) && is(w[1], 'key', 2) && is(w[2], 'generate', 2) && is(w[3], 'rsa', 1) && !no) {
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
      cfg.users[W[1]] = { pass: W[W.length - 1], secret: is(w[k], 'secret', 3), priv: pv > 0 ? +w[pv + 1] : 1 }; return true;
    }
    if (is(w[0], 'enable', 2) && (is(w[1], 'secret', 3) || is(w[1], 'password', 4))) {
      if (no) { cfg.enable = null; return true; }
      if (!W[2]) return false;
      cfg.enable = { secret: is(w[1], 'secret', 3), pass: W[W.length - 1] }; return true;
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
    if (is(w[0], 'password', 4)) { if (no) { L.pass = null; return true; } if (!T[1]) return false; L.pass = T[T.length - 1]; return true; }
    if (is(w[0], 'login', 4)) { L.login = no ? null : is(w[1], 'local', 2) ? 'local' : w[1] ? null : 'line'; return no || !w[1] || is(w[1], 'local', 2); }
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
      vs.forEach(v => { cfg.stp.prio[v] = p; }); return 'keep';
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
      if (is(t[2], 'trunk', 2) || is(t[2], 'nonegotiate', 3)) return true;
      return false;
    }
    if (is(t[0], 'switchport', 2)) {
      if (t.length === 1) return all(i => { i.noSw = false; });
      if (is(t[1], 'mode', 2) && is(t[2], 'access', 2)) return all(i => { i.mode = 'access'; });
      if (is(t[1], 'mode', 2) && is(t[2], 'trunk', 2)) return all(i => { i.mode = 'trunk'; });
      if (is(t[1], 'mode', 2) && is(t[2], 'dynamic', 2)) return all(i => { i.mode = 'dynamic'; });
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
      if (is(t[1], 'trunk', 2) || is(t[1], 'nonegotiate', 3)) return true;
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
      if (is(w[1], 'dot1q', 2) && (no || +w[2])) return all(i => { i.dot1q = no ? null : +w[2]; });
      return null;
    }
    if (is(w[0], 'clock', 2) && is(w[1], 'rate', 2)) { if (!no && !+w[2]) return false; return all(i => { i.clock = no ? null : +w[2]; }); }
    if (is(w[0], 'ppp', 3)) {
      if (is(w[1], 'authentication', 3)) {
        const m = w.slice(2).filter(x => x === 'chap' || x === 'pap');
        if (!no && !m.length) return false;
        return all(i => { i.ppp = no ? null : m; });
      }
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
    if (is(w[0], 'default-information', 3) || is(w[0], 'redistribute', 3)) return true; // shortcut: se aceptan pero el simulador no reparte estáticas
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
    if (m === 'chap') {
      const u1 = X.cfg.users[Y.cfg.hostname], u2 = Y.cfg.users[X.cfg.hostname];
      if (!u1) return `CHAP: ${X.name} no tiene username ${Y.cfg.hostname}`;
      if (!u2) return `CHAP: ${Y.name} no tiene username ${X.cfg.hostname}`;
      return u1.pass === u2.pass ? null : 'CHAP: las contraseñas no coinciden';
    }
    const s = iy.papSent, u = s && X.cfg.users[s.u];
    if (!s) return `PAP: ${Y.name} no envía usuario (ppp pap sent-username)`;
    return u && u.pass === s.p ? null : `PAP: ${X.name} rechaza el usuario ${s.u}`;
  };
  return auth(A, ia, B, ib) || auth(B, ib, A, ia) || 'up';
}

function build(lab, texts) {
  const D = {};
  for (const [name, d] of Object.entries(lab.devices)) {
    const cfg = parse(texts[name] || '');
    cfg.hostSet = !!cfg.hostname; cfg.hostname = cfg.hostname || name;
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
  // enlaces serie: protocolo up solo si coincide la encapsulación (HDLC por defecto) y, con PPP, pasa la autenticación
  const serial = {};
  for (const [a, pa, b, pb] of lab.links) {
    if (!pa.startsWith('Se') && !pb.startsWith('Se')) continue;
    const st = serialState(D[a], pa, D[b], pb);
    serial[a + '|' + pa] = serial[b + '|' + pb] = st;
    if (st !== 'up') for (const [x, px] of [[a, pa], [b, pb]]) D[x].l3 = D[x].l3.filter(i => i.name !== px);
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
  // router de borde: default-information originate y una ruta por defecto que funcione (o always)
  const defOrigOn = d => !!(d.cfg.ospf && d.cfg.ospf.defOrig) && (d.cfg.ospf.defOrig.always || d.cfg.statics.some(s => s.len === 0
    && (s.out ? d.l3.some(x => x.name === s.out) : d.l3.some(x => inNet(s.nh, x.net, x.len)))));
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

  // tabla final: por cada red, la fuente de menor distancia administrativa
  for (const d of Object.values(D)) {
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
  // ping ICMP salto a salto desde un PC; kind = echo (ida) o echo-reply (vuelta). Devuelve el camino, a quién llega y con qué origen
  // anota cada enlace entre equipos que cruza el paquete (para dibujar el enlace exacto si hay dos entre los mismos)
  let used = [];
  function forward(...a) { used = []; const r = forward0(...a); r.used = used; return r; }
  function forward0(fromHost, dstIp, kind, srcIp) {
    const h = hostAt(fromHost), path = [fromHost];
    let src = srcIp || h.ip, dst = dstIp;
    kind = kind || 'echo';
    const hl = h.len || 24;
    if (inNet(dst, netOf(h.ip, hl), hl)) {
      const dstH = Object.entries(lab.hosts).find(([, x]) => x.ip === dst);
      const s = hostSide(h);
      if (!dstH) { // la IP de su propia puerta de enlace u otra interfaz del router en su red
        const g = hostGws(h).find(x => x.i.ip === dst);
        return g ? { ok: true, path: path.concat(g.l2), to: g.i.dev, src } : { ok: false, path, why: 'No hay ningún equipo con ' + dst };
      }
      const sx = hostSide(dstH[1]);
      if (!s && !sx && h.at.join() === dstH[1].at.join()) return { ok: true, path: path.concat(dstH[0]), to: dstH[0], src };
      if (s && sx && s.v === sx.v && dstH[1].at[0] in s.dom) return { ok: true, path: path.concat(l2path(s.dom, dstH[1].at[0]), dstH[0]), to: dstH[0], src };
      return { ok: false, path, why: `${fromHost} y ${dstH[0]} no están en la misma VLAN conectada (revisa VLAN, puertos access y troncal)` };
    }
    const g = hostGws(h).find(x => x.i.ip === h.gw);
    if (!g) return { ok: false, path, why: `${fromHost}: su puerta de enlace ${h.gw} no responde ` + (lab.devices[h.at[0]].type === 'router'
      ? `(¿${h.at[0]} ${h.at[1]} con ip address ${h.gw} y no shutdown?)` : '(¿SVI creada y activa, VLAN en el troncal?)') };
    path.push(...g.l2.slice(0, -1));
    let dev = g.i.dev, inIf = g.i.name, ttl = 16;
    while (ttl--) {
      path.push(dev);
      const d = D[dev];
      // orden de IOS: ACL de entrada · NAT fuera→dentro · enrutamiento · NAT dentro→fuera · ACL de salida
      let why = aclDrop(dev, inIf, 'in', src, dst, kind);
      if (why) return { ok: false, path, why };
      dst = natIn(dev, inIf, dst, src);
      if (d.l3.some(i => i.ip === dst)) return { ok: true, path, to: dev, src }; // es una IP del propio equipo
      if (d.type === 'mls' && !d.cfg.ipRouting) return { ok: false, path, why: `${dev}: sin «ip routing» el switch no enruta entre redes` };
      const r = routes[dev].filter(r => inNet(dst, r.net, r.len)).sort((a, b) => b.len - a.len || adOf(a) - adOf(b))[0];
      if (!r) return { ok: false, path, why: `${dev}: no tiene ruta hacia ${dst}` };
      src = natOut(dev, inIf, r.out, src, dst);
      why = aclDrop(dev, r.out, 'out', src, dst, kind);
      if (why) return { ok: false, path, why };
      if (r.t === 'C') {
        for (const [n, x] of Object.entries(lab.hosts)) {
          if (x.ip !== dst) continue;
          const gx = hostGws(x).find(q => q.i.dev === dev && q.i.name === r.out);
          if (gx) return { ok: true, path: path.concat(gx.l2.slice(0, -1).reverse(), n), to: n, src };
        }
        const o = ownerOf(dst), e = o && adj.find(e => e.a === dev && e.ia.name === r.out && e.b === o.name);
        if (e) { used.push(dev + '|' + e.ia.name); dev = e.b; inIf = e.ib.name; continue; } // la IP de un router vecino
        return { ok: false, path, why: `${dev}: la red está conectada pero no llega a ${dst}` };
      }
      const e = adj.find(e => e.a === dev && e.ia.name === r.out && (!r.nh || e.ib.ip === r.nh));
      if (!e) return { ok: false, path, why: `${dev}: el siguiente salto ${r.nh} no responde` };
      used.push(dev + '|' + e.ia.name); dev = e.b; inIf = e.ib.name;
    }
    return { ok: false, path, why: 'Bucle de enrutamiento (TTL agotado)' };
  }
  // ping desde un PC a una IP: ida (echo) y vuelta (echo-reply) hacia el origen con el que llegó (traducido si hubo NAT)
  function pingIp(a, ip) {
    const go = forward(a, ip, 'echo');
    if (!go.ok) return { ok: false, go, why: go.why };
    if (!lab.hosts[go.to]) return { ok: true, go, back: { ok: true, path: go.path.slice().reverse(), used: go.used } }; // responde un router: vuelta por el mismo camino
    const back = forward(go.to, go.src, 'echo-reply', ip);
    return { ok: back.ok, go, back, why: back.ok ? '' : 'Falla la respuesta: ' + back.why };
  }
  const ping = (a, b) => pingIp(a, hostAt(b).ip);
  const neighbors = dev => oAdj.filter(e => e.a === dev).map(e => e.b);
  // router-id: el configurado; si no, la IP más alta de una loopback y, si no hay, la más alta de las interfaces activas
  const rid = dev => {
    const d = D[dev], lo = d.l3.filter(i => i.name.startsWith('Lo')), pool = lo.length ? lo : d.l3;
    return (d.cfg.ospf && d.cfg.ospf.rid) || (pool.length ? n2ip(Math.max(...pool.map(i => ip2n(i.ip)))) : '0.0.0.0');
  };
  return { D, routes, adj, oAdj, trunks, ping, pingIp, forward, neighbors, l3For, rid, serial, natLog, ospfOn: i => ospfOn(D[i.dev], i), ripOn: i => ripOn(D[i.dev], i) };
}

/* ---------- show ip route ---------- */
function showRoute(net, dev, only) {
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
    else L.push(`${(r.e2 ? 'O*E2' : r.t).padEnd(8)}${pfx} [${AD[r.t]}/${r.metric}] via ${r.nh}, ${ifLong(r.out)}`);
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
const SHOWS = 'show ip route [rip|ospf|static|connected] · show ip interface brief · show interfaces [X] · show controllers serial X · show ip protocols · show ip ospf [neighbor | interface brief] · show ip rip database · show access-lists · show ip nat translations | statistics · show ip dhcp pool | binding · show ip ssh · show crypto key mypubkey rsa · show vlan brief · show interfaces trunk · show interfaces X switchport · show spanning-tree · show etherchannel summary · show port-security · show standby brief · show cdp neighbors · show users · show version · show clock · show running-config';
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
    const admin = d.type === 'router' || n.startsWith('Vlan') ? c.shut !== false : c.shut === true;
    const ser = net.serial[dev + '|' + n], lineUp = l3 ? true : !admin && (n.startsWith('Vlan') ? false : wired.has(n));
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
    const ps = ports.filter(n => { const c = d.cfg.ifs[n] || {}; return !c.noSw && c.mode !== 'trunk' && (c.vlan || 1) === v; });
    L.push(pad(v, 5) + pad(d.cfg.vlanNames[v] || (v === 1 ? 'default' : 'VLAN' + String(v).padStart(4, '0')), 33) + pad('active', 10) + ps.join(', '));
  }
  return L.join('\n');
}
function showTrunk(net, dev) {
  const d = net.D[dev];
  if (d.type === 'router') return '% Invalid input detected: show interfaces trunk es un comando de switch';
  const tr = Object.values(d.cfg.ifs).filter(i => i.mode === 'trunk' && !i.noSw).sort((a, b) => byIf(a.name, b.name));
  if (!tr.length) return '';
  const on = n => net.trunks.some(([a, pa, b, pb]) => (a === dev && pa === n) || (b === dev && pb === n));
  const L = ['Port        Mode         Encapsulation  Status        Native vlan'];
  tr.forEach(i => L.push(pad(i.name, 12) + pad('on', 13) + pad(i.encap ? '802.1q' : '(falta dot1q)', 15) + pad(on(i.name) ? 'trunking' : 'not-trunking', 14) + '1'));
  const list = s => { if (!s) return '1-4094'; const v = [...s].sort((a, b) => a - b), out = []; for (let k = 0; k < v.length; k++) { let j = k; while (v[j + 1] === v[j] + 1) j++; out.push(j > k ? `${v[k]}-${v[j]}` : `${v[k]}`); k = j; } return out.join(',') || 'none'; };
  L.push('', 'Port        Vlans allowed on trunk'); tr.forEach(i => L.push(pad(i.name, 12) + list(i.allowed)));
  L.push('', 'Port        Vlans allowed and active in management domain'); tr.forEach(i => L.push(pad(i.name, 12) + list(new Set([...d.cfg.vlans].filter(v => !i.allowed || i.allowed.has(v))))));
  return L.join('\n');
}
// show interfaces X switchport: modo administrativo (lo escrito) y operativo (sin modo, el puerto hacia un PC funciona como access)
function showSwitchport(net, dev, n) {
  const d = net.D[dev], c = d.cfg;
  if (d.type === 'router') return '% Invalid input detected: show interfaces X switchport es un comando de switch';
  const i = c.ifs[n] || { mode: null, vlan: 1, noSw: false, encap: false, allowed: null };
  if (i.noSw) return `Name: ${n}\nSwitchport: Disabled`;
  const nm = v => !c.vlans.has(v) ? 'Inactive' : c.vlanNames[v] || (v === 1 ? 'default' : 'VLAN' + String(v).padStart(4, '0'));
  return [`Name: ${n}`, 'Switchport: Enabled', `Administrative Mode: ${i.mode === 'trunk' ? 'trunk' : i.mode === 'access' ? 'static access' : 'dynamic auto'}`,
    `Operational Mode: ${i.mode === 'trunk' ? 'trunk' : 'static access'}`, `Administrative Trunking Encapsulation: ${i.encap ? 'dot1q' : 'negotiate'}`,
    `Access Mode VLAN: ${i.vlan} (${nm(i.vlan)})`, 'Trunking Native Mode VLAN: 1 (default)', `Trunking VLANs Enabled: ${i.allowed ? [...i.allowed].sort((a, b) => a - b).join(',') : 'ALL'}`].join('\n');
}
function showOspf(net, dev) {
  const o = net.D[dev].cfg.ospf;
  if (!o) return '% OSPF no está configurado';
  return [` Routing Process "ospf ${o.pid}" with ID ${net.rid(dev)}`, ` Reference bandwidth unit is ${o.ref} mbps`, ' Number of areas in this router is 1. 1 normal 0 stub 0 nssa',
    `    Area BACKBONE(0)`, `        Number of interfaces in this area is ${net.D[dev].l3.filter(i => net.ospfOn(i)).length}`].join('\n');
}
// show running-config: se genera desde la configuración interpretada (estado final, nombres largos y sangría), como IOS
function runningConfig(lab, dev, text) {
  const c = parse(text), type = lab.devices[dev].type, sw = type !== 'router', out = [], add = (...l) => out.push(...l);
  const mask = len => n2ip(lenMask(len)), hx = p => Array.from(p).map(ch => ch.charCodeAt(0).toString(16)).join('').toUpperCase();
  const sec = (k, p) => k ? `secret 5 $1$mERr$${hx(p).slice(0, 22)}` : c.encrypt ? `password 7 ${hx(p)}` : `password ${p}`;
  const sep = () => { if (out[out.length - 1] !== '!') add('!'); };
  add('Building configuration...', '', `Current configuration : ${(text || '').length * 3 + 600} bytes`, '!', 'version 15.2');
  if (c.encrypt) add('service password-encryption');
  sep(); add('hostname ' + (c.hostname || dev)); sep();
  if (c.enable) add('enable ' + sec(c.enable.secret, c.enable.pass));
  Object.entries(c.users).forEach(([u, x]) => add(`username ${u}${x.priv !== 1 ? ' privilege ' + x.priv : ''} ${sec(x.secret, x.pass)}`));
  if (c.domain) add('ip domain-name ' + c.domain);
  c.dhcp.excl.forEach(([a, b]) => add(`ip dhcp excluded-address ${a}${a !== b ? ' ' + b : ''}`));
  Object.values(c.dhcp.pools).forEach(P => { sep(); add('ip dhcp pool ' + P.name); if (P.net) add(` network ${P.net} ${mask(P.len)}`); if (P.gw) add(' default-router ' + P.gw);
    if (P.dns.length) add(' dns-server ' + P.dns.join(' ')); if (P.domain) add(' domain-name ' + P.domain); (P.extra || []).forEach(l => add(' ' + l)); });
  sep();
  if (sw && c.ipRouting) add('ip routing');
  if (c.sshVer) add('ip ssh version ' + c.sshVer);
  (c.extra || []).forEach(l => add(l));
  if (sw) { add('spanning-tree mode ' + c.stp.mode); Object.entries(c.stp.prio).forEach(([v, p]) => add(`spanning-tree vlan ${v} priority ${p}`)); }
  if (sw) [...c.vlans].filter(v => v !== 1).sort((a, b) => a - b).forEach(v => { sep(); add('vlan ' + v); if (c.vlanNames[v]) add(' name ' + c.vlanNames[v]); }); // como el laboratorio VLAN (VTP transparente)
  const order = n => n.replace(/\d+/g, d => d.padStart(4, '0'));
  for (const i of Object.values(c.ifs).sort((a, b) => order(a.name).localeCompare(order(b.name)))) {
    const svi = i.name.startsWith('Vlan'), l3 = !sw || svi || i.noSw, sub = i.name.includes('.');
    sep(); add('interface ' + ifLong(i.name));
    (i.extra || []).filter(l => /^desc/i.test(l)).forEach(l => add(' ' + l));
    if (i.dot1q) add(' encapsulation dot1Q ' + i.dot1q);
    if (sw && !svi && i.noSw) add(' no switchport');
    if (i.ip) add(` ip address ${i.ip} ${mask(i.len)}`); else if (i.dhcpCl) add(' ip address dhcp'); else if (l3) add(' no ip address');
    if (i.helper) add(' ip helper-address ' + i.helper);
    if (i.aclIn) add(` ip access-group ${i.aclIn} in`);
    if (i.aclOut) add(` ip access-group ${i.aclOut} out`);
    if (i.nat) add(' ip nat ' + i.nat);
    if (i.cost) add(' ip ospf cost ' + i.cost);
    if (i.hsrp) { const h = i.hsrp; if (h.ip) add(` standby ${h.group} ip ${h.ip}`); if (h.prio !== 100) add(` standby ${h.group} priority ${h.prio}`); if (h.preempt) add(` standby ${h.group} preempt`); }
    if (i.encapS === 'ppp') add(' encapsulation ppp');
    if (i.ppp) add(' ppp authentication ' + i.ppp.join(' '));
    if (i.papSent) add(` ppp pap sent-username ${i.papSent.u} password 0 ${i.papSent.p}`);
    if (i.bw) add(' bandwidth ' + i.bw);
    if (i.clock) add(' clock rate ' + i.clock);
    if (sw && !l3) {
      if (i.encap) add(' switchport trunk encapsulation dot1q');
      if (i.allowed) add(' switchport trunk allowed vlan ' + ([...i.allowed].sort((a, b) => a - b).join(',') || 'none'));
      if (i.vlan !== 1) add(' switchport access vlan ' + i.vlan);
      if (i.mode && i.mode !== 'dynamic') add(' switchport mode ' + i.mode);
      if (i.ps) { const P = i.ps; if (P.max !== 1) add(' switchport port-security maximum ' + P.max); if (P.violation !== 'shutdown') add(' switchport port-security violation ' + P.violation);
        if (P.sticky) add(' switchport port-security mac-address sticky'); P.macs.forEach(m => add(' switchport port-security mac-address ' + m)); if (P.on) add(' switchport port-security'); }
      if (i.chan) add(` channel-group ${i.chan.n} mode ${i.chan.mode}`);
      if (i.portfast) add(' spanning-tree portfast');
      if (i.bpdu) add(' spanning-tree bpduguard enable');
    }
    (i.extra || []).filter(l => !/^desc/i.test(l)).forEach(l => add(' ' + l));
    if (i.shut === true || (i.shut !== false && (!sw || svi) && !sub)) add(' shutdown');
  }
  const pas = p => p.def ? [' passive-interface default', ...[...p.no].map(n => ' no passive-interface ' + ifLong(n))] : [...p.yes].map(n => ' passive-interface ' + ifLong(n));
  if (c.rip) { const r = c.rip; sep(); add('router rip'); if (r.version === 2) add(' version 2'); add(...pas(r.passive)); r.nets.forEach(n => add(' network ' + n)); if (!r.auto) add(' no auto-summary'); (r.extra || []).forEach(l => add(' ' + l)); }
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
    if (L.login) add(L.login === 'local' ? ' login local' : ' login');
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
  if (binding) return 'Bindings from all pools not associated with VRF:\nIP address      Client-ID/              Lease expiration        Type\n                Hardware address\n' +
    (pools.length ? '(ninguna: los PC de este laboratorio tienen IP fija)' : '% No hay pools DHCP');
  if (!pools.length) return '% No hay pools DHCP (ip dhcp pool NOMBRE)';
  return pools.map(p => [`Pool ${p.name} :`, ` Network ${p.net ? p.net + '/' + p.len : '(sin network)'}`, ` Default router ${p.gw || '(sin default-router)'}`,
    ` DNS server ${p.dns.join(' ') || '-'}`, ` Domain ${p.domain || '-'}`, ' Excluded addresses: ' + (c.dhcp.excl.map(x => x[0] === x[1] ? x[0] : x.join(' - ')).join(', ') || '-')].join('\n')).join('\n\n');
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
  if (k(0, 'spanning-tree', 2)) return [`Switch is in ${c.stp.mode} mode`, ...[...c.vlans].sort((a, b) => a - b).map(v => `VLAN${String(v).padStart(4, '0')}  Bridge priority ${(c.stp.prio[v] ?? 32768) + v} (priority ${c.stp.prio[v] ?? 32768} sys-id-ext ${v})${c.stp.prio[v] <= 24576 ? '  ← raíz configurada' : ''}`),
    'Portfast: ' + (ifs.filter(i => i.portfast).map(i => i.name).join(', ') || '-'), 'BPDU Guard: ' + (ifs.filter(i => i.bpdu).map(i => i.name).join(', ') || '-')].join('\n');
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
    return `Interface ${ifLong(n)}\nHardware is PowerQUICC MPC860\n${i && i.clock ? 'DCE V.35, clock rate ' + i.clock : 'DTE V.35 (sin clock rate: en Packet Tracer el extremo DCE necesita clock rate)'}`;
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
    // misiones: cada comprobación va a la primera misión cuya m (regex) coincide con su texto
    missions: [
      { t: 'Nombre e IP de los routers', m: /^R\d: (hostname|IP y no shutdown)/, d: 'Los routers empiezan vacíos. En cada uno: hostname y, en cada interfaz, la IP de la topología y no shutdown.', hint: 'hostname R1\ninterface gi0/0\n ip address 10.0.12.1 255.255.255.252\n no shutdown' },
      { t: 'RIP versión 2 sin resumen automático', m: /^R\d: (RIP versión 2|sin resumen)/, d: 'Activa RIP en los tres routers: versión 2 (envía la máscara) y sin resumir a la clase.', hint: 'router rip\n version 2\n no auto-summary' },
      { t: 'Redes anunciadas y LAN pasiva', m: /^R\d: (anuncia|Gi0\/2)/, d: 'Anuncia la red de enlaces y la LAN de cada router. Detrás de la LAN no hay routers: hazla pasiva.', hint: 'router rip\n network 10.0.0.0\n network 192.168.1.0\n passive-interface gi0/2' },
      { t: 'Rutas y camino de los ping', m: /^(R\d: aprende|Ping|RIP elige)/, d: 'Cada router debe aprender las otras dos LAN. Prueba los ping arriba: ¿por qué enlace va PCA → PCC?', hint: 'show ip route rip\n! RIP cuenta saltos: el enlace directo R1–R3 es 1 salto' }
    ],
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
    missions: [
      { t: 'Nombre e IP de los routers', m: /^R\d: (hostname|IP y no shutdown)/, d: 'Los routers empiezan vacíos. En cada uno: hostname y, en cada interfaz (también el serie), la IP de la topología y no shutdown.', hint: 'hostname R1\ninterface gi0/0\n ip address 10.0.12.1 255.255.255.252\n no shutdown' },
      { t: 'Proceso OSPF, router-id y referencia', m: /^(R\d: (proceso|router-id|auto-cost)|Los router-id)/, d: 'En cada router: proceso OSPF 1, router-id distinto y referencia 1000 para que Gi y Fa no cuesten lo mismo.', hint: 'router ospf 1\n router-id 1.1.1.1\n auto-cost reference-bandwidth 1000' },
      { t: 'Redes en el área 0, LAN pasiva y coste del serie', m: /^R\d: (Gi0\/2|enlace serie)/, d: 'Anuncia cada red con su wildcard en el área 0, pon la LAN pasiva y da al serie coste 20 en R1 y R3.', hint: 'router ospf 1\n network 10.0.12.0 0.0.0.3 area 0\n passive-interface gi0/2\ninterface s0/0/0\n ip ospf cost 20' },
      { t: 'Vecinos, rutas y camino', m: /^(R\d: (\d vecinos|aprende)|Ping|OSPF elige)/, d: 'Comprueba los vecinos, las rutas O y el camino de PCA a PCC: OSPF suma costes.', hint: 'show ip ospf neighbor\nshow ip route ospf\nshow ip ospf interface brief' }
    ],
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
  // OSPF 2: cuadrado de 4 routers en el área 0; lados Gi (coste 10 con referencia 10000) y diagonales serie en cruz (6476 por defecto)
  ospf2: {
    devices: {
      R1: { type: 'router', x: 200, y: 130, base: `hostname R1\ninterface gi0/0\n ip address 10.0.12.1 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.14.1 255.255.255.252\n no shutdown\ninterface s0/0/0\n ip address 10.0.13.1 255.255.255.252\n clock rate 64000\n no shutdown\ninterface gi0/2\n ip address 192.168.1.1 255.255.255.0\n no shutdown` },
      R2: { type: 'router', x: 820, y: 130, base: `hostname R2\ninterface gi0/0\n ip address 10.0.12.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.23.1 255.255.255.252\n no shutdown\ninterface s0/0/0\n ip address 10.0.24.1 255.255.255.252\n clock rate 64000\n no shutdown` },
      R3: { type: 'router', x: 820, y: 520, base: `hostname R3\ninterface gi0/0\n ip address 10.0.34.1 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.23.2 255.255.255.252\n no shutdown\ninterface s0/0/0\n ip address 10.0.13.2 255.255.255.252\n no shutdown\ninterface gi0/2\n ip address 192.168.3.1 255.255.255.0\n no shutdown` },
      R4: { type: 'router', x: 200, y: 520, base: `hostname R4\ninterface gi0/0\n ip address 10.0.34.2 255.255.255.252\n no shutdown\ninterface gi0/1\n ip address 10.0.14.2 255.255.255.252\n no shutdown\ninterface s0/0/0\n ip address 10.0.24.2 255.255.255.252\n no shutdown` }
    },
    hosts: {
      PC1: { x: 40, y: 10, ip: '192.168.1.10', gw: '192.168.1.1', at: ['R1', 'Gi0/2'] },
      PC3: { x: 980, y: 640, ip: '192.168.3.10', gw: '192.168.3.1', at: ['R3', 'Gi0/2'] }
    },
    links: [['R1', 'Gi0/0', 'R2', 'Gi0/0'], ['R2', 'Gi0/1', 'R3', 'Gi0/1'], ['R3', 'Gi0/0', 'R4', 'Gi0/0'], ['R4', 'Gi0/1', 'R1', 'Gi0/1'],
      ['R1', 'Se0/0/0', 'R3', 'Se0/0/0'], ['R2', 'Se0/0/0', 'R4', 'Se0/0/0']],
    labels: [[510, 112, 'Gi · 10.0.12.0/30'], [930, 330, 'Gi · 10.0.23.0/30'], [510, 556, 'Gi · 10.0.34.0/30'], [90, 330, 'Gi · 10.0.14.0/30'],
      [510, 220, 'Serie R1–R3 · 10.0.13.0/30'], [510, 445, 'Serie R2–R4 · 10.0.24.0/30']],
    traces: [['PC1', 'PC3'], ['PC3', 'PC1']],
    sol: Object.fromEntries([['R1', ['12', '14', '13'], 1], ['R2', ['12', '23', '24']], ['R3', ['23', '34', '13'], 3], ['R4', ['34', '14', '24']]].map(([r, nets, lan]) => {
      const n = r.slice(1);
      return [r, `interface s0/0/0\n ip ospf cost 15\nrouter ospf 1\n router-id ${n}.${n}.${n}.${n}\n auto-cost reference-bandwidth 10000\n`
        + nets.map(x => ` network 10.0.${x}.0 0.0.0.3 area 0\n`).join('') + (lan ? ` network 192.168.${lan}.0 0.0.0.255 area 0\n passive-interface gi0/2` : '').trimEnd()];
    })),
    missions: [
      { t: 'Nombre e IP de los routers', m: /^R\d: (hostname|IP y no shutdown)/, d: 'Los cuatro routers empiezan vacíos: hostname y, en cada interfaz (también el serie), la IP de la topología y no shutdown. En R1 y R2 el serie es el DCE: clock rate 64000.', hint: 'hostname R1\ninterface s0/0/0\n ip address 10.0.13.1 255.255.255.252\n clock rate 64000\n no shutdown' },
      { t: 'OSPF en el área 0 con referencia 10000', m: /^(R\d: (proceso|router-id|auto-cost|anuncia|Gi0\/2)|Los router-id)/, d: 'Proceso OSPF 1, router-id distinto, auto-cost reference-bandwidth 10000 (Gi = 10, serie = 6476), todas las redes en el área 0 y la LAN pasiva.', hint: 'router ospf 1\n router-id 1.1.1.1\n auto-cost reference-bandwidth 10000\n network 10.0.12.0 0.0.0.3 area 0\n passive-interface gi0/2' },
      { t: 'Vecinos y rutas', m: /^R\d: (\d vecinos|aprende)/, d: 'Cada router tiene 3 vecinos (dos Gi y un serie). Haz ping PC1 → PC3: con el serie a 6476 va por los lados Gi (10 + 10), por R2 o por R4 (dos caminos de igual coste).', hint: 'show ip ospf neighbor\nshow ip route ospf\nshow ip ospf interface brief' },
      { t: 'Coste manual del serie', m: /^R\d: Se0\/0\/0/, d: 'Baja el coste de los cuatro serie con ip ospf cost. Propuesta: 15 (igual o más que un Gi, menos que dos Gi), y el tráfico pasa por la diagonal. Prueba también 20 (empate con los Gi) y 25 (vuelve a los lados Gi) y mira el recorrido del ping.', hint: 'interface s0/0/0\n ip ospf cost 15\ndo show ip ospf interface brief\ndo show ip route ospf' },
      { t: 'Recorrido del ping por la diagonal', m: /^(Ping|OSPF)/, d: 'Lanza el ping PC1 → PC3 desde el panel de arriba: la animación muestra la ida y la vuelta.', hint: '! O 192.168.3.0/24 [110/25] via 10.0.13.2, Serial0/0/0\nshow ip route ospf' }
    ],
    checks(net) {
      const out = [], rids = [];
      for (const r of ['R1', 'R2', 'R3', 'R4']) {
        const o = net.D[r].cfg.ospf, n = r.slice(1), lan = r === 'R1' || r === 'R3', l3 = net.D[r].l3;
        out.push([!!o, `${r}: proceso OSPF (router ospf 1)`]);
        out.push([!!o && !!o.rid, `${r}: router-id fijado (p. ej. ${n}.${n}.${n}.${n})`]);
        if (o && o.rid) rids.push(o.rid);
        out.push([!!o && o.ref === 10000, `${r}: auto-cost reference-bandwidth 10000 (Gi = 10, serie = 6476)`]);
        out.push([l3.length === (lan ? 4 : 3) && l3.every(i => { const x = net.ospfOn(i); return x && x.area === '0'; }), `${r}: anuncia sus ${lan ? 4 : 3} redes en el área 0`]);
        if (lan) out.push([!!o && o.passive.has('Gi0/2'), `${r}: Gi0/2 (LAN) como passive-interface`]);
        out.push([net.neighbors(r).length === 3, `${r}: 3 vecinos OSPF (show ip ospf neighbor)`]);
        const want = { R1: ['3'], R2: ['1', '3'], R3: ['1'], R4: ['1', '3'] }[r];
        out.push([want.every(x => has(net, r, 'O', `192.168.${x}.0`)), `${r}: aprende por OSPF ${want.map(x => `192.168.${x}.0`).join(' y ')}`]);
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
      { t: 'Capa 2 del MLS: VLAN y puertos', m: /^MLS: (hostname|VLAN|puertos)/, d: 'Pon el nombre (hostname MLS), crea las VLAN 10 (VENTAS) y 20 (ADMIN) y pon Fa0/1 en la 10 y Fa0/2 en la 20.', hint: 'vlan 10\n name VENTAS\ninterface fa0/1\n switchport mode access\n switchport access vlan 10' },
      { t: 'Routers: nombre e IP', m: /^R\d: (hostname|IP y no shutdown)/, d: 'En R1 y R2: hostname y la IP de cada interfaz (está en la topología) con no shutdown.', hint: 'hostname R1\ninterface gi0/0\n ip address 10.0.1.2 255.255.255.252\n no shutdown' },
      { t: 'El MLS enruta: SVI y puertos enrutados', m: /^MLS: (ip routing|SVI|Gi0\/\d)/, d: 'Activa ip routing, crea una SVI por VLAN (puertas de enlace) y convierte Gi0/1 y Gi0/2 en puertos enrutados hacia R1 y R2.', hint: 'ip routing\ninterface vlan 10\n ip address 192.168.10.1 255.255.255.0\n no shutdown\ninterface gi0/1\n no switchport\n ip address 10.0.1.1 255.255.255.252' },
      { t: 'OSPF en el área 0', m: /^(MLS|R\d): (OSPF|interfa|\d vecinos|aprende)/, d: 'En los tres equipos: router ospf 1 y un network por cada red suya en el área 0. Las SVI del MLS y la LAN del servidor en R2, pasivas.', hint: 'router ospf 1\n network 192.168.10.0 0.0.0.255 area 0\n network 10.0.1.0 0.0.0.3 area 0\n passive-interface vlan 10' },
      { t: 'Comprueba con ping', m: /^Ping/, d: 'Prueba entre VLAN y hacia el servidor desde el panel de arriba y mira el recorrido.', hint: 'show ip ospf neighbor\nshow ip route ospf\n! Si falla, lee el motivo que da el ping' }
    ],
    checks(net) {
      const c = net.D.MLS.cfg, i = n => c.ifs[n] || {}, out = [];
      const svi = (v, ip) => i('Vlan' + v).ip === ip && i('Vlan' + v).len === 24 && i('Vlan' + v).shut === false;
      out.push([c.ipRouting, 'MLS: ip routing (enrutamiento activado)']);
      out.push([svi(10, '192.168.10.1') && svi(20, '192.168.20.1'), 'MLS: SVI vlan 10 · 192.168.10.1/24 y vlan 20 · 192.168.20.1/24 con no shutdown']);
      for (const [p, ip, r] of [['Gi0/1', '10.0.1.1', 'R1'], ['Gi0/2', '10.0.2.1', 'R2']])
        out.push([i(p).noSw && i(p).ip === ip && i(p).shut === false, `MLS: ${p} no switchport · ${ip}/30 hacia ${r}`]);
      const nets = { MLS: 4, R1: 2, R2: 3 }, learn = { MLS: ['172.16.0.0'], R1: ['192.168.10.0', '192.168.20.0', '172.16.0.0'], R2: ['192.168.10.0', '192.168.20.0'] };
      for (const d of ['MLS', 'R1', 'R2']) {
        const l3 = net.D[d].l3;
        out.push([!!net.D[d].cfg.ospf && l3.length === nets[d] && l3.every(x => { const n = net.ospfOn(x); return n && n.area === '0'; }), `${d}: OSPF 1 anuncia sus ${nets[d]} redes en el área 0`]);
        out.push([net.neighbors(d).length === 2, `${d}: 2 vecinos OSPF (show ip ospf neighbor)`]);
        out.push([learn[d].every(x => has(net, d, 'O', x)), `${d}: aprende por OSPF ${learn[d].join(', ')}`]);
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
      { t: 'Nombre e IP de los routers', m: /^R\d: (hostname|IP y no shutdown)/, d: 'Los routers empiezan vacíos. En cada uno: hostname y, en cada interfaz, la IP de la topología y no shutdown.', hint: 'hostname R1\ninterface gi0/0\n ip address 10.0.12.1 255.255.255.252\n no shutdown' },
      { t: 'OSPF en el área 0', m: /^R\d: (OSPF|Gi0\/2)/, d: 'En cada router: router ospf 1 y un network por cada red suya, con su wildcard, en el área 0. La LAN (Gi0/2) pasiva: detrás solo hay un PC.', hint: 'router ospf 1\n network 10.0.12.0 0.0.0.3 area 0\n network 192.168.1.0 0.0.0.255 area 0\n passive-interface gi0/2' },
      { t: 'Vecinos y rutas', m: /^R\d: (\d vecinos|aprende)/, d: 'Cada router ve a los otros dos como vecinos y aprende sus LAN con código O.', hint: 'show ip ospf neighbor\nshow ip route ospf' },
      { t: 'Comprueba con ping', m: /^Ping/, d: 'Prueba entre los tres PC desde el panel de arriba y mira el recorrido.', hint: '! Si falla, lee el motivo que da el ping\nshow ip route' }
    ],
    checks(net) {
      const out = [];
      for (const r of ['R1', 'R2', 'R3']) {
        const o = net.D[r].cfg.ospf, l3 = net.D[r].l3, n = r.slice(1), others = ['1', '2', '3'].filter(x => x !== n);
        out.push([!!o && l3.length === 3 && l3.every(x => { const k = net.ospfOn(x); return k && k.area === '0'; }), `${r}: OSPF 1 anuncia sus 3 redes en el área 0`]);
        out.push([!!o && o.passive.has('Gi0/2'), `${r}: Gi0/2 (LAN) como passive-interface`]);
        out.push([net.neighbors(r).length === 2, `${r}: 2 vecinos OSPF (show ip ospf neighbor)`]);
        out.push([others.every(x => has(net, r, 'O', `192.168.${x}.0`)), `${r}: aprende por OSPF 192.168.${others[0]}.0 y 192.168.${others[1]}.0`]);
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
      { t: 'Nombre e IP de los routers', m: /^(R\d|ISP): (hostname|IP y no shutdown)/, d: 'Los cuatro routers empiezan vacíos: hostname y la IP de cada interfaz con no shutdown.', hint: 'hostname R3\ninterface gi0/0\n ip address 203.0.113.2 255.255.255.252\n no shutdown' },
      { t: 'ISP: ruta de vuelta a la empresa', m: /^ISP:/, d: 'El ISP no usa OSPF: necesita una ruta estática hacia las LAN de la empresa (192.168.0.0/16) por R3.', hint: 'ip route 192.168.0.0 255.255.0.0 203.0.113.2' },
      { t: 'OSPF en el área 0', m: /^R\d: (OSPF|Gi0\/2|\d vecinos|aprende)/, d: 'R1, R2 y R3: router ospf 1 con sus redes internas en el área 0 (el enlace con el ISP no) y las LAN pasivas.', hint: 'router ospf 1\n network 10.0.13.0 0.0.0.3 area 0\n network 192.168.1.0 0.0.0.255 area 0\n passive-interface gi0/2' },
      { t: 'Router de borde: salida por defecto', m: /^(R3: (ruta por defecto|default-information)|R\d: recibe)/, d: 'R3 sale a Internet con una ruta por defecto hacia el ISP y la reparte por OSPF con default-information originate. R1 y R2 la reciben como O*E2.', hint: 'ip route 0.0.0.0 0.0.0.0 203.0.113.1\nrouter ospf 1\n default-information originate\n! en R1: show ip route → O*E2 0.0.0.0/0' },
      { t: 'Ping al servidor exterior', m: /^Ping/, d: 'Prueba desde PC1 y PC2 hacia el servidor 198.51.100.10 y mira el recorrido: sale por R3.', hint: '! Sin default-information originate, R1 y R2 no tienen ruta hacia el servidor\nshow ip route' }
    ],
    checks(net) {
      const out = [], nets = { R1: ['10.0.12.0', '10.0.13.0', '192.168.1.0'], R2: ['10.0.12.0', '10.0.23.0', '192.168.2.0'], R3: ['10.0.13.0', '10.0.23.0'] };
      for (const r of ['R1', 'R2', 'R3']) {
        const o = net.D[r].cfg.ospf, l3 = net.D[r].l3.filter(x => nets[r].includes(n2ip(x.net)));
        out.push([!!o && l3.length === nets[r].length && l3.every(x => { const k = net.ospfOn(x); return k && k.area === '0'; }), `${r}: OSPF 1 anuncia ${nets[r].join(', ')} en el área 0`]);
        if (r !== 'R3') out.push([!!o && o.passive.has('Gi0/2'), `${r}: Gi0/2 (LAN) como passive-interface`]);
        out.push([net.neighbors(r).length === 2, `${r}: 2 vecinos OSPF (show ip ospf neighbor)`]);
      }
      out.push([has(net, 'R1', 'O', '192.168.2.0') && has(net, 'R2', 'O', '192.168.1.0'), 'R1: aprende por OSPF la LAN de R2 (y R2 la de R1)']);
      out.push([net.routes.R3.some(r => r.t === 'S' && r.len === 0 && r.nh === '203.0.113.1'), 'R3: ruta por defecto hacia el ISP (ip route 0.0.0.0 0.0.0.0 203.0.113.1)']);
      out.push([!!(net.D.R3.cfg.ospf && net.D.R3.cfg.ospf.defOrig), 'R3: default-information originate en router ospf 1']);
      for (const r of ['R1', 'R2']) out.push([net.routes[r].some(x => x.t === 'O' && x.len === 0 && x.e2), `${r}: recibe por OSPF la ruta por defecto (O*E2 0.0.0.0/0)`]);
      for (const [a, b, t] of [['PC1', 'SRV', 'servidor exterior'], ['PC2', 'SRV', 'servidor exterior'], ['PC1', 'PC2', 'dentro del área 0']]) { const p = net.ping(a, b); out.push([p.ok, `Ping ${a} → ${b} (${t})` + (p.ok ? '' : ': ' + p.why)]); }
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
      { t: 'Capa 2 del MLS: VLAN y puertos', m: /^MLS: (hostname|VLAN|puertos)/, d: 'Pon el nombre (hostname MLS), crea las VLAN 10 (VENTAS) y 20 (ADMIN) y pon Fa0/1 en la 10 y Fa0/2 en la 20.', hint: 'vlan 10\n name VENTAS\ninterface fa0/1\n switchport mode access\n switchport access vlan 10' },
      { t: 'R1: IP y rutas de vuelta', m: /^R1:/, d: 'R1 da salida hacia el servidor. Ponle el hostname, las IP y rutas estáticas hacia las dos VLAN por el MLS (10.0.0.1).', hint: 'interface gi0/0\n ip address 10.0.0.2 255.255.255.252\n no shutdown\nip route 192.168.10.0 255.255.255.0 10.0.0.1' },
      { t: 'Enrutamiento y SVI', m: /^(Enrutamiento|SVI)/, d: 'Activa el enrutamiento en el MLS y crea una SVI por VLAN: serán las puertas de enlace.', hint: 'ip routing\ninterface vlan 10\n ip address 192.168.10.1 255.255.255.0\n no shutdown' },
      { t: 'Puerto enrutado y ruta por defecto', m: /^(Gi0\/1 puerto|Ruta por defecto)/, d: 'Gi0/1 deja de ser puerto de switch y lleva la IP hacia R1; la ruta por defecto apunta a R1.', hint: 'interface gi0/1\n no switchport\n ip address 10.0.0.1 255.255.255.252\nip route 0.0.0.0 0.0.0.0 10.0.0.2' },
      { t: 'Comprueba con ping', m: /^Ping/, d: 'Prueba entre VLAN y hacia el servidor desde el panel de arriba.', hint: '! Si falla, lee el motivo que da el ping\nshow ip route\nshow ip interface brief' }
    ],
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
      { t: 'Capa 2: VLAN y puertos access', m: /^MLS\d: (hostname|VLAN|puertos)/, d: 'hostname en cada switch. MLS1: VLAN 10, 20 y 99, Fa0/1 → 10 y Fa0/3 → 99. MLS2: VLAN 10 y 20, Fa0/1 → 10 y Fa0/2 → 20.', hint: 'vlan 99\n name SERVIDORES\ninterface fa0/3\n switchport mode access\n switchport access vlan 99' },
      { t: 'R1: IP y rutas de vuelta', m: /^R1:/, d: 'R1 da salida a Internet. Ponle el hostname, las IP y rutas estáticas hacia las tres VLAN por MLS1 (10.0.0.1).', hint: 'interface gi0/0\n ip address 10.0.0.2 255.255.255.252\n no shutdown\nip route 192.168.99.0 255.255.255.0 10.0.0.1' },
      { t: 'Troncal entre MLS1 y MLS2', m: /^Gi0\/1 troncal/, d: 'Gi0/1 troncal en los dos switches. En un 3560, la encapsulación va antes del modo.', hint: 'interface gi0/1\n switchport trunk encapsulation dot1q\n switchport mode trunk' },
      { t: 'MLS1 enruta y sale hacia R1', m: /^MLS1: (ip routing|SVI|Gi0\/2|ruta)/, d: 'MLS1 activa el enrutamiento, crea las SVI de las tres VLAN y sale a R1 por un puerto enrutado con ruta por defecto.', hint: 'ip routing\ninterface vlan 99\n ip address 192.168.99.1 255.255.255.0\n no shutdown\ninterface gi0/2\n no switchport\n ip address 10.0.0.1 255.255.255.252\nip route 0.0.0.0 0.0.0.0 10.0.0.2' },
      { t: 'Comprueba con ping', m: /^Ping/, d: 'Prueba la misma VLAN por el troncal, entre VLAN y hacia Internet desde el panel de arriba.', hint: '! Si falla, lee el motivo que da el ping\nshow interfaces trunk\nshow ip route' }
    ],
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
  }
};

/* La configuración de partida (base) ya no viene cargada: la escribe el alumno. La solución es base + lo del tema,
   y las tareas de la base (IP, VLAN, puertos access, rutas estáticas) se generan a partir de ella. */
// reparte las comprobaciones [ok, texto] en las misiones del laboratorio (la última recoge las que no encajan)
function missionsOf(lab, res) {
  const ms = lab.missions.map(m => ({ ...m, c: [] }));
  for (const r of res) (ms.find(m => m.m.test(r[1])) || ms[ms.length - 1]).c.push(r);
  return ms.filter(m => m.c.length).map(m => ({ ...m, done: m.c.every(c => c[0]) }));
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
  lab.checks = net => bases.flatMap(([n, base]) => baseChecks(net, n, base)).concat(own(net));
}

/* ---------- terminal IOS (sin DOM, para poder probarla): modos user > priv # config (config-if)... ---------- */
const PR = { g: '(config)', if: '(config-if)', subif: '(config-subif)', ifrange: '(config-if-range)', rip: '(config-router)', ospf: '(config-router)', vlan: '(config-vlan)',
  line: '(config-line)', stdacl: '(config-std-nacl)', extacl: '(config-ext-nacl)', dhcp: '(dhcp-config)' };
const HELP = {
  user: 'enable · show … · exit',
  priv: 'configure terminal · show … · write · copy running-config startup-config · disable',
  g: 'hostname · interface X · ip routing · ip route … · router rip · router ospf N · vlan N · access-list N … · ip access-list standard|extended NOMBRE · ip nat inside source … · ip nat pool … · ip dhcp excluded-address … · ip dhcp pool NOMBRE · ip domain-name · crypto key generate rsa · ip ssh version 2 · username U secret P · enable secret · service password-encryption · banner motd #…# · line console 0 · line vty 0 4 · spanning-tree mode|vlan … · do show … · end',
  if: 'ip address IP MÁSCARA | dhcp · no shutdown · description · encapsulation ppp|hdlc|dot1Q N · clock rate N · ppp authentication chap|pap · ppp pap sent-username U password P · bandwidth · ip ospf cost · ip access-group ACL in|out · ip nat inside|outside · ip helper-address IP · switchport mode access|trunk · switchport access vlan N · switchport trunk … · switchport port-security … · channel-group N mode … · spanning-tree portfast|bpduguard enable · standby N ip|priority|preempt · no switchport · exit',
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
  if (is(ex[0], 'ping', 2) || is(ex[0], 'traceroute', 3)) { say('El ping se lanza desde un PC: usa el panel «Enviar un ping».', 'info'); return out; }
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

function mount(el, id) {
  const lab = LABS[id], devs = Object.keys(lab.devices), hosts = Object.keys(lab.hosts), key = 'lab-red:' + id;
  let saved = {};
  try { saved = JSON.parse(localStorage.getItem(key) || '{}'); } catch (e) { saved = {}; }
  const ST = Object.fromEntries(devs.map(d => [d, { text: saved[d] || '', mode: 'user', out: [], hist: [], hi: 0 }]));
  let cur = devs.find(d => lab.sol[d]) || devs[0], net = null, path = null, last = null;
  const kind = d => ({ router: 'router', mls: 'switch multicapa' }[lab.devices[d].type]);
  const hasSe = lab.links.some(l => l[1].startsWith('Se'));
  el.classList.add('lab-red');
  el.innerHTML = `<div class="lr-row lr-top">
      <section class="lr-card lr-net"><h3>Red del laboratorio</h3><div class="lab-topo"></div>
        <p class="lr-legend"><span><i class="gi"></i>Gigabit</span><span><i class="fa"></i>FastEthernet</span>${hasSe ? '<span><i class="se"></i>Serie</span>' : ''}<span><i class="ok"></i>Ida del ping</span><span><i class="bk"></i>Vuelta (si va por otro camino)</span><span>🔍 clic en la red para ampliarla</span><span>✥ arrastra los textos para recolocarlos</span><button type="button" class="btn lr-etq">↺ Colocar textos</button></p></section>
      <section class="lr-card"><h3>Enviar un ping</h3>
        <div class="lr-ping"><label>Desde <select data-p="a">${hosts.map(h => `<option>${h}</option>`).join('')}</select></label>
          <label>Destino <select data-p="b">${hosts.map(h => `<option>${h}</option>`).join('')}</select></label>
          <button type="button" class="btn primary" data-a="ping">▶ Ping</button></div>
        <pre class="lr-pout" aria-live="polite">Elige origen y destino y pulsa Ping: verás el camino de ida y vuelta en la red.</pre>
        <table class="lr-hosts"><tr><th>Equipo</th><th>IP</th><th>Gateway</th></tr>${hosts.map(h => `<tr><th>${h}</th><td>${lab.hosts[h].ip}</td><td>${lab.hosts[h].gw}</td></tr>`).join('')}</table></section>
    </div>
    <div class="lr-row lr-bottom">
      <section class="lr-card"><div class="lr-head"><h3>Misiones</h3><span class="lr-count"></span></div>
        <p class="lr-lead">Abre una misión y escribe los comandos en la terminal: las comprobaciones se marcan solas.</p>
        <div class="lr-bar"><i></i></div>
        <div class="lr-ms"></div><p class="warnings" hidden></p>
        <div class="lab-actions"><button type="button" class="btn" data-a="sol">Solución completa</button><button type="button" class="btn" data-a="clear">↺ Reiniciar</button></div>
        <div class="lr-sol" hidden>${devs.filter(d => lab.sol[d]).map(d => `<p><b>${d}</b> (configuración completa, en modo configuración):</p><pre>${esc(lab.sol[d])}</pre>`).join('')}
          <button type="button" class="btn primary" data-a="apply">Aplicar la solución</button></div>
</section>
      <section class="lr-card lr-term"><div class="lr-head"><h3>Terminal IOS</h3><button type="button" class="btn" data-zoom-term aria-pressed="false">⛶ Ampliar terminal</button></div>
        <div class="lab-tabs" role="tablist">${devs.map(d => `<button type="button" role="tab" data-d="${d}">${d}</button>`).join('')}</div>
        <pre class="lr-screen" aria-live="polite"></pre>
        <div class="lr-in"><span class="lr-prompt"></span><input aria-label="Comando IOS" autocomplete="off" spellcheck="false" autocapitalize="off"></div>
        <p class="lr-next"></p></section>
    </div>`;
  const $ = s => el.querySelector(s), screen = $('.lr-screen'), input = $('.lr-in input');
  const OPEN = new Set(), HINT = new Set(); let ms = [], prevDone = null;
  const [selA, selB] = [$('[data-p=a]'), $('[data-p=b]')];
  [selA.value, selB.value] = lab.traces[0];
  const print = (d, x, c) => { ST[d].out.push([x, c || '']); if (ST[d].out.length > 600) ST[d].out.shift(); };
  const intro = d => {
    print(d, `${d} · ${kind(d)} (simulado), sin configurar. Escribe "enable" para empezar; "?" muestra ayuda.`, 'info');
    if (ST[d].text) print(d, 'Recuperada la configuración que escribiste antes en este navegador.', 'info');
    // trabajos guardados cuando la configuración básica venía cargada: avisar de que ahora la escribe el alumno
    if (ST[d].text && !/hostname/i.test(ST[d].text)) print(d, 'Ahora la configuración básica (hostname, IP, VLAN…) también la escribes tú: mira la misión 1.', 'info');
  };
  devs.forEach(intro);
  function save() { try { localStorage.setItem(key, JSON.stringify(Object.fromEntries(devs.map(d => [d, ST[d].text])))); } catch (e) { /* almacenamiento no disponible: se pierde al recargar */ } }
  function renderTerm() {
    screen.innerHTML = ST[cur].out.map(([x, c]) => c ? `<span class="${c}">${esc(x)}</span>` : esc(x)).join('\n');
    screen.scrollTop = screen.scrollHeight;
    $('.lr-prompt').textContent = promptOf(cur, ST[cur]);
    el.querySelectorAll('[role=tab]').forEach(b => b.setAttribute('aria-selected', b.dataset.d === cur));
  }
  function refresh() {
    net = build(lab, Object.fromEntries(devs.map(d => [d, ST[d].text])));
    const warns = devs.flatMap(d => net.D[d].cfg.warn.map(w => `${d}: ${w}`));
    ms = missionsOf(lab, lab.checks(net));
    const done = ms.map(m => m.done), k = done.indexOf(false);
    // al completar una misión se cierra y se abre la siguiente pendiente
    if (!prevDone) { if (k >= 0) OPEN.add(k); } else if (done.some((d, i) => d && !prevDone[i])) { done.forEach((d, i) => d && OPEN.delete(i)); if (k >= 0) OPEN.add(k); }
    prevDone = done;
    const w = $('.warnings'); w.hidden = !warns.length; w.textContent = 'Líneas guardadas que el simulador no reconoce: ' + warns.join(' · ');
    if (last) showPing();
    drawMissions(); drawTopo($('.lab-topo'), lab, path);
  }
  // el último ping se repite al cambiar la configuración: así se ve cómo cambia el recorrido (por ejemplo, con ip ospf cost)
  function showPing() {
    const [a, b] = last, q = path = net.ping(a, b);
    $('.lr-pout').innerHTML = `${a}> ping ${lab.hosts[b].ip}\n` + (q.ok ? `<span class="okk">!!!!!  éxito</span>\n ida:    ${esc(pathTxt(q.go.path))}\n vuelta: ${esc(pathTxt(q.back.path))}`
      : `<span class="badd">.....  falla</span>\n ida: ${esc(pathTxt(q.go.path))}\n <span class="diag">${esc(q.why)}</span>`);
  }
  function drawMissions() {
    const n = ms.filter(m => m.done).length, k = ms.findIndex(m => !m.done);
    $('.lr-count').textContent = `${n}/${ms.length}`;
    $('.lr-bar i').style.width = (100 * n / ms.length) + '%';
    $('.lr-ms').innerHTML = ms.map((m, i) => `<div class="ms${m.done ? ' done' : ''}"><button type="button" class="mh" data-m="${i}" aria-expanded="${OPEN.has(i)}"><span class="n">${m.done ? '✔' : i + 1}</span>${esc(m.t)}<span class="tag">${m.done ? 'completada' : m.c.filter(c => c[0]).length + '/' + m.c.length}</span></button>`
      + (OPEN.has(i) ? `<div class="mb"><p>${esc(m.d)}</p><ul>${m.c.map(([ok, t]) => `<li class="${ok ? 'ok' : 'ko'}">${ok ? '✔' : '✘'} ${esc(t)}</li>`).join('')}</ul>`
        + `<button type="button" class="btn" data-h="${i}">${HINT.has(i) ? 'Ocultar pista' : 'Pista'}</button>${HINT.has(i) ? `<pre class="lr-hint">${esc(m.hint)}</pre>` : ''}</div>` : '') + '</div>').join('');
    $('.lr-next').innerHTML = k < 0 ? '🎉 <b>¡Laboratorio superado!</b> Todas las misiones están completadas.'
      : `<b>Misión ${k + 1}:</b> ${esc(ms[k].t)} — falta: <span class="falta">${esc(ms[k].c.find(c => !c[0])[1])}</span>`;
  }
  $('.lr-ms').onclick = e => {
    const b = e.target.closest('[data-m],[data-h]'); if (!b) return;
    const [set, i] = b.dataset.m !== undefined ? [OPEN, +b.dataset.m] : [HINT, +b.dataset.h];
    set.has(i) ? set.delete(i) : set.add(i); drawMissions();
  };
  function exec(line) {
    const st = ST[cur], before = st.text;
    print(cur, promptOf(cur, st) + ' ' + line, 'echo');
    if (line.trim()) { st.hist.push(line); st.hi = st.hist.length; }
    for (const [x, c] of cliLine(lab, cur, st, line, () => net)) print(cur, x, c);
    if (st.text !== before) { save(); refresh(); }
    renderTerm();
  }
  input.onkeydown = e => {
    const st = ST[cur];
    if (e.key === 'Tab' && !e.shiftKey && input.value.trim()) {
      e.preventDefault();
      const c = complete(st, input.value);
      if (c && c.line) input.value = c.line;
      else if (c) { print(cur, promptOf(cur, st) + ' ' + input.value, 'echo'); print(cur, c.list.join('  '), 'info'); renderTerm(); }
    } else if (e.key === 'Enter') { exec(input.value); input.value = ''; }
    else if (e.key === 'ArrowUp' && st.hi > 0) { input.value = st.hist[--st.hi]; e.preventDefault(); }
    else if (e.key === 'ArrowDown' && st.hi < st.hist.length) { input.value = st.hist[++st.hi] || ''; e.preventDefault(); }
  };
  screen.onclick = () => input.focus();
  el.querySelectorAll('[role=tab]').forEach(b => b.onclick = () => { cur = b.dataset.d; renderTerm(); input.focus(); });
  $('[data-a=ping]').onclick = () => {
    last = [selA.value, selB.value]; showPing(); drawTopo($('.lab-topo'), lab, path);
  };
  $('[data-a=sol]').onclick = e => { const s = $('.lr-sol'); s.hidden = !s.hidden; e.target.textContent = s.hidden ? 'Solución completa' : 'Ocultar solución'; };
  $('[data-a=apply]').onclick = () => {
    devs.filter(d => lab.sol[d]).forEach(d => { ST[d].text = lab.sol[d]; ST[d].mode = 'priv'; print(d, '! Solución aplicada: compruébala con show running-config', 'lab'); });
    save(); refresh(); renderTerm();
  };
  $('[data-a=clear]').onclick = () => {
    if (!confirm('¿Borrar todo lo que has configurado en este laboratorio?')) return;
    devs.forEach(d => { Object.assign(ST[d], { text: '', mode: 'user', out: [], hist: [], hi: 0 }); intro(d); });
    path = last = null; $('.lr-pout').textContent = 'Elige origen y destino y pulsa Ping.'; OPEN.clear(); HINT.clear(); prevDone = null;
    save(); refresh(); renderTerm();
  };
  $('.lab-topo').dataset.k = 'lab-red-textos:' + id;
  $('.lr-etq').onclick = () => { try { localStorage.removeItem('lab-red-textos:' + id); } catch (e) { /* sin almacenamiento */ } drawTopo($('.lab-topo'), lab, path); };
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
function drawTopo(box, lab, q) {
  const NSs = 'http://www.w3.org/2000/svg';
  const mk = (tag, a, p, txt) => { const e = document.createElementNS(NSs, tag); for (const k in a) e.setAttribute(k, a[k]); if (txt !== undefined) e.textContent = txt; p.appendChild(e); return e; };
  box.innerHTML = '';
  const go = q ? q.go.path : null, back = q && q.ok ? q.back.path : null;
  const backOwn = !!back && pathTxt(back) !== pathTxt(go.slice().reverse());
  const pos = n => lab.devices[n] || lab.hosts[n];
  const P = Object.values(lab.devices).concat(Object.values(lab.hosts)).map(d => [d.x, d.y]).concat((lab.labels || []).map(([x, y]) => [x, y]));
  const X = P.map(p => p[0]), Y = P.map(p => p[1]), x0 = Math.min(...X) - 150, y0 = Math.min(...Y) - (q ? (backOwn ? 130 : 100) : 45);
  const svg = mk('svg', { viewBox: `${x0} ${y0} ${Math.max(...X) + 150 - x0} ${Math.max(...Y) + 80 - y0}`, class: 'svg', role: 'img', 'aria-label': 'Topología del laboratorio' }, box);
  // el enlace a–b está en el recorrido seq; si hay dos enlaces entre los mismos equipos, vale el que anotó el reenvío
  const twin = (a, b) => lab.links.filter(l => (l[0] === a && l[2] === b) || (l[0] === b && l[2] === a)).length > 1;
  const onSeq = (seq, used, a, pa, b, pb) => !!seq && seq.some((x, k) => (x === a && seq[k + 1] === b) || (x === b && seq[k + 1] === a))
    && (!pa || !twin(a, b) || (used || []).some(u => u === a + '|' + pa || u === b + '|' + pb));
  const edges = lab.links.map(([a, pa, b, pb, bend]) => [a, b, pa.slice(0, 2), bend || 0, pa, pb]).concat(Object.entries(lab.hosts).map(([h, x]) => [h, x.at[0], 'LAN', 0]));
  const STY = { Fa: ['#a06600', 3, '8 5'], Se: ['#c0267a', 3, '14 4 3 4'], Gi: ['#0769ad', 5, 'none'], LAN: ['#0769ad', 5, 'none'] };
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
    // enlace paralelo (bend): curva para que no tape al otro enlace entre los mismos equipos
    mk('path', { d: `M${A.x},${A.y} Q${k.C.x},${k.C.y} ${B.x},${B.y}`, fill: 'none', stroke: hl ? '#0b8763' : hb ? '#d9700a' : col, 'stroke-width': hl ? 7 : hb ? 6 : w, 'stroke-dasharray': hl || hb ? 'none' : dash, 'stroke-linecap': 'round' }, svg);
    for (let i = 0, n = Math.ceil(k.len / 12); i <= n; i++) { const p = k.at(i / n); pts.push([p.x, p.y]); }
  }
  for (const [n, d] of Object.entries(lab.devices)) {
    boxes.push(d.type === 'mls' ? [d.x - 96, d.y - 36, d.x + 96, d.y + 36] : [d.x - 40, d.y - 40, d.x + 40, d.y + 40]);
    const g = mk('g', { transform: `translate(${d.x},${d.y})` }, svg);
    if (d.type === 'router') mk('circle', { r: 36, fill: '#0769ad' }, g);
    else mk('rect', { x: -92, y: -32, width: 184, height: 64, rx: 6, fill: '#054a7a' }, g);
    mk('text', { y: d.type === 'mls' ? -2 : 8, 'text-anchor': 'middle', class: 't', style: 'fill:#fff' }, g, n);
    if (d.type === 'mls') mk('text', { y: 21, 'text-anchor': 'middle', class: 'xs', style: 'fill:#cfe6f5' }, g, 'switch multicapa');
  }
  for (const [n, h] of Object.entries(lab.hosts)) {
    boxes.push([h.x - 72, h.y - 20, h.x + 72, h.y + 76]);
    const g = mk('g', { transform: `translate(${h.x},${h.y})` }, svg);
    mk('rect', { x: -22, y: -16, width: 44, height: 30, rx: 4, fill: '#fff', stroke: '#0b2742', 'stroke-width': 2 }, g);
    mk('text', { y: 40, 'text-anchor': 'middle', class: 't sm' }, g, n);
    mk('text', { y: 62, 'text-anchor': 'middle', class: 'tm xs mono' }, g, h.ip);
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
  const cfgs = lab._cfgs || (lab._cfgs = Object.fromEntries(Object.entries(lab.sol).map(([n, t]) => [n, parse(t)])));
  const ifOf = (d, p) => cfgs[d] && cfgs[d].ifs[p];
  const ends = lab.links.map(([a, pa, b, pb, bend]) => [a, pa, b, pb, bend || 0])
    .concat(Object.entries(lab.hosts).map(([h, x]) => [x.at[0], x.at[1], h, null, 0]));
  for (const [a, pa, b, pb, bend] of ends) {
    const cv = curve(pos(a), pos(b), bend), { nx, ny } = cv;
    // lado preferido: contrario a la etiqueta de red del enlace (si la hay); si no, hacia arriba
    const M = cv.at(0.5), near = (lab.labels || []).map(l => [Math.hypot(l[0] - M.x, l[1] - M.y), l]).filter(([d]) => d < 110).sort((p, q) => p[0] - q[0]);
    const L = near.length ? near[0][1] : null;
    const side = bend ? Math.sign(bend) : L ? -Math.sign(nx * (L[0] - M.x) + ny * (L[1] - M.y)) || 1 : ny > 0 ? -1 : 1;
    const gap = d => (lab.devices[d] && lab.devices[d].type === 'mls' ? 135 : 92);
    const along = (d, rev) => [0, 30, 60, 95, 140, 190].map(e => Math.min(0.45, (gap(d) + e) / cv.len)).map(t => rev ? 1 - t : t);
    const put = (dev, port, ts) => {
      const i = ifOf(dev, port); if (!i || !i.ip) return null;
      place(`${dev}.${port}`, cv, ts, side, [[port, 't ep', 17], [i.ip, 'tm ep mono', 17]]);
      return i;
    };
    const ia = put(a, pa, along(a, false));
    if (pb) put(b, pb, along(b, true));
    if (!pb && ia && !L) place('red.' + b, cv, [0.7, 0.6, 0.8, 0.5], -side, [[`${n2ip(netOf(ia.ip, ia.len))}/${ia.len}`, 'tm lk', 20]]);
  }
  // SVI de cada switch multicapa (puertas de enlace de las VLAN), en un recuadro abajo a la derecha
  const svis = Object.keys(lab.devices).flatMap(d => Object.values((cfgs[d] || { ifs: {} }).ifs).filter(i => i.name.startsWith('Vlan') && i.ip).map(i => `${d} ${i.name}: ${i.ip}/${i.len}`));
  if (svis.length) {
    const xr = Math.max(...X) + 140, yb = Math.max(...Y) + 60 - 24 * svis.length, g = grp('svi');
    mk('text', { x: xr, y: yb - 26, 'text-anchor': 'end', class: 't ep' }, g, 'SVI · puertas de enlace');
    svis.forEach((t, k) => mk('text', { x: xr, y: yb + 24 * k, 'text-anchor': 'end', class: 'tm ep mono' }, g, t));
  }
  if (q) {
    mk('text', { x: x0 + 14, y: y0 + 28, class: 't sm', style: 'fill:' + (q.ok ? '#0b8763' : '#c62828') }, svg, (back && !backOwn ? 'Ida y vuelta: ' : 'Ida: ') + pathTxt(go) + (q.ok ? '' : '  ✗ falla'));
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
  if (q && !(root.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches)) {
    const [dg, lg] = seg(go, q.go.used), [db, lb] = back ? seg(back, q.back.used) : ['', 0];
    const dur = Math.max(2, (lg + lb) / 300).toFixed(1) + 's';
    const dot = mk('circle', { r: 13, fill: q.ok ? '#0b8763' : '#c62828', stroke: '#fff', 'stroke-width': 4 }, svg);
    mk('animateMotion', { dur, repeatCount: 4, fill: 'freeze', path: dg + db.replace(/^M\S+/, '') }, dot);
    if (back) mk('animate', { attributeName: 'fill', values: '#0b8763;#d9700a', keyTimes: `0;${(lg / (lg + lb)).toFixed(3)}`, calcMode: 'discrete', dur, repeatCount: 4, fill: 'freeze' }, dot);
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

const api = { complete, parse, build, showRoute, showOspfIf, showOspfNb, runShow, cliLine, promptOf, LABS, mount, missionsOf, normIf, classful };
if (typeof module !== 'undefined' && module.exports) module.exports = api;
else {
  root.LabRed = api;
  document.addEventListener('DOMContentLoaded', () => document.querySelectorAll('[data-lab]').forEach(el => mount(el, el.dataset.lab)));
}
})(typeof window !== 'undefined' ? window : globalThis);
