'use strict';
/* Autocomprobación del simulador: node lab-red.test.js */
const assert = require('assert');
const { build, LABS, showRoute, parse, normIf, cliLine, promptOf, runShow, missionsOf, iosDevs, pcLine, pcPrompt, remoteOk, resolve, browse, showStp } = require('./lab-red.js');

// la pantalla del laboratorio (mount) arranca el panel de ping con la primera pareja de traces
for (const [id, l] of Object.entries(LABS)) assert.ok(l.traces && l.traces.length && l.traces.every(([x, y]) => l.hosts[x] && l.hosts[y]), id + ': sin traces o con equipos que no existen');
const allOk = (id, texts) => LABS[id].checks(build(LABS[id], texts)).filter(c => !c[0]).map(c => c[1]);

// abreviaturas y prompt pegado
assert.strictEqual(normIf('g0/1'), 'Gi0/1');
assert.strictEqual(normIf('FastEthernet0/1'), 'Fa0/1');
assert.strictEqual(normIf('vlan 10'), 'Vlan10');
const c = parse('R1(config)#int g0/0\nR1(config-if)#ip add 10.0.0.1 255.255.255.252\nno shut\nexit\nrouter rip\nver 2\nno auto\nnet 10.0.0.0');
assert.strictEqual(c.ifs['Gi0/0'].ip, '10.0.0.1');
assert.strictEqual(c.ifs['Gi0/0'].shut, false);
assert.deepStrictEqual([c.rip.version, c.rip.auto, c.rip.nets[0]], [2, false, '10.0.0.0']);
assert.deepStrictEqual(c.warn, []);
const sw = parse('int range f0/1 - 2\n sw mode acc\n sw acc vlan 10\nint g0/1\n no sw');
assert.deepStrictEqual([sw.ifs['Fa0/2'].mode, sw.ifs['Fa0/2'].vlan, sw.ifs['Gi0/1'].noSw, sw.warn.length], ['access', 10, true, 0]);

for (const id of Object.keys(LABS)) {
  assert.deepStrictEqual(allOk(id, LABS[id].sol), [], id + ': la solución debe superar todas las comprobaciones');
  assert.ok(allOk(id, {}).length > 0, id + ': vacío no debe aprobar');
}

// RIP por saltos (enlace Fa directo), OSPF por coste (Gi por R2)
const rip = build(LABS.rip, LABS.rip.sol), ospf = build(LABS.ospf, LABS.ospf.sol);
assert.deepStrictEqual(rip.ping('PCA', 'PCC').go.path, ['PCA', 'R1', 'R3', 'PCC']);
assert.deepStrictEqual(ospf.ping('PCA', 'PCC').go.path, ['PCA', 'R1', 'R2', 'R3', 'PCC']);
assert.match(showRoute(ospf, 'R1'), /O       192\.168\.3\.0\/24 \[110\/3\] via 10\.0\.12\.2/);
assert.match(showRoute(rip, 'R1'), /R       192\.168\.3\.0\/24 \[120\/1\] via 10\.0\.13\.2/);

// sin referencia 1000, Fa y Gi cuestan 1: OSPF vuelve al enlace directo
const noRef = Object.fromEntries(Object.entries(LABS.ospf.sol).map(([k, v]) => [k, v.replace(/.*auto-cost.*\n/, '')]));
assert.deepStrictEqual(build(LABS.ospf, noRef).ping('PCA', 'PCC').go.path, ['PCA', 'R1', 'R3', 'PCC']);

// switch multicapa sin ip routing: no hay ping entre VLAN
const sinRouting = { MLS: LABS.multicapa.sol.MLS.replace('ip routing\n', '') };
const m = build(LABS.multicapa, sinRouting).ping('PC10', 'PC20');
assert.ok(!m.ok && /ip routing/.test(m.why));
// SVI sin no shutdown
assert.ok(!build(LABS.multicapa, { MLS: LABS.multicapa.sol.MLS.replace(/(vlan 20\n ip address [^\n]+\n) no shutdown/, '$1') }).ping('PC10', 'PC20').ok);

// costes en show ip ospf interface brief y router-id
const { showOspfIf } = require('./lab-red.js');
assert.match(showOspfIf(ospf, 'R1'), /Fa0\/1 +1 +0 +10\.0\.13\.1\/30 +10 /);
assert.match(showOspfIf(ospf, 'R1'), /Gi0\/0 +1 +0 +10\.0\.12\.1\/30 +1 /);
assert.strictEqual(ospf.rid('R2'), '2.2.2.2');
const sinRid = { R1: LABS.ospf.sol.R1.replace(/ router-id.*\n/, ''), R2: LABS.ospf.sol.R2, R3: LABS.ospf.sol.R3 };
assert.strictEqual(build(LABS.ospf, sinRid).rid('R1'), '192.168.1.1');
// enlace serie: 1544 kb/s → coste 647 con referencia 1000; con ip ospf cost 20 → 20, y aun así no se usa
assert.match(showOspfIf(ospf, 'R1'), /Se0\/0\/0 +1 +0 +10\.0\.31\.1\/30 +20 /);
const sinCoste = Object.fromEntries(Object.entries(LABS.ospf.sol).map(([k, v]) => [k, v.replace(/interface s0\/0\/0\n ip ospf cost 20\n/, '')]));
assert.match(showOspfIf(build(LABS.ospf, sinCoste), 'R1'), /Se0\/0\/0 .* 647 /);
// con dos enlaces entre R1 y R3, el ping anota por cuál sale (la topología resalta ese y no el otro)
assert.deepStrictEqual(build(LABS.ospf, noRef).ping('PCA', 'PCC').go.used, ['R1|Fa0/1']);
// OSPF 2 (cuadrado con una diagonal serie R1–R3): el coste manual del serie decide si el tráfico va por la diagonal
{ const L = LABS.ospf2, conCoste = c => Object.fromEntries(Object.entries(L.sol).map(([k, v]) => [k, v.replace(' ip ospf cost 15', c ? ' ip ospf cost ' + c : '')]));
  const camino = c => build(L, conCoste(c)).ping('PC1', 'PC3').go.path.join(' ');
  assert.strictEqual(camino(15), 'PC1 R1 R3 PC3');
  assert.strictEqual(camino(10), 'PC1 R1 R3 PC3');
  assert.strictEqual(camino(25), 'PC1 R1 R2 R3 PC3');
  assert.ok(!L.links.some(l => l[0] === 'R2' && l[2] === 'R4'), 'sin la diagonal serie R2–R4');
  const def = build(L, conCoste(null));
  assert.strictEqual(def.ping('PC1', 'PC3').go.path.join(' '), 'PC1 R1 R2 R3 PC3');
  assert.match(showOspfIf(def, 'R1'), /Se0\/0\/0 .* 6476 /);
  assert.strictEqual(def.routes.R1.filter(r => r.t === 'O' && r.len === 24).length, 2, 'dos caminos Gi de igual coste (30)');
  assert.ok(L.checks(def).some(c => !c[0] && /^OSPF lleva/.test(c[1])), 'sin coste manual no aprueba el camino por la diagonal');
}
// la solución de los laboratorios OSPF 2 y 3 escrita línea a línea en la terminal no da errores (OSPF en el MLS incluido)
for (const id of ['ospf2', 'ospf3', 'ospfbasico', 'ospfborde', 'ospfanillo', 'ospfborde2']) for (const d in LABS[id].sol) {
  const L = LABS[id], st = { text: '', mode: 'priv' };
  for (const l of ['conf t', ...L.sol[d].split('\n'), 'end']) assert.ok(!cliLine(L, d, st, l, () => build(L, {})).some(x => x[1] === 'err'), id + ' ' + d + ': ' + l);
  assert.deepStrictEqual(parse(st.text).warn, []);
}
// router de borde: default-information originate reparte la ruta por defecto como O*E2 solo si R3 la tiene (o con always)
{ const L = LABS.ospfborde, R3 = L.sol.R3, sinEst = R3.replace('ip route 0.0.0.0 0.0.0.0 203.0.113.1\n', '');
  const ok = build(L, L.sol), def = n => n.routes.R1.find(r => r.len === 0);
  assert.ok(def(ok) && def(ok).e2 && def(ok).nh === '10.0.13.2' && def(ok).metric === 1);
  assert.match(showRoute(ok, 'R1'), /O\*E2    0\.0\.0\.0\/0 \[110\/1\] via 10\.0\.13\.2/);
  assert.match(showRoute(ok, 'R1'), /Gateway of last resort is 10\.0\.13\.2/);
  assert.ok(ok.ping('PC1', 'SRV').ok && ok.ping('PC2', 'SRV').ok);
  assert.ok(!def(build(L, { ...L.sol, R3: R3.replace('\n default-information originate', '') })), 'sin originate no hay ruta por defecto');
  assert.ok(!def(build(L, { ...L.sol, R3: sinEst })), 'sin ruta por defecto en R3 no se reparte');
  const always = build(L, { ...L.sol, R3: sinEst.replace('originate', 'originate always') });
  assert.ok(def(always) && !always.ping('PC1', 'SRV').ok, 'con always se reparte aunque R3 no sepa salir');
  assert.ok(runShow(ok, L, 'R3', 'sh run | sec router', R3).includes(' default-information originate'));
}
// OSPF en anillo: el serie R1–R4 solo se usa con el coste fijado (64 por defecto) y sin clock rate en el DCE no se levanta
{ const L = LABS.ospfanillo, camino = t => build(L, t).ping('PC1', 'PC4').go.path.join(' ');
  const sinCoste = Object.fromEntries(Object.entries(L.sol).map(([k, v]) => [k, v.replace(' ip ospf cost 2\n', '')]));
  assert.strictEqual(camino(L.sol), 'PC1 R1 R4 PC4');
  assert.strictEqual(camino(sinCoste), 'PC1 R1 R2 R3 R4 PC4');
  assert.strictEqual((build(L, sinCoste).D.R1.l3.find(i => i.name === 'Se0/0/0') || {}).cost, 64);
  assert.strictEqual(build(L, L.sol).ping('PC1', 'PC3').go.path.join(' '), 'PC1 R1 R2 R3 PC3');
  const sinReloj = build(L, { ...L.sol, R1: L.sol.R1.replace(' clock rate 64000\n', '') });
  assert.strictEqual(camino({ ...L.sol, R1: L.sol.R1.replace(' clock rate 64000\n', '') }), 'PC1 R1 R2 R3 R4 PC4');
  assert.ok(L.checks(sinReloj).some(c => !c[0] && /^R1: clock rate/.test(c[1])));
  assert.ok(L.checks(build(L, sinCoste)).some(c => !c[0] && /^OSPF lleva PC1 → PC4/.test(c[1])));
}
// router de borde en cadena: la ruta por defecto llega a R1 a dos saltos (O*E2 por R2); el serie del ISP no va en OSPF
{ const L = LABS.ospfborde2, ok = build(L, L.sol), def = n => n.routes.R1.find(r => r.len === 0);
  assert.ok(def(ok) && def(ok).e2 && def(ok).nh === '10.0.12.2');
  assert.ok(ok.ping('PC1', 'SRV').ok && ok.ping('PC2', 'SRV').ok);
  assert.strictEqual(ok.ping('PC1', 'SRV').go.path.join(' '), 'PC1 R1 R2 R3 ISP SRV');
  assert.ok(!build(L, { ...L.sol, R3: L.sol.R3.replace('\n default-information originate', '') }).ping('PC1', 'SRV').ok);
  const conSerie = build(L, { ...L.sol, R3: L.sol.R3 + '\n network 203.0.113.0 0.0.0.3 area 0' });
  assert.ok(L.checks(conSerie).some(c => !c[0] && /^R3: el serie con el ISP/.test(c[1])));
  assert.ok(!build(L, { ...L.sol, ISP: L.sol.ISP.replace(' clock rate 64000\n', '') }).ping('PC1', 'SRV').ok, 'sin reloj en el ISP el serie no levanta');
}
// OSPF 3: sin ip routing el MLS no enruta, y sin el network del servidor en R2 no hay ruta hacia él
{ const L = LABS.ospf3;
  assert.ok(!build(L, { ...L.sol, MLS: L.sol.MLS.replace('ip routing\n', '') }).ping('PC10', 'SRV').ok);
  assert.ok(!build(L, { ...L.sol, R2: L.sol.R2.replace(/ network 172.*\n/, '') }).ping('PC10', 'SRV').ok);
}
assert.ok(allOk('ospf', sinCoste).some(t => /ip ospf cost 20/.test(t)));
assert.deepStrictEqual(ospf.neighbors('R1').length, 3);

// dos switches multicapa por troncal
const m2 = build(LABS.multicapa2, LABS.multicapa2.sol);
assert.deepStrictEqual(m2.ping('PC3', 'PC1').go.path, ['PC3', 'MLS2', 'MLS1', 'PC1']);
assert.deepStrictEqual(m2.ping('PC2', 'PC1').go.path, ['PC2', 'MLS2', 'MLS1', 'PC1']);
assert.deepStrictEqual(m2.ping('PC2', 'INET').go.path, ['PC2', 'MLS2', 'MLS1', 'R1', 'INET']);
// sin encapsulation dot1q el troncal no sube: PC2 no llega a PC1 ni a su puerta de enlace
const sinEncap = { MLS1: LABS.multicapa2.sol.MLS1, MLS2: LABS.multicapa2.sol.MLS2.replace(' switchport trunk encapsulation dot1q\n', '') };
assert.ok(!build(LABS.multicapa2, sinEncap).ping('PC2', 'PC1').ok);
assert.ok(!build(LABS.multicapa2, sinEncap).ping('PC3', 'PC1').ok);
// VLAN 20 no permitida en el troncal: PC3 aislado; VLAN 10 sigue pasando
const allowed = { MLS1: LABS.multicapa2.sol.MLS1, MLS2: LABS.multicapa2.sol.MLS2 + '\n switchport trunk allowed vlan 10' };
assert.ok(!build(LABS.multicapa2, allowed).ping('PC3', 'PC1').ok);
assert.ok(build(LABS.multicapa2, allowed).ping('PC2', 'PC1').ok);

// redistribute y default-information se aceptan sin aviso en RIP y OSPF
{ const c = parse('router rip\n redistribute static\n default-information originate\nrouter ospf 1\n redistribute static subnets\n default-information originate'); assert.deepStrictEqual(c.warn, []); }
// comandos IOS habituales, abreviados y con prompt: ninguno debe quedar como "no reconocido"
{ const c = parse([
  'R1>en', 'R1#conf t', 'ho R1', 'no ip domain-lo', 'enable secret cisco', 'banner motd #hola#', 'line con 0', ' pass cisco', ' login', ' logg sync', ' exec-t 0 0', 'exit',
  'int g0/0', ' desc hacia R2', ' ip add 10.0.12.1 255.255.255.252', ' no sh', ' dup auto', ' spe auto', ' ip os hello-interval 10', ' bandw 100000', ' no bandw', ' ip os co 5', ' no ip os co',
  'int s0/0/0', ' clock rate 64000', ' encap ppp', ' ip add 10.0.31.1 255.255.255.252', ' no shut',
  'router rip', ' ver 2', ' no au', ' net 10.0.0.0', ' pass default', ' no pass g0/0', ' redis static', ' default-information originate', ' no net 10.0.0.0',
  'router ospf 1', ' router-id 1.1.1.1', ' auto ref 1000', ' net 10.0.12.0 0.0.0.3 a 0', ' pass g0/2', ' no pass g0/2', ' no net 10.0.12.0 0.0.0.3 area 0', ' log-adjacency-changes',
  'ip route 0.0.0.0 0.0.0.0 10.0.12.2', 'ip route 192.168.9.0 255.255.255.0 s0/0/0', 'ip route 192.168.8.0 255.255.255.0 gi0/0 10.0.12.2 130', 'no ip route 192.168.9.0 255.255.255.0 s0/0/0',
  'do sh ip ro', 'end', 'sh ip int br', 'show ip protocols', 'sh run', 'wr', 'copy run start', 'ping 10.0.12.2', 'traceroute 10.0.12.2'].join('\n'));
  assert.deepStrictEqual(c.warn, []);
  assert.strictEqual(c.ifs['Gi0/0'].bw, null); assert.strictEqual(c.ifs['Gi0/0'].cost, null);
  assert.ok(c.rip.passive.has('Gi0/2') && !c.rip.passive.has('Gi0/0')); // passive-interface default con excepción
  assert.deepStrictEqual(c.rip.nets, []);
  assert.strictEqual(c.ospf.ref, 1000); assert.strictEqual(c.ospf.nets.length, 0); assert.ok(!c.ospf.passive.has('Gi0/2'));
  assert.deepStrictEqual(c.statics.map(s => [s.len, s.ad, s.out, s.nh]), [[0, 1, null, '10.0.12.2'], [24, 130, 'Gi0/0', '10.0.12.2']]);
  assert.deepStrictEqual(c.shows, ['sh ip ro', 'sh ip int br', 'show ip protocols', 'sh run']);
}
// switch: abreviaturas de VLAN y troncal, allowed remove, no switchport access
{ const c = parse('vl 10\n na VENTAS\nint ran f0/1 - 2\n sw mo acc\n sw acc vl 10\n no sw acc vl\nint g0/1\n sw tr enc dot\n sw mo tr\n sw tr all vl remove 20\n sw tr nat vl 99\n sw nonego\n spanning-tree portfast');
  assert.deepStrictEqual(c.warn, []);
  assert.strictEqual(c.vlanNames[10], 'VENTAS'); assert.strictEqual(c.ifs['Fa0/1'].vlan, 1);
  assert.ok(c.ifs['Gi0/1'].encap && c.ifs['Gi0/1'].mode === 'trunk' && !c.ifs['Gi0/1'].allowed.has(20) && c.ifs['Gi0/1'].allowed.has(10));
}
// lista de VLAN mal escrita: aviso, no lista vacía silenciosa
for (const l of ['10.20', '20-10', 'abc', '10,,20', '5000']) assert.strictEqual(parse('int g0/1\n sw tr all vl ' + l).warn.length, 1, l);
assert.deepStrictEqual([...parse('int g0/1\n sw tr all vl 10,20-22').ifs['Gi0/1'].allowed], [10, 20, 21, 22]);
// terminal: modos, prompt, líneas rechazadas y show en vivo
{ const lab = LABS.multicapa, st = { text: '', mode: 'user' }, net = () => build(lab, { MLS: st.text });
  const run = l => cliLine(lab, 'MLS', st, l, net), errs = o => o.filter(x => x[1] === 'err').length;
  assert.strictEqual(errs(run('conf t')), 1);                       // en modo usuario no se puede configurar
  run('en'); assert.strictEqual(promptOf('MLS', st), 'MLS#');
  assert.strictEqual(errs(run('ip routing')), 1);                   // en # hay que entrar antes en configuración
  run('conf t'); assert.strictEqual(promptOf('MLS', st), 'MLS(config)#');
  assert.strictEqual(errs(run('no shutdown')), 1);                  // fuera de una interfaz no vale
  assert.strictEqual(errs(run('sh ip ro')), 1);                     // en configuración: do show
  for (const l of LABS.multicapa.sol.MLS.split('\n')) assert.strictEqual(errs(run(l)), 0, l);
  run('int vl 10'); assert.strictEqual(promptOf('MLS', st), 'MLS(config-if)#');
  assert.ok(run('do sh ip int br')[0][0].includes('Vlan10'));
  run('end'); assert.strictEqual(promptOf('MLS', st), 'MLS#');
  assert.ok(run('sh ip route')[0][0].includes('S*'));
  assert.deepStrictEqual(allOk('multicapa', { MLS: st.text, R1: LABS.multicapa.sol.R1 }), []);
}
// ACL: estándar numerada (salida) y extendida con nombre que solo corta el echo
{ const L = LABS.rip, sol = L.sol;
  const n1 = build(L, { ...sol, R3: sol.R3 + '\naccess-list 10 deny host 192.168.1.10\naccess-list 10 permit any\ninterface gi0/2\n ip access-group 10 out' });
  assert.ok(!n1.ping('PCA', 'PCC').ok && n1.ping('PCA', 'PCC').why.includes('ACL 10')); assert.ok(n1.ping('PCB', 'PCC').ok);
  const n2 = build(L, { ...sol, R1: sol.R1 + '\nip access-list extended NOPING\n deny icmp any host 192.168.3.10 echo\n permit ip any any\ninterface gi0/2\n ip access-group NOPING in' });
  assert.ok(!n2.ping('PCA', 'PCC').ok); assert.ok(n2.ping('PCA', 'PCB').ok); assert.ok(n2.ping('PCC', 'PCA').ok); // la respuesta (echo-reply) sí pasa
  assert.ok(runShow(n2, L, 'R1', 'sh access-lists', '').includes('10 deny icmp any host 192.168.3.10 echo'));
  const bad = parse('access-list 10 permit tcp any any\naccess-list 100 permit icmp any\nip access-list standard X\n permit any any'); assert.strictEqual(bad.warn.length, 3);
}
// PPP: encapsulación distinta tira el enlace serie; CHAP con usuarios y misma contraseña lo levanta
{ const L = LABS.ospf, sol = L.sol, ppp = (pw3) => ({ ...sol, R1: sol.R1 + '\nusername R3 password cisco\ninterface s0/0/0\n encapsulation ppp\n ppp authentication chap', R3: sol.R3 + `\nusername R1 password ${pw3}\ninterface s0/0/0\n encapsulation ppp\n ppp authentication chap` });
  const half = build(L, { ...sol, R1: sol.R1 + '\ninterface s0/0/0\n encapsulation ppp' });
  assert.ok(half.serial['R1|Se0/0/0'].includes('encapsulación') && !half.D.R1.l3.some(i => i.name === 'Se0/0/0'));
  assert.ok(runShow(half, L, 'R1', 'sh ip int br', '').split('\n').some(l => l.startsWith('Serial0/0/0') && /up\s+down$/.test(l)));
  assert.strictEqual(build(L, ppp('cisco')).serial['R1|Se0/0/0'], 'up');
  assert.ok(build(L, ppp('otra')).serial['R1|Se0/0/0'].includes('CHAP'));
}
// NAT (PAT): sin rutas de vuelta en R1, el ping al servidor solo funciona con NAT en el MLS
{ const L = LABS.multicapa, noBack = 'no ip route 192.168.10.0 255.255.255.0 10.0.0.1\nno ip route 192.168.20.0 255.255.255.0 10.0.0.1';
  assert.ok(!build(L, { MLS: L.sol.MLS, R1: L.sol.R1 + '\n' + noBack }).ping('PC10', 'SRV').ok);
  const nat = L.sol.MLS + '\naccess-list 1 permit 192.168.0.0 0.0.255.255\ninterface vlan 10\n ip nat inside\ninterface vlan 20\n ip nat inside\ninterface gi0/1\n ip nat outside\nip nat inside source list 1 interface gi0/1 overload';
  const n = build(L, { MLS: nat, R1: L.sol.R1 + '\n' + noBack });
  assert.ok(n.ping('PC10', 'SRV').ok && n.ping('PC10', 'PC20').ok);
  assert.ok(runShow(n, L, 'MLS', 'show ip nat translations', '').includes('10.0.0.1'));
}
// DHCP, SSH y modos nuevos de la terminal
{ const c = parse('ip dhcp excluded-address 192.168.1.1 192.168.1.10\nip dhcp pool LAN\n network 192.168.1.0 255.255.255.0\n default-router 192.168.1.1\n dns-server 8.8.8.8\nexit\n' +
    'crypto key generate rsa\nhostname R1\nip domain-name clase.local\ncrypto key generate rsa modulus 1024\nip ssh version 2\nusername admin secret cisco\nline vty 0 4\n login local\n transport input ssh\nservice password-encryption\nenable secret clase');
  assert.deepStrictEqual(c.warn.length, 1); // la primera crypto, sin dominio
  assert.ok(c.dhcp.pools.LAN.gw === '192.168.1.1' && c.rsa === 1024 && c.sshVer === 2 && c.lines.vty.login === 'local' && c.users.admin.secret);
  const lab = LABS.rip, st = { text: '', mode: 'priv' }, run = l => cliLine(lab, 'R1', st, l, () => build(lab, { R1: st.text }));
  run('conf t'); run('ip access-list standard GESTION'); assert.strictEqual(promptOf('R1', st), 'R1(config-std-nacl)#');
  run('exit'); run('ip dhcp pool P'); assert.strictEqual(promptOf('R1', st), 'R1(dhcp-config)#');
  run('exit'); run('int g0/0.10'); assert.strictEqual(promptOf('R1', st), 'R1(config-subif)#');
  assert.strictEqual(run('encapsulation dot1Q 10').length, 0);
  run('end'); assert.ok(run('show run').some(([x]) => x.includes('encapsulation dot1Q 10')));
}
// estática flotante (DA 130) no gana a OSPF (110); sin OSPF sí se usa
{ const flo = 'ip route 192.168.3.0 255.255.255.0 10.0.13.2 130';
  const n1 = build(LABS.ospf, Object.assign({}, LABS.ospf.sol, { R1: LABS.ospf.sol.R1 + '\n' + flo }));
  assert.ok(n1.routes.R1.some(r => r.t === 'O' && r.len === 24 && r.net === 0xC0A80300));
  const n2 = build(LABS.ospf, { R1: LABS.ospf.sol.R1.split('\nrouter ospf')[0] + '\n' + flo });
  const r = n2.routes.R1.find(r => r.net === 0xC0A80300);
  assert.ok(r && r.t === 'S' && r.ad === 130);
  assert.ok(showRoute(n2, 'R1').includes('S       192.168.3.0/24 [130/0] via 10.0.13.2'));
}
// salidas de show
{ const { runShow } = require('./lab-red.js');
  const n = build(LABS.ospf, LABS.ospf.sol), L = LABS.ospf;
  assert.ok(runShow(n, L, 'R1', 'sh ip ro os', '').includes('[110/3]'));
  assert.ok(!runShow(n, L, 'R1', 'sh ip ro os', '').includes('C       '));
  assert.ok(runShow(n, L, 'R1', 'sh ip int br', '').includes('GigabitEthernet0/0     10.0.12.1'));
  assert.ok(runShow(n, L, 'R1', 'sh ip prot', '').includes('Router ID 1.1.1.1'));
  assert.ok(runShow(n, L, 'R1', 'sh ip os nei', '').includes('2.2.2.2'));
  assert.ok(runShow(n, L, 'R1', 'sh ip os int br', '').includes('Se0/0/0'));
  assert.ok(runShow(n, L, 'R1', 'sh cdp nei', '').includes('R2')); assert.ok(runShow(n, L, 'R1', 'sh ipv6 int br', '').startsWith('% El simulador no muestra'));
  const m = build(LABS.multicapa2, LABS.multicapa2.sol), M = LABS.multicapa2;
  assert.ok(/^10\s+VENTAS\s+active\s+Fa0\/1/m.test(runShow(m, M, 'MLS2', 'sh vl br', '')));
  assert.ok(runShow(m, M, 'MLS1', 'sh int tr', '').includes('trunking'));
  assert.ok(runShow(m, M, 'MLS1', 'sh run', LABS.multicapa2.sol.MLS1).includes('ip routing'));
  const r = build(LABS.rip, LABS.rip.sol);
  assert.ok(runShow(r, LABS.rip, 'R1', 'sh ip rip data', '').includes('[1] via'));
}
console.log('lab-red: OK');

// misiones: toda comprobación encaja en una misión por su regex (vacío y solución) y la solución las completa
for (const [id, L] of Object.entries(LABS)) for (const texts of [{}, L.sol]) {
  const res = L.checks(build(L, texts));
  for (const r of res) assert.ok(L.missions.some(m => m.m.test(r[1])), `${id}: «${r[1]}» sin misión`);
  const ms = missionsOf(L, res);
  assert.strictEqual(ms.length, L.missions.length, id + ': misión sin comprobaciones');
  if (texts === L.sol) assert.ok(ms.every(m => m.done), id + ': la solución completa las misiones');
}
// misión a misión: «Aplicar esta misión» desde los equipos vacíos completa esa misión (la pista es completa) y ninguna está hecha antes de aplicarla
{ const { applyOf, hintOf } = require('./lab-red.js');
  for (const [id, L] of Object.entries(LABS)) {
    const texts = Object.assign({}, L.start); // el laboratorio de averías empieza con su configuración estropeada
    L.missions.forEach((m, i) => {
      if (m.k || m.g) {
        assert.ok(!missionsOf(L, L.checks(build(L, texts)))[i].done, `${id}: «${m.t}» ya hecha antes de aplicarla`);
        assert.ok(hintOf(L, m).trim(), `${id}: «${m.t}» sin pista`);
      }
      for (const [d, x] of Object.entries(applyOf(L, m, texts))) texts[d] = x.text !== undefined ? x.text : (texts[d] ? texts[d] + '\n' : '') + x.add + '\nend';
      const bad = missionsOf(L, L.checks(build(L, texts))).slice(0, i + 1).filter(x => !x.done).map(x => x.t);
      assert.deepStrictEqual(bad, [], `${id}: tras aplicar «${m.t}» siguen pendientes`);
    });
  }
}
// la verificación exige lanzar el show (abreviado vale) con la red ya bien
{ const { showKey, verifyChecks } = require('./lab-red.js'), L = LABS.ospfbasico, n = build(L, L.sol);
  assert.strictEqual(showKey('sh ip os nei'), 'ip ospf neighbor'); assert.strictEqual(showKey('do sh ip int br'), 'ip interface brief');
  assert.strictEqual(showKey('sh int s0/0/0'), 'interfaces'); assert.strictEqual(showKey('sh int tr'), 'interfaces trunk'); assert.strictEqual(showKey('sh vl br'), 'vlan'); assert.strictEqual(showKey('conf t'), null);
  assert.ok(verifyChecks(n, L).every(c => c[0]), 'sin registro de show (tests) se dan por lanzados');
  // cada show de verificación debe tener forma canónica: si no, en el navegador su misión no se completaría nunca
  for (const [id, lab] of Object.entries(LABS)) for (const v of lab.verify || []) assert.ok(showKey(v[1]), `${id}: ${v[0]} ${v[1]} no está en SHOW_KEYS`);
  n.shown = { R1: ['ip ospf neighbor'] };
  const v = verifyChecks(n, L);
  assert.ok(v[0][0] && !v[1][0] && /escríbelo en la terminal de R2/.test(v[1][1]));
  const e = build(L, {}); e.shown = { R1: ['ip ospf neighbor'] };
  assert.ok(!verifyChecks(e, L)[0][0] && /aún no se ve/.test(verifyChecks(e, L)[0][1]), 'con la red sin configurar no vale');
}
// comprobar: detecta un network con wildcard mala y una passive-interface equivocada (corregidos sin «no») y da los no exactos
{ const { diagOf } = require('./lab-red.js'), L = LABS.ospfbasico, m = L.missions.find(x => /OSPF en el área 0/.test(x.t));
  const r1 = L.sol.R1.replace(' network 10.0.12.0 0.0.0.3 area 0', ' network 10.0.12.0 0.0.0.255 area 0\n network 10.0.12.0 0.0.0.3 area 0\n passive-interface gi0/1');
  const d = diagOf(L, m, { ...L.sol, R1: r1 }).find(x => x.dev === 'R1');
  assert.ok(!d.ok && d.fix.includes(' no network 10.0.12.0 0.0.0.255 area 0') && d.fix.includes(' no passive-interface GigabitEthernet0/1'), d.fix);
  assert.ok(diagOf(L, m, L.sol).every(x => x.ok));
  const pcs = LABS.r1rutas.missions.find(x => x.g), g = diagOf(LABS.r1rutas, pcs, { PC1: 'ip 192.168.10.10 255.255.255.0\ngateway 192.168.10.254' })[0];
  assert.ok(!g.ok && g.lines.some(l => /Puerta de enlace: 192\.168\.10\.254 → debe ser 192\.168\.10\.1/.test(l)));
}
console.log('misiones: OK');

// show running-config sale del estado final (no del texto escrito) y admite | include/section
{ const st = { text: '', mode: 'priv' }, lab = LABS.rip, run = l => cliLine(lab, 'R1', st, l, () => build(lab, { R1: st.text })).map(x => x[0]).join('\n');
  ['conf t', 'int g0/0', 'desc hacia R2', 'ip add 10.0.12.1 255.255.255.252', 'no shut', 'no ip address', 'int f0/1', 'ip add 10.0.13.1 255.255.255.252', 'router rip', 'ver 2', 'net 10.0.0.0', 'end'].forEach(run);
  const rc = run('sh run');
  assert.ok(rc.includes('interface GigabitEthernet0/0\n description hacia R2\n no ip address') && !rc.includes('10.0.12.1'), 'no ip address debe quitar la IP');
  assert.ok(rc.includes('interface FastEthernet0/1\n ip address 10.0.13.1 255.255.255.252\n shutdown'), 'interfaz de router sin no shutdown sale como shutdown');
  assert.strictEqual(run('sh run | sec router'), 'router rip\n version 2\n network 10.0.0.0');
  assert.ok(run('sh run | sec hacia').startsWith('interface GigabitEthernet0/0\n description hacia R2'), 'section muestra el bloque de la línea hija');
  assert.strictEqual(run('show run | inc address'), ' ip address 10.0.13.1 255.255.255.252\n no ip address');
  assert.match(run('show run | zz x'), /Filtro no válido/);
  for (const [id, L] of Object.entries(LABS)) for (const d of iosDevs(L).filter(d => L.sol[d])) { // la configuración generada da el mismo estado
    // como al pegarla en un equipo nuevo: show run no muestra "no shutdown", hay que añadirlo; las claves RSA no salen en show run (se guardan aparte)
    const rsa = (L.sol[d].match(/^crypto key generate.*$/m) || [''])[0];
    const again = runShow(build(L, L.sol), L, d, 'show run', L.sol[d]).replace(/^(interface .+)$/gm, '$1\n no shutdown').replace(/^(ip domain-name .+)$/m, '$1\n' + rsa);
    assert.deepStrictEqual(allOk(id, { ...L.sol, [d]: again }), [], `${id} ${d}: show run no reproduce la configuración`);
  }
}
// pista del ping: router → interfaz; MLS → SVI. hostname se comprueba
assert.match(build(LABS.rip, {}).ping('PCA', 'PCC').why, /R1 Gi0\/2 con ip address 192\.168\.1\.1/);
assert.match(build(LABS.multicapa, {}).ping('PC10', 'PC20').why, /SVI/);
assert.ok(allOk('rip', { ...LABS.rip.sol, R1: LABS.rip.sol.R1.replace('hostname R1\n', '') }).includes('R1: hostname R1'));
// switch: "switchport access vlan N" solo (abreviado) vale como puerto access; un troncal no
{ const L = LABS.multicapa, base = 'hostname MLS\nvlan 10\n name VENTAS\nvlan 20\n name ADMIN\ninterface f0/1\n sw acc vl 10\ninterface fa0/2\n switchport access vlan 20';
  const txt = 'puertos access Fa0/1 → VLAN 10, Fa0/2 → VLAN 20';
  assert.ok(!allOk('multicapa', { MLS: base, R1: L.sol.R1 }).some(t => t.includes(txt)));
  assert.ok(allOk('multicapa', { MLS: base + '\n switchport mode trunk', R1: L.sol.R1 }).some(t => t.includes(txt)));
  const st = { text: base, mode: 'priv' }, n = build(L, { MLS: base });
  const sw = cliLine(L, 'MLS', st, 'sh int f0/1 sw', () => n).map(x => x[0]).join('\n');
  assert.ok(sw.includes('Administrative Mode: dynamic auto') && sw.includes('Operational Mode: static access') && sw.includes('Access Mode VLAN: 10 (VENTAS)'), sw);
}
// la solución de cada laboratorio, abreviada como en IOS real, se acepta sin errores y aprueba lo mismo que la completa
{ const AB = [[/^hostname /, 'ho '], [/^interface /, 'int '], [/^ ip address /, ' ip add '], [/^ no shutdown$/, ' no sh'], [/^ clock rate /, ' cl ra '],
    [/^router ospf /, 'router os '], [/^ network /, ' net '], [/ area /, ' a '], [/^ passive-interface /, ' pass '], [/^ auto-cost reference-bandwidth /, ' auto ref '],
    [/^ ip ospf cost /, ' ip os co '], [/^ version /, ' ver '], [/^ no auto-summary$/, ' no au'], [/^ip routing$/, 'ip routi'], [/^ no switchport$/, ' no sw'], [/^vlan /, 'vl '],
    [/^ name /, ' na '], [/^ switchport mode access$/, ' sw mo acc'], [/^ switchport access vlan /, ' sw acc vl '], [/^ switchport trunk encapsulation dot1q$/, ' sw tr enc dot'],
    [/^ switchport mode trunk$/, ' sw mo tr'], [/^ switchport trunk native vlan /, ' sw tr nat vl '], [/^ switchport trunk allowed vlan /, ' sw tr al vl '], [/^ encapsulation dot1Q /, ' enc dot '], [/gi(\d)/g, 'g$1'], [/fa(\d)/g, 'f$1'], [/ vlan (\d+)$/, ' vl$1']];
  for (const [id, L] of Object.entries(LABS)) for (const d of iosDevs(L).filter(d => L.sol[d])) {
    const st = { text: '', mode: 'user' }, lines = ['en', 'conf t', ...L.sol[d].split('\n').map(l => AB.reduce((x, [re, to]) => x.replace(re, to), l)), 'end'];
    for (const l of lines) assert.ok(!cliLine(L, d, st, l, () => build(L, {})).some(x => x[1] === 'err'), `${id} ${d}: «${l}» rechazado`);
    assert.deepStrictEqual(allOk(id, { ...L.sol, [d]: st.text }), [], `${id} ${d}: la solución abreviada no aprueba`);
  }
}
// router: comandos de seguridad, ACL, NAT, DHCP, PPP y show, abreviados
{ const L = LABS.rip, st = { text: '', mode: 'user' }, net = () => build(L, { R1: st.text });
  ['en', 'conf t', 'ho R1', 'no ip domain-lo', 'enab sec cisco', 'serv pass', 'ip domain-n ejemplo.local', 'usern admin sec cisco', 'cry key gen rsa mod 1024', 'ip ssh ver 2',
    'line con 0', ' pass cisco', ' login', 'line vty 0 4', ' trans in ssh', ' login loc', 'ex', 'int g0/0', ' ip add 10.0.12.1 255.255.255.252', ' ip nat outs', ' no sh',
    'int g0/2', ' ip add 192.168.1.1 255.255.255.0', ' ip nat ins', ' ip access-g 110 in', ' ip help 10.0.12.2', 'int s0/0/0', ' enc ppp', ' ppp auth chap', ' cl ra 64000', ' bandw 128', 'ex',
    'acc 1 per 192.168.1.0 0.0.0.255', 'acc 110 deny icmp any host 192.168.3.10 echo', 'ip acc ext WEB', ' per tcp any any eq 80', 'ex', 'ip nat ins sou list 1 int g0/0 over',
    'ip dhcp ex 192.168.1.1 192.168.1.9', 'ip dhcp pool LAN', ' net 192.168.1.0 255.255.255.0', ' def 192.168.1.1', ' dns 8.8.8.8', 'ex', 'ip route 0.0.0.0 0.0.0.0 g0/0', 'end',
    'sh acc', 'sh ip nat tra', 'sh ip dhcp pool', 'sh ip ssh', 'sh cont s0/0/0', 'sh ip int br', 'sh ip ro sta', 'sh run | sec line', 'copy run start', 'wr']
    .forEach(l => assert.ok(!cliLine(L, 'R1', st, l, net).some(x => x[1] === 'err'), 'router: «' + l + '» rechazado'));
  assert.deepStrictEqual(parse(st.text).warn, []);
  const c = parse(st.text);
  assert.ok(c.domain === 'ejemplo.local' && c.rsa === 1024 && c.dhcp.excl.length === 1, 'dominio, RSA y excluded-address abreviados');
  // «ip dom» es ambiguo en IOS (domain-name, domain-lookup, domain-list): se rechaza, no se ignora en silencio
  assert.ok(cliLine(L, 'R1', { text: '', mode: 'g' }, 'ip dom ejemplo.local', net).some(x => x[1] === 'err'));
}
// Tab completa la última palabra como IOS: única → la completa con espacio; ambigua → lista; nada → null
{ const { complete } = require('./lab-red.js'), tab = (mode, text, line) => { const r = complete({ mode, text }, line); return r && (r.line !== undefined ? r.line : r.list); };
  const g = ['cfg', 'hostname R1'], i = ['cfg', 'interface g0/0'], o = ['cfg', 'router ospf 1'];
  assert.strictEqual(tab('user', '', 'en'), 'enable ');
  assert.strictEqual(tab('priv', '', 'sh ip ro'), 'sh ip route ');
  assert.strictEqual(tab('priv', '', 'sh ip os nei'), 'sh ip os neighbor ');
  assert.strictEqual(tab('priv', '', 'conf t'), 'conf terminal ');
  assert.deepStrictEqual(tab('priv', '', 'co'), ['configure', 'copy']);
  assert.strictEqual(tab(...g, 'int g'), 'int GigabitEthernet');
  assert.strictEqual(tab(...g, 'router o'), 'router ospf ');
  assert.deepStrictEqual(tab(...g, 'ip rou'), ['route', 'routing']);
  assert.deepStrictEqual(tab(...g, 'no ip do'), ['domain-lookup', 'domain-name']);
  assert.strictEqual(tab(...g, 'do sh ip int'), 'do sh ip interface ');
  assert.strictEqual(tab(...i, 'no sh'), 'no shutdown ');
  assert.strictEqual(tab(...i, 'switchport mode a'), 'switchport mode access ');
  assert.strictEqual(tab(...i, 'encapsulation d'), 'encapsulation dot1Q ');
  assert.strictEqual(tab(...i, 'ip ospf c'), 'ip ospf cost ');
  assert.strictEqual(tab(...o, 'network 10.0.0.0 0.0.0.3 a'), 'network 10.0.0.0 0.0.0.3 area ');
  assert.strictEqual(tab(...o, 'auto-cost r'), 'auto-cost reference-bandwidth ');
  assert.strictEqual(tab('priv', '', 'zz'), null);
  assert.strictEqual(tab('priv', '', 'show '), null); // termina en espacio: nada que completar
}
console.log('show run, pistas y hostname: OK');

// ---------- reto 1: DHCP, Wi-Fi, Telnet/SSH, STP, DNS y web, PPP CHAP ----------
{
  const ip4 = s => s.split('.').reduce((a, b) => a * 256 + +b, 0);
  const inR = (ip, a, b) => ip && ip4(ip) >= ip4(a) && ip4(ip) <= ip4(b);
  const mod = (id, dev, f) => Object.assign({}, LABS[id].sol, { [dev]: f(LABS[id].sol[dev]) });
  const sh = (net, id, dev, cmd) => String(runShow(net, LABS[id], dev, cmd, LABS[id].sol[dev]));
  // DHCP: cada PC recibe una IP de su rango; sin exclusiones el rango no se cumple; el binding lo muestra
  let n = build(LABS.r1dhcp, LABS.r1dhcp.sol);
  assert.ok(inR(n.hosts.PC1.ip, '172.16.10.100', '172.16.10.149') && inR(n.hosts.PC2.ip, '172.16.10.100', '172.16.10.149') && n.hosts.PC1.ip !== n.hosts.PC2.ip, n.hosts.PC1.ip + ' ' + n.hosts.PC2.ip);
  assert.ok(inR(n.hosts.PC3.ip, '172.16.20.50', '172.16.20.59') && n.hosts.PC3.gw === '172.16.20.254' && n.hosts.PC3.dns === '172.16.20.10');
  assert.match(sh(n, 'r1dhcp', 'R1', 'show ip dhcp binding'), new RegExp(n.hosts.PC1.ip.replace(/\./g, '\\.')));
  n = build(LABS.r1dhcp, mod('r1dhcp', 'R1', t => t.replace(/ip dhcp excluded-address 172\.16\.10\.1 172\.16\.10\.99\n/, '')));
  assert.ok(!inR(n.hosts.PC1.ip, '172.16.10.100', '172.16.10.149'), 'sin excluded-address la IP sale del rango');
  assert.ok(allOk('r1dhcp', mod('r1dhcp', 'R1', t => t.replace(/ip dhcp excluded-address 172\.16\.10\.1 172\.16\.10\.99\n/, ''))).length > 0);
  // relay: en el simulacro, sin ip helper-address los portátiles no reciben IP
  n = build(LABS.r1examen, LABS.r1examen.sol);
  assert.ok(inR(n.hosts.Laptop1.ip, '172.30.42.150', '172.30.42.179') && n.hosts.Laptop1.lease.relay, JSON.stringify(n.hosts.Laptop1.lease));
  n = build(LABS.r1examen, mod('r1examen', 'R2', t => t.replace(/ ip helper-address 10\.20\.20\.1\n/, '')));
  assert.ok(!n.hosts.Laptop1.ip, 'sin ip helper-address no hay IP');
  // Wi-Fi: clave errónea o SSID distinto → sin asociación ni IP
  for (const bad of [t => t.replace('key Sanluis123', 'key Sanluis12X'), t => t.replace('ssid ASIR-WIFI', 'ssid asir-wifi'), t => t.replace('security wpa2\n', '')]) {
    n = build(LABS.r1wifi, mod('r1wifi', 'Laptop1', bad));
    assert.ok(!n.assoc('Laptop1').ok && !n.hosts.Laptop1.ip && n.assoc('Laptop2').ok && inR(n.hosts.Laptop2.ip, '172.26.42.150', '172.26.42.179'));
    assert.ok(allOk('r1wifi', mod('r1wifi', 'Laptop1', bad)).length > 0);
  }
  // Telnet y SSH: con la solución funcionan; cada pieza que falta lo impide
  n = build(LABS.r1remoto, LABS.r1remoto.sol);
  assert.strictEqual(remoteOk(n, 'PC1', '192.168.3.253', 'telnet', 'telnet-user', 'Sanluis123'), '');
  assert.strictEqual(remoteOk(n, 'PC1', '10.0.23.2', 'ssh', 'ssh-user', 'Sanluis123'), '');
  assert.notStrictEqual(remoteOk(n, 'PC1', '10.0.23.2', 'telnet', 'ssh-user', 'Sanluis123'), '', 'R3 solo SSH');
  assert.notStrictEqual(remoteOk(n, 'PC1', '10.0.23.2', 'ssh', 'ssh-user', 'mala'), '');
  const cut = (dev, re) => build(LABS.r1remoto, mod('r1remoto', dev, t => t.replace(re, '')));
  assert.notStrictEqual(remoteOk(cut('SW3', /ip default-gateway .*\n/), 'PC1', '192.168.3.253', 'telnet', 'telnet-user', 'Sanluis123'), '', '2960 sin ip default-gateway');
  assert.notStrictEqual(remoteOk(cut('R3', /crypto key generate rsa .*\n/), 'PC1', '10.0.23.2', 'ssh', 'ssh-user', 'Sanluis123'), '', 'sin claves RSA');
  assert.notStrictEqual(remoteOk(cut('R2', /ip route 192\.168\.1\.0 .*\n/), 'PC1', '10.0.23.2', 'ssh', 'ssh-user', 'Sanluis123'), '', 'sin ruta de vuelta en R2');
  // sesión desde el símbolo del sistema: usuario, contraseña, enable y un cambio de configuración que llega al equipo
  const texts = Object.assign({}, LABS.r1remoto.sol), ps = { sess: null, wait: null }, getNet = () => build(LABS.r1remoto, texts);
  const devST = d => ({ get text() { return texts[d]; }, set text(v) { texts[d] = v; } });
  const run = l => pcLine(LABS.r1remoto, 'PC1', ps, l, getNet, devST).map(x => x[0]).join('\n');
  run('telnet 192.168.3.253'); assert.strictEqual(pcPrompt(ps), 'Username: ');
  run('telnet-user'); assert.strictEqual(pcPrompt(ps), 'Password: ');
  run('Sanluis123'); assert.strictEqual(pcPrompt(ps), 'SW3>');
  run('enable'); run('enable'); assert.strictEqual(pcPrompt(ps), 'SW3#');
  run('conf t'); run('hostname SW3B'); run('end');
  assert.match(texts.SW3, /hostname SW3B/);
  assert.match(run('exit'), /closed by foreign host/); assert.strictEqual(pcPrompt(ps), 'C:\\>');
  texts.SW3 = LABS.r1remoto.sol.SW3.replace('enable secret enable\n', '');
  run('telnet 192.168.3.253'); run('telnet-user'); run('Sanluis123');
  assert.match(run('enable'), /% No password set/); run('exit');
  assert.match(run('ssh 10.0.23.2'), /Usage: ssh -l username target/);
  run('ssh -l ssh-user 10.0.23.2'); assert.strictEqual(pcPrompt(ps), 'Password: '); run('Sanluis123'); assert.strictEqual(pcPrompt(ps), 'R3>'); run('exit');
  assert.match(run('ipconfig'), /192\.168\.1\.10/);
  assert.match(run('tracert 192.168.3.10'), /1   0 ms .* 192\.168\.1\.254\n.*10\.0\.12\.2\n.*10\.0\.23\.2\n.*192\.168\.3\.10\n\nTrace complete\.\n  Saltos: R1/);
  // tracert sin ruta de vuelta en R3: su salto sale con * y no aprueba la comprobación
  texts.R3 = LABS.r1remoto.sol.R3.replace(/ip route 0\.0\.0\.0 .*\n/, '');
  assert.match(run('tracert 192.168.3.10'), / 3   \*[\s\S]*R3 no puede devolver la respuesta/);
  assert.ok(LABS.r1remoto.checks(getNet()).some(c => !c[0] && /^Tracert PC1 → SRV/.test(c[1])));
  texts.R3 = LABS.r1remoto.sol.R3;
  // traceroute y ping en la terminal IOS de un router
  { const st = { text: LABS.r1remoto.sol.R1, mode: 'priv' }, cl = l => cliLine(LABS.r1remoto, 'R1', st, l, getNet).map(x => x[0]).join('\n');
    assert.match(cl('traceroute 192.168.3.10'), /Tracing the route to 192\.168\.3\.10\n\n  1 10\.0\.12\.2 0 msec[\s\S]*  3 192\.168\.3\.10 0 msec/);
    assert.match(cl('ping 192.168.3.253'), /!!!!!\nSuccess rate is 100 percent/);
    assert.match(cl('ping 192.168.9.9'), /\.\.\.\.\.[\s\S]*Motivo/);
    st.mode = 'cfg'; assert.match(cl('do traceroute 10.0.23.2'), /  2 10\.0\.23\.2/); assert.match(cl('ping 10.0.23.2'), /do ping/); }
  // 2960: no enruta
  const st = { text: '', mode: 'user' };
  for (const l of ['enable', 'conf t']) cliLine(LABS.r1remoto, 'SW3', st, l, getNet);
  assert.ok(cliLine(LABS.r1remoto, 'SW3', st, 'ip routing', getNet).some(x => /Invalid/.test(x[0])), '2960 rechaza ip routing');
  assert.ok(cliLine(LABS.r1remoto, 'SW3', st, 'ip route 0.0.0.0 0.0.0.0 1.1.1.1', getNet).some(x => /Invalid/.test(x[0])));
  // STP: SW3 raíz con la solución; sin configurar, SW1 (MAC más baja); un puerto bloqueado en el triángulo
  n = build(LABS.r1stp, LABS.r1stp.sol);
  let t = n.stp(1);
  assert.strictEqual(t.roles['SW2|Gi0/2'], 'Altn'); assert.strictEqual(t.roles['SW1|Gi0/2'], 'Desg'); assert.strictEqual(t.roles['SW2|Gi0/1'], 'Root');
  assert.match(showStp(n, LABS.r1stp, 'SW3', 1), /This bridge is the root/);
  assert.match(showStp(n, LABS.r1stp, 'SW2', 1), /Gi0\/2\s+Altn BLK/);
  const n0 = build(LABS.r1stp, mod('r1stp', 'SW3', x => x.replace(/spanning-tree vlan 1 root primary\n?/, '')));
  assert.match(showStp(n0, LABS.r1stp, 'SW1', 1), /This bridge is the root/);
  assert.doesNotMatch(showStp(n0, LABS.r1stp, 'SW3', 1), /This bridge is the root/);
  // DNS y web
  assert.strictEqual(resolve(n, 'PC1', 'web1.alumno.com').ip, '172.16.200.10');
  assert.ok(resolve(n, 'PC1', 'web9.alumno.com').err);
  assert.strictEqual(browse(n, 'PC1', 'http://web2.alumno.com').page, 'WEB2 de alumno');
  const n1 = build(LABS.r1stp, mod('r1stp', 'DNS', x => x.replace('dns-service on\n', '')));
  assert.ok(browse(n1, 'PC1', 'http://web1.alumno.com').err);
  // PPP CHAP y DCE: sin reloj, con encapsulación distinta o con otra contraseña, el serie cae
  n = build(LABS.r1ppp, LABS.r1ppp.sol);
  assert.ok(n.ping('PC1', 'INET').ok && n.ping('PC1', 'SRV').ok);
  assert.match(sh(n, 'r1ppp', 'R2', 'show interfaces serial 0/0/0'), /line protocol is up[\s\S]*LCP Open/);
  assert.match(sh(n, 'r1ppp', 'R2', 'show controllers serial 0/0/0'), /DCE/);
  for (const [dev, f] of [['R2', x => x.replace(/ clock rate 64000\n/, '')], ['R1', x => x.replace(/ encapsulation ppp\n/, '')], ['R1', x => x.replace('username ppp-user password ppp1asir', 'username ppp-user password otra')]]) {
    const nb = build(LABS.r1ppp, mod('r1ppp', dev, f));
    assert.ok(!nb.ping('PC1', 'SRV').ok, dev + ': el serie R1–R2 debe caer');
    assert.match(sh(nb, 'r1ppp', 'R2', 'show interfaces serial 0/0/0'), /line protocol is down/);
  }
}
console.log('reto 1: OK');

// laboratorio VLAN (troncal, nativa, DTP y router-on-a-stick) y su versión averiada
{ const L = LABS.vlan, S = L.sol, sh = (net, dev, cmd, t = S[dev]) => String(runShow(net, L, dev, cmd, t));
  const mod = (dev, f) => ({ ...S, [dev]: f(S[dev]) }), ping = (t, a, b) => build(L, t).ping(a, b);
  // con la solución: misma VLAN por el troncal y entre VLAN subiendo a R1 por el mismo cable
  let n = build(L, S);
  assert.deepStrictEqual(n.ping('PC1', 'PC4').go.path, ['PC1', 'S1', 'R1', 'S1', 'S2', 'PC4']);
  assert.ok(n.ping('PC2', 'PC4').ok && n.ping('PC3', 'PC2').ok);
  assert.match(sh(n, 'S1', 'show interfaces trunk'), /Gi0\/1 +on +802\.1q +trunking +1\n.*Gi0\/2 +on +802\.1q +trunking +99/s);
  assert.match(sh(n, 'S1', 'sh int g0/2 sw'), /Trunking Native Mode VLAN: 99 \(NATIVA\)[\s\S]*Trunking VLANs Enabled: 10,20,99/);
  assert.ok(!/Gi0\/[12]/.test(sh(n, 'S1', 'show vlan brief')), 'los troncales no salen en show vlan brief');
  assert.match(sh(n, 'R1', 'show ip interface brief'), /GigabitEthernet0\/0\.10 +192\.168\.10\.1 +YES manual up +up/);
  assert.match(sh(n, 'R1', 'show interfaces gi0/0.20'), /Vlan ID 20/);
  assert.match(sh(n, 'S1', 'show running-config'), /interface GigabitEthernet0\/2\n switchport trunk native vlan 99\n switchport trunk allowed vlan 10,20,99\n switchport mode trunk/);
  // dos dynamic auto no negocian; desirable sí; trunk con nonegotiate frente a auto no
  const base = S.S2.slice(0, S.S2.indexOf('\ninterface gi0/1'));
  const dtp = (m1, m2) => ping({ ...S, S1: base + `\ninterface gi0/1\n switchport mode trunk\ninterface gi0/2\n${m1}`, S2: base + `\ninterface gi0/1\n${m2}` }, 'PC1', 'PC3').ok;
  assert.deepStrictEqual([dtp('', ''), dtp(' switchport mode dynamic desirable', ''), dtp(' switchport mode dynamic desirable', ' switchport mode dynamic desirable'), dtp(' switchport mode trunk', ''),
    dtp(' switchport mode trunk\n switchport nonegotiate', ''), dtp(' switchport mode trunk\n switchport nonegotiate', ' switchport mode trunk')], [false, true, true, true, false, true], 'DTP: auto, desirable, trunk y nonegotiate');
  // nativa solo en un lado: CDP avisa y la VLAN 10 (etiquetada) sigue pasando
  n = build(L, mod('S2', x => x.replace(' switchport trunk native vlan 99\n', '')));
  assert.match(sh(n, 'S1', 'show interfaces trunk'), /NATIVE_VLAN_MISMATCH: Native VLAN mismatch discovered on GigabitEthernet0\/2 \(99\), with S2 GigabitEthernet0\/1 \(1\)/);
  assert.ok(n.ping('PC1', 'PC3').ok);
  // fallos del router-on-a-stick: S1 Gi0/1 sin trunk, subinterfaz con otra VLAN, Gi0/0 apagada; VLAN 20 no permitida
  assert.ok(!ping(mod('S1', x => x.replace('interface gi0/1\n switchport mode trunk', '')), 'PC1', 'PC4').ok);
  assert.ok(!ping(mod('R1', x => x.replace('dot1Q 20', 'dot1Q 30')), 'PC1', 'PC4').ok);
  assert.ok(!ping(mod('R1', x => x.replace('interface gi0/0\n no shutdown\n', '')), 'PC1', 'PC4').ok);
  assert.ok(!ping(mod('S2', x => x.replace('allowed vlan 10,20,99', 'allowed vlan 10,99')), 'PC2', 'PC4').ok);
  // subinterfaz para la nativa: encapsulation dot1Q 99 native
  const r99 = S.R1 + '\ninterface gi0/0.99\n encapsulation dot1Q 99 native\n ip address 192.168.99.1 255.255.255.0';
  assert.match(sh(build(L, { ...S, R1: r99 }), 'R1', 'show running-config', r99), /encapsulation dot1Q 99 native/);
  // la terminal acepta los comandos abreviados y rechaza nonegotiate en un puerto dinámico
  const st = { text: '', mode: 'priv' }, run = (d, l) => cliLine(L, d, st, l, () => build(L, {}));
  for (const l of ['conf t', 'int g0/2', 'sw mo dyn des', 'sw mo tr', 'sw tr nat vl 99', 'sw tr al vl 10,20,99', 'sw noneg', 'no sw noneg', 'end']) assert.ok(!run('S1', l).some(x => x[1] === 'err'), l);
  assert.ok(run('S2', 'conf t') && run('S2', 'int g0/1') && run('S2', 'sw noneg').some(x => x[1] === 'err'), 'nonegotiate en dynamic auto: rechazado');
  const rt = { text: '', mode: 'priv' };
  for (const l of ['conf t', 'int g0/0.10', 'enc dot 10', 'ip add 192.168.10.1 255.255.255.0', 'end']) assert.ok(!cliLine(L, 'R1', rt, l, () => build(L, {})).some(x => x[1] === 'err'), l);
  assert.strictEqual(promptOf('R1', { text: 'interface gi0/0.10', mode: 'cfg' }), 'R1(config-subif)#');
  // reto: empieza averiado (5 fallos) y la solución lo arregla
  const R = LABS.vlanreto, bad = R.checks(build(R, R.start)).filter(c => !c[0]).map(c => c[1]);
  for (const t of ['S2 Fa0/1: PC3 en la VLAN 10 (ahora: VLAN 20)', 'S2 Gi0/1: el troncal permite las VLAN 10, 20 y 99 (ahora: 10,99)', 'S2 Gi0/1: nativa 99, igual que S1 Gi0/2 (ahora: 1)', 'R1: Gi0/0.10 y Gi0/0.20 con su dot1Q y su IP .1 (ahora: Gi0/0.20 con dot1Q 30)'])
    assert.ok(bad.includes(t), t + '\n' + bad.join('\n'));
  assert.ok(bad.some(t => /^PC4: IP estática/.test(t)));
}
// VTP: los client del mismo dominio y contraseña aprenden las VLAN del server por los troncales; en client no se crean VLAN
{ const L = LABS.vlanvtp, S = L.sol, has = (n, d, v) => n.D[d].cfg.vlans.has(v);
  const ok = build(L, S);
  assert.ok([10, 20, 30, 99].every(v => has(ok, 'S2', v) && has(ok, 'S3', v)) && ok.D.S3.cfg.vlanNames[30] === 'INVITADOS');
  assert.strictEqual(ok.D.S2.vtpRev, ok.D.S1.vtpRev);
  const sh = (n, d, c) => runShow(n, L, d, c, S[d]);
  assert.match(sh(ok, 'S2', 'sh vtp st'), /VTP Operating Mode +: Client[\s\S]*Configuration Revision +: 8/);
  assert.match(sh(ok, 'S1', 'show vtp status'), /VTP Domain Name +: ASIR/);
  assert.match(sh(ok, 'S2', 'show running-config'), /vtp domain ASIR\nvtp mode client\nvtp password cisco/);
  const otro = build(L, { ...S, S3: S.S3.replace('vtp domain ASIR', 'vtp domain asir') });
  assert.ok(!has(otro, 'S3', 30) && !otro.ping('PC3', 'PC1').ok, 'dominio distinto (mayúsculas): no aprende las VLAN');
  assert.ok(!has(build(L, { ...S, S2: S.S2.replace('vtp password cisco', 'vtp password otra') }), 'S2', 10), 'contraseña distinta: no aprende');
  assert.ok(!has(build(L, { ...S, S3: S.S3.replace('vtp mode client', 'vtp mode transparent') }), 'S3', 30), 'transparent no aprende');
  assert.ok(!has(build(L, { ...S, S2: S.S2.replace(' switchport mode trunk', ' switchport mode access').replace(/\n switchport nonegotiate/g, '') }), 'S2', 10), 'sin troncal no llega VTP');
  // terminal: abreviaturas de vtp y vlan rechazada en modo client
  const st = { text: '', mode: 'priv' }, run = l => cliLine(L, 'S2', st, l, () => build(L, {}));
  for (const l of ['conf t', 'vtp mo cl', 'vtp dom ASIR', 'vtp pass cisco']) assert.ok(!run(l).some(x => x[1] === 'err'), l);
  assert.ok(run('vlan 50').some(x => x[1] === 'err'), 'vlan en modo client: rechazado');
  assert.deepStrictEqual(parse('vtp mode client\nvtp domain ASIR').vtp, { mode: 'client', domain: 'ASIR', password: '', version: 1 });
  // reto con VTP: empieza con sus fallos y la solución lo arregla
  const R = LABS.vlanreto2, bad = R.checks(build(R, R.start)).filter(c => !c[0]).map(c => c[1]);
  for (const re of [/^S3: VTP client del dominio ASIR.*dominio «asir»/, /^Troncal S1–S2: S1 Gi0\/2 y S2 Gi0\/1 en modo trunk/, /^Troncal S1–S3: solo VLAN 10,20,30,99/, /^R1: Gi0\/0\.20 .*192\.168\.21\.1/])
    assert.ok(bad.some(t => re.test(t)), re + '\n' + bad.join('\n'));
}
// VLAN 1: sin VLAN todos están en la VLAN 1 y PC1 llega a PC3; VLAN 4: sin la VLAN 30 en S2 (de paso) no hay ping desde PC4
{ assert.ok(build(LABS.vlan1sw, {}).ping('PC1', 'PC3').ok && !build(LABS.vlan1sw, LABS.vlan1sw.sol).ping('PC1', 'PC3').ok);
  const L = LABS.vlan3sw;
  assert.ok(build(L, L.sol).ping('PC4', 'PC1').ok);
  assert.ok(!build(L, { ...L.sol, S2: L.sol.S2.replace('vlan 30\n name INVITADOS\n', '') }).ping('PC4', 'PC1').ok, 'sin la VLAN 30 en S2 no pasa');
  assert.ok(build(L, L.sol).ping('PC1', 'PC3').go.path.join(' ') === 'PC1 S2 S3 PC3');
}
// multicapa: troncal del 3560 sin encapsulation, gestión de los 2960, DHCP en el MLS, OSPF entre MLS y el reto
{ const L = LABS.mlsacceso, bad = { ...L.sol, MLS: L.sol.MLS.replace(/ switchport trunk encapsulation dot1q\n/g, '') };
  assert.ok(!build(L, bad).ping('PC1', 'PC3').ok, 'sin encapsulation dot1q el troncal del MLS no se forma');
  assert.match(allOk('mlsacceso', bad).join('|'), /MLS: encapsulation dot1q/);
  assert.ok(build(L, L.sol).pingDev('S1', '192.168.20.12').ok);
  assert.ok(!build(L, { ...L.sol, S1: L.sol.S1.replace('ip default-gateway 192.168.99.1', '') }).pingDev('S1', '192.168.20.12').ok, 'sin default-gateway S1 no sale de su red');
  const M = LABS.mlsdhcp, n = build(M, M.sol);
  assert.deepStrictEqual([n.hosts.PC1.ip, n.hosts.PC1.gw, n.hosts.PC1.dns, n.hosts.PC2.ip], ['192.168.10.21', '192.168.10.1', '192.168.30.10', '192.168.20.21']);
  assert.ok(!build(M, { ...M.sol, S1: '' }).hosts.PC1.ip, 'sin troncal no llega el DHCP');
  const O = LABS.mlsospf, o = build(O, O.sol);
  assert.deepStrictEqual(o.ping('PC1', 'PC4').go.path, ['PC1', 'MLS1', 'MLS2', 'PC4']);
  assert.deepStrictEqual([o.neighbors('MLS1').length, o.rid('MLS2')], [2, '2.2.2.2']);
  assert.ok(o.D.MLS1.cfg.ospf.passive.has('Vlan10') && !o.D.MLS1.cfg.ospf.passive.has('Gi0/2'));
  assert.match(allOk('mlsospf', { ...O.sol, MLS1: O.sol.MLS1.replace(' no passive-interface gi0/2\n', '').replace(/ no passive-interface gi0\/2$/, '') }).join('|'), /MLS1: pasivas/);
  const R = LABS.mlsreto, f = allOk('mlsreto', R.start).join('|');
  for (const x of [/MLS: ip routing/, /MLS: SVI interface vlan 20/, /Troncal MLS–S2: MLS Gi0\/2 y S2 Gi0\/1 en modo trunk/, /Troncal MLS–S1: solo VLAN/, /S2: ip default-gateway/]) assert.match(f, x);
  assert.ok(!build(LABS.mlsbasico, { MLS: LABS.mlsbasico.sol.MLS.replace('ip routing\n', '') }).ping('PC1', 'PC2').ok);
}
const h0 = (net, r) => net.routes[r].some(x => x.t === 'R' && x.len === 0);
// RIP: default-information originate, métrica en saltos, serie de 1 salto frente a 3 Gi, dos caminos iguales y el reto
{ const B = LABS.ripborde, n = build(B, B.sol);
  assert.match(showRoute(n, 'R1'), /R\*      0\.0\.0\.0\/0 \[120\/2\] via 10\.0\.12\.2/);
  assert.match(showRoute(n, 'R1'), /Gateway of last resort is 10\.0\.12\.2/);
  assert.ok(!h0(build(B, { ...B.sol, R3: B.sol.R3.replace('\n default-information originate', '') }), 'R1'), 'sin default-information originate no hay R*');
  assert.ok(!h0(build(B, { ...B.sol, R3: B.sol.R3.replace('ip route 0.0.0.0 0.0.0.0 203.0.113.1\n', '') }), 'R1'), 'sin ruta por defecto en R3 no se reparte');
  assert.deepStrictEqual([parse('router rip\n default-info orig').rip.defOrig, parse('router rip\n default-information originate\n no default-information originate').rip.defOrig], [true, false]);
  { const st = { text: '', mode: 'priv' }, run = l => cliLine(B, 'R3', st, l, () => build(B, { ...B.sol, R3: st.text })).map(x => x[0]).join('\n');
    ['conf t', 'router rip', 'ver 2', 'no auto', 'net 10.0.0.0', 'default-information orig', 'end'].forEach(run);
    assert.strictEqual(run('sh run | sec router'), 'router rip\n version 2\n network 10.0.0.0\n no auto-summary\n default-information originate'); }
  const C = build(LABS.ripcadena, LABS.ripcadena.sol);
  assert.match(showRoute(C, 'R1'), /R       192\.168\.4\.0\/24 \[120\/3\] via 10\.0\.12\.2/);
  const S = build(LABS.ripserie, LABS.ripserie.sol);
  assert.deepStrictEqual(S.ping('PC1', 'PC4').go.path, ['PC1', 'R1', 'R4', 'PC4']);
  assert.strictEqual(S.routes.R1.filter(r => r.t === 'R' && r.len === 24 && r.net === 0xc0a80300).length, 2);
  assert.ok(!build(LABS.ripserie, { ...LABS.ripserie.sol, R1: LABS.ripserie.sol.R1.replace('\n clock rate 64000', '') }).ping('PC1', 'PC4').go.path.includes('Se0/0/0'));
  const f = allOk('ripreto', LABS.ripreto.start).join('|');
  for (const x of [/R1: Gi0\/2 \(LAN\) como passive-interface/, /R2: anuncia 10\.0\.0\.0 y 192\.168\.2\.0/, /R2: IP y no shutdown/, /ISP: clock rate/, /R3: default-information originate/]) assert.match(f, x);
}
// simulacro del examen del reto 2: OSPF en el segmento S5 (3 routers), ruta por defecto por la red pública y web por nombre
{ const L = LABS.r2examen, n = build(L, L.sol);
  assert.deepStrictEqual([n.neighbors('R1').length, n.neighbors('R2').length, n.neighbors('R3').length], [2, 2, 2]);
  assert.deepStrictEqual(n.ping('PC1', 'HTTP').go.path, ['PC1', 'S2', 'S1', 'R1', 'S5', 'R3', 'R4', 'S6', 'HTTP']);
  assert.match(showRoute(n, 'R1'), /O\*E2    0\.0\.0\.0\/0 \[110\/1\] via 192\.168\.10\.27/);
  assert.ok(!build(L, { ...L.sol, R3: L.sol.R3.replace('\n default-information originate', '') }).ping('PC1', 'HTTP').ok, 'sin default-information originate R1 no sale');
  assert.match(allOk('r2examen', { ...L.sol, R3: L.sol.R3 + '\n network 52.52.52.0 0.0.0.3 area 0' }).join('|'), /R3: OSPF área 0 solo con LAN ROUTERS/);
  assert.deepStrictEqual(build(L, { ...L.sol, R1: L.sol.R1.replace('passive-interface gi0/0.20', 'passive-interface gi0/1') }).neighbors('R1').length, 0, 'R1 pasiva hacia S5 no tiene vecinos');
  assert.ok(!build(L, { ...L.sol, S3: L.sol.S3.replace('vtp domain ASIR', 'vtp domain asir') }).ping('PC3', 'PC1').ok, 'S3 en otro dominio VTP no tiene las VLAN: PC3 aislado');
}
// reto 1, laboratorios B: ruta flotante, relay DHCP, dos Wi-Fi, SSH al switch y Telnet con contraseña de línea, raíz secundaria, CHAP por hostname y PAP
{ const L = LABS.r1rutas2, cut = { ...L.sol, R1: L.sol.R1.replace('10.0.13.1 255.255.255.252\n no shutdown', '10.0.13.1 255.255.255.252\n shutdown') };
  assert.deepStrictEqual(build(L, L.sol).ping('PC1', 'PC3').go.path, ['PC1', 'R1', 'R3', 'PC3']);
  assert.deepStrictEqual(build(L, cut).ping('PC1', 'PC3').go.path, ['PC1', 'R1', 'R2', 'R3', 'PC3'], 'con R1–R3 caído entra la ruta flotante');
  assert.match(showRoute(build(L, cut), 'R1'), /S       192\.168\.3\.0\/24 \[5\/0\] via 10\.0\.12\.2/);
  const D = LABS.r1dhcp2, d = build(D, D.sol);
  assert.deepStrictEqual([d.hosts.PC1.ip, d.hosts.PC1.lease.relay, d.hosts.PC3.ip], ['192.168.10.50', 'R1', '192.168.20.50']);
  assert.ok(!build(D, { ...D.sol, R1: D.sol.R1.replace(' ip helper-address 10.0.0.2\n', '') }).hosts.PC1.ip, 'sin helper no hay IP');
  assert.strictEqual(build(LABS.r1wifi2, LABS.r1wifi2.sol).hosts.Laptop3.ip, '192.168.60.100');
  const R = LABS.r1remoto2, r = build(R, R.sol);
  assert.ok(remoteOk(r, 'PC1', '10.0.0.2', 'telnet', '', 'mala'), 'Telnet con otra contraseña falla');
  assert.strictEqual(remoteOk(r, 'PC2', '192.168.1.253', 'ssh', 'admin', 'Sanluis123'), '');
  const T = LABS.r1stp2;
  assert.strictEqual(build(T, {}).stp(1).root.SW2, 'SW1', 'sin configurar la raíz es SW1 (MAC más baja)');
  const P = LABS.r1ppp2;
  assert.strictEqual(build(P, P.sol).serial['R2|Se0/0/1'], 'up');
  assert.match(build(P, { ...P.sol, R3: P.sol.R3.replace('sent-username R3 password asir', 'sent-username R3 password otra') }).serial['R2|Se0/0/1'], /PAP: R2 rechaza el usuario R3/);
  assert.match(build(P, { ...P.sol, R1: P.sol.R1.replace('username R2 password cisco', 'username R2 password otra') }).serial['R1|Se0/0/0'], /CHAP: las contraseñas no coinciden/);
  // simulacro 2: DHCP en R3 a través de R2; con ruta por defecto en R3 falla su comprobación
  const E = LABS.r1examen2, e = build(E, E.sol);
  assert.ok(/^172\.31\.20\.1[5-7]\d$/.test(e.hosts.Laptop2.ip) && e.hosts.Laptop2.lease.server === 'R3' && e.hosts.Laptop2.lease.relay === 'R2');
  assert.deepStrictEqual(e.ping('PC2', 'INET').go.path, ['PC2', 'SW2', 'R2', 'R3', 'R4', 'INET']);
  assert.ok(!build(E, { ...E.sol, R2: E.sol.R2.replace(' ip helper-address 10.30.23.2\n', '') }).hosts.Laptop1.ip, 'sin helper no hay IP');
  assert.ok(allOk('r1examen2', { ...E.sol, R3: E.sol.R3 + '\nip route 0.0.0.0 0.0.0.0 85.85.85.2' }).some(t => /R3: sin ruta por defecto/.test(t)));
}
// show de verificación: cuenta si al lanzarlo ya muestra lo esperado, y sigue contando al configurar otro router (end en R4)
{ const { markShown, verifyChecks, showKey } = require('./lab-red.js'), L = LABS.ospfanillo, k = showKey('show ip ospf neighbor'), sh = {};
  assert.ok(!markShown(L, build(L, {}), sh, 'R1', k) && !sh.R1, 'sin vecinos el show no cuenta');
  assert.ok(markShown(L, build(L, L.sol), sh, 'R1', k) && !markShown(L, build(L, L.sol), sh, 'R1', k), 'cuenta una vez');
  const n = build(L, { ...L.sol, R4: L.sol.R4 + '\nend' }); n.shown = sh;
  assert.deepStrictEqual(verifyChecks(n, L).slice(0, 2).map(c => c[0]), [true, false], 'R1 sigue en verde; R2 falta por lanzar');
}
console.log('vlan: OK');
