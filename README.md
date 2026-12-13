# Redes · Apuntes interactivos (CCNA)

Apuntes de redes con animaciones paso a paso, resumen de comandos Cisco IOS comentados y laboratorios que se corrigen solos.

Para tener la carpeta en local: `git clone https://github.com/jc-csl/apuntes_interactivos_redes.git`.
Abre `index.html` en el navegador (no necesita servidor ni dependencias). Versión online: https://jc-csl.github.io/apuntes_interactivos_redes/

## Temas

| Página | Contenido |
|---|---|
| `index.html` | Portada con acceso a todos los temas |
| `vlan.html` + `laboratorio.html` | VLAN (contenido original): 802.1Q, troncal, nativa, router-on-a-stick, DTP/VTP, laboratorio IOS y test final |
| `multicapa.html` | Switch multicapa: animaciones router-on-a-stick → MLS con uno y con dos switches por troncal (SVI, `ip routing`, `no switchport`), comandos y dos laboratorios (un MLS; dos MLS unidos por troncal con VLAN 10, 20 y 99 y salida `no switchport` a un router) |
| `rip.html` | RIP: animación de vector distancia (actualizaciones, saltos, métrica 16), comandos y laboratorio |
| `ospf.html` | OSPF: animación de vecinos, costes y SPF; costes (Gi, Fa, serie y serie con `ip ospf cost 20`), wildcard, router-id, interfaz pasiva, `show` para analizar costes y cinco laboratorios: OSPF básico en un triángulo con tres PC; el triángulo con costes; cuatro routers en el área 0 con lados Gi y diagonales serie en cruz, donde `ip ospf cost` decide si el tráfico va por la diagonal; y un triángulo MLS (2 VLAN) + R1 + R2 con un servidor remoto, OSPF sin tocar costes; y un router de borde que reparte su ruta por defecto con `default-information originate` hacia un servidor exterior |
| `rip-vs-ospf.html` | Misma topología: cálculo de saltos (RIP) y de costes (OSPF, referencia 1000: Gi = 1, Fa = 10) ruta a ruta y un mensaje de A a B router a router |

## Laboratorios de los temas nuevos

Cada laboratorio tiene la misma disposición que el laboratorio VLAN: arriba la topología y el panel de ping: el recorrido se resalta (ida en verde y vuelta en naranja si va por otro camino), un paquete animado lo recorre y el último ping se repite al cambiar la configuración. Los textos de la topología se colocan solos sin solaparse y se pueden arrastrar con el ratón; abajo las tareas, que se marcan solas, y una terminal IOS con letra grande y una pestaña por equipo (modos `>`, `#`, `(config)#`, `(config-if)#`…, abreviaturas, `?`, Tab para completar el comando como en IOS, historial con ↑/↓ y salida de los `show` al momento). Los equipos empiezan sin configurar: el alumno pone también nombre, IP, VLAN, puertos y rutas de vuelta, y esas tareas salen de la solución. *Pista / solución* muestra la configuración completa y la carga en la terminal; la solución comentada está también en un desplegable.

Lo escrito se guarda en el navegador (`localStorage`). El simulador (`lab-red.js`) calcula rutas conectadas, estáticas, RIP (saltos) y OSPF (Dijkstra con coste = referencia / ancho de banda) en un área, y además ACL estándar y extendidas, NAT/PAT, pools DHCP, SSH, enlaces serie con HDLC/PPP (PAP y CHAP), HSRP, EtherChannel y port-security a nivel de comandos y `show`; no simula temporizadores ni el resumen automático de RIP.

Autocomprobación del simulador: `node lab-red.test.js` (debe mostrar `lab-red: OK`).
Autocomprobación del laboratorio VLAN: abre `laboratorio.html#selftest` y mira la consola (`selftest: OK`).

## Archivos

- `temas.css`: estilo de las páginas nuevas (mismo estilo que Apuntes_interactivos_git_github).
- `engine.js`: motor de animaciones paso a paso (compartido con VLAN).
- `escenas-red.js`: animaciones de multicapa, RIP, OSPF y comparativa.
- `tabs.js`: pestañas de apartado (las secciones con `data-tab` se muestran de una en una; `#id` en la URL abre la suya). Los enlaces a CSS y JS llevan `?v=N`: súbelo al cambiarlos para que el navegador no use la copia antigua.
- `quiz.js`: tests finales de todos los temas (un banco de preguntas por tema, elegido con `data-quiz` en el formulario); opciones barajadas, botón *Solución* por pregunta, *Corregir* y *Reiniciar*.
- `lab-red.js`: analizador IOS (abreviaturas, formas `no`, `passive-interface default`, estáticas flotantes, comandos de consola y vty aceptados sin efecto), cálculo de rutas, salida de los `show` que escribe el alumno y laboratorios de los temas nuevos.
- `style.css`: piezas propias de los apuntes de VLAN (avisos, test, terminal), encima de `temas.css`.

## Licencia

© Juan Carlos San Román · Centro San Luis. Material bajo licencia [Creative Commons Reconocimiento 4.0 Internacional (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/deed.es): se puede usar, copiar, modificar y compartir, también con fines comerciales, siempre que se cite al autor y se indique si se han hecho cambios. Ver `LICENSE`.
