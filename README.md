# Redes · Apuntes interactivos (CCNA)

Apuntes de redes con animaciones paso a paso, resumen de comandos Cisco IOS comentados y laboratorios que se corrigen solos.

Para tener la carpeta en local: `git clone https://github.com/jc-csl/apuntes_interactivos_redes.git`.
Abre `index.html` en el navegador (no necesita servidor ni dependencias). Versión online: https://jc-csl.github.io/apuntes_interactivos_redes/

## Organización: tres retos

La barra superior de todas las páginas lleva a **Inicio · RETO 1 · RETO 2 · RETO 3**. Cada reto tiene su portada con una tarjeta por tema (*Abrir* lleva a los conceptos y *Lab N* a cada laboratorio).

| Página | Contenido |
|---|---|
| `index.html` | Portada: presentación, declaración de uso de IA, acceso a los tres retos y animación destacada |
| `reto1.html` | Reto 1 · Red de empresa en Packet Tracer (preparación del examen del reto 1) |
| `reto2.html` | Reto 2 · VLAN y enrutamiento dinámico (los temas originales) |
| `reto3.html` | Reto 3 · Próximamente (sin contenido) |

## Reto 1

| Página | Contenido |
|---|---|
| `tcpip.html` | Modelo TCP/IP de 5 capas (PDU, protocolos, direcciones, equipos), animación de encapsulación y desencapsulación, animación de ida y vuelta por un router (solo lee la MAC y la IP destino y reescribe las MAC; las capas 4 y 5 solo las leen los extremos), animación del viaje de un mensaje por tres redes (la trama se lee y se regenera en cada router: cambian las MAC, la IP no) y comprobaciones desde el PC |
| `estaticas.html` | Rutas estáticas, ruta por defecto, ruta resumida y ruta de vuelta. Lab 1 (dos routers) y Lab 2 (tres routers con ISP) y Lab 2B (triángulo con rutas flotantes) |
| `dhcp.html` | Pool, rango con `excluded-address`, DORA, relay con `ip helper-address`. Lab 3 (dos routers con rangos distintos) y Lab 3B (un servidor DHCP para dos LAN con relay) |
| `wifi.html` | Punto de acceso (SSID, WPA2-PSK, canal) y portátiles por DHCP de la .150 a la .179. Lab 4 y Lab 4B (dos redes Wi-Fi: WPA2 y abierta) |
| `remoto.html` | Telnet a un 2960 (SVI, `ip default-gateway`) y SSH a un router lejano. Lab 5 (sesiones desde el símbolo del sistema del PC) y Lab 5B (SSH a un switch y Telnet con contraseña de línea) |
| `stp.html` | STP (raíz, roles, puerto bloqueado), DNS y servidores web. Lab 6 (SW3 raíz en un triángulo de switches) y Lab 6B (cuadrado con raíz primaria y secundaria) |
| `ppp.html` | Serie: DCE y `clock rate`, PPP y CHAP con `ppp chap hostname`. Lab 7 (R2 central DCE de tres serie) y Lab 7B (CHAP con los hostname y PAP) |
| `simulacro.html` | Simulacro del examen: todos los apartados juntos (Lab 8), un segundo simulacro sin STP con otra topología (Lab 8B) y capturas que pide el examen |

En los laboratorios del reto 1 los routers y switches se configuran en la terminal IOS; los PC, portátiles, servidores y puntos de acceso tienen una pestaña ▣ con su ventana gráfica (configuración IP estática o DHCP, Wi-Fi, servicios HTTP y DNS) y un símbolo del sistema (`ipconfig`, `ping`, `tracert`, `nslookup`, `telnet`, `ssh -l`; dentro de la sesión, la CLI del equipo remoto).

## Reto 2

| Página | Contenido |
|---|---|
| `vlan.html` + `laboratorio.html` | VLAN (contenido original): 802.1Q, troncal, nativa, router-on-a-stick, DTP/VTP y test final. `laboratorio.html`: siete laboratorios VLAN de menos a más difícil (un switch, troncal, router-on-a-stick, cadena de tres switches, VTP y dos retos de red averiada), con `lab-red.js` |
| `multicapa.html` | Switch multicapa: animaciones router-on-a-stick → MLS con uno y con dos switches por troncal (SVI, `ip routing`, `no switchport`), comandos y siete laboratorios de menos a más difícil (un MLS solo; puerto enrutado a un router; núcleo con dos 2960 de acceso y VLAN de gestión; dos MLS por troncal; DHCP en el MLS; dos MLS con OSPF; reto de red averiada) |
| `rip.html` | RIP: animación de vector distancia (actualizaciones, saltos, métrica 16), comandos y seis laboratorios de menos a más difícil (dos routers, cadena de cuatro, triángulo con enlace Fa, anillo con serie y dos caminos iguales, ruta por defecto con `default-information originate` y reto de red averiada) |
| `ospf.html` | OSPF: animación de vecinos, costes y SPF; costes (Gi, Fa, serie y serie con `ip ospf cost 20`), wildcard, router-id, interfaz pasiva, `show` para analizar costes y siete laboratorios, de menos a más difícil: OSPF básico en un triángulo con tres PC; un anillo de cuatro routers con un serie de coste fijado (`ip ospf cost 2`); el triángulo con costes (referencia 1000, router-id, serie de respaldo); cuatro routers con lados Gi y una diagonal serie (R1–R3), donde `ip ospf cost` decide si el tráfico va por la diagonal; un router de borde que reparte su ruta por defecto con `default-information originate`; un router de borde al final de una cadena con salida serie al ISP; y un triángulo MLS (2 VLAN) + R1 + R2 con un servidor remoto |
| `rip-vs-ospf.html` | Misma topología: cálculo de saltos (RIP) y de costes (OSPF, referencia 1000: Gi = 1, Fa = 10) ruta a ruta y un mensaje de A a B router a router |
| `examen2.html` | Simulacro del examen del reto 2 (2025-2026): tabla de direcciones /29, laboratorio completo (VLAN con VTP, OSPF en la LAN ROUTERS, red pública con rutas por defecto, web y DNS) y capturas con su justificación |

## Laboratorios de los temas nuevos

Cada laboratorio tiene la misma disposición que el laboratorio VLAN: arriba la topología y el panel de ping: el recorrido se resalta (ida en verde y vuelta en naranja si va por otro camino), un paquete animado lo recorre y el último ping se repite al cambiar la configuración. Los textos de la topología se colocan solos sin solaparse y se pueden arrastrar con el ratón; abajo las tareas, que se marcan solas, y una terminal IOS con letra grande y una pestaña por equipo (modos `>`, `#`, `(config)#`, `(config-if)#`…, abreviaturas, `?`, Tab para completar el comando como en IOS, historial con ↑/↓ y salida de los `show` al momento). Los equipos empiezan sin configurar: el alumno pone también nombre, IP, VLAN, puertos y rutas de vuelta, y esas tareas salen de la solución. *Pista / solución* muestra la configuración completa y la carga en la terminal; la solución comentada está también en un desplegable.

El panel **Ping y tracert** lanza un ping (ida y vuelta) o un tracert (cada router del camino con la IP por la que entra el paquete; un `*` si ese router no sabe devolver la respuesta) y los dibuja en la topología con el número de salto. También `tracert` en el símbolo del sistema de los PC y `ping` / `traceroute` en la terminal IOS de routers y switches. Cada laboratorio tiene la misión *Comprueba el camino con tracert*: llega y pasa por los mismos routers que la solución. Con la terminal ampliada, el panel se pliega (desplegable).

Lo escrito se guarda en el navegador (`localStorage`). El simulador (`lab-red.js`) calcula rutas conectadas, estáticas, RIP (saltos) y OSPF (Dijkstra con coste = referencia / ancho de banda) en un área; dominios de capa 2 con switches 2960 (troncales DTP auto/desirable/nonegotiate, VLAN nativa con aviso de CDP, router-on-a-stick con subinterfaces dot1Q, STP PVST con raíz, roles y puertos bloqueados), puntos de acceso Wi-Fi (SSID, WPA2), DHCP con rangos y relay, Telnet y SSH (vty, usuarios, contraseñas tipo 5 y 7, claves RSA), DNS y web, y enlaces serie PPP con CHAP y reloj en el DCE; y además ACL estándar y extendidas, NAT/PAT, pools DHCP, SSH, enlaces serie con HDLC/PPP (PAP y CHAP), HSRP, EtherChannel y port-security a nivel de comandos y `show`; no simula temporizadores ni el resumen automático de RIP.

Autocomprobación del simulador: `node lab-red.test.js` (debe mostrar `lab-red: OK`).

## Archivos

- `temas.css`: estilo de las páginas nuevas (mismo estilo que Apuntes_interactivos_git_github).
- `engine.js`: motor de animaciones paso a paso (compartido con VLAN).
- `escenas-red.js`: animaciones de multicapa, RIP, OSPF y comparativa.
- `escenas-reto1.js`: animaciones del modelo TCP/IP (encapsulación, ida y vuelta por un router y viaje de una trama por tres redes).
- `tabs.js`: pestañas de apartado (las secciones con `data-tab` se muestran de una en una; `#id` en la URL abre la suya). Los enlaces a CSS y JS llevan `?v=N`: súbelo al cambiarlos para que el navegador no use la copia antigua.
- `quiz.js`: tests finales de todos los temas (un banco de preguntas por tema, elegido con `data-quiz` en el formulario); opciones barajadas, botón *Solución* por pregunta, *Corregir* y *Reiniciar*.
- `lab-red.js`: analizador IOS (abreviaturas, formas `no`, `passive-interface default`, estáticas flotantes, comandos de consola y vty aceptados sin efecto), cálculo de rutas, salida de los `show` que escribe el alumno y laboratorios de los temas nuevos.
- `style.css`: piezas propias de los apuntes de VLAN (avisos, test, terminal), encima de `temas.css`.

## Licencia

© Juan Carlos San Román · Centro San Luis. Material bajo licencia [Creative Commons Reconocimiento 4.0 Internacional (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/deed.es): se puede usar, copiar, modificar y compartir, también con fines comerciales, siempre que se cite al autor y se indique si se han hecho cambios. Ver `LICENSE`.
