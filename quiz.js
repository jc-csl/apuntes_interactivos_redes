'use strict';

(() => {
  const BANKS = {
    vlan: [
      { q: '¿Qué permite hacer una VLAN en un switch?', options: ['Dividirlo en redes lógicas independientes', 'Aumentar físicamente sus puertos', 'Sustituir todas las direcciones IP', 'Eliminar la necesidad de configurar puertos'], answer: 0, why: 'Una VLAN agrupa puertos en una red lógica independiente dentro del switch.' },
      { q: 'Un equipo de la VLAN 20 envía un broadcast. ¿Quién lo recibe?', options: ['Todos los equipos del switch', 'Los equipos de la VLAN 20 dentro del mismo dominio', 'Solo los equipos de la VLAN 10', 'Ningún equipo'], answer: 1, why: 'Cada VLAN constituye un dominio de broadcast separado.' },
      { q: '¿Qué ocurre con los dominios de broadcast al dividir una red en varias VLAN?', options: ['Desaparecen', 'Su número disminuye necesariamente', 'Aumenta su número y normalmente disminuye su tamaño', 'Todos se fusionan'], answer: 2, why: 'Cada VLAN crea un dominio de broadcast independiente.' },
      { q: '¿Qué dispositivo permite comunicar equipos de distintas VLAN?', options: ['Un concentrador sin configurar', 'Un dispositivo de capa 3, como un router o switch multicapa', 'Un cable de consola', 'Un switch de capa 2 sin enrutamiento'], answer: 1, why: 'La comunicación entre VLAN requiere enrutamiento de capa 3.' },
      { q: '¿Qué caracteriza a un puerto de acceso para datos?', options: ['Transporta necesariamente todas las VLAN', 'Asocia normalmente el tráfico de datos sin etiqueta a una VLAN', 'Solo puede conectarse a un router', 'Añade siempre una etiqueta al PC'], answer: 1, why: 'Un puerto access asocia el tráfico de datos sin etiquetar a su VLAN de acceso.' },
      { q: '¿Cuál es la función de un enlace troncal?', options: ['Transportar varias VLAN por un mismo enlace', 'Conectar exclusivamente un PC', 'Convertir direcciones MAC en IP', 'Eliminar los dominios de broadcast'], answer: 0, why: 'Un troncal puede transportar tráfico de varias VLAN, normalmente usando etiquetas 802.1Q.' },
      { q: 'En un troncal 802.1Q habitual, ¿qué tramas se envían sin etiqueta?', options: ['Las de todas las VLAN', 'Las de la VLAN nativa', 'Las de voz exclusivamente', 'Las de gestión exclusivamente'], answer: 1, why: 'La VLAN nativa se transmite sin etiqueta en la configuración habitual del troncal.' },
      { q: '¿Por qué debe coincidir la VLAN nativa en los extremos del troncal?', options: ['Para que ambas interfaces tengan la misma dirección MAC', 'Para evitar que las tramas sin etiqueta se asignen a VLAN distintas', 'Para que todos los puertos sean access', 'Para aumentar el número de bits del VID'], answer: 1, why: 'Una trama sin etiqueta se asigna a la VLAN nativa del extremo receptor.' },
      { q: '¿Cuánto mide la etiqueta 802.1Q?', options: ['2 bytes', '4 bytes', '6 bytes', '12 bytes'], answer: 1, why: 'La etiqueta tiene 4 bytes: 16 bits de TPID y 16 bits de TCI.' },
      { q: '¿Qué valor identifica normalmente una etiqueta 802.1Q en el campo TPID?', options: ['0x0800', '0x0806', '0x8100', '0x86DD'], answer: 2, why: 'El TPID 0x8100 identifica la etiqueta 802.1Q.' },
      { q: '¿Cuántos bits tiene el campo VID de la etiqueta?', options: ['3', '8', '12', '16'], answer: 2, why: 'El VID tiene 12 bits; los valores 0 y 4095 están reservados.' },
      { q: '¿Cuál es el mayor identificador de VLAN utilizable?', options: ['4094', '4095', '4096', '65535'], answer: 0, why: 'El VID 4095 está reservado; el mayor identificador utilizable es 4094.' },
      { q: '¿Para qué sirve el campo PCP de 802.1Q?', options: ['Identificar la dirección IP', 'Indicar la prioridad de la trama', 'Indicar el número de puerto físico', 'Sustituir el campo VID'], answer: 1, why: 'PCP proporciona tres bits de prioridad para calidad de servicio.' },
      { q: '¿Qué comando asigna la VLAN 10 a un puerto de acceso Cisco?', options: ['switchport access vlan 10', 'encapsulation dot1Q 10', 'vtp domain 10', 'no vlan 10'], answer: 0, why: 'En el modo de configuración de interfaz se utiliza switchport access vlan 10.' },
      { q: '¿Qué comando muestra los enlaces troncales activos en un switch Cisco?', options: ['show interfaces trunk', 'show ip route', 'show version', 'show clock'], answer: 0, why: 'show interfaces trunk muestra información sobre los troncales.' },
      { q: '¿Para qué sirve la lista de VLAN permitidas de un troncal?', options: ['Para seleccionar qué VLAN pueden atravesarlo', 'Para asignar direcciones IP a los PC', 'Para cambiar el nombre del switch', 'Para eliminar la VLAN nativa automáticamente'], answer: 0, why: 'La lista allowed restringe las VLAN que pueden circular por el troncal.' },
      { q: 'En router-on-a-stick, ¿cómo se asocia una subinterfaz del router a la VLAN 20?', options: ['switchport mode access', 'encapsulation dot1Q 20', 'show vlan brief', 'switchport nonegotiate'], answer: 1, why: 'encapsulation dot1Q 20 vincula la subinterfaz al tráfico etiquetado de la VLAN 20.' },
      { q: 'Si se elimina una VLAN que tiene puertos asignados, ¿qué sucede con esos puertos?', options: ['Pasan automáticamente a la VLAN 1', 'Quedan asignados a una VLAN inexistente y pierden conectividad en ella', 'Se convierten en troncales', 'Se eliminan físicamente del switch'], answer: 1, why: 'Los puertos siguen asignados a esa VLAN; hay que recrearla o reasignarlos.' },
      { q: '¿Qué ocurre normalmente si dos puertos Cisco están ambos en dynamic auto?', options: ['Negocian un troncal', 'Se apagan ambos puertos', 'No negocian el troncal y funcionan como acceso', 'Cambian la VLAN nativa a 99'], answer: 2, why: 'En dynamic auto ambos esperan una propuesta de negociación.' },
      { q: 'En VTP, ¿qué hace normalmente un switch en modo cliente?', options: ['Aprende las VLAN de anuncios válidos del dominio', 'Crea VLAN libremente para todos los switches', 'Convierte todos los puertos en access', 'Enruta tráfico entre VLAN'], answer: 0, why: 'Un cliente VTP aprende la base de VLAN a través de anuncios válidos; no crea VLAN locales en ese modo.' }
    ],
    multicapa: [
      { q: '¿Qué hace un switch multicapa?', options: ['Solo conmuta tramas por MAC', 'Conmuta en capa 2 y además enruta en capa 3', 'Solo enruta, sin VLAN', 'Sustituye al cableado troncal'], answer: 1, why: 'Conmuta por MAC dentro de cada VLAN y enruta por IP entre VLAN y hacia otras redes.' },
      { q: '¿Qué comando activa el enrutamiento entre VLAN en un switch multicapa?', options: ['switchport mode trunk', 'router rip', 'ip routing', 'no switchport'], answer: 2, why: 'Sin ip routing el switch tiene IP en las SVI pero no reenvía paquetes entre redes.' },
      { q: '¿Qué es una SVI?', options: ['Un puerto físico en modo access', 'Una interfaz virtual de VLAN (interface vlan N) que hace de puerta de enlace', 'Un tipo de cable troncal', 'Una subinterfaz del router'], answer: 1, why: 'interface vlan N crea una interfaz de capa 3 para esa VLAN; su IP es el gateway de los PC.' },
      { q: 'Al pasar de router-on-a-stick a switch multicapa, ¿qué sustituye a la subinterfaz g0/0.10?', options: ['interface vlan 10', 'interface fa0/10', 'vlan 10', 'switchport access vlan 10'], answer: 0, why: 'Cada subinterfaz del router se convierte en una SVI con la misma IP de gateway.' },
      { q: '¿Qué hace no switchport en un puerto del switch multicapa?', options: ['Apaga el puerto', 'Lo convierte en troncal', 'Lo convierte en puerto enrutado de capa 3 al que se le pone IP', 'Lo pasa a la VLAN 1'], answer: 2, why: 'Un puerto no switchport se comporta como la interfaz de un router: no pertenece a ninguna VLAN.' },
      { q: 'Las SVI tienen IP y no shutdown, pero falta ip routing. ¿Qué pasa con el ping de PC10 (VLAN 10) a PC20 (VLAN 20)?', options: ['Funciona igual', 'Falla: el switch no enruta entre VLAN', 'Funciona solo en un sentido', 'Funciona si el troncal está activo'], answer: 1, why: 'Cada PC llega a su gateway, pero el switch no reenvía de una red a otra sin ip routing.' },
      { q: '¿Cuándo está activa (up/up) una SVI?', options: ['Siempre que exista el comando interface vlan', 'Cuando la VLAN existe, hay un puerto activo en ella (access o troncal que la lleve) y tiene no shutdown', 'Solo si tiene ruta por defecto', 'Solo si la VLAN es la nativa'], answer: 1, why: 'Sin VLAN creada o sin ningún puerto activo en esa VLAN, la SVI se queda caída.' },
      { q: 'En un Catalyst 3560, ¿qué hay que poner antes de switchport mode trunk?', options: ['switchport nonegotiate', 'switchport trunk encapsulation dot1q', 'no switchport', 'ip routing'], answer: 1, why: 'Los 3560 admiten ISL y 802.1Q: sin elegir la encapsulación no aceptan el modo trunk.' },
      { q: '¿Necesitan las SVI el comando encapsulation dot1Q?', options: ['Sí, en cada SVI', 'Solo en la VLAN nativa', 'No: la SVI ya pertenece a su VLAN', 'Solo si hay troncal'], answer: 2, why: 'encapsulation dot1Q es de las subinterfaces de router; la SVI ya sabe a qué VLAN atiende.' },
      { q: 'La VLAN 20 no tiene puertos en MLS1, pero sus PC están en MLS2, unido por troncal. ¿Qué necesita MLS1 para que funcione la SVI 20?', options: ['Nada: basta con interface vlan 20', 'Crear la VLAN 20 y que el troncal la permita', 'Un puerto access en la VLAN 20 obligatoriamente', 'Poner la VLAN 20 como nativa'], answer: 1, why: 'La VLAN debe existir en los dos switches y viajar por el troncal: así la SVI 20 se activa.' },
      { q: '¿Qué puerta de enlace se configura en un PC de la VLAN 10?', options: ['La IP del puerto no switchport', 'La IP de la SVI Vlan10 (192.168.10.1)', 'La IP del router de Internet', 'La IP de la VLAN nativa'], answer: 1, why: 'El gateway de cada VLAN es la IP de su SVI en el switch multicapa.' },
      { q: '¿Cómo llega el switch multicapa a redes que están detrás de R1 (p. ej. Internet)?', options: ['Con una ruta por defecto: ip route 0.0.0.0 0.0.0.0 10.0.0.2', 'Con switchport mode trunk hacia R1', 'Con ip helper-address', 'No hace falta nada'], answer: 0, why: 'Todo lo que no conoce lo envía a R1 por el puerto enrutado.' },
      { q: '¿Qué necesita R1 para devolver el tráfico a las VLAN del switch multicapa?', options: ['Nada, lo aprende solo', 'Rutas hacia 192.168.10.0 y 192.168.20.0 por 10.0.0.1 (o un protocolo de enrutamiento)', 'Una SVI en R1', 'Que el enlace sea troncal'], answer: 1, why: 'Sin rutas de vuelta, R1 no sabe llegar a las VLAN y la respuesta se pierde.' },
      { q: '¿Para qué sirve ip helper-address en una SVI?', options: ['Para poner una segunda IP', 'Para reenviar las peticiones DHCP de esa VLAN a un servidor de otra red', 'Para activar el enrutamiento', 'Para permitir la VLAN en el troncal'], answer: 1, why: 'Los broadcast DHCP no cruzan el router; helper-address los envía como unicast al servidor.' },
      { q: '¿Qué ventaja tiene el switch multicapa frente a router-on-a-stick?', options: ['Usa menos VLAN', 'El tráfico entre VLAN no sale del switch: menos latencia y sin el cuello de botella de un único enlace', 'No necesita direcciones IP', 'Elimina el troncal entre switches'], answer: 1, why: 'El enrutamiento se hace dentro del switch, sin subir y bajar por el mismo cable.' }
    ],
    rip: [
      { q: '¿Qué tipo de protocolo de enrutamiento es RIP?', options: ['Estado de enlace', 'Vector distancia', 'Ruta estática', 'Híbrido de capa 2'], answer: 1, why: 'Cada router conoce la distancia y la dirección (vecino) hacia cada red, no el mapa completo.' },
      { q: '¿Qué métrica usa RIP?', options: ['El ancho de banda', 'El retardo', 'El número de saltos (routers atravesados)', 'El coste de cada enlace'], answer: 2, why: 'RIP suma 1 por router; no tiene en cuenta la velocidad del enlace.' },
      { q: '¿Cuál es la distancia máxima en RIP?', options: ['15 saltos; 16 significa inalcanzable', '255 saltos', '100 saltos', 'No tiene límite'], answer: 0, why: 'El límite de 15 evita bucles infinitos, pero restringe RIP a redes pequeñas.' },
      { q: '¿Cómo envía RIP sus actualizaciones?', options: ['Solo cuando hay cambios', 'La tabla completa cada 30 segundos', 'Un Hello cada 10 segundos y nada más', 'Solo al arrancar'], answer: 1, why: 'Envía la tabla completa periódicamente aunque no haya cambios: más tráfico y convergencia lenta.' },
      { q: '¿Qué distancia administrativa tiene RIP por defecto?', options: ['1', '90', '110', '120'], answer: 3, why: 'Si la misma red llega por OSPF (110), gana OSPF.' },
      { q: '¿Qué aporta RIPv2 respecto a RIPv1?', options: ['Usa coste en vez de saltos', 'Envía la máscara (VLSM), usa multicast 224.0.0.9 y admite autenticación', 'Permite más de 15 saltos', 'Funciona sin comando network'], answer: 1, why: 'RIPv1 es con clase; RIPv2 es sin clase y más eficiente.' },
      { q: 'En una red con subredes (p. ej. 10.0.12.0/30 y 10.0.13.0/30), ¿qué hay que configurar siempre en RIP?', options: ['version 1 y auto-summary', 'version 2 y no auto-summary, para que anuncie la máscara real de cada interfaz', 'Solo network 10.0.12.0 0.0.0.3', 'passive-interface en todas las interfaces'], answer: 1, why: 'RIPv2 sin resumen anuncia cada subred con la máscara configurada en la interfaz; v1 o auto-summary la resumen a 10.0.0.0/8.' },
      { q: '¿Para qué sirve no auto-summary?', options: ['Para no resumir las redes en el límite de la red con clase', 'Para desactivar RIP', 'Para no enviar actualizaciones', 'Para cambiar la versión'], answer: 0, why: 'Sin él, RIPv2 resume (p. ej. 10.0.12.0/30 como 10.0.0.0/8) y puede romper redes discontinuas.' },
      { q: 'Para anunciar 10.0.12.0/30 y 10.0.13.0/30 con RIP, ¿qué comando network se escribe?', options: ['network 10.0.12.0 0.0.0.3', 'network 10.0.0.0', 'network 10.0.12.0 255.255.255.252', 'network 0.0.0.0'], answer: 1, why: 'RIP acepta la red con clase (sin máscara): 10.0.0.0 incluye todas las interfaces 10.x.' },
      { q: '¿Qué hace passive-interface gi0/2 en RIP?', options: ['Apaga la interfaz', 'Deja de enviar actualizaciones por esa interfaz, pero su red se sigue anunciando', 'Quita la red de la tabla', 'Convierte la interfaz en troncal'], answer: 1, why: 'Se usa en las interfaces de LAN: no hay routers que escuchen ahí.' },
      { q: 'De R1 a R3 hay un enlace Fa directo (1 salto) y un camino Gi por R2 (2 saltos). ¿Cuál elige RIP?', options: ['El de Gi, porque es más rápido', 'El Fa directo, porque tiene menos saltos', 'Los dos a la vez', 'Ninguno'], answer: 1, why: 'RIP solo cuenta saltos: no sabe que el camino Gi es diez veces más rápido.' },
      { q: 'En show ip route aparece R 192.168.3.0/24 [120/1]. ¿Qué significa [120/1]?', options: ['120 saltos, coste 1', 'Distancia administrativa 120 / métrica 1 salto', 'VLAN 120, puerto 1', '120 segundos, 1 actualización'], answer: 1, why: 'El primer número es la distancia administrativa y el segundo la métrica del protocolo.' },
      { q: '¿Qué hace default-information originate en RIP?', options: ['Borra la ruta por defecto', 'Propaga la ruta por defecto del router a sus vecinos RIP', 'Activa RIPv2', 'Pone todas las interfaces pasivas'], answer: 1, why: 'Así los demás routers aprenden por RIP la salida a Internet.' },
      { q: '¿Qué hace redistribute static dentro de router rip?', options: ['Borra las rutas estáticas', 'Anuncia por RIP las rutas estáticas configuradas en ese router', 'Convierte las rutas RIP en estáticas', 'Cambia la distancia administrativa a 1'], answer: 1, why: 'Los demás routers aprenden esas redes como rutas R; la ruta por defecto se reparte con default-information originate.' },
      { q: '¿Qué comando muestra la versión de RIP, las redes anunciadas y las interfaces pasivas?', options: ['show ip protocols', 'show vlan brief', 'show interfaces trunk', 'show ip ospf neighbor'], answer: 0, why: 'show ip protocols resume la configuración del protocolo de enrutamiento activo.' },
      { q: '¿Qué comando muestra solo las rutas aprendidas por RIP?', options: ['show ip route rip', 'show rip', 'show ip rip neighbor', 'show running-config'], answer: 0, why: 'Filtra la tabla de rutas y muestra solo las líneas R.' },
      { q: '¿Por qué RIP converge lentamente?', options: ['Porque calcula el árbol SPF', 'Porque depende de actualizaciones periódicas y temporizadores', 'Porque usa direcciones IPv6', 'Porque no tiene distancia administrativa'], answer: 1, why: 'Un cambio tarda varias rondas de 30 s en llegar a toda la red.' }
    ],
    ospf: [
      { q: '¿Qué tipo de protocolo es OSPF?', options: ['Vector distancia', 'Estado de enlace', 'Ruta estática', 'Protocolo de capa 2'], answer: 1, why: 'Cada router conoce el mapa completo del área y calcula las rutas con SPF (Dijkstra).' },
      { q: '¿Qué métrica usa OSPF?', options: ['Saltos', 'Coste = ancho de banda de referencia / ancho de banda de la interfaz', 'Retardo', 'Carga'], answer: 1, why: 'La métrica de una ruta es la suma de los costes de las interfaces de salida.' },
      { q: 'Con auto-cost reference-bandwidth 1000, ¿cuánto cuestan Gi (1 Gb/s) y Fa (100 Mb/s)?', options: ['Gi = 10, Fa = 1', 'Gi = 1, Fa = 10', 'Los dos 1', 'Gi = 100, Fa = 1000'], answer: 1, why: '1000 / 1000 = 1 para Gi y 1000 / 100 = 10 para Fa.' },
      { q: 'Con la referencia por defecto (100 Mb/s), ¿qué coste tienen Fa y Gi?', options: ['Fa 1 y Gi 1: OSPF no los distingue', 'Fa 10 y Gi 1', 'Fa 100 y Gi 10', 'Fa 1 y Gi 0,1'], answer: 0, why: 'El coste mínimo es 1: por eso se sube la referencia a 1000.' },
      { q: '¿Dónde hay que configurar auto-cost reference-bandwidth 1000?', options: ['Solo en el router principal', 'En todos los routers OSPF, para que los costes sean coherentes', 'Solo en los routers con enlaces Gi', 'En el switch'], answer: 1, why: 'Si cada router usa una referencia distinta, las sumas de costes no son comparables.' },
      { q: 'Un enlace serie (1544 kb/s) cuesta 647 con referencia 1000. ¿Cómo se le da coste 20?', options: ['bandwidth 20', 'ip ospf cost 20 en la interfaz', 'network ... cost 20', 'router-id 20'], answer: 1, why: 'ip ospf cost fija el coste de la interfaz a mano, sin calcularlo por el ancho de banda.' },
      { q: '¿Qué wildcard corresponde a una red /30 (255.255.255.252)?', options: ['0.0.0.3', '0.0.0.252', '255.255.255.252', '0.0.0.255'], answer: 0, why: 'La wildcard es la máscara invertida: 255.255.255.255 − 255.255.255.252 = 0.0.0.3.' },
      { q: '¿Qué wildcard corresponde a una red /24?', options: ['0.0.0.0', '0.0.0.255', '255.255.255.0', '0.0.255.255'], answer: 1, why: '255.255.255.255 − 255.255.255.0 = 0.0.0.255.' },
      { q: '¿Qué hace network 10.0.12.0 0.0.0.3 area 0?', options: ['Crea la red 10.0.12.0', 'Activa OSPF en las interfaces cuya IP cae en ese rango y anuncia su red en el área 0', 'Pone una ruta estática', 'Asigna la IP a la interfaz'], answer: 1, why: 'El comando network elige interfaces: las que coinciden hablan OSPF y su red se anuncia.' },
      { q: '¿En qué orden elige OSPF el router-id?', options: ['IP más baja, luego loopback', 'router-id configurado > loopback más alta > IP activa más alta', 'Siempre la IP de Gi0/0', 'Al azar'], answer: 1, why: 'El router-id identifica al router en SPF; lo habitual es fijarlo con router-id 1.1.1.1.' },
      { q: '¿Qué hace passive-interface gi0/2 en OSPF?', options: ['Apaga la interfaz', 'No envía Hellos por ella (no forma vecinos), pero su red se sigue anunciando', 'Quita la red del área', 'Duplica su coste'], answer: 1, why: 'Se usa en la LAN de usuarios: no hay routers y así no se envían Hellos innecesarios.' },
      { q: '¿Cada cuánto envía OSPF un Hello en Ethernet, por defecto?', options: ['Cada 30 s', 'Cada 10 s', 'Cada 90 s', 'Nunca'], answer: 1, why: 'Los Hello mantienen la vecindad; las rutas solo se reenvían cuando hay cambios.' },
      { q: '¿Qué distancia administrativa tiene OSPF?', options: ['1', '90', '110', '120'], answer: 2, why: 'Menor que RIP (120): si la misma red llega por los dos, gana OSPF.' },
      { q: 'En show ip route aparece O 192.168.3.0/24 [110/3]. ¿Qué es el 3?', options: ['El número de saltos', 'El coste OSPF total de la ruta', 'El área', 'El router-id'], answer: 1, why: '110 es la distancia administrativa y 3 la suma de costes hasta la red.' },
      { q: 'En OSPF, ¿qué diferencia hay entre redistribute static subnets y default-information originate?', options: ['Ninguna', 'redistribute static anuncia las rutas estáticas del router; default-information originate anuncia la ruta por defecto 0.0.0.0/0', 'Los dos borran rutas', 'redistribute static solo funciona en RIP'], answer: 1, why: 'Con los dos, el resto de routers aprende las redes estáticas y la salida a Internet sin configurarlas a mano.' },
      { q: '¿Qué comando muestra los vecinos OSPF y su estado (FULL)?', options: ['show ip ospf neighbor', 'show ip route', 'show vlan brief', 'show ip ospf interface brief'], answer: 0, why: 'show ip ospf interface brief, en cambio, muestra el coste de cada interfaz.' },
      { q: '¿Qué área debe existir siempre en OSPF y a la que se conectan las demás?', options: ['El área 1', 'El área 0 (backbone)', 'El área 255', 'Ninguna'], answer: 1, why: 'En una red de área única se usa directamente el área 0.' },
      { q: 'R1–R3 directo por Fa (10) + LAN (1) = 11; por R2 con Gi: 1 + 1 + 1 = 3. ¿Qué camino elige OSPF?', options: ['El Fa directo, porque tiene menos routers', 'El de R2, porque su coste total es menor', 'Reparte entre los dos', 'El serie'], answer: 1, why: 'OSPF elige el menor coste aunque atraviese más routers.' }
    ],
    cmp: [
      { q: 'La misma red llega por OSPF [110/3] y por RIP [120/1]. ¿Cuál entra en la tabla de rutas?', options: ['La de RIP, porque tiene métrica 1', 'La de OSPF, porque tiene menor distancia administrativa', 'Las dos', 'Ninguna'], answer: 1, why: 'Entre orígenes distintos se compara la distancia administrativa, no la métrica.' },
      { q: '¿Por qué no se compara la métrica 3 de OSPF con la métrica 1 de RIP?', options: ['Porque son unidades distintas (coste frente a saltos)', 'Porque RIP no tiene métrica', 'Porque OSPF no tiene métrica', 'Sí se comparan'], answer: 0, why: 'Por eso existe la distancia administrativa: decide qué origen es más fiable.' },
      { q: 'Entre A y B hay una ruta de 2 routers por enlaces Fa y otra de 4 routers por enlaces Gi. ¿Cuál elige RIP?', options: ['La de 4 routers Gi', 'La de 2 routers Fa: menos saltos', 'Las dos', 'Depende del coste'], answer: 1, why: 'RIP solo cuenta saltos y no tiene en cuenta la velocidad.' },
      { q: 'En la misma red, ¿qué ruta elige OSPF con referencia 1000?', options: ['La de menos routers', 'La de menor coste total, aunque atraviese más routers Gi', 'Siempre la primera que aprende', 'La de RIP'], answer: 1, why: 'Varios enlaces Gi de coste 1 suman menos que pocos enlaces Fa de coste 10.' },
      { q: '¿Qué protocolo envía la tabla completa cada 30 s?', options: ['OSPF', 'RIP', 'Los dos', 'Ninguno'], answer: 1, why: 'OSPF solo envía Hellos periódicos y comunica las rutas cuando hay cambios.' },
      { q: '¿Qué protocolo conoce el mapa completo de la red (del área)?', options: ['RIP', 'OSPF', 'Los dos', 'Ninguno'], answer: 1, why: 'Con ese mapa, cada router OSPF calcula el árbol de caminos más cortos (SPF).' },
      { q: '¿Cuál es más adecuado para redes grandes?', options: ['RIP, por su límite de 15 saltos', 'OSPF, por su convergencia rápida y las áreas', 'Los dos por igual', 'Ninguno'], answer: 1, why: 'RIP se limita a redes pequeñas y converge despacio.' },
      { q: 'Hay una ruta S [1/0] y otra O [110/3] a la misma red. ¿Cuál se usa?', options: ['La estática (DA 1)', 'La OSPF (métrica 3)', 'Las dos', 'Ninguna'], answer: 0, why: 'Una ruta estática (DA 1) gana a cualquier protocolo dinámico.' },
      { q: '¿Qué es una ruta estática flotante?', options: ['Una estática con distancia administrativa mayor que la del protocolo, que solo se usa si este falla', 'Una ruta que cambia de interfaz sola', 'La ruta por defecto', 'Una ruta RIP'], answer: 0, why: 'Ejemplo: ip route 192.168.3.0 255.255.255.0 10.0.31.2 130 queda de respaldo de OSPF (110).' },
      { q: 'La tabla tiene O 192.168.3.0/24 y S* 0.0.0.0/0. ¿Qué ruta usa un paquete hacia 192.168.3.10?', options: ['La S*, porque es estática', 'La O 192.168.3.0/24: gana la máscara más larga', 'Las dos', 'Ninguna'], answer: 1, why: 'La ruta por defecto (gateway of last resort) solo se usa si no hay otra coincidencia.' }
    ]
  };

  // Cada página elige su banco con <form id="quiz-form" data-quiz="rip">
  const form = document.getElementById('quiz-form');
  if (!form) return;
  const questions = BANKS[form.dataset.quiz || 'vlan'];
  const container = document.getElementById('quiz-questions');
  const score = document.getElementById('quiz-score');
  const solved = new Set(); // preguntas resueltas con el botón: no cuentan como acierto
  const solution = q => `Solución: ${q.options[q.answer]}. ${q.why}`;
  // opciones barajadas al cargar (Fisher-Yates); el value de cada radio es su índice original
  const shuffled = n => { const a = [...Array(n).keys()]; for (let i = n - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };

  questions.forEach((question, index) => {
    const field = document.createElement('fieldset');
    field.className = 'quiz-question';
    const legend = document.createElement('legend');
    legend.textContent = `${index + 1}. ${question.q}`;
    field.appendChild(legend);
    const options = document.createElement('div');
    options.className = 'quiz-options';
    shuffled(question.options.length).forEach(choice => {
      const option = question.options[choice];
      const label = document.createElement('label');
      const input = document.createElement('input');
      input.type = 'radio';
      input.name = `question-${index}`;
      input.value = String(choice);
      const text = document.createElement('span');
      text.textContent = option;
      label.append(input, text);
      options.appendChild(label);
    });
    const feedback = document.createElement('p');
    feedback.className = 'quiz-feedback';
    const show = document.createElement('button');
    show.type = 'button';
    show.className = 'quiz-solve';
    show.textContent = 'Solución';
    show.addEventListener('click', () => {
      solved.add(index);
      field.querySelector(`input[value="${question.answer}"]`).checked = true;
      feedback.className = 'quiz-feedback solved';
      feedback.textContent = solution(question);
    });
    field.append(options, feedback, show);
    container.appendChild(field);
  });

  function clearFeedback(keepSolved) {
    questions.forEach((question, index) => {
      const feedback = container.children[index].querySelector('.quiz-feedback');
      if (keepSolved && solved.has(index)) return;
      feedback.textContent = '';
      feedback.className = 'quiz-feedback';
    });
  }

  form.addEventListener('submit', event => {
    event.preventDefault();
    let correct = 0, unanswered = 0;
    questions.forEach((question, index) => {
      const field = container.children[index];
      const selected = field.querySelector('input:checked');
      const feedback = field.querySelector('.quiz-feedback');
      if (solved.has(index)) {
        feedback.className = 'quiz-feedback solved';
        feedback.textContent = 'Resuelta con «Solución» (no cuenta). ' + solution(question);
        return;
      }
      const isCorrect = selected && Number(selected.value) === question.answer;
      if (!selected) unanswered++;
      else if (isCorrect) correct++;
      feedback.className = 'quiz-feedback ' + (!selected ? 'unanswered' : isCorrect ? 'correct' : 'incorrect');
      feedback.textContent = `${!selected ? 'Sin responder.' : isCorrect ? 'Correcto.' : 'Incorrecto.'} ${solution(question)}`;
    });
    score.textContent = `Resultado: ${correct} de ${questions.length} aciertos${unanswered ? ` · ${unanswered} sin responder` : ''}${solved.size ? ` · ${solved.size} resueltas con «Solución»` : ''}.`;
  });

  form.addEventListener('reset', () => {
    score.textContent = '';
    solved.clear();
    clearFeedback(false);
  });

  form.addEventListener('change', () => {
    if (!score.textContent) return;
    score.textContent = 'Respuestas modificadas. Vuelve a corregir el test.';
    clearFeedback(true);
  });
})();
