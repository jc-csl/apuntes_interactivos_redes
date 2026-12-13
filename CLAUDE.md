# Apuntes interactivos de redes (1.º ASIR)

- Responder siempre en español.
- Tras cada cambio terminado: `node lab-red.test.js` (debe decir `lab-red: OK`; también ejecuta el autotest del laboratorio VLAN), commit y push a `main`. No subir nunca `.impeccable/`.
- Si cambia un CSS o JS, subir su `?v=N` en todas las páginas que lo cargan.

## Laboratorios y simulador IOS

- Los equipos de los laboratorios empiezan **sin configurar**: el alumno lo hace todo. La solución es la configuración completa, y «Aplicar la solución» la carga en la terminal.
- Las tareas se agrupan en misiones como en el laboratorio VLAN: cada laboratorio de `lab-red.js` tiene `missions` (título, descripción, pista y una regex anclada `m` sobre el texto de cada comprobación). El test exige que toda comprobación caiga en una misión.
- **Al añadir un laboratorio con una tecnología nueva**, revisar todos los comandos Cisco IOS que usa: que el simulador (`lab-red.js`, o `laboratorio.html` para VLAN) los acepte en su modo, con abreviaturas, `?`, el prompt correcto y sus `show`. Revisar también sus comprobaciones (tareas): la solución aprueba todas y una configuración vacía o errónea no aprueba. Añadir tests en `lab-red.test.js`.
- Si la tarea se alarga demasiado, se pueden dejar sin terminar las tecnologías nuevas que ningún laboratorio trabaja todavía. Lo que no se puede dejar a medias: comprobar y completar todos los laboratorios actuales con las tecnologías que trabajan.
