/* Pestañas de apartado: se ve una sección a la vez; un enlace con #id (p. ej. multicapa.html#lab2) abre la suya.
   - Páginas de temas: cada <section class="slide" data-tab="…"> es una pestaña y la barra se crea aquí.
   - Página con <nav data-tabs> (VLAN): sus enlaces #id son las pestañas. */
(function () {
  const own = document.querySelector('nav[data-tabs]');
  let bar = own, secs, btns;
  if (own) {
    const links = [...own.querySelectorAll('a[href^="#"]')].filter(a => document.getElementById(a.hash.slice(1)));
    secs = links.map(a => document.getElementById(a.hash.slice(1)));
    btns = links;
  } else {
    secs = [...document.querySelectorAll('section.slide[data-tab]')];
    if (!secs.length) return;
    bar = document.createElement('nav');
    bar.className = 'tema-tabs'; bar.setAttribute('aria-label', 'Apartados');
    secs[0].before(bar);
    btns = secs.map(s => {
      const b = document.createElement('button');
      b.type = 'button'; b.textContent = s.dataset.tab;
      b.onclick = () => { show(s); history.replaceState(null, '', '#' + s.id); if (bar.getBoundingClientRect().top < 0) bar.scrollIntoView(); };
      bar.append(b); return b;
    });
  }
  if (!secs.length) return;
  let cur = null;
  function show(t) { cur = t; secs.forEach((s, i) => { s.hidden = s !== t; btns[i].setAttribute('aria-current', s === t ? 'true' : 'false'); }); }
  function pick(go) {
    const el = location.hash && document.getElementById(decodeURIComponent(location.hash.slice(1)));
    const t = secs.find(s => el && s.contains(el));
    if (t) show(t); else if (!cur) show(secs[0]);
    // la sección estaba oculta al saltar el ancla: se lleva a la vista ahora
    if (go && t) (el !== t ? el : own ? t : bar).scrollIntoView();
  }
  addEventListener('hashchange', () => pick(true)); pick(!!own);
})();
