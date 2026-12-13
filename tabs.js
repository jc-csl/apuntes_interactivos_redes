/* Pestañas de apartado: cada <section class="slide" data-tab="…"> es una pestaña.
   Se ve una a la vez; un enlace con #id (p. ej. multicapa.html#lab2) abre la suya. */
(function () {
  const secs = [...document.querySelectorAll('section.slide[data-tab]')];
  if (!secs.length) return;
  const bar = document.createElement('nav');
  bar.className = 'tema-tabs'; bar.setAttribute('aria-label', 'Apartados');
  secs[0].before(bar);
  const btns = secs.map(s => {
    const b = document.createElement('button');
    b.type = 'button'; b.textContent = s.dataset.tab;
    b.onclick = () => { show(s); history.replaceState(null, '', '#' + s.id); if (bar.getBoundingClientRect().top < 0) bar.scrollIntoView(); };
    bar.append(b); return b;
  });
  let cur = null;
  function show(t) { cur = t; secs.forEach((s, i) => { s.hidden = s !== t; btns[i].setAttribute('aria-current', s === t ? 'true' : 'false'); }); }
  function pick(go) {
    const el = location.hash && document.getElementById(decodeURIComponent(location.hash.slice(1)));
    const t = secs.find(s => el && s.contains(el));
    if (t) show(t); else if (!cur) show(secs[0]);
    if (go && t) (el !== t ? el : bar).scrollIntoView();
  }
  addEventListener('hashchange', () => pick(true)); pick(false);
})();
