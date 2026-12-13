/* Pestañas de apartado: cada <section class="slide" data-tab="…"> es una pestaña.
   Se ve una a la vez; un enlace con #id (p. ej. multicapa.html#lab2) abre la suya. */
(function () {
  const secs = [...document.querySelectorAll('section.slide[data-tab]')];
  if (!secs.length) return;
  const bar = document.createElement('nav');
  bar.className = 'tema-tabs'; bar.setAttribute('role', 'tablist'); bar.setAttribute('aria-label', 'Apartados');
  secs[0].before(bar);
  const btns = secs.map(s => {
    const b = document.createElement('button');
    b.type = 'button'; b.role = 'tab'; b.textContent = s.dataset.tab;
    b.onclick = () => { show(s); history.replaceState(null, '', '#' + s.id); if (bar.getBoundingClientRect().top < 0) bar.scrollIntoView(); };
    bar.append(b); return b;
  });
  function show(t) { secs.forEach((s, i) => { s.hidden = s !== t; btns[i].setAttribute('aria-selected', s === t); }); }
  function pick() {
    const el = location.hash && document.getElementById(decodeURIComponent(location.hash.slice(1)));
    const t = secs.find(s => el && s.contains(el)) || secs[0];
    show(t);
    if (el && el !== t) el.scrollIntoView();
  }
  addEventListener('hashchange', pick); pick();
})();
