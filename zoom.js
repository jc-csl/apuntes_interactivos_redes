/* Topologías de laboratorio: clic (o Intro) para verlas a casi toda la pantalla, pensado para el proyector.
   Otro clic o Esc para volver. Se amplía el propio contenedor, así sigue actualizándose (camino del ping). */
(function () {
  const SEL = '.lab-topo, #topo';
  // terminal: el laboratorio entero a pantalla completa; arriba topología y ping reducidos,
  // abajo misiones (solo lo pendiente) y terminal escaladas
  const termZoom = (btn, on) => {
    const row = btn.closest('.lab-red, main');
    on = row.classList.toggle('term-zoomed', on);
    btn.textContent = on ? '✕ Reducir terminal' : '⛶ Ampliar terminal'; btn.setAttribute('aria-pressed', on);
    // con la terminal ampliada falta sitio arriba: el panel de ping y tracert se pliega (desplegable) y al reducir vuelve como estaba
    row.querySelectorAll('details.lr-pdet, details.ping-det').forEach(d => {
      if (on) { d.dataset.wasOpen = d.open; d.open = false; } else if (d.dataset.wasOpen !== undefined) { d.open = d.dataset.wasOpen === 'true'; delete d.dataset.wasOpen; }
    });
    const inp = row.querySelector('input'); if (inp) inp.focus();
  };
  const toggle = box => { const on = box.classList.toggle('zoomed'); box.setAttribute('aria-expanded', on); };
  document.addEventListener('DOMContentLoaded', () => document.querySelectorAll(SEL).forEach(b => {
    b.tabIndex = 0; b.setAttribute('role', 'button'); b.setAttribute('aria-expanded', 'false');
    b.title = 'Clic para ampliar la topología (Esc para volver)';
  }));
  document.addEventListener('click', e => {
    const t = e.target.closest('[data-zoom-term]'); if (t) return termZoom(t);
    const b = e.target.closest(SEL); if (b) toggle(b);
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') { document.querySelectorAll('.zoomed').forEach(toggle); document.querySelectorAll('.term-zoomed [data-zoom-term]').forEach(b => termZoom(b, false)); }
    else if ((e.key === 'Enter' || e.key === ' ') && e.target.matches && e.target.matches(SEL)) { e.preventDefault(); toggle(e.target); }
  });
})();
