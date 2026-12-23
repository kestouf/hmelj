// Hmelj — pull down on the message list to refresh it.
//
// Without this, the same gesture reached the BROWSER's own pull-to-refresh,
// which reloads the whole app: the shell, every script, the folder tree, the
// open message — and on a slow link, a white screen first. Here it is the
// list's own refresh (the ⟳ button's), the way a mail app does it.
//
// The browser's gesture is switched off in CSS (overscroll-behavior-y on the
// page), so this is the only pull-to-refresh left. It starts only when:
//   - one finger,
//   - the list is scrolled to its very top,
//   - the movement is downward and more vertical than sideways — a row's own
//     left/right swipe (app.js#attachSwipe) locks the other way first.
const PullRefresh = (() => {
  const THRESHOLD = 70;  // px the indicator must travel before letting go refreshes
  const MAX = 110;       // px it can travel at all
  const LOCK = 10;       // px of movement before deciding vertical vs sideways

  /** Finger distance → indicator distance: 1:1 at first, then heavier, so it
   *  feels attached to the finger but cannot be dragged half way down. */
  function distance(dy) {
    if (dy <= 0) return 0;
    const d = dy < 60 ? dy : 60 + (dy - 60) * 0.4;
    return Math.min(MAX, d * 0.8);
  }

  /**
   * @param list     the scrolling element (#msg-list)
   * @param host     where the indicator is placed (#msg-list-pane)
   * @param refresh  async () => void — resolves when the list is up to date
   * @param enabled  () => boolean — e.g. false in selection mode
   */
  function attach(list, host, refresh, enabled = () => true) {
    const ind = document.createElement('div');
    ind.className = 'ptr';
    ind.setAttribute('aria-hidden', 'true');
    ind.innerHTML = '<span class="ptr-icon">⟳</span>';
    host.appendChild(ind);
    const icon = ind.firstChild;

    let id = null, y0 = 0, x0 = 0, mode = null, d = 0, busy = false;

    const paint = (px, { animate = false } = {}) => {
      ind.style.transition = animate ? 'transform .2s ease, opacity .2s ease' : 'none';
      ind.style.transform = `translate(-50%, ${px - 44}px)`;
      ind.style.opacity = px > 4 ? String(Math.min(1, px / THRESHOLD)) : '0';
      icon.style.transform = `rotate(${px * 4}deg)`;
      ind.classList.toggle('ptr-ready', px >= THRESHOLD);
    };
    const reset = () => { id = null; mode = null; d = 0; };

    list.addEventListener('touchstart', (e) => {
      if (busy || id !== null || e.touches.length !== 1 || !enabled()) return;
      if (list.scrollTop > 0) return;
      const t = e.touches[0];
      id = t.identifier; y0 = t.clientY; x0 = t.clientX; mode = null; d = 0;
      // From the top edge of the list itself, not of the pane: the toolbar and
      // the column heads above it stay readable while pulling.
      ind.style.top = (list.getBoundingClientRect().top - host.getBoundingClientRect().top) + 'px';
    }, { passive: true });

    list.addEventListener('touchmove', (e) => {
      if (id === null) return;
      if (e.touches.length !== 1) { paint(0, { animate: true }); reset(); return; }
      const t = Array.from(e.touches).find((x) => x.identifier === id);
      if (!t) return;
      const dy = t.clientY - y0, dx = t.clientX - x0;
      if (!mode) {
        if (Math.abs(dy) < LOCK && Math.abs(dx) < LOCK) return;
        // Sideways is a row swipe; upward is an ordinary scroll. Neither is ours.
        mode = dy > 0 && Math.abs(dy) > Math.abs(dx) && list.scrollTop <= 0 ? 'pull' : 'other';
        if (mode === 'other') { reset(); return; }
      }
      d = distance(dy);
      paint(d);
      // Keep the list itself from scrolling or bouncing under the finger.
      if (e.cancelable) e.preventDefault();
    }, { passive: false });

    const end = async () => {
      if (id === null) return;
      const go = mode === 'pull' && d >= THRESHOLD;
      reset();
      if (!go) { paint(0, { animate: true }); return; }
      busy = true;
      ind.classList.add('ptr-spinning');
      paint(THRESHOLD * 0.75, { animate: true });
      try { await refresh(); } catch (err) { console.warn('Pull to refresh failed:', err); }
      ind.classList.remove('ptr-spinning');
      paint(0, { animate: true });
      busy = false;
    };
    list.addEventListener('touchend', end);
    list.addEventListener('touchcancel', () => { paint(0, { animate: true }); reset(); });

    return { indicator: ind };
  }

  return { attach, distance, THRESHOLD, MAX };
})();
window.PullRefresh = PullRefresh;
