// Optional: live refresh, dialogs and arrow keys. Pages work without it.
(() => {
  const d = document, one = (s, r = d) => r.querySelector(s), all = (s, r = d) => [...r.querySelectorAll(s)];
  const parse = async r => new DOMParser().parseFromString(await r.text(), 'text/html');
  const signedOut = r => r.redirected && new URL(r.url).pathname === '/login';
  d.documentElement.classList.add('js');
  one('#ws')?.addEventListener('change', e => e.target.form.submit());

  const dlg = d.createElement('dialog');
  d.body.append(dlg);
  const show = doc => {
    const w = one('.win', doc);
    if (!w) return false;
    dlg.replaceChildren(d.adoptNode(w));
    dlg.setAttribute('aria-label', one('h1', w).textContent);
    if (!dlg.open) dlg.showModal();
    (one('[aria-invalid]', dlg) || one('input:not([type=hidden])', dlg))?.focus();
    return true;
  };
  d.addEventListener('click', async e => {
    const a = e.target.closest('a[data-dialog], a[data-close]');
    if (!a || e.ctrlKey || e.metaKey || e.shiftKey) return;
    if (a.matches('[data-close]')) {
      if (dlg.open) { e.preventDefault(); dlg.close(); }
      return;
    }
    e.preventDefault();
    try {
      const r = await fetch(a.href);
      if (signedOut(r) || !show(await parse(r))) location = a.href;
    } catch { location = a.href; }
  });
  dlg.addEventListener('submit', async e => {
    e.preventDefault();
    const f = e.target, b = e.submitter || one('button', f);
    b.disabled = true;
    try {
      const r = await fetch(f.action, { method: 'POST', body: new URLSearchParams(new FormData(f)) });
      if (r.redirected) location = r.url;
      else if (!show(await parse(r))) throw 0;
    } catch {
      b.disabled = false;
      b.textContent = 'Try again';
    }
  });

  const focusable = 'a, button, summary';
  const refresh = async () => {
    if (d.hidden || dlg.open || !one('[data-live]:not(.foot)')) return;
    try {
      const r = await fetch(location.href);
      if (signedOut(r)) return location.reload();
      if (!r.ok) throw 0;
      const doc = await parse(r);
      if (dlg.open) return;
      for (const now of all('[data-live]')) {
        const next = one(`[data-live="${now.dataset.live}"]`, doc);
        if (!next) continue;
        all('details[open]', now).forEach(x => one(`[data-d="${x.dataset.d}"]`, next)?.setAttribute('open', ''));
        if (next.innerHTML === now.innerHTML) continue;
        const i = all(focusable, now).indexOf(d.activeElement);
        now.replaceChildren(...next.childNodes);
        if (i >= 0) all(focusable, now)[i]?.focus({ preventScroll: true });
      }
    } catch {
      const u = one('#upd');
      u.textContent = u.textContent.replace('Updated', 'Not updated since');
    }
  };
  setInterval(refresh, 15000);
  d.addEventListener('visibilitychange', refresh);

  one('.tiles')?.addEventListener('keydown', e => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key], t = all('.tile'), i = t.indexOf(d.activeElement);
    if (step && i >= 0) { e.preventDefault(); t[i + step]?.focus(); }
  });
})();
