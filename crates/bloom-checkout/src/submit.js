(async () => {
  const e = globalThis.__bloomPayButton;
  if (!e || !e.isConnected || e.disabled || e.getAttribute('aria-disabled') === 'true' || !e.getClientRects().length) return false;
  if ([...document.querySelectorAll('input,select,textarea')].some(e => e.getClientRects().length && !e.disabled
      && (e.getAttribute('aria-invalid') === 'true' || !e.checkValidity()))) return false;
  e.scrollIntoView({block: 'center', inline: 'center'});
  await new Promise(r => { const t = setTimeout(r, 80); requestAnimationFrame(() => { clearTimeout(t); r(); }); });
  const rect = e.getBoundingClientRect();
  const x = rect.x + rect.width / 2;
  const y = rect.y + rect.height / 2;
  if (window === window.top && rect.width > 0 && rect.height > 0 && x >= 0 && y >= 0 && x < window.innerWidth && y < window.innerHeight) {
    const hit = document.elementFromPoint(x, y);
    if (hit && (e.contains(hit) || hit.contains(e))) {
      return {click_point: true, x, y};
    }
  }
  e.click();
  return true;
})()
