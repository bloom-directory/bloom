(() => {
  const e = globalThis.__bloomPayButton;
  if (!e || !e.isConnected || e.disabled || !e.getClientRects().length) return false;
  if ([...document.querySelectorAll('input,select,textarea')].some(e => e.getClientRects().length && !e.disabled
      && (e.getAttribute('aria-invalid') === 'true' || !e.checkValidity()))) return false;
  // Stripe's hosted form marks the boxes it needs. An empty one (email,
  // postcode) is for the person to type; pressing pay first only shows errors.
  if (location.origin === 'https://js.stripe.com' && /^\/v3\/elements-inner-habanero-/.test(location.pathname)
      && [...document.querySelectorAll('input')].some(e => e.getClientRects().length && !e.disabled && !e.value
        && (e.getAttribute('aria-required') === 'true' || e.autocomplete === 'email'))) return false;
  e.click();
  return true;
})()
