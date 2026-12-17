(() => {
  // Password and one-time-code fields mark a sign-in in progress. Postal,
  // promo and card security codes do not.
  const inputs = [...document.querySelectorAll('input')]
    .filter(e => e.getClientRects().length && getComputedStyle(e).visibility !== 'hidden');
  const words = e => [e.name, e.id, e.placeholder, e.getAttribute('aria-label'), e.labels?.[0]?.innerText].join(' ');
  const card = e => /^cc-/.test(e.getAttribute('autocomplete') || '') || /\b(cvc|cvv|csc|security code)\b/i.test(words(e));
  const secret = inputs.some(e => (e.type === 'password' && !card(e))
    || (e.getAttribute('autocomplete') || '').includes('one-time-code')
    || /\b(otp|one[- ]time (pass)?code|verification code|authentication code|(log|sign)[- ]?in code|2fa)\b/i.test(words(e)));
  return {
    secret,
    ready: document.readyState === 'complete',
  };
})()
