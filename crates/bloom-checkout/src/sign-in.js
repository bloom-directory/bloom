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
  const head = ((document.title || '') + '\n' + (document.body?.innerText || '').slice(0, 800));
  const challenge = /\b(client challenge|just a moment|attention required|verify you are human|captcha|security check|bot verification)\b/i.test(head)
    || inputs.some(e => /\bcaptcha\b/i.test(words(e)))
    || Boolean(document.querySelector('iframe[src*="challenges.cloudflare.com"],iframe[src*="hcaptcha.com"],iframe[src*="recaptcha/api2/bframe"]'));
  return {
    secret,
    challenge,
    ready: document.readyState === 'complete',
    interactive: document.readyState !== 'loading',
  };
})()
