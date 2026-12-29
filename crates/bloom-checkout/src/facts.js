(() => {
  // Bind the single visible payment button for post-approval submission.
  // Screenshot + URL approval verifies the total and terms; no DOM total scraping.
  const payLabel = BLOOM_PAY_LABEL;
  const same = (a, b) => a.replace(/\s+/g, ' ').trim().toLowerCase() === b.replace(/\s+/g, ' ').trim().toLowerCase();
  const visible = e => e.getClientRects().length && e.checkVisibility({opacityProperty:true,visibilityProperty:true});
  const controls = [...document.querySelectorAll('button,input[type=submit],input[type=button],a,[role=button]')].filter(visible);
  let pay = [];
  if (payLabel) {
    pay = controls.filter(e =>
      [e.innerText, e.value, e.getAttribute('aria-label')].some(name => name && same(name, payLabel)));
  }
  if (!pay.length) {
    pay = controls.filter(e => {
      const name = (e.innerText || e.value || e.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim();
      return BLOOM_PAY_WORDS.test(name);
    });
  }
  const first = pay[0];
  const identity = e => JSON.stringify([
    (e.innerText || e.value || '').replace(/\s+/g, ' ').trim(),
    e.formAction, e.formMethod, e.name, e.value, e.getAttribute('onclick')
  ]);
  const repeatedSubmit = first?.form && first.type === 'submit'
    && pay.every(e => e.form === first.form && e.type === 'submit' && identity(e) === identity(first));
  if (pay.length === 1 || repeatedSubmit) {
    globalThis.__bloomPayButton = first;
    return {origin: location.origin, pay_found: true};
  }
  globalThis.__bloomPayButton = null;
  return {origin: location.origin, pay_found: false, ambiguous: pay.length > 1};
})()
