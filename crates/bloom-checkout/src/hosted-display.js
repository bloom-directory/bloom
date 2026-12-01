(() => {
  // Stripe's newer hosted page shows the total in its own document, while the
  // card form, the pay button and any currency choice sit in js.stripe.com
  // frames. This reads what the page shows, in the page or in the choice frame.
  const visible = e => e.getClientRects().length && e.checkVisibility({opacityProperty:true,visibilityProperty:true});
  const total = [...document.querySelectorAll('[data-testid="product-summary-total-amount"] .CurrencyAmount')].filter(visible);
  const shown = total.length ? total : [...document.querySelectorAll('.CurrencyAmount')].filter(visible);
  const radios = [...document.querySelectorAll('input[type=radio][name=currency]')];
  const chosen = radios.filter(e => e.checked);
  return {amounts: shown.map(e => e.textContent), text: document.body.innerText.slice(0, 4000),
    choices: radios.length, chosen: chosen.length === 1 ? (chosen[0].labels?.[0]?.innerText ?? null) : null};
})()
