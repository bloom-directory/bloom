// What the merchant page asks of the human: visible form errors. Defined for
// outcome.js and the pre-payment check.
globalThis.__bloomAttention = show => {
  const visible = e => e.getClientRects().length && getComputedStyle(e).visibility === 'visible';
  const strong = /debes completar|complet[aá] (?:todos )?los campos|(?:es|son) obligatori[oa]s?|deben coincidir|debe coincidir|is required|are required|must match|please (?:enter|fill in|complete)/i;
  const weak = /requerid|obligatori|inv[aá]lid|incorrect|required|invalid/i;
  const errorish = e => { for (let a = e, d = 0; a && d < 3; a = a.parentElement, d++)
    if (a.getAttribute('role') === 'alert' || /error|invalid|danger/i.test(String(a.className))) return true; return false; };
  const found = [...document.querySelectorAll('body *')]
    .filter(e => !e.children.length && visible(e))
    .map(e => [e, e.textContent.replace(/\s+/g, ' ').trim()])
    .filter(([e, t]) => t && t.length < 160 && (strong.test(t) || (weak.test(t) && errorish(e))))
    // Plain legends and card-entry hints are not failed validation. Card
    // fields are still empty before approval. Keep marked alerts/errors.
    .filter(([e, t]) => !/^(?:all fields are required|please enter the full name exactly as it appears on the card)[.!]?$/i.test(t) || errorish(e));
  const errors = found.map(([, t]) => t);
  const marked = [...document.querySelectorAll('input[aria-invalid=true],select[aria-invalid=true],textarea[aria-invalid=true]')].filter(visible);
  const invalid = marked.length;
  // The person sees one screen of the page: `show` brings the first problem onto it.
  if (show) (marked[0] || found[0]?.[0])?.scrollIntoView({block: 'center'});
  return {errors: [...new Set(errors)].slice(0, 3), invalid};
};
