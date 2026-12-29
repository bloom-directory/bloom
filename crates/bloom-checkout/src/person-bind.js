(() => {
  // The agent named each field from its snapshot. Bind those exact elements
  // for traveler-fill.js; check structure only, never words.
  // A frame is bound only when Checkout has checked who hosts it.
  if (window !== window.top && !inFrame) return {refused: 'is inside a frame'};
  const refs = [], mapped = [];
  for (const {ref, field, part, index} of wanted) {
    // A label in the snapshot stands for the field it names.
    const named = globalThis.__bloomRefs?.[index];
    const e = named?.tagName === 'LABEL' ? named.control : named;
    if (!e?.isConnected || e.ownerDocument !== document) return {refused: `${ref} is no longer on the page`};
    if (!e.matches('input,select,textarea') || ['radio', 'checkbox', 'hidden', 'button', 'submit'].includes(e.type))
      return {refused: `${ref} is not a text box or list`};
    if (e.type === 'password' || (e.autocomplete || '').split(/\s+/).some(t => t.startsWith('cc-')))
      return {refused: `${ref} is a password or card field`};
    if (refs.includes(e)) return {refused: `${ref} is mapped twice`};
    // Sites draw some lists themselves: the fill opens them and clicks the option.
    const choice = e.tagName === 'INPUT' && (e.readOnly || e.getAttribute('role') === 'combobox'
      || e.hasAttribute('aria-autocomplete') || /^react-select-/.test(e.id));
    mapped.push({field, part, choice, index: refs.push(e) - 1});
  }
  globalThis.__bloomTravelerRefs = {document, refs, nonce};
  // The origins of the frames around this one, nearest first, page last.
  return {origin: location.origin, ancestors: [...location.ancestorOrigins], mapped};
})()
