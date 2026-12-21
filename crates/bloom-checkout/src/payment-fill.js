(origin, index, value) => {
  // One call binds the insertion to the approved document: a focus-driven
  // navigation cannot redirect a later insertion.
  if (location.origin !== origin || !globalThis.__bloomPaymentValid()) throw Error('changed');
  const e = globalThis.__bloomPaymentNodes[index];
  e.focus();
  // A page without window focus fires no focus or blur. Forms that read a
  // field when the person leaves it would see the card as never typed.
  const real = document.activeElement === e && document.hasFocus();
  const fire = (type, bubbles) => e.dispatchEvent(new FocusEvent(type, {bubbles}));
  if (!real) { fire('focus', false); fire('focusin', true); }
  if (!e.isConnected || !globalThis.__bloomPaymentValid()) throw Error('changed');
  let prototype = HTMLInputElement.prototype;
  if (e instanceof HTMLSelectElement) {
    const matches = [...e.options].filter(o => !o.disabled && !o.closest('optgroup[disabled]')
      && (o.value === value || o.text.trim() === value
        || (/^\d+$/.test(o.value) && /^\d+$/.test(value) && Number(o.value) === Number(value))));
    if (matches.length !== 1) throw Error('ambiguous card choice');
    value = matches[0].value;
    prototype = HTMLSelectElement.prototype;
  }
  // Native editing first: masked fields keep their own copy of what was
  // typed and reject a value set from outside when the person leaves.
  const norm = s => s.replace(/[\s/-]/g, '').toLowerCase();
  const typed = e instanceof HTMLInputElement && e.getRootNode().activeElement === e
    && (e.select(), document.execCommand('insertText', false, value))
    && norm(e.value) === norm(value);
  if (typed) e.dispatchEvent(new KeyboardEvent('keyup', {key: value.slice(-1), bubbles: true}));
  else {
    Object.getOwnPropertyDescriptor(prototype, 'value').set.call(e, value);
    e.dispatchEvent(new Event('input', {bubbles: true}));
  }
  e.dispatchEvent(new Event('change', {bubbles: true}));
  if (real) e.blur(); else { fire('blur', false); fire('focusout', true); }
  return true;
}
