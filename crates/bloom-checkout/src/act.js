(index, kind, value) => {
  const e = globalThis.__bloomRefs?.[index];
  if (!e || !e.isConnected || e.disabled || e.getAttribute('aria-disabled') === 'true' || !e.getClientRects().length) throw Error('stale');
  // Order and payment verbs beyond the pay-control list. Labels are a
  // heuristic: other wording can still order with a shop-saved method.
  const ORDER_WORDS = /^((place|submit|confirm|complete|finish|finali[sz]e)( (my|your|the))? (order|purchase|booking|reservation|payment)|order now|make (a )?payment|send payment|proceed to pay(ment)?|confirm (and|&) (book|buy|order)|(1|one)-click|donate|(jetzt )?bestellen|bestellung (abschicken|absenden)|yes, charge)(?![\p{L}\p{N}])/iu;
  const EARLY_OFFER_WORDS = /^(comprar|buy|book now)$/i;
  const EARLY_OFFER_PATH = /\/(flights?-?offers?|flights?|search|results?|offers?|select|itinerary|fares?|products?|items?|cart|basket)\b/i;
  const hasPaymentSurface = () => {
    const privateInput = globalThis.__bloomPrivateInput;
    const vis = el => el && el.getClientRects().length > 0 && getComputedStyle(el).visibility === 'visible';
    if (typeof privateInput === 'function') {
      for (const inp of document.querySelectorAll('input,textarea')) {
        if (vis(inp) && privateInput(inp)) return true;
      }
    }
    for (const f of document.querySelectorAll('iframe')) {
      if (!vis(f)) continue;
      const s = (f.src || '') + ' ' + (f.name || '') + ' ' + (f.title || '');
      if (/stripe|adyen|braintree|y\.uno|mercadopago|checkout|card|payment|payu|dlocal|decidir|prisma/i.test(s)) return true;
    }
    return false;
  };
  const ordering = label => {
    const words = (label || '').replace(/\s+/g, ' ').trim().replace(/^[^\p{L}\p{N}]+/u, '');
    if (!(BLOOM_PAY_WORDS.test(words) || ORDER_WORDS.test(words))) return false;
    if (!BLOOM_MAY_CHARGE && EARLY_OFFER_WORDS.test(words) && EARLY_OFFER_PATH.test(location.pathname) && !hasPaymentSurface()) {
      return false;
    }
    return true;
  };
  const guardTarget = target => {
    if (!target || target.disabled || target.getAttribute?.('aria-disabled') === 'true') throw Error('stale');
    const namedBy = (target.getAttribute?.('aria-labelledby') || '').split(/\s+/).filter(Boolean)
      .map(id => target.getRootNode().getElementById(id)?.textContent || '').join(' ');
    const slotted = [...target.querySelectorAll('slot')].flatMap(s => s.assignedNodes({flatten: true}))
      .map(n => n.nodeType === Node.TEXT_NODE ? n.textContent : n.innerText || '').join(' ');
    // Also test every label source the snapshot shows the agent.
    const shown = globalThis.__bloomLabels;
    if (typeof shown !== 'function') throw Error('stale');
    const labels = [target.innerText, target.value, target.getAttribute?.('aria-label'), target.getAttribute?.('alt'), target.title, namedBy, slotted, ...shown(target)];
    if (labels.some(ordering)) throw Error('payment requires approval');
  };
  const guardPayment = () => {
    const targets = [e];
    // Clicking a label can activate its submit/button control, even when that
    // control is hidden and the label itself says only "Continue".
    if (e.tagName === 'LABEL' && e.control?.matches('button,input[type=submit],input[type=button],input[type=image]')) targets.push(e.control);
    for (const target of targets) {
      guardTarget(target);
    }
  };
  const guardPoint = (x, y) => {
    const hit = document.elementFromPoint(x, y);
    if (!hit) throw Error('stale');
    const interactive = hit.closest?.('button,a,label,input,summary,[role=button],[role=link]');
    guardTarget(hit);
    if (interactive && interactive !== hit) {
      guardTarget(interactive);
      if (interactive.tagName === 'LABEL' && interactive.control?.matches('button,input[type=submit],input[type=button],input[type=image]')) {
        guardTarget(interactive.control);
      }
    }
    if (!(e.contains(hit) || hit.contains(e))) throw Error('stale');
  };
  if (kind === 'guard_click') {
    guardPayment();
    if (value) {
      const pt = JSON.parse(value);
      guardPoint(pt.x, pt.y);
    }
    return {state: 'ok'};
  }
  if (kind === 'click') {
    guardPayment();
    // Styled labels can cancel clicks on the label itself. Activate their
    // associated checkbox/radio, as clicking the visible control would.
    const target = e.tagName === 'LABEL' && ['checkbox', 'radio'].includes(e.control?.type) ? e.control : e;
    if (target.disabled) throw Error('stale');
    target.scrollIntoView({block: 'center', inline: 'center'});
    const rect = target.getBoundingClientRect();
    const x = rect.x + rect.width / 2;
    const y = rect.y + rect.height / 2;
    // Prefer a real trusted browser mouse click at the element's visible point
    // when in the top document, unobstructed, and not a label-bound checkbox/radio.
    if (target === e && window === window.top && rect.width > 0 && rect.height > 0 && x >= 0 && y >= 0 && x < window.innerWidth && y < window.innerHeight) {
      const hit = document.elementFromPoint(x, y);
      if (hit && (target.contains(hit) || hit.contains(target) || e.contains(hit))) {
        return {state: 'click_point', x, y};
      }
    }
    // Fallback for subframes or occluded targets.
    if (target === e) {
      const mouse = {bubbles: true, composed: true, cancelable: true, view: window, button: 0,
        clientX: x, clientY: y};
      if (target.dispatchEvent(new MouseEvent('mousedown', {...mouse, buttons: 1}))) target.focus?.();
      if (!target.isConnected || target.disabled) throw Error('stale');
      guardPayment();
      target.dispatchEvent(new MouseEvent('mouseup', {...mouse, buttons: 0}));
      if (!target.isConnected || target.disabled) throw Error('stale');
      guardPayment();
    }
    if (target.type === 'checkbox' || target.type === 'radio') {
      const was = target.checked;
      target.click();
      if (target.checked === was) {
        target.checked = target.type === 'radio' ? true : !was;
        target.dispatchEvent(new Event('input', {bubbles: true}));
        target.dispatchEvent(new Event('change', {bubbles: true}));
      }
    } else {
      target.click();
    }
  } else {
    const privateInput = globalThis.__bloomPrivateInput;
    if (typeof privateInput !== 'function') throw Error('stale');
    if (privateInput(e)) throw Error('payment requires approval');
    if (kind === 'select' && e.tagName !== 'SELECT') throw Error('wrong field');
    if (kind === 'select' && ![...e.options].some(o => o.value === value && !o.disabled && !o.closest('optgroup[disabled]'))) throw Error('option unavailable');
    if (kind === 'type' && !['INPUT', 'TEXTAREA'].includes(e.tagName)) throw Error('wrong field');
    if (kind === 'type') {
      // Native editing updates controlled inputs and fires their input
      // handlers. Focus and insertion run in one call so navigation cannot
      // redirect a later insertion.
      e.focus();
      if (!e.isConnected || e.getRootNode().activeElement !== e || privateInput(e)) throw Error('stale');
      e.select();
      if (!e.isConnected || e.getRootNode().activeElement !== e || privateInput(e)) throw Error('stale');
      if (!document.execCommand('insertText', false, value)) throw Error('input unsupported');
      e.dispatchEvent(new KeyboardEvent('keyup', {key: value.slice(-1), bubbles: true}));
    } else {
      Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(e, value);
      e.dispatchEvent(new Event('input', {bubbles: true}));
    }
    e.dispatchEvent(new Event('change', {bubbles: true}));
  }
  return {state: 'acted'};
}
