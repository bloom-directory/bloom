(() => {
  const styleCache = new WeakMap();
  const styleOf = e => {
    let s = styleCache.get(e);
    if (!s) { s = getComputedStyle(e); styleCache.set(e, s); }
    return s;
  };
  const clipHiddenCache = new WeakMap();
  const ancestorHidden = (parent, styledSelect) => {
    if (!parent) return false;
    if (!styledSelect && clipHiddenCache.has(parent)) return clipHiddenCache.get(parent);
    const style = styleOf(parent);
    if (styledSelect && style.opacity === '0') return true;
    let hidden = false;
    if (['hidden', 'clip'].includes(style.overflowX) || ['hidden', 'clip'].includes(style.overflowY)) {
      const clip = parent.getBoundingClientRect();
      if ((['hidden', 'clip'].includes(style.overflowX) && clip.width === 0)
        || (['hidden', 'clip'].includes(style.overflowY) && clip.height === 0)) {
        hidden = true;
      }
    }
    if (!hidden) hidden = ancestorHidden(parent.parentElement, styledSelect);
    if (!styledSelect) clipHiddenCache.set(parent, hidden);
    return hidden;
  };
  const visible = e => {
    // Styled native selects may be transparent over their visible caption.
    // Keep named, focusable selects usable; don't expose decorative faded nodes.
    const styledSelect = e.tagName === 'SELECT' && e.tabIndex >= 0 && !e.closest('[aria-hidden="true"]') &&
      (e.labels?.length || e.getAttribute('aria-label') || e.getAttribute('aria-labelledby'));
    if (!e.getClientRects().length || !e.checkVisibility({opacityProperty: !styledSelect, visibilityProperty: true})) return false;
    // Previous steps can remain laid out inside a zero-height clipped panel.
    // They must not consume the control limit ahead of the current form.
    return !ancestorHidden(e.parentElement, styledSelect);
  };
  const nativeElements = 'a[href],button,input,textarea,select,summary';
  const native = nativeElements + ',[role="button"],[role="combobox"],[role="option"],[role="gridcell"],[role="radio"],[role="checkbox"],[role="tab"],[role="link"],[role="menuitem"],[role="switch"],[onclick],[ng-click],[data-ng-click]';
  // Script frameworks attach click handlers invisibly. A pointer cursor that a
  // page stylesheet assigns to the element itself marks those controls.
  let pointerSelector = '';
  const sheetCount = document.styleSheets.length;
  if (globalThis.__bloomPtrCache?.count === sheetCount) {
    pointerSelector = globalThis.__bloomPtrCache.selector;
  } else {
    const pointerRules = [];
    const collect = rules => {
      for (const rule of rules) {
        try { if (rule.cssRules) collect(rule.cssRules); } catch {}
        if (rule.selectorText && rule.style?.cursor === 'pointer') pointerRules.push(rule.selectorText);
      }
    };
    for (const sheet of document.styleSheets) { try { collect(sheet.cssRules); } catch {} }
    const valid = pointerRules.filter(s => { try { document.body.matches(s); return true; } catch { return false; } });
    pointerSelector = valid.join(',');
    globalThis.__bloomPtrCache = {count: sheetCount, selector: pointerSelector};
  }
  // Cross-origin stylesheets hide their rules, but computed styles remain
  // readable. Ignore children that only inherit their parent's pointer.
  const pointer = e => e.style.cursor === 'pointer' || (pointerSelector !== '' && e.matches(pointerSelector)) ||
    (styleOf(e).cursor === 'pointer' && (!e.parentElement || styleOf(e.parentElement).cursor !== 'pointer'));
  const slotted = e => [...e.querySelectorAll('slot')].flatMap(s => s.assignedNodes({flatten: true}))
    .map(n => n.nodeType === Node.TEXT_NODE ? n.textContent : n.innerText || '').join(' ');
  const textCache = new WeakMap();
  const text = e => {
    let t = textCache.get(e);
    if (t === undefined) {
      t = (e.innerText || slotted(e)).replace(/\s+/g, ' ').trim();
      textCache.set(e, t);
    }
    return t;
  };
  const field = e => e.matches('input,select,textarea');
  // Some sites caption a field with text beside it instead of a <label>: use
  // the text of the smallest wrapper holding only this field.
  const caption = e => {
    for (let a = e.parentElement, depth = 0; a && depth < 4; a = a.parentElement, depth++) {
      if (a.querySelectorAll('input,select,textarea').length > 1) return '';
      const around = text(a);
      if (around) return around.length <= 60 ? around : '';
    }
    return '';
  };
  // Logo buttons (card brands, banks) name themselves only in image text.
  const pictured = e => [...e.querySelectorAll('img[alt],[title]')].map(i => i.alt || i.title).filter(Boolean).join(' ');
  const namedBy = e => (e.getAttribute('aria-labelledby') || '').split(/\s+/).filter(Boolean)
    .map(id => { const node = e.getRootNode().getElementById(id); return node ? text(node) : ''; }).join(' ').trim();
  // Small icon-only clickable controls (e.g. passenger +/- steppers, calendar
  // next/prev arrows) often carry their meaning only in a CSS icon class, and
  // may contain only an icon-font PUA glyph or inherit cursor:pointer.
  const iconLabel = e => {
    const raw = text(e);
    const t = raw.replace(/[\uE000-\uF8FF\s]+/g, '');
    if (field(e) || e.children.length > 1) return '';
    if (t && !/^[+\-\u2212<>«»‹›×✕]$/.test(t)) return '';
    const p = e.parentElement;
    const pt = p ? text(p).replace(/[\uE000-\uF8FF\s]+/g, '') : '';
    if (!t && p && pt && pt.length <= 30 && p.children.length <= 2 && getComputedStyle(p).cursor === 'pointer') return '';
    const r = e.getBoundingClientRect();
    if (r.width === 0 || r.height === 0 || r.width > 64 || r.height > 64) return '';
    if (t) return t;
    const cls = [e, ...e.querySelectorAll('i,span,svg')].map(n => typeof n.className === 'string' ? n.className : (n.getAttribute?.('class') || '')).join(' ');
    const m = cls.match(/(?:^|[\s_-])(plus|add|increment|minus|sub|subtract|decrement|next|prev|previous|right|left|forward|back|more|less|up|down|mas|menos|arrow[-_](?:right|left|next|prev)|chevron[-_](?:right|left))(?=$|[\s_-])/i);
    if (m) return m[1].toLowerCase();
    const before = getComputedStyle(e, '::before').content;
    const after = getComputedStyle(e, '::after').content;
    const hasPseudo = (before && before !== 'none' && before !== 'normal' && before !== '""')
      || (after && after !== 'none' && after !== 'normal' && after !== '""');
    if (/^[\uE000-\uF8FF]+$/.test(raw) || (r.width <= 48 && r.height <= 48 && (hasPseudo || e.querySelector('svg')))) {
      return cls.split(/\s+/).find(c => /icon|btn|button|qty|pax|step|arrow|next|prev|plus|minus|more|less|chevron/i.test(c))
        || cls.split(/\s+/).find(Boolean) || 'icon';
    }
    return '';
  };
  const liveLabel = e => (namedBy(e) || e.getAttribute('aria-label') || (e.labels?.[0] && text(e.labels[0]))
    || (e.matches('input[type="button"],input[type="submit"],input[type="reset"]') ? e.value : '') || (field(e) ? '' : text(e).replace(/[\uE000-\uF8FF]+/g, '').trim()) || e.placeholder
    || (field(e) ? caption(e) || e.name : pictured(e)) || iconLabel(e) || '').replace(/\s+/g, ' ').trim();
  const labelCache = new WeakMap();
  const label = e => {
    let l = labelCache.get(e);
    if (l === undefined) {
      l = liveLabel(e);
      labelCache.set(e, l);
    }
    return l;
  };
  // Card and password values never leave the page.
  const secret = BLOOM_CARD_SECRET;
  // Actions use this same live classifier, including slotted labels and
  // captions beside numeric placeholders, before inserting any public text.
  const privateInput = e => secret(e, /^\d[\d\s]*$/.test(liveLabel(e)) ? caption(e) : liveLabel(e));
  globalThis.__bloomPrivateInput = privateInput;
  // The pay guard in act.js tests each label source shown here.
  globalThis.__bloomLabels = e => [liveLabel(e), (e.innerText || slotted(e)).replace(/\s+/g, ' ').trim(), pictured(e)];
  // Labels toggle their (often restyled and hidden) radio or checkbox.
  const control = e => e.matches(native) || (e.tagName === 'LABEL' && e.control);
  // Open web components contain ordinary controls outside document selectors.
  const allNodes = document.body.querySelectorAll('*');
  const fastSelector = native + ',label,[style*="cursor"]' + (pointerSelector !== '' ? ',' + pointerSelector : '');
  let scanNodes;
  if (allNodes.length > 1500) {
    // Large pages (e.g. search catalogs with 10k+ nodes): query interactive
    // selectors directly instead of running getComputedStyle on every span/div.
    const seen = new Set();
    scanNodes = [];
    const addRoot = root => {
      for (const e of root.querySelectorAll(fastSelector)) {
        if (!seen.has(e)) { seen.add(e); scanNodes.push(e); }
      }
      for (const e of root.querySelectorAll('*')) {
        if (e.shadowRoot) addRoot(e.shadowRoot);
      }
    };
    addRoot(document.body);
  } else {
    const descendants = root => [...root.querySelectorAll('*')].flatMap(e =>
      [e, ...(e.shadowRoot ? descendants(e.shadowRoot) : [])]);
    scanNodes = descendants(document.body);
  }
  const candidates = scanNodes.filter(e =>
    (control(e) || (pointer(e) && label(e)) || (styleOf(e).cursor === 'pointer' && iconLabel(e))) &&
    visible(e) && !e.disabled && e.getAttribute('aria-disabled') !== 'true' && e.type !== 'hidden');
  // A styled container around other controls is layout, not a control.
  // Retained earlier steps (for example, a seat map) can sit above the current
  // form. Give current and following controls room before those earlier nodes.
  const order = new Map(candidates.map((e, i) => [e, i]));
  // Mark containers once instead of comparing every pair of controls. Large
  // flight catalogs otherwise keep the renderer busy past the read timeout.
  const containers = new Set();
  for (const e of candidates)
    for (let parent = e.parentElement; parent; parent = parent.parentElement) containers.add(parent);
  const nativeControl = e => e.matches(nativeElements) || (e.tagName === 'LABEL' && Boolean(e.control));
  const nodes = candidates.filter(e => control(e) || !containers.has(e))
    .sort((a, b) => Number(a.getBoundingClientRect().bottom <= 0) - Number(b.getBoundingClientRect().bottom <= 0)
      // Dense pointer-based seat maps must leave room for native controls,
      // including labels that operate hidden native checkboxes and radios.
      || Number(nativeControl(b)) - Number(nativeControl(a)))
    .slice(0, 300)
    // Prioritize inclusion, not presentation: repeated passenger fields must
    // retain document order when focusing an input scrolls the page.
    .sort((a, b) => order.get(a) - order.get(b));
  // Repeated controls such as fare buttons or calendar days need their card
  // or month: the largest short block around the control.
  const context = e => {
    let found;
    for (let a = e.parentElement; a && a !== document.body; a = a.parentElement) {
      const around = text(a);
      if (around.length > 240) break;
      if (around !== label(e)) found = around;
    }
    return found;
  };
  globalThis.__bloomRefs = nodes;
  const checked = e => {
    const input = e.tagName === 'LABEL' ? e.control : e;
    return ['checkbox', 'radio'].includes(input?.type) ? input.checked : undefined;
  };
  const elements = nodes.map(e => ({
    role: e.tagName.toLowerCase(),
    label: label(e).slice(0, 520),
    context: context(e),
    type: e.type || null,
    // Numeric placeholders can hide the adjacent card-field caption.
    value: field(e) && e.type !== 'checkbox' && e.type !== 'radio' && !privateInput(e) ? String(e.value).slice(0, 520) : undefined,
    checked: checked(e),
    // Lets an agent read a document link without opening it. Like the page
    // url, the query and fragment, which can carry tokens, are left out.
    href: e.tagName === 'A' && /^https?:$/.test(e.protocol) ? e.origin + e.pathname : undefined,
    options: e.tagName === 'SELECT' ? [...e.options].map(o => ({value: o.value, label: o.text})) : undefined
  }));
  // Detect well-known smooth checkout platforms and obvious WAF/CAPTCHA blocks
  // so agents can proceed smoothly or hand off early without looping.
  const srcs = [...document.querySelectorAll('script[src],link[href]')].map(n => n.src || n.href || '');
  const host = location.hostname.toLowerCase();
  const platform = (globalThis.Shopify || host.endsWith('.myshopify.com') || srcs.some(u => u.includes('cdn.shopify.com')))
    ? 'shopify'
    : (host === 'checkout.stripe.com' || srcs.some(u => u.includes('js.stripe.com') || u.includes('checkout.stripe.com')))
      ? 'stripe'
      : (srcs.some(u => u.includes('woocommerce')))
        ? 'woocommerce'
        : null;
  const title = (document.title || '').trim();
  const bodyHead = (document.body?.innerText || '').slice(0, 1200);
  let cookie = '';
  try {
    cookie = document.cookie || '';
  } catch {}
  const blocked_reason = (/just a moment|attention required|verify you are human|checking your browser/i.test(title + ' ' + bodyHead)
    || Boolean(document.querySelector('iframe[src*="challenges.cloudflare.com"],#cf-wrapper,#challenge-running')))
    ? 'cloudflare_challenge'
    : (/client challenge/i.test(title) || cookie.includes('_fs_ch_'))
      ? 'fastly_challenge'
      : (/human verification|press\s*(?:&|and)\s*hold|device check|robot or human|enter the characters you see/i.test(title + ' ' + bodyHead)
        || Boolean(document.querySelector('#px-captcha,iframe[src*="captcha-delivery.com"]')))
        ? 'bot_challenge'
        : (/access denied|403 forbidden|406 not acceptable|request blocked|pardon our interruption/i.test(title + ' ' + bodyHead.slice(0, 300)))
          ? 'waf_blocked'
          : null;
  // Child frames are observed separately; their contents are never merged here.
  return {url: location.href === 'about:blank' ? 'about:blank' : location.origin + location.pathname,
    elements, large_page: document.body.innerText.length > 30000, platform, blocked_reason};
})()
