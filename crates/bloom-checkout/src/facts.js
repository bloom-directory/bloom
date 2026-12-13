(async () => {
  // Read the one amount labelled as the total. Labels and number formats cover
  // the main European and American checkout languages; anything unclear
  // returns null so the human finishes in the private view.
  const isoCodes = new Set(Intl.supportedValuesOf('currency'));
  const symbols = [['US$','USD'],['U$S','USD'],['USD$','USD'],['HK$','HKD'],['₺','TRY'],['Türk Lirası','TRY'],['Norske kroner','NOK'],['Forint','HUF'],['Ft','HUF'],['R$','BRL'],['CA$','CAD'],['C$','CAD'],['MX$','MXN'],['AR$','ARS'],
    ['CLP$','CLP'],['COL$','COP'],['$U','UYU'],['S/.','PEN'],['S/','PEN'],['SFr.','CHF'],['SFr','CHF'],['Fr.','CHF'],['zł','PLN'],['€','EUR'],['£','GBP'],['$','$']];
  // Every other currency's own sign, from the browser's currency data. A sign
  // that several currencies use (¥, kr, $) stands for that set: the page's
  // declared currency or region must then choose one.
  const shared = new Map([['$', new Set(['USD','CAD','MXN','ARS','CLP','COP','UYU','AUD','NZD','SGD','HKD'])]]);
  const signs = new Map();
  for (const code of isoCodes) {
    const sign = new Intl.NumberFormat('en', {style:'currency',currency:code,currencyDisplay:'narrowSymbol'})
      .formatToParts(1).find(part => part.type === 'currency').value;
    if (sign === '$') shared.get('$').add(code);
    else if (sign !== code && !symbols.some(([known]) => known === sign)) signs.set(sign, [...(signs.get(sign) || []), code]);
  }
  for (const [sign, codes] of signs) {
    if (codes.length > 1) shared.set(sign, new Set(codes));
    symbols.push([sign, codes.length > 1 ? sign : codes[0]]);
  }
  // A sign made of letters (kr, Rp) counts only as a whole word.
  const extra = [...signs.keys()].sort((a, b) => b.length - a.length)
    .map(sign => { const escaped = sign.replace(/[.*+?^${}()|[\]\\\/]/g, '\\$&');
      return /^\p{L}/u.test(sign) ? `(?<!\\p{L})${escaped}(?!\\p{L})` : escaped; });
  const currencyToken = new RegExp('US\\$|U\\$S|USD\\$|HK\\$|₺|Türk Lirası|Norske kroner|Forint|Ft|R\\$|CA\\$|C\\$|MX\\$|AR\\$|CLP\\$|COL\\$|\\$U|S\\/\\.?|SFr\\.?|Fr\\.|zł|'
    + extra.join('|') + '|[€£$]|(?<!\\p{L})[A-Z]{3}(?!\\p{L})', 'gu');
  // Words the agent copied from this page, in any language.
  const words = BLOOM_PAGE_WORDS;
  const same = (a, b) => a.replace(/\s+/g, ' ').trim().toLowerCase() === b.replace(/\s+/g, ' ').trim().toLowerCase();
  // Zalando renders "Gesamtsumme" and "inkl. MwSt." with no space between.
  const label = /^(precio total final|montant à payer|importo totale|precio total|total a pagar|total final|gesamtsumme\s*inkl\.\s*mwst\.|total à payer|importe total|montant total|total payment due|total amount due|total amount|total to pay|amount to pay|zu zahlender betrag|ödenecek miktar|số tiền cần thanh toán|tổng cộng|beløp å betale|fizetendő összeg|paying|gesamtbetrag|totaalbedrag|grand total|order total|monto total|valor total|gesamtsumme|gesamtpreis|amount due|te betalen|do zapłaty|total due|total ttc|endbetrag|zu zahlen|totale|gesamt|totaal|total|summe|razem|suma)(?![\p{L}\p{N}])/iu;
  const quoted = words.total_label
    ? new RegExp('^' + words.total_label.trim().replace(/[.*+?^${}()|[\]\\\/]/g, '\\$&').replace(/\s+/g, '\\s+') + '(?![\\p{L}\\p{N}])', 'iu') : null;
  // An amount line holds only currency marks, digits, separators and spacing.
  const amountOnly = line => !/\p{L}/u.test(line.replace(/\([^)]*\)/g, '').replace(currencyToken, ''));
  const declared = () => {
    const codes = new Set([...document.querySelectorAll('[itemprop=priceCurrency],meta[property="og:price:currency"],meta[property="product:price:currency"]')]
      .map(e => (e.getAttribute('content') || e.textContent).trim().toUpperCase()));
    for (const script of document.querySelectorAll('script[type="application/ld+json"]')) {
      for (const match of script.textContent.matchAll(/"priceCurrency"\s*:\s*"([A-Za-z]{3})"/g)) codes.add(match[1].toUpperCase());
    }
    // Ovago states the currency separately from its bare-dollar total.
    for (const match of document.body.innerText.matchAll(/^Prices quoted in ([A-Z]{3}) incl\. taxes and fees[ \t]*$/gm)) codes.add(match[1]);
    return codes;
  };
  const sharedCurrency = sign => {
    const codes = declared();
    // Conflicting or invalid declarations must not fall back to language.
    if (codes.size) return codes.size === 1 && shared.get(sign).has([...codes][0]) ? [...codes][0] : null;
    // A shared sign otherwise follows the page language's region (es-AR,
    // en-US, ...): a currency code starts with its country's code. Only "$"
    // needs the region written out; "en" alone does not say which dollar.
    let region = (document.documentElement.lang || '').split('-')[1]?.toUpperCase();
    try { if (sign !== '$') region ||= new Intl.Locale(document.documentElement.lang).maximize().region; } catch {}
    return [...shared.get(sign)].find(code => code.slice(0, 2) === region) || null;
  };
  const minorUnits = (number, code) => {
    if (!isoCodes.has(code)) return null;
    // ISO 4217 minor units (SIX list, 2026-09-17), not CLDR display digits.
    const scale = ({
      BIF:0,CLP:0,DJF:0,GNF:0,ISK:0,JPY:0,KMF:0,KRW:0,PYG:0,RWF:0,UGX:0,UYI:0,VND:0,VUV:0,XAF:0,XOF:0,XPF:0,
      BHD:3,IQD:3,JOD:3,KWD:3,LYD:3,OMR:3,TND:3,
      CLF:4,UYW:4,
    })[code] ?? 2;
    let whole = number, fraction = '';
    const last = number.search(/[.,][^.,]*$/);
    const tail = last >= 0 ? number.slice(last + 1) : '';
    const head = last >= 0 ? number.slice(0, last) : number;
    // A final '.' or ',' followed by 1..scale digits is decimal; three digits
    // are always grouping for currencies with fewer than three decimals. For
    // three-decimal currencies a three-digit tail is decimal when the whole
    // part groups with a different separator ("IQD 1,250.125"); a lone
    // separator ("KWD 1.234") stays ambiguous and finishes in the private view.
    const unambiguous = tail.length === 3 && scale >= 3
      && /[.,'\u2019 ]/.test(head) && !head.includes(number[last]);
    if (last >= 0 && /^\d+$/.test(tail) && (tail.length <= scale && tail.length !== 3 || unambiguous)) {
      whole = head; fraction = tail;
    } else if (scale >= 3 && last >= 0) return null;
    const grouping = [...new Set(whole.replace(/\d/g, ''))];
    if (grouping.length > 1 || (fraction && grouping[0] === number[last])) return null;
    if (grouping.length === 1 && !new RegExp(`^\\d{1,3}(?:[${grouping[0]}]\\d{3})+$`).test(whole)) return null;
    const minor = Number(whole.replace(/\D/g, '')) * 10 ** scale + Number(fraction.padEnd(scale, '0') || 0);
    return Number.isSafeInteger(minor) && minor >= 0 ? minor : null;
  };
  const parseAmount = segment => {
    segment = segment.replace(/(\d)[.,][–-]+/g, '$1');
    const numbers = segment.match(/\d{1,3}(?:[.,'’\u00a0\u202f ]\d{3})+(?:[.,]\d+)?|\d+(?:[.,]\d+)?/g) || [];
    if (numbers.length !== 1) return null;
    const marks = [...segment.matchAll(currencyToken)].map(m => m[0]);
    const codes = new Set(marks.map(mark => symbols.find(([symbol]) => symbol === mark)?.[1] ?? (isoCodes.has(mark) ? mark : null)));
    codes.delete(null);
    const open = [...codes].filter(code => shared.has(code));
    const iso = [...codes].filter(code => !shared.has(code));
    if (iso.length > 1 || open.length > 1 || (open.length && iso.length && !shared.get(open[0]).has(iso[0]))) return null;
    const currency = iso[0] || (open.length ? sharedCurrency(open[0]) : null);
    if (!currency) return null;
    const total = minorUnits(numbers[0].replace(/[\u00a0\u202f ]/g, ' '), currency);
    return total === null ? null : {total, currency};
  };
  let totalRefusal = 'total_or_currency';
  // innerText keeps text the person cannot see: transparent, zero-size, or
  // struck through (an old price above the new one). `seen` drops every line
  // that is only such text. A line that also appears as visible text cannot
  // be told apart; it is `unclear`, and a total that needs it is not read.
  let unclear = new Set();
  const seen = lines => {
    const boxed = e => { while (e !== document.body && getComputedStyle(e).display === 'contents') e = e.parentElement; return e; };
    const shown = (e, opacity) => boxed(e).checkVisibility({opacityProperty:opacity});
    const struck = e => { for (; e && e !== document.body; e = e.parentElement) if (getComputedStyle(e).textDecorationLine.includes('line-through')) return e; };
    const hidden = new Set();
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let node; (node = walker.nextNode());) {
      let e = node.parentElement;
      const range = document.createRange();
      range.selectNodeContents(node);
      const rect = range.getBoundingClientRect();
      // innerText already omits text that is not rendered at all.
      if (!node.data.trim() || !range.getClientRects().length || !shown(e, false) || getComputedStyle(e).visibility !== 'visible') continue;
      const old = struck(e);
      if (!old && shown(e, true) && rect.width && rect.height) continue;
      while (!old && e.parentElement !== document.body && !shown(e.parentElement, true)) e = e.parentElement;
      hidden.add(old || e);
    }
    const count = new Map();
    for (const e of hidden) for (const line of clean(e.innerText).split('\n').map(line => line.trim()).filter(Boolean))
      count.set(line, (count.get(line) || 0) + 1);
    const all = line => lines.filter(other => other === line).length;
    unclear = new Set([...count.keys()].filter(line => all(line) > count.get(line)));
    return lines.filter(line => !count.has(line) || unclear.has(line));
  };
  const money = new RegExp(`(?:${currencyToken.source})\\s*\\d[\\d.,'’\\u00a0\\u202f ]*|\\d[\\d.,'’\\u00a0\\u202f ]*\\s*(?:${currencyToken.source})`, 'gu');
  const pageTotal = lines => {
    // A converted display total is not the charge. Gotogate labels the actual
    // charge separately; unclear or conflicting charge labels stay manual.
    const chargeLabel = /^el precio se cobrar[aá] en(?![\p{L}\p{N}])/iu;
    const amountLabel = lines.some(line => chargeLabel.test(line)) ? chargeLabel : label;
    const amounts = [];
    let sawTotalWithoutAmount = false;
    let usedQuoted = false;
    for (let i = 0; i < lines.length; i++) {
      const builtIn = lines[i].match(amountLabel);
      const match = builtIn || (amountLabel === label && quoted && lines[i].match(quoted));
      if (!match) continue;
      if (!builtIn) usedQuoted = true;
      if (unclear.has(lines[i])) return null;
      const rawRest = lines[i].slice(match[0].length);
      const parens = [...rawRest.matchAll(/\(([^)]*)\)/g)].map(m => m[1]);
      if (parens.some(p => /\b(excl\.?|excluding|before\s+tax|sin\s+iva|ohne\s+mwst|hors\s+taxe)\b/i.test(p))) {
        totalRefusal = 'conflicting_totals';
        return null;
      }
      const parenCurrencies = parens.flatMap(p => [...p.matchAll(new RegExp(currencyToken.source, 'g'))].map(m => m[0]));
      const rest = rawRest.replace(/\([^)]*\)/g, '').replace(/^[\s:]+/, '');
      // A price-breakdown heading has no amount of its own. Keep the actual
      // labelled totals below it, including their disagreement checks.
      if (!rest && ((/^total amount\s*:?$/i.test(lines[i]) && /^subtotal/i.test(lines[i + 1] || '')) ||
          (/^gesamtsumme\s*:?$/i.test(lines[i]) && /^zwischensumme/i.test(lines[i + 1] || '')))) continue;
      if (!amountOnly(rest)) {
        if (!/\b(savings?|saved|discount|descuento|rabatt|remise|risparmio)\b/i.test(rest)) {
          const inlineMoney = [...rest.matchAll(money)].map(m => parseAmount(parenCurrencies.length ? `${parenCurrencies[0]} ${m[0]}` : m[0])).filter(Boolean);
          if (inlineMoney.length) {
            amounts.push(...inlineMoney);
          } else if (i + 1 < lines.length && amountOnly(lines[i + 1]) && /\d/.test(lines[i + 1])) {
            const nextAmt = parseAmount(parenCurrencies.length ? `${parenCurrencies[0]} ${lines[i + 1]}` : lines[i + 1]);
            if (nextAmt) amounts.push(nextAmt);
          }
        }
        continue;
      }
      const segment = [rest];
      // Take the amount from the next lines, then at most one currency line
      // after it (JetSMART: "Total", ":", "$371.805,17", "ARS").
      for (let j = i + 1; j < Math.min(lines.length, i + 4) && amountOnly(lines[j]); j++) {
        if (unclear.has(lines[j])) return null;
        const priced = /\d/.test(segment.join(' '));
        if (priced && /\d/.test(lines[j])) break;
        segment.push(lines[j]);
        if (priced) break;
      }
      if (/\d/.test(segment.join(' ')) === false) {
        if (rest) { totalRefusal = 'total_without_amount'; return null; }
        sawTotalWithoutAmount = true;
        continue;
      }
      const joined = segment.join(' ');
      const amount = parseAmount(parenCurrencies.length ? `${parenCurrencies[0]} ${joined}` : joined);
      if (!amount) return null;
      amounts.push(amount);
    }
    if (!amounts.length) { totalRefusal = sawTotalWithoutAmount ? 'total_without_amount' : 'total_not_found'; return null; }
    if (amounts.some(a => a.total !== amounts[0].total || a.currency !== amounts[0].currency)) { totalRefusal = 'conflicting_totals'; return null; }
    // A quoted label is supplied by the agent and may name a subtotal. Accept
    // it only when no visible amount in the same currency on the page is larger.
    if (usedQuoted) {
      for (let i = 0; i < lines.length; i++) {
        for (const m of lines[i].matchAll(money)) {
          const other = parseAmount(m[0]);
          if (other && other.currency === amounts[0].currency && other.total > amounts[0].total) {
            totalRefusal = 'conflicting_totals';
            return null;
          }
        }
        if (i + 1 < lines.length && amountOnly(lines[i]) && amountOnly(lines[i + 1])) {
          const other = parseAmount(`${lines[i]} ${lines[i + 1]}`);
          if (other && other.currency === amounts[0].currency && other.total > amounts[0].total) {
            totalRefusal = 'conflicting_totals';
            return null;
          }
        }
      }
    }
    return amounts[0];
  };
  const visible = e => e.getClientRects().length && e.checkVisibility({opacityProperty:true,visibilityProperty:true});
  const cardSecret = BLOOM_CARD_SECRET;
  // YouTube prints "$8.99\u200b/month": a zero-width space between the amount
  // and its period. These characters are invisible to the reader, carry no
  // meaning, and are not whitespace to a regular expression, so they come
  // out before anything is matched against the page.
  const clean = text => text.replace(/[\u00ad\u200b-\u200d\u2060\ufeff]/g, '');
  let text = clean(document.body.innerText);
  const controls = [...document.querySelectorAll('button,input[type=submit],input[type=button],a,[role=button]')].filter(visible);
  // The one final payment button, in the main checkout languages (observed on
  // Shopify de/fr/es/pt/it/en checkouts, common shop systems, and Booking.com,
  // Ryanair and Airbnb final pages, 2026-10-11). Labels may use non-breaking spaces.
  // A newsletter/SMS signup can share the checkout form. Exclude it only
  // when a small contact-only block explicitly identifies marketing consent.
  // Another payment control or any card/other field keeps the block ambiguous.
  const marketing = new Set();
  const marketingButtons = new Set();
  for (const button of controls) {
    if (!/^subscribe\s*\*?$/i.test((button.innerText || button.value || '').trim())) continue;
    for (let block = button.parentElement, depth = 0; block && block !== document.body && depth < 6; block = block.parentElement, depth++) {
      const words = clean(block.innerText || '');
      if (words.length > 2000) break;
      if (!/\bnewsletter\b|\bmarketing\s+(?:sms|emails?|text)|\btext offers\b/i.test(words)) continue;
      const fields = [...block.querySelectorAll('input,select,textarea,iframe')].filter(e => {
        // Mail signup forms use an offscreen text trap for bots. It is not a
        // customer field only when both keyboard and assistive access are off.
        // Any card-like field, visible text field or focusable input still counts.
        const trap = e.tagName === 'INPUT' && e.type === 'text' && e.tabIndex === -1
          && e.closest('[aria-hidden="true"]') && e.getBoundingClientRect().right < 0
          && !cardSecret(e, e.labels?.[0]?.innerText);
        return !trap;
      });
      if (!fields.some(e => ['email','tel'].includes(e.type)) || fields.some(e =>
        e.tagName !== 'INPUT' || !['email','tel','checkbox','hidden','submit','button'].includes(e.type))) continue;
      if (controls.some(e => e !== button && block.contains(e) && BLOOM_PAY_WORDS.test((e.innerText || e.value || '').trim()))) continue;
      marketing.add(block); marketingButtons.add(button); break;
    }
  }
  // "Recurring marketing SMS" is not a recurring charge. Keep those consent
  // terms out of the charge reader, while retaining payment terms elsewhere.
  for (const block of marketing) text = text.replace(clean(block.innerText), '');
  const cardForms = new Set([...document.querySelectorAll('input,iframe')].filter(e => {
    const rect = e.getBoundingClientRect();
    if (!visible(e) || !rect.width || !rect.height) return false;
    if ((e.autocomplete || '').split(/\s+/).some(token => token.startsWith('cc-'))) return true;
    try { return e.tagName === 'IFRAME' && new URL(e.src).origin === 'https://checkout.pci.shopifyinc.com'; }
    catch { return false; }
  }).map(e => e.form || e.closest('form')));
  const cardForm = cardForms.size === 1 ? [...cardForms][0] : null;
  let pay = controls.filter(e => {
    const name = (e.innerText || e.value || '').replace(/\s+/g, ' ').trim();
    // Checkout extensions can offer a subscription upgrade outside the card
    // form. A non-submit button there is not that form's payment control.
    // Keep priced offers, submit buttons and every explicit Pay/Buy ambiguous.
    if (cardForm && e.type === 'button' && !e.form && !cardForm.contains(e)
        && /^subscribe\b/i.test(name) && !/[\d€£$]/.test(name)) return false;
    return !marketingButtons.has(e) && BLOOM_PAY_WORDS.test(name);
  });
  // Multi-step Shopify checkouts repeat the same native form submission at
  // the top and bottom. They are one action only when the form, submit
  // payload, destination, label and inline handler all agree.
  // No button with a known label: take the one whose label the agent quoted.
  if (!pay.length && words.pay_label) pay = controls.filter(e => !marketingButtons.has(e)
    && [e.innerText, e.value, e.getAttribute('aria-label')].some(name => name && same(name, words.pay_label)));
  const firstPay = pay[0];
  const submitIdentity = e => JSON.stringify([
    (e.innerText || e.value || '').replace(/\s+/g, ' ').trim(),
    e.formAction, e.formMethod, e.name, e.value, e.getAttribute('onclick')
  ]);
  const repeatedSubmit = firstPay?.form && firstPay.type === 'submit'
    && pay.every(e => e.form === firstPay.form && e.type === 'submit'
      && submitIdentity(e) === submitIdentity(firstPay));
  if (pay.length !== 1 && !repeatedSubmit) return {refusal:pay.length ? 'pay_control_ambiguous' : 'pay_control_missing'};
  // Test fixtures declare their total; a merchant page never chooses its own.
  const fixture = BLOOM_FIXTURE_TOTALS && ['localhost', '127.0.0.1'].includes(location.hostname);
  const explicit = fixture ? [...document.querySelectorAll('[data-bloom-total-minor][data-bloom-currency]')].filter(visible) : [];
  let total, currency;
  let processorRecurring = null;
  if (location.origin === 'https://buy.stripe.com') {
    const processor = globalThis.__bloomHostedStripeFacts;
    const displayed = [...document.querySelectorAll('.CurrencyAmount')].filter(visible);
    // Stripe can repeat the same price in its summary and submit area. Every
    // visible price must agree with the bound processor amount and currency.
    // Appending the processor code resolves a bare "$", but conflicting
    // currency marks (including adaptive local pricing) still fail closed.
    if (!processor || !displayed.length || displayed.some(e => {
      const amount = parseAmount(`${e.textContent} ${processor.currency}`);
      return !amount || amount.total !== processor.total_minor || amount.currency !== processor.currency;
    })) return null;
    total=processor.total_minor;currency=processor.currency;processorRecurring=processor.recurring;
  } else if (location.origin === 'https://js.stripe.com' && location.pathname === '/v3/embedded-checkout-inner.html') {
    // Observed bootstrap: read facts without submitting card data or a payment.
    const url = new URL(location.href);
    const session = url.searchParams.get('checkoutSessionId');
    const key = url.searchParams.get('publishableKey');
    if (!/^cs_(test|live)_[A-Za-z0-9]+$/.test(session || '') || !/^pk_(test|live)_[A-Za-z0-9]+$/.test(key || '')) return null;
    const response = await fetch(`https://api.stripe.com/v1/payment_pages/${session}/init`, {
      method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},
      body:new URLSearchParams({key,browser_locale:navigator.language,browser_timezone:Intl.DateTimeFormat().resolvedOptions().timeZone}),
      signal:AbortSignal.timeout(5000)
    });
    if (!response.ok) return null;
    const page = await response.json();
    if (!['payment','subscription'].includes(page.mode)) return null;
    total = page.total_summary?.due; currency = page.currency?.toUpperCase();
    const displayed = document.querySelector('[data-testid="product-summary-total-amount"] .CurrencyAmount');
    if (!displayed || displayed.textContent.replace(/\D/g,'').replace(/^0+(?=\d)/,'') !== String(total)) return null;
    processorRecurring = page.mode === 'subscription';
  } else if (explicit.length === 1) {
    total = Number(explicit[0].dataset.bloomTotalMinor); currency = explicit[0].dataset.bloomCurrency;
  } else {
    const found = pageTotal(seen(text.split('\n').map(line => line.trim()).filter(Boolean)));
    if (!found) return {refusal:totalRefusal};
    ({total,currency} = found);
  }
  const selectors = [...document.querySelectorAll('select')].filter(e => visible(e) && /installment|cuotas?|parcelas?/i.test([e.name,e.id,e.labels?.[0]?.innerText].join(' ')));
  const installmentInputs = [...document.querySelectorAll('input')].filter(e => visible(e) && e.type !== 'hidden'
    && /installment|cuotas?|parcelas?/i.test([e.name,e.id,e.placeholder,e.getAttribute('aria-label'),e.labels?.[0]?.innerText].join(' '))
    && /^\d+\s*(?:x\b|installments?\b|cuotas?\b|parcelas?\b|$)/i.test((e.value || '').trim()));
  const selectedInstallments = [...text.matchAll(/\b(?:you selected|selected|seleccionaste|seleccionado|seleccionada|escolheu)\s+(\d+)\s*(?:x|installments?|cuotas?|parcelas?)\b/giu)]
    .map(match => Number(match[1]));
  const selectedCounts = new Set(selectedInstallments);
  const singleOneInstallment = /\b1\s*(?:x\s*[\$A-Z]|cuota\b|installment\b|parcela\b)/i.test(text)
    && !/\b(?:[2-9]|[1-9]\d)\s*(?:x\b|cuotas?\b|installments?\b|parcelas?\b)/i.test(text);
  const shopifyCard = /^\/checkouts\/cn\/[A-Za-z0-9]+\//.test(location.pathname)
    && [...document.querySelectorAll('iframe')].some(e => {
      try {return new URL(e.src).origin === 'https://checkout.pci.shopifyinc.com';} catch {return false;}
    })
    && document.querySelector('input#basic-creditCards[name=basic]')?.checked === true
    && [...document.querySelectorAll('input[name=basic]:checked')].length === 1;
  let installments = 1;
  if (selectors.length > 1 || installmentInputs.length > 1 || selectedCounts.size > 1) return {refusal:'installment_choice'};
  if (selectors.length === 1) {
    const match = selectors[0].selectedOptions[0]?.text.match(/^(\d+)\s*(?:x|installments?|cuotas?|parcelas?)\b/i);
    if (!match) return {refusal:'installment_choice'};
    installments = Number(match[1]);
  } else if (installmentInputs.length === 1) {
    installments = Number(installmentInputs[0].value.trim().match(/^(\d+)/)[1]);
  } else if (selectedCounts.size === 1) {
    installments = [...selectedCounts][0];
  } else if ((/installments?|cuotas?|parcelas?|delbetalning|avbetalning|afbetaling|termijnen|raty|ratach|할부|ผ่อนชำระ/i.test(text) || /分割|\d+\s*回払い|分期/.test(text)) && !shopifyCard) return {refusal:'installment_choice'};
  // The words a checkout uses to say it recurs, in the languages the rest of
  // this reader already covers plus common languages reached via quoted labels.
  const recurringWords = /(?<![\p{L}\p{N}])(subscriptions?|recurring|auto(?:matic(?:ally)?)?[\s-]*renew(?:s|al|ing)?|renews|monthly|annually|yearly|weekly|quarterly|fortnightly|biweekly|memberships?|billed\s+(?:every|quarterly|annually|yearly|monthly|weekly)|(?:every|alle|tous\s+les|cada)\s+\d+\s+(?:days?|weeks?|months?|years?|tage?|wochen?|monate?|jahre?|jours?|semaines?|mois|ans?|d[ií]as?|semanas?|mes(?:es)?|a[ñn]os?)|per\s+quarter|suscripci[oó]n|abonnements?|abonament|abbonamento|assinatura|mensual(?:idad)?|mensuel(?:le)?|mensile|monatlich|j[äa]hrlich|anual|annuel(?:le)?|annuale|prenumeration(?:er)?|m[åa]nad(?:svis)?|m[åa]nedlig|[åa]rlig(?:en)?|f[öo]rnyas|fornyes|maandelijks|jaarlijks|verlengt|subskrypcj[aęi]|odnawia|miesi[ęe]czn\w*|roczn\w*)(?![\p{L}\p{N}])/iu.test(text) || /verl[äa]ngert sich automatisch/iu.test(text) || /\/\s*\d+\s*(?:days?|weeks?|months?|years?|mo|yr)(?![\p{L}\p{N}])/iu.test(text) || /\/\s*(?:m[åa]n(?:ad)?|[åa]r)(?![\p{L}\p{N}])/iu.test(text) || /月額|年額|定期(?:購入|便|課金)?|自動更新|サブスク|毎月|毎週|毎年|订阅|訂閱|自动续费|自動續費|구독|정기|매월|매년|자동\s*갱신|รายเดือน|รายปี|ต่ออายุอัตโนมัติ/.test(text);
  // A trial price hides what a subscription really costs. Read the ongoing
  // price the page prints as "<amount> per <period>", and the day it starts
  // when the page writes a date no reader could take two ways. Anything less
  // clear stays unset: the review says only what the page is plain about.
  const periodWords = {month:'month',months:'month',monthly:'month',mo:'month',mes:'month',meses:'month',mensual:'month',monat:'month',monate:'month',monatlich:'month',mois:'month',mensuel:'month',mese:'month',mesi:'month',mensile:'month',
    year:'year',years:'year',yearly:'year',annually:'year',annual:'year',yr:'year','año':'year','años':'year',anual:'year',jahr:'year',jahre:'year','jährlich':'year',annuel:'year',anno:'year',anni:'year',annuale:'year',
    week:'week',weeks:'week',weekly:'week',semana:'week',semanal:'week',woche:'week','wöchentlich':'week',semaine:'week',settimana:'week',
    day:'day',days:'day',daily:'day','día':'day',dias:'day',diario:'day',tag:'day','täglich':'day',jour:'day',giorno:'day'};
  const period = new RegExp(`^\\s*(?:(?:\\/|per|every|each|a|an|al|por|pro|par|the|ogni)?\\s*(${Object.keys(periodWords).join('|')})|(?:\\/|par)\\s*(an))(?![\\p{L}\\p{N}])`, 'iu');
  const isNonRecurringPeriodicLine = line =>
    /\b(affirm|klarna|afterpay|clearpay|sezzle|zip|paypal\s+credit|starting\s+at|as\s+low\s+as|pay\s+in\s+\d)\b/i.test(line) ||
    (/\b(car|rental|hire|hotel|parking|night)\b/i.test(line) && /\b(?:per|\/)\s*day\b/i.test(line));
  const lineAt = index => {
    const start = text.lastIndexOf('\n', index) + 1;
    const end = text.indexOf('\n', index);
    return text.slice(start, end === -1 ? text.length : end);
  };
  const renewalPrice = () => {
    const found = new Map();
    for (const match of text.matchAll(money)) {
      if (isNonRecurringPeriodicLine(lineAt(match.index))) continue;
      const after = text.slice(match.index + match[0].length, match.index + match[0].length + 24);
      const unit = after.match(period);
      if (!unit) continue;
      const key = (unit[1] || '').toLowerCase();
      const normalizedPeriod = unit[2] ? 'year' : periodWords[key];
      const priced = parseAmount(match[0]);
      if (!priced || !priced.total || priced.currency !== currency) continue;
      found.set(`${priced.total}/${normalizedPeriod}`,
        {renewal_minor: priced.total, renewal_period: normalizedPeriod});
    }
    // Two different ongoing prices on one page is a plan chooser, not a fact.
    if (found.size !== 1) return null;
    const only = [...found.values()][0];
    // "$10/month, billed annually" quotes a monthly equivalent, not the actual
    // annual charge; refuse unless the renewal price uses the stated billing period.
    if (/\bbilled\s+(?:annually|yearly)\b/i.test(text) && only.renewal_period !== 'year') return null;
    if (/\bbilled\s+quarterly\b/i.test(text)) return null;
    return only;
  };
  // Any price followed by a billing period, or a "Subscribe" payment button,
  // marks the charge as recurring so it is never approved as one-time.
  const periodicPrice = [...text.matchAll(money)].some(match => {
    if (isNonRecurringPeriodicLine(lineAt(match.index))) return false;
    const after = text.slice(match.index + match[0].length, match.index + match[0].length + 24);
    return period.test(after);
  });
  const payLabel = (pay[0].innerText || pay[0].value || '').replace(/\s+/g, ' ').trim();
  const subscribePay = /\b(subscribe|suscrib(?:irse|ete|e)|s'abonner|abonnieren|abbonati|assinar)\b/iu.test(payLabel);
  const recurring = processorRecurring ?? (recurringWords || periodicPrice || subscribePay);
  const months = ['january','february','march','april','may','june','july','august','september','october','november','december'];
  const iso = (year, month, day) =>
    `${year}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
  const renewalDate = () => {
    const dates = new Set();
    const named = months.join('|');
    for (const sentence of text.split(/[.\n]/)) {
      if (!/\b(then|thereafter|starting|starts|start|begins|beginning|renews|renewal|first charge|next charge|after (?:the )?(?:trial|free)|danach|luego|despu[ée]s|ensuite|a partir del|à partir du|ab dem)\b/iu.test(sentence)) continue;
      for (const match of sentence.matchAll(/\b(\d{4})-(\d{2})-(\d{2})\b/g)) dates.add(iso(match[1], Number(match[2]), Number(match[3])));
      for (const match of sentence.matchAll(new RegExp(`\\b(\\d{1,2})(?:st|nd|rd|th)?\\s+(${named})\\w*,?\\s+(\\d{4})\\b`, 'gi')))
        dates.add(iso(match[3], months.indexOf(match[2].toLowerCase()) + 1, Number(match[1])));
      for (const match of sentence.matchAll(new RegExp(`\\b(${named})\\w*\\s+(\\d{1,2})(?:st|nd|rd|th)?,?\\s+(\\d{4})\\b`, 'gi')))
        dates.add(iso(match[3], months.indexOf(match[1].toLowerCase()) + 1, Number(match[2])));
      // 11/25/2026 and 25/11/2026 are the same day only because 25 cannot be
      // a month. 05/06/2026 could be either, so it is not a date here.
      for (const match of sentence.matchAll(/\b(\d{1,2})[\/.](\d{1,2})[\/.](\d{4})\b/g)) {
        const [first, second] = [Number(match[1]), Number(match[2])];
        if ((first > 12) === (second > 12)) continue;
        dates.add(first > 12 ? iso(match[3], second, first) : iso(match[3], first, second));
      }
    }
    return dates.size === 1 ? [...dates][0] : null;
  };
  let renewal = {};
  if (recurring) {
    const price = renewalPrice();
    if (price) {
      const starts = renewalDate();
      renewal = starts ? {...price, renewal_starts_on: starts} : price;
    }
  }
  // Nothing to charge today is only meaningful as a subscription that starts
  // later: the renewal terms are what the person would be approving. Without
  // them there is no amount on this page to approve at all.
  if (!total && !renewal.renewal_minor) { totalRefusal = 'total_not_found'; return {refusal: totalRefusal}; }
  // A subscription is approved for what it charges later. Without one clear
  // ongoing price and period, and the start date when nothing is due today,
  // the signed facts could not bind it; the person completes it privately.
  if (recurring && (!renewal.renewal_minor || (!total && !renewal.renewal_starts_on))) return {refusal: 'renewal_terms'};
  globalThis.__bloomPayButton = pay[0];
  return {origin:location.origin,payment_frame_origins:[],total_minor:total,currency,installments,recurring,...renewal};
})()
