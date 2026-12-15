const screen = document.getElementById('screen');
const status = document.getElementById('status');
const pages = document.getElementById('pages');
let closed = false;
let approvalBusy = false;
let savedRequestBusy = false;
// Why the last saved-details request was refused; kept until the next one.
let savedNotice = '';
const sessionKey = 'bloom.checkout.session';
let session = '';
let frameUrl;
let reconnectFailures = 0;
// Saved-details controls appear only when the page has matching fields.
let hasRecords = false;
let hasCards = false;
document.getElementById('controls').disabled = true;
function privateFetch(path, options = {}) {
  return fetch(path, {...options, credentials:'omit', headers:{...options.headers,Authorization:`Bearer ${session}`}});
}
function closeView(message) {
  closed = true;
  document.title = 'Private checkout closed · Bloom';
  document.getElementById('heading').textContent = 'Private checkout closed';
  status.textContent = message;
  document.getElementById('controls').hidden = true;
  document.getElementById('controls').disabled = true;
  document.getElementById('saved-tools').hidden = true;
  document.getElementById('verdict-row').hidden = true;
  document.getElementById('task').hidden = true;
  document.getElementById('purpose').hidden = true;
  document.getElementById('saved-approval').removeAttribute('href');
  pages.replaceChildren();
  screen.hidden = true;
  screen.removeAttribute('src');
  if (frameUrl) { URL.revokeObjectURL(frameUrl); frameUrl = undefined; }
  localStorage.removeItem(sessionKey);
}
screen.hidden = true;
screen.addEventListener('load', () => { if (!closed) { screen.hidden = false; document.getElementById('controls').disabled = approvalBusy; } });
screen.addEventListener('error', () => {
  if (closed) return;
  screen.hidden = true;
  document.getElementById('controls').disabled = true;
  status.textContent = 'Browser image unavailable. Wait for reconnection; do not repeat a payment.';
});
pages.addEventListener('change',()=>act({action:'select_page',target:pages.value}));
// One action at a time, so keystrokes arrive in order.
let queue = Promise.resolve();
function act(action) {
  if (closed || approvalBusy || savedRequestBusy) return;
  queue = queue.then(async () => {
    if (closed) return;
    const response = await privateFetch('/action',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(action)});
    if (!response.ok) status.textContent = 'Action was not confirmed. Inspect the page before trying again.';
  }).catch(() => { if (!closed) status.textContent = 'Action was not confirmed. Inspect the page before trying again.'; });
}
// Typing straight onto the screen goes to the page's focused field.
const keys = new Set(['Tab','Enter','Backspace','Delete','Escape','ArrowDown','ArrowUp','ArrowLeft','ArrowRight']);
screen.addEventListener('keydown', event => {
  if (event.ctrlKey || event.metaKey || event.altKey) return;
  if (keys.has(event.key)) act({action:'key',key:event.key});
  else if (event.key.length === 1) act({action:'type',text:event.key});
  else return;
  event.preventDefault();
});
document.addEventListener('paste', event => {
  if (document.activeElement !== screen) return;
  event.preventDefault();const text=event.clipboardData.getData('text');if(text)act({action:'type',text});
});
screen.addEventListener('click', event => {
  screen.focus();
  const rect = screen.getBoundingClientRect();
  act({action:'click',x:(event.clientX-rect.left)*screen.naturalWidth/rect.width,y:(event.clientY-rect.top)*screen.naturalHeight/rect.height});
});
screen.addEventListener('wheel', event => {
  event.preventDefault();const rect=screen.getBoundingClientRect();
  act({action:'scroll',x:(event.clientX-rect.left)*screen.naturalWidth/rect.width,y:(event.clientY-rect.top)*screen.naturalHeight/rect.height,delta_y:Math.max(-3000,Math.min(3000,event.deltaY))});
},{passive:false});
let staySignedIn=false;
const stayCheckbox=document.getElementById('stay-signed-in');
stayCheckbox.addEventListener('change',()=>{
  staySignedIn=stayCheckbox.checked;
  act({action:'stay_signed_in',stay_signed_in:staySignedIn});
});
document.getElementById('finish').addEventListener('click',()=>act({action:'finish',stay_signed_in:staySignedIn}));
document.getElementById('verdict-confirmed').addEventListener('click',()=>{
  const code = document.getElementById('verdict-code').value.trim();
  act({action:'finish',stay_signed_in:staySignedIn,verdict:'confirmed',order_id:code || null});
});
document.getElementById('verdict-failed').addEventListener('click',()=>act({action:'finish',stay_signed_in:staySignedIn,verdict:'not_charged'}));
async function savedOptions() {
  const response = await privateFetch('/saved');
  if (!response.ok) return;
  const records = await response.json();
  for (const [id, list, key] of [
    ['saved-traveler', records.records, 'record_id'],
    ['saved-card', records.cards, 'card_id'],
  ]) {
    if (key === 'record_id') hasRecords = list.length > 0;
    else hasCards = list.length > 0;
    const select = document.getElementById(id);
    select.replaceChildren();
    for (const item of list) {
      const option = document.createElement('option');
      option.value = item[key];
      option.textContent = key === 'card_id' ? `${item.label} · ${item.brand} •••• ${item.last4}` : item.label;
      select.append(option);
    }
  }
}
async function useSaved(action) {
  if (closed || approvalBusy || savedRequestBusy) return;
  savedRequestBusy = true;
  approvalBusy = true;
  savedNotice = '';
  document.getElementById('controls').disabled = true;
  document.getElementById('saved-status').textContent = 'Preparing a fresh approval for this page…';
  try {
    await queue;
    const response = await privateFetch('/saved', {method:'POST',
      headers:{'Content-Type':'application/json'}, body:JSON.stringify(action)});
    if (!response.ok) {
      const reason = (await response.json().catch(() => ({}))).reason;
      throw Error(reason === 'receiving_origin_unreviewed'
        ? "This page's card fields are not from a known payment provider, so Bloom will not fill a saved card here. You can type the card yourself in this view. Your seller session is still open."
        : 'Check the page and any previous payment before trying again. Your seller session is still open.');
    }
    const result = await response.json();
    showSaved({busy:true, status:result});
    document.getElementById('unpaid-checked').checked = false;
  } catch (error) {
    approvalBusy = false;
    savedNotice = error.message;
    document.getElementById('saved-status').textContent = error.message;
  } finally { savedRequestBusy = false; }
}
function showSaved(saved) {
  const link = document.getElementById('saved-approval');
  approvalBusy = savedRequestBusy || !!saved?.busy;
  for (const id of ['fill-traveler','pay-saved','saved-traveler','saved-card','unpaid-checked']) {
    document.getElementById(id).disabled = approvalBusy;
  }
  if (!saved) { link.hidden = true; link.removeAttribute('href'); return; }
  const state = saved.status;
  link.hidden = !saved.busy || !state?.ceremony_url;
  if (!link.hidden) link.href = state.ceremony_url;
  else link.removeAttribute('href');
  document.getElementById('saved-status').textContent = saved.busy
    ? 'Approve or cancel in the review tab. This seller session stays open; page controls are paused.'
    : savedNotice || (state?.state === 'traveler_filled'
      ? 'Saved details filled. Check them on the seller page before continuing.'
      : state?.state === 'failed_before_release'
        ? 'No saved details were filled. Correct the page or request a new approval.'
        : 'The result is uncertain. Check the seller before attempting payment again.');
}
document.getElementById('fill-traveler').addEventListener('click', () => {
  const record_id = document.getElementById('saved-traveler').value;
  if (record_id) void useSaved({action:'record', record_id});
});
document.getElementById('pay-saved').addEventListener('click', () => {
  const card_id = document.getElementById('saved-card').value;
  const unpaid_checked = document.getElementById('unpaid-checked').checked;
  if (card_id && unpaid_checked) void useSaved({action:'pay',card_id,unpaid_checked});
  else document.getElementById('saved-status').textContent = 'Check that this order is not paid yet.';
});
// What each state means for the person watching, in plain words.
const describe = state => ({
  bundle_ready: 'Approved. Waiting for the agent to fill details and submit payment (valid up to 15 minutes).',
  submitted: 'Payment sent once. Waiting for the site to confirm it; do not click Pay again. Finish any bank or email check here.',
  needs_input: 'The site needs attention. A form error does not prove no charge. Check the merchant and your bank before attempting payment again.',
  booked: 'The site confirmed the booking.' + (state.outcome?.order_id ? ` Booking code: ${state.outcome.order_id}.` : ' The booking code is in the confirmation email.'),
  paid: 'Done: the site confirmed the purchase.' + (state.outcome?.order_id ? ` Order code: ${state.outcome.order_id}.` : ''),
  declined: 'The payment was declined. Bloom will not try again.',
  uncertain: 'Bloom could not confirm the result. Do not pay again yet: check your email and bank or card app first.',
  manual_required: 'Finish the payment yourself in this window.',
  human_control: "You're in control. The agent can't see this view.",
}[state.state] || state.state.replaceAll('_', ' '));
async function refresh() {
  try {
    const response=await privateFetch('/state');
    if (!response.ok) {
      if (![401,403,410].includes(response.status)) throw Error('View temporarily unavailable');
      closeView('Return to Bloom for the recorded outcome. Closing this view does not prove whether a payment succeeded. Do not pay again until you have checked.');
      return;
    }
    const state=await response.json();status.textContent=describe(state);
    reconnectFailures = 0;
    if (state.state === 'bundle_ready') {
      document.getElementById('heading').textContent = 'Waiting for checkout';
      document.getElementById('purpose').textContent = 'Keep this tab open in case your bank asks for a check. No extra passkey is needed.';
      document.getElementById('purpose').hidden = false;
      document.getElementById('task').hidden = true;
      document.getElementById('controls').hidden = true;
      document.querySelector('.window').hidden = true;
      screen.hidden = true;
      return;
    }
    document.getElementById('controls').hidden = false;
    document.getElementById('heading').textContent = 'Complete your checkout';
    document.getElementById('purpose').textContent = 'Finish a bank check or complete checkout here. Check the shop and total before paying.';
    document.getElementById('purpose').hidden = false;
    const savedActive = Boolean(state.saved?.busy || state.saved?.status);
    const showTraveler = hasRecords && (Boolean(state.has_form_fields) || savedActive);
    const showCard = hasCards && (Boolean(state.has_card_fields) || (savedActive && state.saved?.payment));
    document.getElementById('traveler-row').hidden = !showTraveler;
    document.getElementById('card-row').hidden = !showCard;
    document.getElementById('saved-tools').hidden = !state.can_use_saved || Boolean(state.signing_in) || (!showTraveler && !showCard);
    const canStay = Boolean(state.can_stay_signed_in) && !['submitted','booked','paid'].includes(state.state);
    staySignedIn = canStay && Boolean(state.stay_signed_in);
    document.getElementById('stay-row').hidden = !canStay;
    stayCheckbox.checked = staySignedIn;
    const stayNote = document.getElementById('stay-note');
    stayNote.hidden = !canStay;
    if (canStay) {
      stayCheckbox.nextSibling.textContent = ' Keep me signed in after closing';
      stayNote.textContent = state.human_control
        ? 'When you finish signing in, this view closes by itself. Check this first to stay signed in: the agent can then read and click account pages. Bloom blocks card and password fields and only the order buttons it recognises, so a payment method saved at this shop can still be charged.'
        : 'Do not save your card in the merchant app. Keeping the session signed in lets the agent act in your account, so only enable this if no payment method is saved there.';
    }
    document.getElementById('task').hidden = !state.agent_description;
    document.getElementById('task-text').textContent = state.agent_description || '';
    showSaved(state.saved);
    // Label and note follow the current state: a later Pay click must not
    // leave "Close without paying" on screen.
    const note = document.getElementById('note');
    const finishBtn = document.getElementById('finish');
    const showVerdict = !state.closed && (
      (!state.human_control && ['submitted','needs_input','manual_required','uncertain'].includes(state.state)) ||
      Boolean(state.resolving)
    );
    document.getElementById('verdict-row').hidden = !showVerdict;
    document.getElementById('verdict-failed').hidden = !Boolean(state.resolving);
    finishBtn.classList.toggle('primary', !showVerdict);
    finishBtn.textContent = showVerdict ? 'Close (unsure)' : 'Close';
    note.textContent = state.state==='needs_input'
      ? 'A form error does not prove no payment was sent. Check the merchant and your bank before paying again.'
      : showVerdict
        ? 'Confirm what you see on the page, or close as unsure to keep this shop locked until you check your bank.'
        : 'Closing before the site confirms leaves the result unknown. Check your email and bank before paying again.';
    note.hidden = false;
    if(state.state==='human_control' || (state.human_control && state.state==='uncertain')){
      status.textContent="You're in control. The agent can't see this view.";
      document.getElementById('heading').textContent="Your turn in Bloom's browser";
      document.getElementById('purpose').hidden=true;
      finishBtn.textContent = showVerdict ? 'Done (unsure)' : 'Done';
      note.hidden=!showVerdict;
    }
    if(state.closed) {
      closeView(describe(state) + ' You can close this tab and return to Bloom.');
      try { window.close(); } catch (_) {}
      return;
    }
    // An opaque origin ("null") is a blank or error tab, not a site.
    pages.replaceChildren(...state.pages.map(page=>{const option=document.createElement('option');option.value=page.target;option.textContent=page.origin==='null'?'Blank page':page.origin;option.selected=page.target===state.selected_page;return option;}));
    const blankPage = state.pages.find(page=>page.target===state.selected_page)?.origin==='null';
    const win = document.querySelector('.window');
    if (blankPage) {
      // Never show an empty black about:blank frame. When resolving a prior
      // payment after a restart, show the verdict controls directly.
      win.hidden = true;
      screen.hidden = true;
      document.getElementById('controls').disabled = approvalBusy;
      if (!state.resolving) status.textContent='This tab has no site open. Click Done and ask the agent to open the site, then start again.';
    } else {
      win.hidden = false;
      const frame = await privateFetch('/frame');
      if (!frame.ok) throw Error('Browser image unavailable');
      if (frame.ok && !closed) {
        const previous = frameUrl;
        frameUrl = URL.createObjectURL(await frame.blob());
        screen.src = frameUrl;
        if (previous) URL.revokeObjectURL(previous);
      }
    }
  } catch (_) {
    reconnectFailures += 1;
    screen.hidden = true;
    document.getElementById('controls').disabled = true;
    status.textContent = reconnectFailures >= 10
      ? 'Connection lost. If Bloom restarted, close this tab and check Bloom for the recorded outcome; do not repeat a payment.'
      : 'Connection lost. Reconnecting; do not repeat a payment.';
  } finally { if (!closed) setTimeout(refresh, reconnectFailures >= 10 ? 5000 : 300); }
}
async function openView() {
  try {
    session = localStorage.getItem(sessionKey) || '';
    const bootstrap = new URLSearchParams(location.search).get('token');
    if (bootstrap) {
      const response = await privateFetch('/claim',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({token:bootstrap})});
      if (!response.ok) throw Error('Approval access unavailable');
      session = (await response.json()).session;
      localStorage.setItem(sessionKey,session);
      history.replaceState(null,'','/view');
    }
    if (!session) throw Error('Approval access unavailable');
    await savedOptions().catch(() => {});
    await refresh();
  } catch (_) {
    closeView('Private access is unavailable. Reopen the approval link in the browser you used to approve. Do not request another payment.');
  }
}
openView();
