(() => {
  // A saved password goes only into a visible password box on its saved site.
  const visible = e => e?.isConnected && !e.disabled && e.getClientRects().length
    && getComputedStyle(e).visibility === 'visible';
  if (location.origin !== origin) throw Error('origin changed');
  if (action === 'find_password') {
    const passwords = [...document.querySelectorAll('input[type=password]')].filter(visible);
    if (window !== window.top || passwords.length !== 1) return false;
    globalThis.__bloomLogin = {document, nonce, user: null, password: passwords[0]};
    return true;
  }
  const binding = globalThis.__bloomLogin;
  if (!binding || binding.document !== document || binding.nonce !== nonce) throw Error('page changed');
  const type = e => {
    const prototype = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    e.focus();
    prototype.set.call(e, text);
    e.dispatchEvent(new InputEvent('input', {bubbles: true, inputType: 'insertText'}));
    e.dispatchEvent(new Event('change', {bubbles: true}));
    return 'typed';
  };
  if (action === 'has_password') return visible(binding.password) && binding.password.type === 'password';
  if (action === 'username') {
    if (!binding.user) return 'skipped';
    if (!visible(binding.user) || binding.user.type === 'password') throw Error('username box changed');
    return type(binding.user);
  }
  if (action === 'password') {
    const e = binding.password;
    if (!visible(e) || e.type !== 'password') throw Error('password box changed');
    return type(e);
  }
  throw Error('unknown action');
})()
