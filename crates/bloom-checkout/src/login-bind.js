(() => {
  // Structure only: the username box the agent named and the page's one
  // visible password box, both in the top document.
  if (window !== window.top) return {refused: 'the sign-in form is inside a frame'};
  const visible = e => e.isConnected && !e.disabled && e.getClientRects().length
    && getComputedStyle(e).visibility === 'visible';
  const named = index === null ? null : globalThis.__bloomRefs?.[index];
  const user = named?.tagName === 'LABEL' ? named.control : named;
  if (index !== null && (!user || user.ownerDocument !== document || user.tagName !== 'INPUT'
      || ['password', 'hidden', 'radio', 'checkbox', 'button', 'submit'].includes(user.type) || !visible(user)))
    return {refused: `${ref} is not a username box`};
  const passwords = [...document.querySelectorAll('input[type=password]')].filter(visible);
  if (passwords.length > 1 || (!passwords.length && !user)) return {};
  globalThis.__bloomLogin = {document, nonce, user, password: passwords[0] || null};
  return {origin: location.origin};
})()
