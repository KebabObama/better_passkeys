// Isolated content script: relays WebAuthn requests from the page to the background
// and shows the Nova-styled prompts. Page content never gets access to the prompt DOM.
(() => {
  const CSS = `
    :host {
      all: initial;
      color-scheme: light dark;
      --bg: light-dark(#ffffff, #252428);
      --text: light-dark(#180e30, #f2f0f8);
      --muted: light-dark(#584a7d, #b6aad9);
      --accent: light-dark(#764edd, #b89cff);
      --accent-hover: light-dark(#5939a8, #d4c1ff);
      --on-accent: light-dark(#ffffff, #252428);
      --soft: light-dark(#f2f0f8, #312f33);
      --soft-hover: light-dark(#e7e1f8, #3f3e42);
      --border: color-mix(in srgb, var(--text) 16%, transparent);
      --danger: light-dark(#c52d4f, #ff8998);
      --overlay: light-dark(rgba(24, 14, 48, 0.35), rgba(0, 0, 0, 0.55));
      font: 14px/1.4 system-ui, -apple-system, 'Segoe UI', sans-serif;
      color: var(--text);
    }
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    .backdrop {
      position: fixed; inset: 0; display: grid; place-items: center; padding: 20px;
      background: var(--overlay); backdrop-filter: blur(6px);
      animation: fade 0.15s ease-out;
    }
    .card {
      width: 100%; max-width: 380px; padding: 24px; border-radius: 24px;
      background: var(--bg); border: 1px solid var(--border);
      box-shadow: 0 24px 64px rgba(24, 14, 48, 0.35);
      animation: rise 0.2s cubic-bezier(0.2, 0.9, 0.3, 1.2);
    }
    .badge {
      width: 44px; height: 44px; border-radius: 50%; display: grid; place-items: center; margin-bottom: 14px;
      background: color-mix(in srgb, var(--accent) 18%, transparent); color: var(--accent);
    }
    .badge svg { width: 22px; height: 22px; }
    h1 { font-size: 18px; font-weight: 650; margin-bottom: 4px; }
    p { color: var(--muted); overflow-wrap: anywhere; }
    .list { display: grid; gap: 4px; margin-top: 16px; }
    .account {
      display: flex; align-items: center; gap: 12px; width: 100%; padding: 8px 12px 8px 8px;
      border: 0; border-radius: 999px; background: var(--soft); color: inherit; font: inherit;
      text-align: start; cursor: pointer;
    }
    .account:hover, .account:focus-visible { background: var(--soft-hover); outline: 2px solid var(--accent); outline-offset: -2px; }
    .avatar {
      flex: none; width: 32px; height: 32px; border-radius: 50%; display: grid; place-items: center;
      font-weight: 650; color: #fff;
    }
    .account span { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .actions { display: flex; flex-wrap: wrap; gap: 8px; justify-content: flex-end; margin-top: 20px; }
    button.btn {
      height: 36px; padding: 0 16px; border: 0; border-radius: 999px; font: inherit; font-weight: 600;
      cursor: pointer; background: var(--soft); color: var(--text);
    }
    button.btn:hover { background: var(--soft-hover); }
    button.btn.primary { background: var(--accent); color: var(--on-accent); }
    button.btn.primary:hover { background: var(--accent-hover); }
    button.btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    .toast {
      position: fixed; top: 16px; left: 50%; transform: translateX(-50%); max-width: min(420px, calc(100vw - 32px));
      display: flex; align-items: center; gap: 10px; padding: 10px 16px 10px 12px; border-radius: 999px;
      background: var(--bg); border: 1px solid var(--border); box-shadow: 0 8px 28px rgba(24, 14, 48, 0.3);
      animation: drop 0.25s cubic-bezier(0.2, 0.9, 0.3, 1.2);
    }
    .toast svg { flex: none; width: 18px; height: 18px; color: var(--accent); }
    .toast.error svg { color: var(--danger); }
    .toast span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    @keyframes fade { from { opacity: 0; } }
    @keyframes rise { from { opacity: 0; transform: translateY(10px) scale(0.97); } }
    @keyframes drop { from { opacity: 0; transform: translate(-50%, -12px); } }
    @media (prefers-reduced-motion: reduce) { * { animation: none !important; } }
  `;

  const ICON_KEY = '<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M16 7l3 3M14 9l2 2"/>';
  const ICON_ALERT = '<circle cx="12" cy="12" r="9"/><path d="M12 7v6M12 16.5v.01"/>';
  const AVATAR_COLORS = ['#764edd', '#2f6fdf', '#11875d', '#c5407f', '#c4661a', '#1a8a9c'];

  const TEXT = {
    cancel: () => 'Cancel',
    otherMethod: () => 'Use another method',
    savePasskey: () => 'Save passkey',
    createTitle: () => 'Save a passkey?',
    createBody: (site) => `Create a passkey for ${site} and keep it in Better Passkeys.`,
    createBodyUser: (site, user) => `Create a passkey for ${user} on ${site} and keep it in Better Passkeys.`,
    signInTitle: () => 'Sign in with a passkey',
    signInBody: (site) => `Choose an account to sign in to ${site}.`,
    toastSaved: (site) => `Passkey saved for ${site}`,
    toastSignedIn: (user) => `Signed in as ${user}`,
  };
  const t = (key, ...args) => TEXT[key](...args);
  const send = (action, data) => browser.runtime.sendMessage({ action, ...data });
  const reply = (id, data) => window.postMessage({ __betterPasskeys: 'response', id, ...data }, '*');

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function icon(markup) {
    const doc = new DOMParser().parseFromString(
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + markup + '</svg>',
      'image/svg+xml',
    );
    return document.importNode(doc.documentElement, true);
  }

  function avatar(name) {
    const sum = [...name].reduce((n, c) => n + c.charCodeAt(0), 0);
    const node = el('div', 'avatar', (name[0] || '?').toUpperCase());
    node.style.background = AVATAR_COLORS[sum % AVATAR_COLORS.length];
    return node;
  }

  function createShadow(host) {
    const shadow = host.attachShadow({ mode: 'closed' });
    const style = document.createElement('style');
    style.textContent = CSS;
    shadow.appendChild(style);
    return shadow;
  }

  let active = null;

  function closeActive(result) {
    if (!active) return;
    const { dialog, resolve } = active;
    active = null;
    dialog.close();
    dialog.remove();
    resolve(result);
  }

  // Prompts live in a modal <dialog> so they sit above page dialogs in the top layer
  function prompt(id, { title, body, accounts, buttons }) {
    closeActive('cancel');
    return new Promise((resolve) => {
      const dialog = document.createElement('dialog');
      dialog.style.cssText = [
        'all:initial', 'position:fixed', 'inset:0', 'width:100%', 'height:100%', 'max-width:none',
        'max-height:none', 'margin:0', 'padding:0', 'border:0', 'background:transparent', 'overflow:visible',
      ].map((rule) => rule + ' !important').join(';');
      // <dialog> cannot have a shadow root, so the UI lives in a host <div> inside it
      const host = document.createElement('div');
      host.style.cssText = 'all:initial !important;display:block !important;position:absolute !important;inset:0 !important;';
      dialog.appendChild(host);
      const shadow = createShadow(host);

      const backdrop = el('div', 'backdrop');
      const card = el('div', 'card');
      const badge = el('div', 'badge');
      badge.appendChild(icon(ICON_KEY));
      card.append(badge, el('h1', '', title), body);

      if (accounts) {
        const list = el('div', 'list');
        for (const account of accounts) {
          const row = el('button', 'account');
          row.type = 'button';
          const name = account.userDisplayName || account.userName || account.rpName;
          row.append(avatar(name), el('span', '', name));
          row.onclick = () => closeActive(account);
          list.appendChild(row);
        }
        card.appendChild(list);
      }

      const actions = el('div', 'actions');
      for (const { label, value, primary } of buttons) {
        const button = el('button', primary ? 'btn primary' : 'btn', label);
        button.type = 'button';
        button.onclick = () => closeActive(value);
        actions.appendChild(button);
      }
      card.appendChild(actions);
      backdrop.appendChild(card);
      backdrop.onclick = (e) => { if (e.target === backdrop) closeActive('cancel'); };
      shadow.appendChild(backdrop);

      dialog.addEventListener('cancel', (e) => { e.preventDefault(); closeActive('cancel'); });
      document.documentElement.appendChild(dialog);
      dialog.showModal();
      active = { id, dialog, resolve };
      (shadow.querySelector('.btn.primary') || shadow.querySelector('.account') || shadow.querySelector('.btn')).focus();
    });
  }

  function toast(message, isError) {
    const host = document.createElement('div');
    host.popover = 'manual';
    host.style.cssText = 'all:initial !important;position:fixed !important;inset:0 !important;pointer-events:none !important;border:0 !important;background:transparent !important;overflow:visible !important;';
    const shadow = createShadow(host);
    const node = el('div', isError ? 'toast error' : 'toast');
    node.setAttribute('role', 'status');
    node.append(icon(isError ? ICON_ALERT : ICON_KEY), el('span', '', message));
    shadow.appendChild(node);
    document.documentElement.appendChild(host);
    try { host.showPopover(); } catch { /* falls back to plain fixed positioning */ }
    setTimeout(() => host.remove(), isError ? 5000 : 2500);
  }

  const failure = (id, error, showToast) => {
    if (showToast) toast(error.message, true);
    reply(id, { error });
  };
  const cancelled = (id) => reply(id, { error: { name: 'NotAllowedError', message: 'The operation was cancelled.' } });

  const describe = (text) => el('p', '', text);

  async function handleCreate({ id, options }) {
    const check = await send('create-check', { options });
    if (check.error) return failure(id, check.error, false);

    const choice = await prompt(id, {
      title: t('createTitle'),
      body: describe(check.userName ? t('createBodyUser', check.rpName, check.userName) : t('createBody', check.rpName)),
      buttons: [
        { label: t('cancel'), value: 'cancel' },
        { label: t('otherMethod'), value: 'other' },
        { label: t('savePasskey'), value: 'ok', primary: true },
      ],
    });
    if (choice === 'other') return reply(id, { passthrough: true });
    if (choice !== 'ok') return cancelled(id);

    const res = await send('create', { options });
    if (res.error) return failure(id, res.error, true);
    toast(t('toastSaved', check.rpName), false);
    reply(id, { result: res });
  }

  async function handleGet({ id, options, mediation }) {
    const lookup = await send('get-lookup', { options });
    if (lookup.error) return failure(id, lookup.error, false);
    if (lookup.passthrough) return reply(id, { passthrough: true });

    // Silent mediation must never need the user, and an assertion is only silent-safe if no
    // verification is demanded; neither case may produce a signature without an explicit choice.
    if (mediation === 'silent') return cancelled(id);

    let chosen;
    let confirmed = true;
    if (lookup.autoSignIn && lookup.candidates.length === 1 && options.userVerification !== 'required') {
      chosen = lookup.candidates[0];
      confirmed = false;
    } else {
      const rpName = lookup.candidates[0].rpName;
      const choice = await prompt(id, {
        title: t('signInTitle'),
        body: describe(t('signInBody', rpName)),
        accounts: lookup.candidates,
        buttons: [
          { label: t('cancel'), value: 'cancel' },
          { label: t('otherMethod'), value: 'other' },
        ],
      });
      if (choice === 'other') return reply(id, { passthrough: true });
      if (typeof choice === 'string') return cancelled(id);
      chosen = choice;
    }

    const res = await send('get', { options, credentialId: chosen.credentialId, userVerified: confirmed });
    if (res.error) return failure(id, res.error, true);
    toast(t('toastSignedIn', chosen.userDisplayName || chosen.userName || chosen.rpName), false);
    reply(id, { result: res });
  }

  window.addEventListener('message', (event) => {
    const msg = event.data;
    if (event.source !== window || !msg || msg.__betterPasskeys !== 'request') return;
    if (msg.type === 'cancel') {
      if (active && active.id === msg.id) closeActive('cancel');
      return;
    }
    const run = msg.type === 'create' ? handleCreate : msg.type === 'get' ? handleGet : null;
    if (!run) return;
    run(msg).catch((err) => failure(msg.id, { name: 'UnknownError', message: String(err && err.message) }, false));
  });
})();
