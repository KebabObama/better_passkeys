import * as store from '../lib/store.js';
import { generateCode, parseOtpInput, validateEntry } from '../lib/totp.js';
import { decryptBackup, encryptBackup } from '../lib/backup.js';

const ICONS = {
  key: '<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M16 7l3 3M14 9l2 2"/>',
  shield: '<path d="M12 3 4.5 6v5.5c0 4.6 3.1 8.2 7.5 9.5 4.4-1.3 7.5-4.9 7.5-9.5V6z"/><path d="m9 12 2.2 2.2L15.5 10"/>',
  search: '<circle cx="11" cy="11" r="6.5"/><path d="m16 16 4.5 4.5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  gear: '<circle cx="12" cy="12" r="3"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M18.7 5.3l-2.1 2.1M7.4 16.6l-2.1 2.1"/>',
  trash: '<path d="M4 7h16M9 7V4.5h6V7M6.5 7l1 13h9l1-13M10 11v6M14 11v6"/>',
  pencil: '<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="m13.5 6.5 4 4"/>',
  back: '<path d="M15 5 8 12l7 7"/>',
};

const AVATAR_COLORS = ['#764edd', '#2f6fdf', '#11875d', '#c5407f', '#c4661a', '#1a8a9c'];
const RING = 2 * Math.PI * 12;

const state = {
  tab: 'passkeys',
  view: 'list',
  passkeys: [],
  totp: [],
  settings: { autoSignIn: true },
  host: '',
  query: '',
  editing: null,
  full: new URLSearchParams(location.search).has('full'),
};

const $header = document.getElementById('header');
const $view = document.getElementById('view');
const $toast = document.getElementById('toast');

let ticker = null;
let renderItems = () => {};
let toastTimer = null;

function svgFrom(markup, viewBox, extra = '') {
  const doc = new DOMParser().parseFromString(
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${viewBox}" ${extra}>${markup}</svg>`, 'image/svg+xml',
  );
  return document.importNode(doc.documentElement, true);
}

function icon(name) {
  return svgFrom(
    ICONS[name], '0 0 24 24',
    'fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"',
  );
}

function h(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === false) continue;
    if (key === 'class') node.className = value;
    else if (key === 'text') node.textContent = value;
    else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else if (value === true) node.setAttribute(key, '');
    else node.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child !== null && child !== undefined && child !== false) node.append(child);
  }
  return node;
}

function toast(message, isError = false) {
  $toast.textContent = message;
  $toast.className = 'show' + (isError ? ' error' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $toast.className = ''; }, 1800);
}

function avatar(name) {
  const sum = [...name].reduce((n, c) => n + c.charCodeAt(0), 0);
  const node = h('div', { class: 'avatar', text: (name[0] || '?').toUpperCase() });
  node.style.background = AVATAR_COLORS[sum % AVATAR_COLORS.length];
  return node;
}

function relativeTime(ts) {
  const diff = Date.now() - ts;
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
  const units = [['day', 86400000], ['hour', 3600000], ['minute', 60000]];
  if (diff > 30 * 86400000) return new Date(ts).toLocaleDateString();
  for (const [unit, ms] of units) {
    if (diff >= ms) return rtf.format(-Math.floor(diff / ms), unit);
  }
  return 'just now';
}

const matchesHost = (rpId) => !!state.host && (state.host === rpId || state.host.endsWith('.' + rpId));

function formatCode(code) {
  if (!/^\d+$/.test(code)) return code;
  const mid = Math.ceil(code.length / 2);
  return `${code.slice(0, mid)} ${code.slice(mid)}`;
}

function totpMatchesHost(entry) {
  const parts = state.host.replace(/^www\./, '').split('.');
  const label = parts.length > 1 ? parts[parts.length - 2] : parts[0];
  return label.length >= 3 && `${entry.issuer} ${entry.account}`.toLowerCase().includes(label);
}

async function load() {
  [state.passkeys, state.totp, state.settings] = await Promise.all([
    store.getPasskeys(), store.getTotp(), store.getSettings(),
  ]);
  state.syncStatus = (await browser.storage.local.get('syncStatus')).syncStatus || null;
}

async function detectHost() {
  try {
    const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
    state.host = tab && tab.url ? new URL(tab.url).hostname : '';
  } catch {
    state.host = '';
  }
}

/* ───────── Header ───────── */

function renderHeader() {
  $header.replaceChildren();
  if (state.view === 'list') {
    const tab = (id, label, iconName) => h('button', {
      class: 'tab', role: 'tab', 'aria-selected': String(state.tab === id),
      onclick: () => { state.tab = id; state.query = ''; render(); },
    }, icon(iconName), label);
    $header.append(
      h('div', { class: 'tabs', role: 'tablist' }, tab('passkeys', 'Passkeys', 'key'), tab('totp', 'Two-factor codes', 'shield')),
      h('button', { class: 'icon-btn', 'aria-label': 'Settings', title: 'Settings', onclick: () => go('settings') }, icon('gear')),
    );
    return;
  }
  const title = state.view === 'settings' ? 'Settings' : state.editing ? 'Edit code' : 'Add two-factor code';
  $header.append(
    h('button', { class: 'icon-btn', 'aria-label': 'Back', onclick: () => go('list') }, icon('back')),
    h('div', { class: 'page-title', text: title }),
  );
}

function go(view, editing = null) {
  state.view = view;
  state.editing = editing;
  render();
}

/* ───────── Lists ───────── */

function search(placeholder) {
  const input = h('input', {
    type: 'search', placeholder, 'aria-label': placeholder, value: state.query,
    oninput: (e) => { state.query = e.target.value; renderItems(); },
  });
  return h('label', { class: 'search' }, icon('search'), input);
}

function empty(iconName, title, text, action) {
  return h('div', { class: 'empty' },
    h('div', { class: 'glyph' }, icon(iconName)),
    h('h2', { text: title }),
    h('p', { text }),
    action);
}

function armedDelete(onConfirm, label) {
  let timer;
  const button = h('button', { class: 'icon-btn danger', 'aria-label': label, title: label }, icon('trash'));
  button.addEventListener('click', (e) => {
    e.stopPropagation();
    if (button.classList.contains('armed')) {
      clearTimeout(timer);
      onConfirm();
      return;
    }
    button.classList.add('armed');
    button.replaceChildren('Delete?');
    timer = setTimeout(() => {
      button.classList.remove('armed');
      button.replaceChildren(icon('trash'));
    }, 3000);
  });
  return button;
}

function renderPasskeys() {
  const list = h('div', { class: 'list' });
  renderItems = () => {
    const q = state.query.trim().toLowerCase();
    const items = state.passkeys
      .filter((p) => !q || `${p.rpName} ${p.rpId} ${p.userName} ${p.userDisplayName}`.toLowerCase().includes(q))
      .sort((a, b) => Number(matchesHost(b.rpId)) - Number(matchesHost(a.rpId)) || a.rpName.localeCompare(b.rpName));

    if (items.length === 0) {
      list.replaceChildren(state.passkeys.length === 0
        ? empty('key', 'No passkeys yet', 'When a website offers to create a passkey, it is saved here and used to sign you in automatically.')
        : empty('search', 'No results', 'No passkey matches your search.'));
      return;
    }

    list.replaceChildren(...items.map((p) => {
      const name = p.rpName || p.rpId;
      const account = p.userDisplayName || p.userName || 'Unknown account';
      const meta = [p.rpId, `Created ${relativeTime(p.created)}`, p.lastUsed && `Used ${relativeTime(p.lastUsed)}`].filter(Boolean).join(' · ');
      return h('div', { class: 'item' },
        avatar(name),
        h('div', { class: 'info' },
          h('div', { class: 'title' }, h('span', { text: name }), matchesHost(p.rpId) && h('span', { class: 'badge', text: 'This site' })),
          h('div', { class: 'sub', text: account }),
          h('div', { class: 'meta', text: meta, title: meta })),
        h('div', { class: 'actions' }, armedDelete(async () => {
          await store.deletePasskey(p.credentialId);
          toast('Passkey deleted');
        }, `Delete passkey for ${name}`)));
    }));
  };
  $view.replaceChildren(h('div', { class: 'toolbar' }, search('Search passkeys')), list);
  renderItems();
}

function renderTotp() {
  const list = h('div', { class: 'list' });
  const addButton = h('button', { class: 'btn primary', onclick: () => go('form') }, icon('plus'), 'Add');
  let rows = [];

  async function tick() {
    const now = Date.now();
    for (const row of rows) {
      const { entry } = row;
      const counter = Math.floor(now / 1000 / (entry.period || 30));
      if (counter !== row.counter) {
        row.counter = counter;
        try {
          row.code = (await generateCode(entry, now)).code;
        } catch {
          row.code = 'Invalid';
        }
        row.codeEl.textContent = formatCode(row.code);
      }
      const period = entry.period || 30;
      const remaining = period - (Math.floor(now / 1000) % period);
      row.secEl.textContent = remaining;
      row.barEl.style.strokeDashoffset = String(RING * (1 - (remaining - (now % 1000) / 1000) / period));
      row.el.classList.toggle('expiring', remaining <= 5);
    }
  }

  renderItems = () => {
    const q = state.query.trim().toLowerCase();
    const items = state.totp
      .filter((t) => !q || `${t.issuer} ${t.account}`.toLowerCase().includes(q))
      .sort((a, b) => Number(totpMatchesHost(b)) - Number(totpMatchesHost(a)) || a.issuer.localeCompare(b.issuer));
    rows = [];

    if (items.length === 0) {
      list.replaceChildren(state.totp.length === 0
        ? empty('shield', 'No two-factor codes', 'Add the setup key or otpauth:// link a website shows you when enabling an authenticator app.',
          h('button', { class: 'btn primary', onclick: () => go('form') }, icon('plus'), 'Add a code'))
        : empty('search', 'No results', 'No code matches your search.'));
      return;
    }

    list.replaceChildren(...items.map((entry) => {
      const name = entry.issuer || entry.account || 'Unnamed';
      const codeEl = h('div', { class: 'code', text: '······' });
      const secEl = h('span');
      const ring = h('div', { class: 'ring' },
        svgFrom('<circle class="track" cx="15" cy="15" r="12"/><circle class="bar" cx="15" cy="15" r="12"/>', '0 0 30 30'),
        secEl);
      const bar = ring.querySelector('.bar');
      bar.style.strokeDasharray = String(RING);

      const row = { entry, codeEl, secEl, barEl: bar, counter: -1, code: '' };
      row.el = h('div', {
        class: 'item clickable', tabindex: '0', role: 'button', title: 'Click to copy',
        onclick: async () => {
          if (!row.code || row.code === 'Invalid') return;
          await navigator.clipboard.writeText(row.code);
          toast('Code copied');
        },
        onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); row.el.click(); } },
      },
      avatar(name),
      h('div', { class: 'info' },
        h('div', { class: 'title' }, h('span', { text: name }), totpMatchesHost(entry) && h('span', { class: 'badge', text: 'This site' })),
        entry.account && h('div', { class: 'sub', text: entry.account }),
        codeEl),
      ring,
      h('div', { class: 'actions-col actions' },
        h('button', {
          class: 'icon-btn', 'aria-label': `Edit ${name}`, title: 'Edit',
          onclick: (e) => { e.stopPropagation(); go('form', entry); },
        }, icon('pencil')),
        armedDelete(async () => {
          await store.deleteTotp(entry.id);
          toast('Code deleted');
        }, `Delete ${name}`)));
      rows.push(row);
      return row.el;
    }));
    tick();
  };

  $view.replaceChildren(h('div', { class: 'toolbar' }, search('Search codes'), addButton), list);
  renderItems();
  ticker = setInterval(tick, 250);
}

/* ───────── TOTP form ───────── */

function renderForm() {
  const editing = state.editing;
  const secret = h('input', {
    class: 'field', required: true, autocomplete: 'off', spellcheck: 'false',
    placeholder: 'Setup key or otpauth:// link', value: editing ? editing.secret : '',
  });
  const issuer = h('input', { class: 'field', placeholder: 'e.g. GitHub', value: editing ? editing.issuer : '' });
  const account = h('input', { class: 'field', placeholder: 'e.g. you@example.com', value: editing ? editing.account : '' });
  const algorithm = h('select', { class: 'field' },
    ['SHA1', 'SHA256', 'SHA512'].map((a) => h('option', { value: a, text: a, selected: (editing ? editing.algorithm : 'SHA1') === a })));
  const digits = h('select', { class: 'field' },
    [6, 7, 8].map((d) => h('option', { value: d, text: d, selected: (editing ? editing.digits : 6) === d })));
  const period = h('input', { class: 'field', type: 'number', min: '5', max: '300', value: editing ? editing.period : 30 });
  const error = h('div', { class: 'error', role: 'alert' });

  secret.addEventListener('input', () => {
    if (!/^otpauth:/i.test(secret.value.trim())) return;
    try {
      const parsed = parseOtpInput(secret.value);
      secret.value = parsed.secret;
      if (parsed.issuer) issuer.value = parsed.issuer;
      if (parsed.account) account.value = parsed.account;
      algorithm.value = parsed.algorithm;
      digits.value = parsed.digits;
      period.value = parsed.period;
      error.textContent = '';
    } catch (err) {
      error.textContent = err.message;
    }
  });

  const form = h('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      try {
        const parsed = parseOtpInput(secret.value);
        const entry = {
          id: editing ? editing.id : crypto.randomUUID(),
          secret: parsed.secret,
          issuer: issuer.value.trim(),
          account: account.value.trim(),
          algorithm: algorithm.value,
          digits: Number(digits.value),
          period: Number(period.value),
          created: editing ? editing.created : Date.now(),
        };
        if (!entry.issuer && !entry.account) throw new Error('Enter a service or account name');
        validateEntry(entry);
        await generateCode(entry);
        await store.saveTotp(entry);
        state.tab = 'totp';
        go('list');
      } catch (err) {
        error.textContent = err.message;
      }
    },
  },
  h('label', {}, 'Secret key', secret),
  h('label', {}, 'Service', issuer),
  h('label', {}, 'Account', account),
  h('details', {},
    h('summary', { text: 'Advanced' }),
    h('div', { class: 'row' }, h('label', {}, 'Algorithm', algorithm), h('label', {}, 'Digits', digits), h('label', {}, 'Period (s)', period))),
  error,
  h('div', { class: 'form-actions' },
    h('button', { type: 'button', class: 'btn', text: 'Cancel', onclick: () => go('list') }),
    h('button', { type: 'submit', class: 'btn primary', text: 'Save' })));

  $view.replaceChildren(form);
  secret.focus();
}

/* ───────── Settings & backup ───────── */

function renderSyncStatus(node) {
  const status = state.syncStatus;
  if (!state.settings.syncEnabled || !status) { node.textContent = ''; return; }
  node.className = status.ok ? 'note' : 'note warn';
  node.textContent = status.ok
    ? `Synced ${relativeTime(status.at)} · ${status.count} items`
    : `Sync failed: ${status.error}`;
}

function armedText(label, onConfirm) {
  let timer;
  const button = h('button', { class: 'btn', text: label });
  button.addEventListener('click', () => {
    if (button.dataset.armed) {
      clearTimeout(timer);
      onConfirm();
      return;
    }
    button.dataset.armed = '1';
    button.textContent = 'Click again to confirm';
    timer = setTimeout(() => { delete button.dataset.armed; button.textContent = label; }, 3000);
  });
  return button;
}

function download(filename, text) {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
  const link = h('a', { href: url, download: filename });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

function renderSettings() {
  const autoSignIn = h('input', {
    type: 'checkbox', checked: state.settings.autoSignIn, 'aria-label': 'Auto sign-in',
    onchange: async (e) => {
      await store.saveSettings({ autoSignIn: e.target.checked });
      toast(e.target.checked ? 'Auto sign-in on' : 'Auto sign-in off');
    },
  });

  const exportPassword = h('input', { class: 'field', type: 'password', placeholder: 'Backup password (8+ characters)', autocomplete: 'new-password' });
  const exportStatus = h('div', { class: 'note' });
  const exportButton = h('button', {
    class: 'btn',
    text: 'Export encrypted backup',
    onclick: async () => {
      if (exportPassword.value.length < 8) {
        exportStatus.className = 'note warn';
        exportStatus.textContent = 'Use a password with at least 8 characters.';
        return;
      }
      const text = await encryptBackup(await store.exportAll(), exportPassword.value);
      download(`better-passkeys-backup-${new Date().toISOString().slice(0, 10)}.json`, text);
      exportPassword.value = '';
      exportStatus.className = 'note';
      exportStatus.textContent = 'Backup downloaded.';
    },
  });

  const importStatus = h('div', { class: 'note' });
  let importControls;
  if (state.full) {
    const file = h('input', { type: 'file', accept: '.json,application/json', class: 'field' });
    const password = h('input', { class: 'field', type: 'password', placeholder: 'Backup password', autocomplete: 'off' });
    importControls = [
      file, password,
      h('button', {
        class: 'btn',
        text: 'Import backup',
        onclick: async () => {
          try {
            if (!file.files[0]) throw new Error('Choose a backup file first');
            const data = await decryptBackup(await file.files[0].text(), password.value);
            const counts = await store.importAll(data);
            importStatus.className = 'note';
            importStatus.textContent = `Imported ${counts.passkeys} passkeys and ${counts.totp} codes (existing ones are kept).`;
            password.value = '';
          } catch (err) {
            importStatus.className = 'note warn';
            importStatus.textContent = err.message;
          }
        },
      }),
    ];
  } else {
    importControls = [
      h('div', { class: 'note', text: 'Firefox closes this popup while a file picker is open, so importing happens in a tab.' }),
      h('button', {
        class: 'btn',
        text: 'Import from file…',
        onclick: async () => {
          await browser.tabs.create({ url: browser.runtime.getURL('popup/popup.html?full#settings') });
          window.close();
        },
      }),
    ];
  }

  const syncStatus = h('div', { class: 'note', id: 'sync-status' });
  const syncSwitch = h('input', {
    type: 'checkbox', checked: state.settings.syncEnabled, 'aria-label': 'Sync with Firefox account',
    onchange: async (e) => {
      await store.saveSettings({ syncEnabled: e.target.checked });
      await load();
      renderSettings();
    },
  });
  const syncNowButton = h('button', {
    class: 'btn', text: 'Sync now',
    onclick: async () => {
      syncStatus.className = 'note';
      syncStatus.textContent = 'Syncing…';
      await browser.runtime.sendMessage({ action: 'sync-now' });
    },
  });
  const removeSynced = armedText('Remove synced copy', async () => {
    await browser.runtime.sendMessage({ action: 'sync-clear-remote' });
    toast('Synced copy removed');
  });
  renderSyncStatus(syncStatus);

  $view.replaceChildren(
    h('div', { class: 'section' },
      h('div', { class: 'setting' },
        h('div', { class: 'info' },
          h('div', { class: 'title', text: 'Auto sign-in' }),
          h('div', { class: 'note', text: 'Sign in right away when a page asks for a passkey and exactly one matches. With several accounts you get to pick.' })),
        h('label', { class: 'switch' }, autoSignIn, h('i')))),
    h('div', { class: 'section' },
      h('div', { class: 'setting' },
        h('div', { class: 'info' },
          h('div', { class: 'title', text: 'Sync with Firefox account' }),
          h('div', { class: 'note', text: 'Uses Firefox Sync, end-to-end encrypted with your account. Turn on "Add-ons" in Firefox\u2019s sync settings and sign in on every device. Holds about 100 passkeys.' })),
        h('label', { class: 'switch' }, syncSwitch, h('i'))),
      state.settings.syncEnabled && h('div', { class: 'form-actions' }, removeSynced, syncNowButton),
      syncStatus),
    h('div', { class: 'section' },
      h('h2', { text: 'Export' }),
      h('div', { class: 'note', text: `${state.passkeys.length} passkeys and ${state.totp.length} codes. The file is encrypted with your password — keep it safe, it contains your private keys.` }),
      exportPassword, exportButton, exportStatus),
    h('div', { class: 'section' }, h('h2', { text: 'Import' }), importControls, importStatus),
    h('div', { class: 'section' },
      h('h2', { text: 'Storage' }),
      h('div', { class: 'note', text: 'Passkeys and secret keys are stored unencrypted in this Firefox profile. Anyone with access to the profile can read them.' })));
}

/* ───────── Render ───────── */

function render() {
  clearInterval(ticker);
  renderItems = () => {};
  renderHeader();
  if (state.view === 'settings') renderSettings();
  else if (state.view === 'form') renderForm();
  else if (state.tab === 'passkeys') renderPasskeys();
  else renderTotp();
}

browser.storage.onChanged.addListener(async () => {
  await load();
  if (state.view === 'list') renderItems();
  else if (state.view === 'settings') renderSyncStatus(document.getElementById('sync-status'));
});

if (state.full) {
  document.documentElement.classList.add('full');
  if (location.hash === '#settings') state.view = 'settings';
}

await Promise.all([load(), detectHost()]);
render();
