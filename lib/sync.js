import { locked } from './store.js';

const TOMBSTONE_TTL = 60 * 24 * 3600 * 1000;
const TOMB = 'd:';
const keyOf = { passkeys: (p) => 'p:' + p.credentialId, totp: (t) => 't:' + t.id };
const stamp = (r) => (r && (r.modified || r.created)) || 0;

// Last-writer-wins merge of two replicas. `items` maps key -> record, `deleted` maps key -> time.
// A tombstone beats a record unless the record was modified after the deletion.
export function merge(local, remote, now = Date.now()) {
  const items = {};
  const deleted = {};
  const keys = new Set([
    ...Object.keys(local.items), ...Object.keys(remote.items),
    ...Object.keys(local.deleted), ...Object.keys(remote.deleted),
  ]);

  for (const key of keys) {
    const l = local.items[key];
    const r = remote.items[key];
    const winner = stamp(l) >= stamp(r) ? l : r;
    const tomb = Math.max(local.deleted[key] || 0, remote.deleted[key] || 0);
    if (winner && (tomb === 0 || stamp(winner) > tomb)) items[key] = winner;
    else if (tomb && now - tomb < TOMBSTONE_TTL) deleted[key] = tomb;
  }

  const diff = (side) => ({
    set: Object.fromEntries(Object.entries(items).filter(([k, v]) => JSON.stringify(side.items[k]) !== JSON.stringify(v))),
    del: Object.fromEntries(Object.entries(deleted).filter(([k, v]) => side.deleted[k] !== v)),
    removeItems: Object.keys(side.items).filter((k) => !(k in items)),
    removeTombs: Object.keys(side.deleted).filter((k) => !(k in deleted)),
  });
  return { items, deleted, toLocal: diff(local), toRemote: diff(remote) };
}

async function readLocal() {
  const data = await browser.storage.local.get(['passkeys', 'totp', 'deleted']);
  const items = {};
  for (const kind of ['passkeys', 'totp']) for (const r of data[kind] || []) items[keyOf[kind](r)] = r;
  return { items, deleted: data.deleted || {} };
}

async function readRemote() {
  const all = await browser.storage.sync.get(null);
  const items = {};
  const deleted = {};
  for (const [key, value] of Object.entries(all)) {
    if (key.startsWith(TOMB)) deleted[key.slice(TOMB.length)] = value;
    else if (key.startsWith('p:') || key.startsWith('t:')) items[key] = value;
  }
  return { items, deleted };
}

function isValid(key, r) {
  if (!r || typeof r !== 'object') return false;
  return key.startsWith('p:')
    ? typeof r.credentialId === 'string' && typeof r.rpId === 'string' && r.privateKeyJwk && 'p:' + r.credentialId === key
    : typeof r.id === 'string' && typeof r.secret === 'string' && 't:' + r.id === key;
}

async function reconcile() {
  return locked(async () => {
    const local = await readLocal();
    const remote = await readRemote();
    // Records from the sync area are untrusted input: drop malformed ones before they reach local storage
    for (const key of Object.keys(remote.items)) if (!isValid(key, remote.items[key])) delete remote.items[key];

    const result = merge(local, remote);

    const lists = { passkeys: [], totp: [] };
    for (const [key, r] of Object.entries(result.items)) lists[key.startsWith('p:') ? 'passkeys' : 'totp'].push(r);
    if (Object.keys(result.toLocal.set).length || result.toLocal.removeItems.length
      || Object.keys(result.toLocal.del).length || result.toLocal.removeTombs.length) {
      await browser.storage.local.set({ ...lists, deleted: result.deleted });
    }

    const { set, del, removeItems, removeTombs } = result.toRemote;
    const remove = [...removeItems, ...removeTombs.map((k) => TOMB + k)];
    if (remove.length) await browser.storage.sync.remove(remove);
    const write = { ...set, ...Object.fromEntries(Object.entries(del).map(([k, v]) => [TOMB + k, v])) };
    if (Object.keys(write).length) await browser.storage.sync.set(write);

    return { count: Object.keys(result.items).length };
  });
}

async function setStatus(status) {
  await browser.storage.local.set({ syncStatus: { ...status, at: Date.now() } });
}

export async function syncNow() {
  const { settings } = await browser.storage.local.get('settings');
  if (!settings || !settings.syncEnabled) return;
  try {
    const { count } = await reconcile();
    await setStatus({ ok: true, count });
  } catch (err) {
    const quota = /quota/i.test(String(err && err.message));
    await setStatus({
      ok: false,
      error: quota ? 'Firefox Sync storage is full (about 100 KB, roughly 100 passkeys).' : String(err && err.message),
    });
  }
}

export async function clearRemote() {
  await browser.storage.sync.clear();
}

// Re-syncs shortly after any change, on this device or another one.
export function startSync() {
  let timer = null;
  const schedule = () => {
    clearTimeout(timer);
    timer = setTimeout(syncNow, 800);
  };

  browser.storage.onChanged.addListener((changes, area) => {
    if (area === 'sync') return schedule();
    if (area === 'local' && ['passkeys', 'totp', 'deleted', 'settings'].some((k) => k in changes)) schedule();
  });
  schedule();
}
