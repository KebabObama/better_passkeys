const DEFAULT_SETTINGS = { autoSignIn: true };

// Serialises read-modify-write cycles so concurrent writers can't overwrite each other.
let queue = Promise.resolve();
function locked(fn) {
  const run = queue.then(fn, fn);
  queue = run.catch(() => {});
  return run;
}

async function read(key, fallback) {
  const data = await browser.storage.local.get(key);
  return data[key] ?? fallback;
}

export const getPasskeys = () => read('passkeys', []);
export const getTotp = () => read('totp', []);
export async function getSettings() {
  return { ...DEFAULT_SETTINGS, ...(await read('settings', {})) };
}

function update(key, fallback, mutate) {
  return locked(async () => {
    const next = mutate(await read(key, fallback));
    await browser.storage.local.set({ [key]: next });
    return next;
  });
}

export const savePasskey = (record) => update('passkeys', [], (list) => [
  // A new credential for the same account replaces the previous one
  ...list.filter((p) => !(p.rpId === record.rpId && p.userId === record.userId)),
  record,
]);

export const touchPasskey = (credentialId) => update('passkeys', [], (list) =>
  list.map((p) => (p.credentialId === credentialId ? { ...p, lastUsed: Date.now() } : p)));

export const deletePasskey = (credentialId) => update('passkeys', [], (list) =>
  list.filter((p) => p.credentialId !== credentialId));

export const saveTotp = (entry) => update('totp', [], (list) => {
  const exists = list.some((t) => t.id === entry.id);
  return exists ? list.map((t) => (t.id === entry.id ? entry : t)) : [...list, entry];
});

export const deleteTotp = (id) => update('totp', [], (list) => list.filter((t) => t.id !== id));

export const saveSettings = (patch) => update('settings', {}, (s) => ({ ...s, ...patch }));

export async function exportAll() {
  return { passkeys: await getPasskeys(), totp: await getTotp() };
}

export async function importAll(data) {
  const passkeys = Array.isArray(data.passkeys) ? data.passkeys : [];
  const totp = Array.isArray(data.totp) ? data.totp : [];
  await update('passkeys', [], (list) => {
    const known = new Set(list.map((p) => p.credentialId));
    return [...list, ...passkeys.filter((p) => p && p.credentialId && p.privateKeyJwk && !known.has(p.credentialId))];
  });
  await update('totp', [], (list) => {
    const known = new Set(list.map((t) => t.id));
    return [...list, ...totp.filter((t) => t && t.id && t.secret && !known.has(t.id))];
  });
  return { passkeys: passkeys.length, totp: totp.length };
}
