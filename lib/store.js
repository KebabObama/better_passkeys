const DEFAULT_SETTINGS = { autoSignIn: true, syncEnabled: false };

// Serialises read-modify-write cycles so concurrent writers can't overwrite each other.
let queue = Promise.resolve();
export function locked(fn) {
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

// Deletions are remembered as tombstones so sync can tell "deleted" from "never seen here".
export const getDeleted = () => read('deleted', {});

const keyOf = { passkeys: (p) => 'p:' + p.credentialId, totp: (t) => 't:' + t.id };

// Applies `mutate` to the passkeys/totp lists, stamps changed records and tombstones removed ones.
function mutateLists(mutate) {
  return locked(async () => {
    const before = {
      passkeys: await read('passkeys', []),
      totp: await read('totp', []),
    };
    const deleted = await read('deleted', {});
    const now = Date.now();
    const after = mutate({ passkeys: [...before.passkeys], totp: [...before.totp] });

    for (const kind of ['passkeys', 'totp']) {
      const old = new Map(before[kind].map((r) => [keyOf[kind](r), r]));
      after[kind] = after[kind].map((r) => {
        const prev = old.get(keyOf[kind](r));
        return prev && JSON.stringify(prev) === JSON.stringify(r) ? r : { ...r, modified: now };
      });
      const kept = new Set(after[kind].map(keyOf[kind]));
      for (const key of old.keys()) if (!kept.has(key)) deleted[key] = now;
      for (const key of kept) delete deleted[key];
    }
    await browser.storage.local.set({ passkeys: after.passkeys, totp: after.totp, deleted });
  });
}

function updateSettings(mutate) {
  return locked(async () => {
    const next = mutate(await read('settings', {}));
    await browser.storage.local.set({ settings: next });
  });
}

export const savePasskey = (record) => mutateLists((s) => ({
  ...s,
  // A new credential for the same account replaces the previous one
  passkeys: [...s.passkeys.filter((p) => !(p.rpId === record.rpId && p.userId === record.userId)), record],
}));

export const touchPasskey = (credentialId) => mutateLists((s) => ({
  ...s,
  passkeys: s.passkeys.map((p) => (p.credentialId === credentialId ? { ...p, lastUsed: Date.now() } : p)),
}));

export const deletePasskey = (credentialId) => mutateLists((s) => ({
  ...s,
  passkeys: s.passkeys.filter((p) => p.credentialId !== credentialId),
}));

export const saveTotp = (entry) => mutateLists((s) => {
  const exists = s.totp.some((t) => t.id === entry.id);
  return { ...s, totp: exists ? s.totp.map((t) => (t.id === entry.id ? entry : t)) : [...s.totp, entry] };
});

export const deleteTotp = (id) => mutateLists((s) => ({ ...s, totp: s.totp.filter((t) => t.id !== id) }));

export const saveSettings = (patch) => updateSettings((s) => ({ ...s, ...patch }));

export async function exportAll() {
  return { passkeys: await getPasskeys(), totp: await getTotp() };
}

export async function importAll(data) {
  const passkeys = Array.isArray(data.passkeys) ? data.passkeys : [];
  const totp = Array.isArray(data.totp) ? data.totp : [];
  await mutateLists((s) => {
    const knownP = new Set(s.passkeys.map((p) => p.credentialId));
    const knownT = new Set(s.totp.map((t) => t.id));
    return {
      passkeys: [...s.passkeys, ...passkeys.filter((p) => p && p.credentialId && p.privateKeyJwk && !knownP.has(p.credentialId))],
      totp: [...s.totp, ...totp.filter((t) => t && t.id && t.secret && !knownT.has(t.id))],
    };
  });
  return { passkeys: passkeys.length, totp: totp.length };
}
