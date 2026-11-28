import * as store from './lib/store.js';
import { clearRemote, startSync, syncNow } from './lib/sync.js';
import {
  AuthError, createAssertion, createCredential, findCandidates, parseOrigin, resolveRpId,
} from './lib/webauthn.js';

function context(sender) {
  if (!sender.tab || !sender.url) throw new AuthError('SecurityError', 'Request did not come from a web page');
  const { origin, hostname } = parseOrigin(sender.url);
  let crossOrigin = false;
  try {
    crossOrigin = new URL(sender.tab.url).origin !== origin;
  } catch {
    crossOrigin = sender.frameId !== 0;
  }
  return { origin, hostname, crossOrigin };
}

function requireExtensionPage(sender) {
  if (!sender.url || !sender.url.startsWith(browser.runtime.getURL(''))) {
    throw new AuthError('SecurityError', 'Not allowed');
  }
}

const summary = (p) => ({
  credentialId: p.credentialId,
  rpId: p.rpId,
  rpName: p.rpName,
  userName: p.userName,
  userDisplayName: p.userDisplayName,
  lastUsed: p.lastUsed,
});

const handlers = {
  async 'sync-now'(_message, sender) {
    requireExtensionPage(sender);
    await syncNow();
    return {};
  },

  async 'sync-clear-remote'(_message, sender) {
    requireExtensionPage(sender);
    await clearRemote();
    return {};
  },

  async 'create-check'({ options }, sender) {
    const { hostname } = context(sender);
    const rpId = resolveRpId(options.rp && options.rp.id, hostname);
    const user = options.user || {};
    return { rpId, rpName: (options.rp && options.rp.name) || rpId, userName: user.displayName || user.name || '' };
  },

  async create({ options }, sender) {
    const { origin, hostname, crossOrigin } = context(sender);
    const { record, result } = await createCredential(options, origin, hostname, crossOrigin, await store.getPasskeys());
    await store.savePasskey(record);
    return result;
  },

  async 'get-lookup'({ options }, sender) {
    const { hostname } = context(sender);
    const candidates = findCandidates(options, hostname, await store.getPasskeys());
    if (candidates.length === 0) return { passthrough: true };
    const { autoSignIn } = await store.getSettings();
    // Most recently used first
    candidates.sort((a, b) => (b.lastUsed || 0) - (a.lastUsed || 0));
    return { autoSignIn, candidates: candidates.map(summary) };
  },

  async get({ options, credentialId, userVerified }, sender) {
    const { origin, hostname, crossOrigin } = context(sender);
    const record = findCandidates(options, hostname, await store.getPasskeys())
      .find((p) => p.credentialId === credentialId);
    if (!record) throw new AuthError('NotAllowedError', 'No matching passkey');
    const result = await createAssertion(options, origin, crossOrigin, record, userVerified === true);
    await store.touchPasskey(record.credentialId);
    return result;
  },
};

browser.runtime.onMessage.addListener((message, sender) => {
  const handler = handlers[message && message.action];
  if (!handler) return undefined;
  return handler(message, sender).catch((err) => {
    if (!(err instanceof AuthError)) console.error('[Better Passkeys]', err);
    return { error: { name: err instanceof AuthError ? err.name : 'UnknownError', message: err.message } };
  });
});

startSync();
