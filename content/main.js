// Runs in the page's own JavaScript world and replaces navigator.credentials.create/get.
// All cryptography happens in the extension's background; this script only translates
// between the WebAuthn API and messages to the isolated content script.
(() => {
  const KEY = '__betterPasskeys';
  if (window[KEY] || !window.CredentialsContainer || !window.PublicKeyCredential) return;
  Object.defineProperty(window, KEY, { value: true });

  const proto = CredentialsContainer.prototype;
  const originalCreate = proto.create;
  const originalGet = proto.get;
  const pending = new Map();

  const encode = (value) => {
    let bytes;
    if (value instanceof ArrayBuffer) bytes = new Uint8Array(value);
    else if (ArrayBuffer.isView(value)) bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    else throw new TypeError('Expected a BufferSource');
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };

  const decode = (str) => {
    const b64 = str.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  };

  const credentialList = (list) => (list || [])
    .filter((c) => c && c.type === 'public-key')
    .map((c) => ({ id: encode(c.id) }));

  function serializeCreate(pk) {
    return {
      rp: { id: pk.rp && pk.rp.id, name: pk.rp && pk.rp.name },
      user: { id: encode(pk.user.id), name: pk.user.name, displayName: pk.user.displayName },
      challenge: encode(pk.challenge),
      pubKeyCredParams: (pk.pubKeyCredParams || []).map((p) => ({ type: p.type, alg: p.alg })),
      excludeCredentials: credentialList(pk.excludeCredentials),
      credProps: !!(pk.extensions && pk.extensions.credProps),
    };
  }

  function serializeGet(pk) {
    return {
      rpId: pk.rpId,
      challenge: encode(pk.challenge),
      allowCredentials: credentialList(pk.allowCredentials),
      userVerification: pk.userVerification,
    };
  }

  const prop = (value) => ({ value, writable: true, configurable: true });

  function buildCredential(type, raw, credProps) {
    const clientDataJSON = decode(raw.clientDataJSON);
    const authenticatorData = decode(raw.authenticatorData);
    let response;
    let jsonResponse;

    if (type === 'create') {
      const attestationObject = decode(raw.attestationObject);
      const publicKey = decode(raw.publicKey);
      response = Object.create(AuthenticatorAttestationResponse.prototype, {
        clientDataJSON: prop(clientDataJSON),
        attestationObject: prop(attestationObject),
        getAuthenticatorData: prop(() => authenticatorData),
        getPublicKey: prop(() => publicKey),
        getPublicKeyAlgorithm: prop(() => raw.publicKeyAlgorithm),
        getTransports: prop(() => ['internal']),
      });
      jsonResponse = {
        clientDataJSON: raw.clientDataJSON,
        attestationObject: raw.attestationObject,
        authenticatorData: raw.authenticatorData,
        publicKey: raw.publicKey,
        publicKeyAlgorithm: raw.publicKeyAlgorithm,
        transports: ['internal'],
      };
    } else {
      const signature = decode(raw.signature);
      const userHandle = raw.userHandle ? decode(raw.userHandle) : null;
      response = Object.create(AuthenticatorAssertionResponse.prototype, {
        clientDataJSON: prop(clientDataJSON),
        authenticatorData: prop(authenticatorData),
        signature: prop(signature),
        userHandle: prop(userHandle),
      });
      jsonResponse = {
        clientDataJSON: raw.clientDataJSON,
        authenticatorData: raw.authenticatorData,
        signature: raw.signature,
        userHandle: raw.userHandle,
      };
    }

    const extensions = type === 'create' && credProps ? { credProps: { rk: true } } : {};
    return Object.create(PublicKeyCredential.prototype, {
      id: prop(raw.id),
      rawId: prop(decode(raw.rawId)),
      type: prop('public-key'),
      authenticatorAttachment: prop('platform'),
      response: prop(response),
      getClientExtensionResults: prop(() => ({ ...extensions })),
      toJSON: prop(() => ({
        id: raw.id,
        rawId: raw.rawId,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        response: jsonResponse,
        clientExtensionResults: { ...extensions },
      })),
    });
  }

  const abortError = (signal) => signal.reason || new DOMException('The operation was aborted.', 'AbortError');
  const post = (message) => window.postMessage({ __betterPasskeys: 'request', ...message }, '*');
  const newId = () => crypto.getRandomValues(new Uint32Array(4)).join('-');

  function intercept(type, original, serialize) {
    return function (options) {
      const pk = options && options.publicKey;
      if (!pk || !window.isSecureContext) return original.apply(this, arguments);

      let payload;
      try {
        payload = serialize(pk);
      } catch {
        // Malformed input: let the browser produce the standard error
        return original.apply(this, arguments);
      }

      const signal = options.signal;
      if (signal && signal.aborted) return Promise.reject(abortError(signal));

      const self = this;
      const args = arguments;
      return new Promise((resolve, reject) => {
        const id = newId();
        pending.set(id, {
          type,
          credProps: payload.credProps,
          resolve,
          reject,
          fallback: () => original.apply(self, args).then(resolve, reject),
        });
        if (signal) {
          signal.addEventListener('abort', () => {
            if (!pending.delete(id)) return;
            post({ type: 'cancel', id });
            reject(abortError(signal));
          }, { once: true });
        }
        post({ type, id, mediation: options.mediation, options: payload });
      });
    };
  }

  window.addEventListener('message', (event) => {
    const msg = event.data;
    if (event.source !== window || !msg || msg.__betterPasskeys !== 'response') return;
    const entry = pending.get(msg.id);
    if (!entry) return;
    pending.delete(msg.id);

    if (msg.passthrough) {
      entry.fallback();
    } else if (msg.error) {
      entry.reject(new DOMException(msg.error.message, msg.error.name));
    } else {
      try {
        entry.resolve(buildCredential(entry.type, msg.result, entry.credProps));
      } catch (err) {
        entry.reject(new DOMException(String(err && err.message), 'UnknownError'));
      }
    }
  });

  const define = (target, name, value) => Object.defineProperty(target, name, {
    value, writable: true, configurable: true, enumerable: true,
  });

  define(proto, 'create', intercept('create', originalCreate, serializeCreate));
  define(proto, 'get', intercept('get', originalGet, serializeGet));
  define(PublicKeyCredential, 'isUserVerifyingPlatformAuthenticatorAvailable', () => Promise.resolve(true));
  define(PublicKeyCredential, 'isConditionalMediationAvailable', () => Promise.resolve(true));
})();
