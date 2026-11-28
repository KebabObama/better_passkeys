import { b64uEncode, concat } from './encoding.js';
import { cborEncode } from './cbor.js';

// Fixed identifier of this authenticator. Some relying parties reject an all-zero AAGUID.
const AAGUID = Uint8Array.of(
  0xb7, 0xa2, 0xf1, 0xc4, 0x5d, 0x3e, 0x4f, 0x89, 0x9a, 0x61, 0x2c, 0x8e, 0x0d, 0x4b, 0x7a, 0x15,
);

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_AT = 0x40;
const ES256 = -7;

export class AuthError extends Error {
  constructor(name, message) {
    super(message);
    this.name = name;
  }
}

const sha256 = async (data) => new Uint8Array(await crypto.subtle.digest('SHA-256', data));

export function parseOrigin(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw new AuthError('SecurityError', 'Invalid origin');
  }
  const { protocol, hostname, origin } = parsed;
  const local = hostname === 'localhost' || hostname.endsWith('.localhost');
  if (protocol !== 'https:' && !(protocol === 'http:' && local)) {
    throw new AuthError('SecurityError', 'Passkeys require a secure origin');
  }
  return { origin, hostname };
}

export function resolveRpId(requested, hostname) {
  if (!requested) return hostname;
  const rpId = String(requested).toLowerCase();
  const isSuffix = hostname === rpId || hostname.endsWith('.' + rpId);
  // A dotless suffix (e.g. "com") would span an entire TLD
  if (!isSuffix || (rpId !== hostname && !rpId.includes('.'))) {
    throw new AuthError('SecurityError', `The relying party ID "${rpId}" is not valid for ${hostname}`);
  }
  return rpId;
}

export function findCandidates(options, hostname, records) {
  const rpId = resolveRpId(options.rpId, hostname);
  const allowed = (options.allowCredentials || []).map((c) => c.id);
  return records.filter((r) => r.rpId === rpId && (allowed.length === 0 || allowed.includes(r.credentialId)));
}

function clientData(type, challenge, origin, crossOrigin) {
  return new TextEncoder().encode(JSON.stringify({ type, challenge, origin, crossOrigin }));
}

async function authenticatorData(rpId, flags, attested) {
  const rpIdHash = await sha256(new TextEncoder().encode(rpId));
  // Signature counter stays 0, like synced passkeys, so a restored backup is never "behind"
  const base = concat(rpIdHash, Uint8Array.of(flags), new Uint8Array(4));
  if (!attested) return base;
  const { credentialId, publicKeyRaw } = attested;
  const cose = cborEncode(new Map([
    [1, 2], [3, ES256], [-1, 1],
    [-2, publicKeyRaw.slice(1, 33)],
    [-3, publicKeyRaw.slice(33, 65)],
  ]));
  const idLength = Uint8Array.of(credentialId.length >> 8, credentialId.length & 0xff);
  return concat(base, AAGUID, idLength, credentialId, cose);
}

function derInteger(bytes) {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start++;
  let body = bytes.slice(start);
  if (body[0] & 0x80) body = concat(Uint8Array.of(0), body);
  return concat(Uint8Array.of(0x02, body.length), body);
}

function rawSignatureToDer(raw) {
  const body = concat(derInteger(raw.slice(0, 32)), derInteger(raw.slice(32)));
  return concat(Uint8Array.of(0x30, body.length), body);
}

export async function createCredential(options, origin, hostname, crossOrigin, existing) {
  const rpId = resolveRpId(options.rp && options.rp.id, hostname);

  const params = options.pubKeyCredParams || [];
  if (params.length > 0 && !params.some((p) => p.alg === ES256)) {
    throw new AuthError('NotSupportedError', 'This site requires an algorithm that is not supported (ES256 is needed)');
  }

  const excluded = (options.excludeCredentials || []).map((c) => c.id);
  if (existing.some((r) => r.rpId === rpId && excluded.includes(r.credentialId))) {
    throw new AuthError('InvalidStateError', 'A passkey for this account already exists');
  }

  const keyPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const publicKeyRaw = new Uint8Array(await crypto.subtle.exportKey('raw', keyPair.publicKey));
  const publicKeySpki = new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey));
  const privateKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey);

  const credentialId = crypto.getRandomValues(new Uint8Array(32));
  const id = b64uEncode(credentialId);

  const clientDataJSON = clientData('webauthn.create', options.challenge, origin, crossOrigin);
  const authData = await authenticatorData(rpId, FLAG_UP | FLAG_UV | FLAG_AT, { credentialId, publicKeyRaw });
  const attestationObject = cborEncode(new Map([
    ['fmt', 'none'],
    ['attStmt', new Map()],
    ['authData', authData],
  ]));

  const user = options.user || {};
  const record = {
    credentialId: id,
    rpId,
    rpName: (options.rp && options.rp.name) || rpId,
    userId: user.id || b64uEncode(crypto.getRandomValues(new Uint8Array(16))),
    userName: user.name || '',
    userDisplayName: user.displayName || '',
    privateKeyJwk,
    publicKey: b64uEncode(publicKeySpki),
    created: Date.now(),
    lastUsed: null,
  };

  return {
    record,
    result: {
      id,
      rawId: id,
      clientDataJSON: b64uEncode(clientDataJSON),
      attestationObject: b64uEncode(attestationObject),
      authenticatorData: b64uEncode(authData),
      publicKey: record.publicKey,
      publicKeyAlgorithm: ES256,
    },
  };
}

// The UV flag is only claimed when the user explicitly picked the account in a prompt.
export async function createAssertion(options, origin, crossOrigin, record, userVerified = false) {
  const clientDataJSON = clientData('webauthn.get', options.challenge, origin, crossOrigin);
  const authData = await authenticatorData(record.rpId, userVerified ? FLAG_UP | FLAG_UV : FLAG_UP, null);
  const key = await crypto.subtle.importKey(
    'jwk', record.privateKeyJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign'],
  );
  const signed = concat(authData, await sha256(clientDataJSON));
  const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, signed));

  return {
    id: record.credentialId,
    rawId: record.credentialId,
    clientDataJSON: b64uEncode(clientDataJSON),
    authenticatorData: b64uEncode(authData),
    signature: b64uEncode(rawSignatureToDer(raw)),
    userHandle: record.userId,
  };
}
