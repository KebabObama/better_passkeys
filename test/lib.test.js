import test from 'node:test';
import assert from 'node:assert/strict';
import { b64uDecode, b64uEncode } from '../lib/encoding.js';
import { cborEncode } from '../lib/cbor.js';
import {
  AuthError, createAssertion, createCredential, findCandidates, parseOrigin, resolveRpId,
} from '../lib/webauthn.js';
import { base32Decode, generateCode, parseOtpInput } from '../lib/totp.js';
import { merge } from '../lib/sync.js';
import { decryptBackup, encryptBackup } from '../lib/backup.js';

const challenge = b64uEncode(crypto.getRandomValues(new Uint8Array(32)));
const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));

function derToRaw(der) {
  const readInt = (offset) => {
    const len = der[offset + 1];
    let bytes = der.slice(offset + 2, offset + 2 + len);
    while (bytes.length > 32) bytes = bytes.slice(1);
    const out = new Uint8Array(32);
    out.set(bytes, 32 - bytes.length);
    return [out, offset + 2 + len];
  };
  const [r, next] = readInt(2);
  const [s] = readInt(next);
  return Uint8Array.from([...r, ...s]);
}

test('cbor encodes ints, text, bytes and maps', () => {
  assert.deepEqual([...cborEncode(new Map([[1, 2], [-7, 'a']]))], [0xa2, 0x01, 0x02, 0x26, 0x61, 0x61]);
  assert.deepEqual([...cborEncode(300)], [0x19, 0x01, 0x2c]);
  assert.deepEqual([...cborEncode(new Uint8Array([1, 2]))], [0x42, 1, 2]);
});

test('registration then assertion produce verifiable WebAuthn data', async () => {
  const { origin, hostname } = parseOrigin('https://login.example.com/path');
  const { record, result } = await createCredential({
    rp: { id: 'example.com', name: 'Example' },
    user: { id: b64uEncode(Uint8Array.of(1, 2, 3)), name: 'alice', displayName: 'Alice' },
    challenge,
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
    excludeCredentials: [],
  }, origin, hostname, false, []);

  const clientData = JSON.parse(new TextDecoder().decode(b64uDecode(result.clientDataJSON)));
  assert.equal(clientData.type, 'webauthn.create');
  assert.equal(clientData.challenge, challenge);
  assert.equal(clientData.origin, 'https://login.example.com');

  const authData = b64uDecode(result.authenticatorData);
  assert.deepEqual(authData.slice(0, 32), await sha256(new TextEncoder().encode('example.com')));
  assert.equal(authData[32], 0x45);

  const assertion = await createAssertion({ challenge }, origin, false, record, true);
  const assertionAuth = b64uDecode(assertion.authenticatorData);
  assert.equal(assertionAuth.length, 37);
  assert.equal(assertionAuth[32], 0x05);
  assert.equal(assertion.userHandle, record.userId);

  const publicKey = await crypto.subtle.importKey(
    'spki', b64uDecode(record.publicKey), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'],
  );
  const signed = new Uint8Array([...assertionAuth, ...await sha256(b64uDecode(assertion.clientDataJSON))]);
  const valid = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' }, publicKey, derToRaw(b64uDecode(assertion.signature)), signed,
  );
  assert.equal(valid, true);
});

test('assertion without explicit confirmation does not claim user verification', async () => {
  const { record } = await createCredential({
    rp: { id: 'example.com' }, user: { id: 'AQ', name: 'a' }, challenge,
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
  }, 'https://example.com', 'example.com', false, []);
  const assertion = await createAssertion({ challenge }, 'https://example.com', false, record);
  assert.equal(b64uDecode(assertion.authenticatorData)[32], 0x01);
});

test('registration is refused when the credential already exists or ES256 is unsupported', async () => {
  const base = {
    rp: { id: 'example.com' }, user: { id: 'AQ', name: 'a' }, challenge,
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
  };
  const { record } = await createCredential(base, 'https://example.com', 'example.com', false, []);
  await assert.rejects(
    createCredential({ ...base, excludeCredentials: [{ id: record.credentialId }] }, 'https://example.com', 'example.com', false, [record]),
    { name: 'InvalidStateError' },
  );
  await assert.rejects(
    createCredential({ ...base, pubKeyCredParams: [{ type: 'public-key', alg: -257 }] }, 'https://example.com', 'example.com', false, []),
    { name: 'NotSupportedError' },
  );
});

test('rpId must be a registrable suffix of the origin and origin must be secure', () => {
  assert.equal(resolveRpId(undefined, 'a.example.com'), 'a.example.com');
  assert.equal(resolveRpId('example.com', 'a.example.com'), 'example.com');
  for (const bad of ['evil.com', 'com', 'ample.com']) {
    assert.throws(() => resolveRpId(bad, 'a.example.com'), AuthError);
  }
  assert.throws(() => parseOrigin('http://example.com'), AuthError);
  assert.doesNotThrow(() => parseOrigin('http://localhost:3000'));
});

test('findCandidates only returns credentials of the same rpId and honours allowCredentials', () => {
  const records = [
    { credentialId: 'a', rpId: 'example.com' },
    { credentialId: 'b', rpId: 'example.com' },
    { credentialId: 'c', rpId: 'other.com' },
  ];
  assert.equal(findCandidates({}, 'www.example.com', records).length, 0);
  assert.equal(findCandidates({ rpId: 'example.com' }, 'www.example.com', records).length, 2);
  assert.deepEqual(
    findCandidates({ rpId: 'example.com', allowCredentials: [{ id: 'b' }, { id: 'c' }] }, 'www.example.com', records)
      .map((r) => r.credentialId),
    ['b'],
  );
});

test('TOTP matches RFC 6238 vectors', async () => {
  const sha1 = { secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', digits: 8, algorithm: 'SHA1' };
  const sha256Entry = { secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA', digits: 8, algorithm: 'SHA256' };
  assert.equal((await generateCode(sha1, 59000)).code, '94287082');
  assert.equal((await generateCode(sha1, 1111111109000)).code, '07081804');
  assert.equal((await generateCode(sha256Entry, 59000)).code, '46119246');
  assert.equal((await generateCode({ ...sha1, digits: 6 }, 59000)).remaining, 1);
});

test('otpauth parsing and base32 validation', () => {
  const parsed = parseOtpInput('otpauth://totp/GitHub:alice%40example.com?secret=jbsw y3dp&issuer=GitHub&digits=8&period=60');
  assert.equal(parsed.issuer, 'GitHub');
  assert.equal(parsed.account, 'alice@example.com');
  assert.equal(parsed.secret, 'JBSWY3DP');
  assert.equal(parsed.digits, 8);
  assert.equal(parsed.period, 60);
  assert.throws(() => parseOtpInput('otpauth://hotp/x?secret=ABC'));
  assert.throws(() => base32Decode('not base32!'));
});

test('backup round-trips and rejects wrong passwords', async () => {
  const data = { passkeys: [{ credentialId: 'x' }], totp: [] };
  const file = await encryptBackup(data, 'correct horse');
  assert.deepEqual(await decryptBackup(file, 'correct horse'), data);
  await assert.rejects(decryptBackup(file, 'wrong'), /Wrong password/);
});

test('sync merge: newest write wins, deletions propagate, edits after deletion survive', () => {
  const rec = (id, modified) => ({ credentialId: id, rpId: 'x.com', modified });
  const a = { items: { 'p:1': rec('1', 10), 'p:2': rec('2', 10) }, deleted: {} };
  const b = { items: { 'p:1': rec('1', 20), 'p:3': rec('3', 5) }, deleted: { 'p:2': 15 } };
  const r = merge(a, b, 100);
  assert.equal(r.items['p:1'].modified, 20);
  assert.ok(r.items['p:3']);
  assert.ok(!r.items['p:2']);
  assert.deepEqual(r.toLocal.removeItems, ['p:2']);
  assert.equal(r.toLocal.del['p:2'], 15);
  assert.ok(r.toRemote.set['p:3'] === undefined && r.toRemote.set['p:1'] === undefined);

  const resurrected = merge({ items: { 'p:2': rec('2', 30) }, deleted: {} }, { items: {}, deleted: { 'p:2': 15 } }, 100);
  assert.ok(resurrected.items['p:2']);
  assert.deepEqual(resurrected.toRemote.removeTombs, ['p:2']);
});

test('sync merge is idempotent and expires old tombstones', () => {
  const state = { items: { 'p:1': { credentialId: '1', modified: 5 } }, deleted: {} };
  const once = merge(state, state, 100);
  assert.deepEqual(once.toLocal, { set: {}, del: {}, removeItems: [], removeTombs: [] });
  assert.deepEqual(once.toRemote, { set: {}, del: {}, removeItems: [], removeTombs: [] });
  const old = merge({ items: {}, deleted: { 'p:9': 1 } }, { items: {}, deleted: {} }, 1 + 61 * 24 * 3600 * 1000);
  assert.deepEqual(old.deleted, {});
});
