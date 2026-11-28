import { b64uDecode, b64uEncode, utf8 } from './encoding.js';

const ITERATIONS = 600000;
const FORMAT = 'better-passkeys-backup';

async function deriveKey(password, salt, iterations) {
  const base = await crypto.subtle.importKey('raw', utf8(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function encryptBackup(data, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt, ITERATIONS);
  const body = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, utf8(JSON.stringify(data))));
  return JSON.stringify({
    format: FORMAT,
    version: 1,
    iterations: ITERATIONS,
    salt: b64uEncode(salt),
    iv: b64uEncode(iv),
    data: b64uEncode(body),
  });
}

export async function decryptBackup(text, password) {
  let file;
  try {
    file = JSON.parse(text);
  } catch {
    throw new Error('This is not a backup file');
  }
  if (file.format !== FORMAT || file.version !== 1) throw new Error('This is not a backup file');
  if (!Number.isInteger(file.iterations) || file.iterations < 1 || file.iterations > 5_000_000) {
    throw new Error('This is not a backup file');
  }
  try {
    const key = await deriveKey(password, b64uDecode(file.salt), file.iterations);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64uDecode(file.iv) }, key, b64uDecode(file.data));
    return JSON.parse(new TextDecoder().decode(plain));
  } catch {
    throw new Error('Wrong password or damaged file');
  }
}
