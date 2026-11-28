const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const ALGORITHMS = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

export function base32Decode(input) {
  const clean = input.replace(/[\s-]/g, '').replace(/=+$/, '').toUpperCase();
  if (!clean) throw new Error('Secret key is empty');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error('Secret key must be Base32 (A–Z, 2–7)');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Uint8Array.from(out);
}

export async function generateCode(entry, nowMs = Date.now()) {
  const period = entry.period || 30;
  const digits = entry.digits || 6;
  const seconds = Math.floor(nowMs / 1000);
  const counter = Math.floor(seconds / period);

  const message = new Uint8Array(8);
  new DataView(message.buffer).setBigUint64(0, BigInt(counter));

  const key = await crypto.subtle.importKey(
    'raw', base32Decode(entry.secret), { name: 'HMAC', hash: ALGORITHMS[entry.algorithm || 'SHA1'] }, false, ['sign'],
  );
  const hmac = new Uint8Array(await crypto.subtle.sign('HMAC', key, message));
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary = new DataView(hmac.buffer).getUint32(offset) & 0x7fffffff;
  return {
    code: String(binary % 10 ** digits).padStart(digits, '0'),
    remaining: period - (seconds % period),
    period,
  };
}

// Accepts an otpauth://totp/... URI or a bare Base32 secret.
export function parseOtpInput(input) {
  const text = input.trim();
  if (!/^otpauth:/i.test(text)) return { secret: text.replace(/\s+/g, '').toUpperCase() };

  const url = new URL(text);
  if (url.hostname.toLowerCase() !== 'totp') throw new Error('Only time-based (TOTP) codes are supported');
  const label = decodeURIComponent(url.pathname.slice(1));
  const sep = label.indexOf(':');
  const labelIssuer = sep >= 0 ? label.slice(0, sep).trim() : '';
  const account = (sep >= 0 ? label.slice(sep + 1) : label).trim();
  const p = url.searchParams;
  return {
    secret: (p.get('secret') || '').replace(/\s+/g, '').toUpperCase(),
    issuer: p.get('issuer') || labelIssuer,
    account,
    algorithm: (p.get('algorithm') || 'SHA1').toUpperCase(),
    digits: Number(p.get('digits')) || 6,
    period: Number(p.get('period')) || 30,
  };
}

export function validateEntry(entry) {
  base32Decode(entry.secret);
  if (!ALGORITHMS[entry.algorithm]) throw new Error('Unsupported algorithm');
  if (![6, 7, 8].includes(entry.digits)) throw new Error('Digits must be 6, 7 or 8');
  if (!(entry.period >= 5 && entry.period <= 300)) throw new Error('Period must be between 5 and 300 seconds');
}
