// The oracle attestation format v1 and its key certificates, with the BIP-340 signatures both
// use. Shared by the page (app.js) and the tests; no dependencies, so it runs in a browser
// and in Node alike.
//
//   attestation  digest = SHA256(tag || tag || feed_id || value || time || info || nonce)
//                tag = SHA256("simplicity-oracle/attestation/v1")
//   certificate  digest = SHA256(ctag || ctag || subject || role || feed_id || valid_from || valid_until)
//                ctag = SHA256("simplicity-oracle/certificate/v1")
//
// feed_id is the feed's name, zero-padded to 32 bytes (all zero: any feed); value is 8 bytes,
// the times 4 and role 1, all big-endian; subject, info and nonce are 32 bytes each.

export class OracleError extends Error {}

export const ROLE_ORACLE = 1;    // the certified key signs attestations
export const ROLE_DELEGATE = 2;  // the certified key signs certificates
export const DEFAULT_FEED = 'BTC/USD:2';
export const DEFAULT_INFO_TEXT = 'median|binance,bitstamp,coinbase,kraken,okx';
export const ATTESTATION_TAG = 'simplicity-oracle/attestation/v1';
export const CERTIFICATE_TAG = 'simplicity-oracle/certificate/v1';

// ---- Bytes ------------------------------------------------------------------------------

export const hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
export const utf8 = s => new TextEncoder().encode(s);

/** Hex, with or without 0x, as bytes; `len` is the number of bytes it must be, if given. */
export function unhex(text, len, what = 'the value') {
  const s = String(text).trim().replace(/^0x/i, '');
  if (!/^([0-9a-fA-F]{2})*$/.test(s) || (len != null && s.length !== 2 * len)) {
    throw new OracleError(len != null ? `${what} is not ${len} bytes of hex` : `${what} is not hex`);
  }
  return Uint8Array.from(s.match(/../g) || [], x => parseInt(x, 16));
}

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

/** Hex as this code writes it: lower case, no 0x. Pasted documents may have either. */
const plain = (text, len, what) => hex(unhex(text, len, what));

const toBig = b => BigInt('0x' + (hex(b) || '0'));
const toBytes = (n, len) => unhex(n.toString(16).padStart(2 * len, '0'));

export function randomBytes(n) {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

// ---- SHA-256 ----------------------------------------------------------------------------
// Written out because the browser's own (crypto.subtle) is asynchronous and missing on pages
// not served over HTTPS. The constants are the fractional parts of the square roots (initial
// state) and cube roots (round constants) of the first primes, as the standard defines them.

const PRIMES = [];
for (let n = 2; PRIMES.length < 64; n++) if (PRIMES.every(p => n % p)) PRIMES.push(n);
const frac32 = x => Math.floor((x % 1) * 2 ** 32);
const SHA_INIT = PRIMES.slice(0, 8).map(p => frac32(Math.sqrt(p)));
const SHA_K = PRIMES.map(p => frac32(Math.cbrt(p)));
const rotr = (x, n) => (x >>> n) | (x << (32 - n));

export function sha256(msg) {
  const padded = new Uint8Array(((msg.length + 9 + 63) >> 6) << 6);
  padded.set(msg);
  padded[msg.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, Math.floor(msg.length / 2 ** 29));
  view.setUint32(padded.length - 4, (msg.length << 3) >>> 0);
  const state = Uint32Array.from(SHA_INIT), w = new Uint32Array(64);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + 4 * i);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    let [a, b, c, d, e, f, g, h] = state;
    for (let i = 0; i < 64; i++) {
      const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + SHA_K[i] + w[i]) | 0;
      const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    [a, b, c, d, e, f, g, h].forEach((x, i) => { state[i] += x; });
  }
  const out = new Uint8Array(32);
  state.forEach((x, i) => new DataView(out.buffer).setUint32(4 * i, x));
  return out;
}

/** BIP-340's tagged hash: SHA256(SHA256(tag) || SHA256(tag) || msg). */
export function taggedHash(tag, msg) {
  const t = sha256(utf8(tag));
  return sha256(concat(t, t, msg));
}

// ---- BIP-340 over secp256k1 -------------------------------------------------------------
// Points are Jacobian triples [X, Y, Z] (x = X/Z^2, y = Y/Z^3), which need no division until
// the end; null is the point at infinity. Not constant-time: these are test keys.

const P = 2n ** 256n - 2n ** 32n - 977n;
const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const G = [0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n,
           0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n, 1n];
const mod = (a, m = P) => ((a % m) + m) % m;

function modPow(base, exp, m) {
  let r = 1n;
  for (base = mod(base, m); exp > 0n; exp >>= 1n) {
    if (exp & 1n) r = r * base % m;
    base = base * base % m;
  }
  return r;
}

function double(pt) {
  if (pt === null || pt[1] === 0n) return null;
  const [x, y, z] = pt;
  const a = x * x % P, b = y * y % P, c = b * b % P;
  const d = 2n * ((x + b) ** 2n - a - c) % P, e = 3n * a % P;
  const x3 = mod(e * e - 2n * d);
  return [x3, mod(e * (d - x3) - 8n * c), 2n * y * z % P];
}

function add(p1, p2) {
  if (p1 === null) return p2;
  if (p2 === null) return p1;
  const [x1, y1, z1] = p1, [x2, y2, z2] = p2;
  const z1z1 = z1 * z1 % P, z2z2 = z2 * z2 % P;
  const u1 = x1 * z2z2 % P, u2 = x2 * z1z1 % P;
  const s1 = y1 * z2 * z2z2 % P, s2 = y2 * z1 * z1z1 % P;
  if (u1 === u2) return s1 === s2 ? double(p1) : null;
  const h = mod(u2 - u1), r = mod(s2 - s1);
  const h2 = h * h % P, h3 = h * h2 % P, v = u1 * h2 % P;
  const x3 = mod(r * r - h3 - 2n * v);
  return [x3, mod(r * (v - x3) - s1 * h3), h * z1 * z2 % P];
}

function mul(pt, k) {
  let r = null;
  for (; k > 0n; k >>= 1n) {
    if (k & 1n) r = add(r, pt);
    pt = double(pt);
  }
  return r;
}

/** A Jacobian point as affine [x, y]; null stays null. */
function affine(pt) {
  if (pt === null) return null;
  const zi = modPow(pt[2], P - 2n, P), zi2 = zi * zi % P;
  return [pt[0] * zi2 % P, pt[1] * zi2 % P * zi % P];
}

/** The point with this x coordinate and an even y, or null if x isn't on the curve. */
function liftX(x) {
  if (x >= P) return null;
  const ySq = mod(x ** 3n + 7n), y = modPow(ySq, (P + 1n) / 4n, P);
  if (y * y % P !== ySq) return null;
  return [x, y % 2n === 0n ? y : P - y, 1n];
}

function secretScalar(secret) {
  const d = secret.length === 32 ? toBig(secret) : 0n;
  if (d < 1n || d >= N) throw new OracleError('the secret key is not 32 bytes in the curve\'s range');
  return d;
}

/** The x-only public key of a 32-byte secret key. */
export function xonly(secret) {
  return toBytes(affine(mul(G, secretScalar(secret)))[0], 32);
}

export function randomSecret() {
  for (;;) {
    const s = randomBytes(32);
    if (toBig(s) >= 1n && toBig(s) < N) return s;
  }
}

/** A BIP-340 signature of a 32-byte message; `aux` is the 32 bytes of auxiliary randomness. */
export function sign(msg, secret, aux = randomBytes(32)) {
  const d0 = secretScalar(secret), pt = affine(mul(G, d0));
  const d = pt[1] % 2n === 0n ? d0 : N - d0;
  const px = toBytes(pt[0], 32);
  const t = toBytes(d ^ toBig(taggedHash('BIP0340/aux', aux)), 32);
  const k0 = toBig(taggedHash('BIP0340/nonce', concat(t, px, msg))) % N;
  if (k0 === 0n) throw new OracleError('the signing nonce came out zero: sign again');
  const r = affine(mul(G, k0));
  const k = r[1] % 2n === 0n ? k0 : N - k0;
  const rx = toBytes(r[0], 32);
  const e = toBig(taggedHash('BIP0340/challenge', concat(rx, px, msg))) % N;
  const sig = concat(rx, toBytes((k + e * d) % N, 32));
  if (!verify(msg, px, sig)) throw new OracleError('the signature just made does not verify');
  return sig;
}

export function verify(msg, pubkey, sig) {
  if (pubkey.length !== 32 || sig.length !== 64) return false;
  const pt = liftX(toBig(pubkey));
  const r = toBig(sig.slice(0, 32)), s = toBig(sig.slice(32));
  if (pt === null || r >= P || s >= N) return false;
  const e = toBig(taggedHash('BIP0340/challenge', concat(sig.slice(0, 32), pubkey, msg))) % N;
  const rr = affine(add(mul(G, s), mul(pt, N - e)));
  return rr !== null && rr[1] % 2n === 0n && rr[0] === r;
}

// ---- The specifications' public test keys ----------------------------------------------
// Each secret is the SHA-256 of a published phrase, so anyone can sign as them: never use
// them for anything real.

const testKey = phrase => {
  const secret = sha256(utf8(phrase));
  return { secret: hex(secret), public: hex(xonly(secret)) };
};
export const TEST_KEYS = {
  root: testKey('simplicity-oracle test root key'),
  delegate: testKey('simplicity-oracle test delegate key'),
  oracle: testKey('simplicity-oracle test key'),
};

// ---- The formats ------------------------------------------------------------------------

/** A feed's name as its 32-byte id: printable ASCII, zero-padded; null is any feed. */
export function feedId(name) {
  if (name === null || name === undefined) return new Uint8Array(32);
  const b = utf8(name);
  if (b.length < 1 || b.length > 32 || b.some(c => c < 0x21 || c > 0x7E)) {
    throw new OracleError(`feed ${JSON.stringify(name)} is not 1 to 32 bytes of printable ASCII without spaces`);
  }
  return concat(b, new Uint8Array(32 - b.length));
}

function uint(n, bytes, what) {
  let v;
  try { v = BigInt(n); } catch { v = -1n; }
  if (v < 0n || v >= 1n << BigInt(8 * bytes)) throw new OracleError(`${what} must be a whole number that fits ${8 * bytes} bits`);
  return toBytes(v, bytes);
}

/** The bytes an attestation's digest hashes, after the tag: 108 of them. */
export function attestationMessage(feed, value, time, info, nonce) {
  return concat(feedId(feed), uint(value, 8, 'the value'), uint(time, 4, 'the time'), info, nonce);
}

export function attestationDigest(feed, value, time, info, nonce) {
  return taggedHash(ATTESTATION_TAG, attestationMessage(feed, value, time, info, nonce));
}

/** The bytes a certificate's digest hashes, after the tag: 73 of them. */
export function certificateMessage(subject, role, feed, validFrom, validUntil) {
  return concat(subject, uint(role, 1, 'the role'), feedId(feed),
                uint(validFrom, 4, 'valid_from'), uint(validUntil, 4, 'valid_until'));
}

export function certificateDigest(subject, role, feed, validFrom, validUntil) {
  return taggedHash(CERTIFICATE_TAG, certificateMessage(subject, role, feed, validFrom, validUntil));
}

/** BASE/QUOTE:DECIMALS: the value is the price times 10^DECIMALS. */
export function decimals(feed) {
  const m = /:(\d{1,2})$/.exec(feed);
  if (!m) throw new OracleError(`feed ${JSON.stringify(feed)} has no :DECIMALS, so give the value instead of a price`);
  return Number(m[1]);
}

/** A price such as "84231.50" as the feed's integer value, a BigInt. */
export function scaled(price, feed) {
  const d = decimals(feed);
  const m = /^(\d+)(?:\.(\d*))?$/.exec(String(price).replace(/[,$\s]/g, ''));
  if (!m) throw new OracleError(`price ${JSON.stringify(price)} is not a number, or is negative`);
  const fraction = (m[2] || '').replace(/0+$/, '');
  if (fraction.length > d) throw new OracleError(`price ${price} doesn't fit ${feed}: at most ${d} decimals`);
  return BigInt(m[1] + fraction.padEnd(d, '0'));
}

/** A feed's integer value as a price, such as "84,231.50". */
export function priceText(value, feed) {
  const d = decimals(feed), s = BigInt(value).toString().padStart(d + 1, '0');
  const whole = s.slice(0, s.length - d).replace(/\B(?=(\d{3})+$)/g, ',');
  return d ? `${whole}.${s.slice(s.length - d)}` : whole;
}

/**
 * Sign an attestation. `info` and `nonce` are 32 bytes each; a zero nonce is a public
 * attestation. `aux` is the signature's auxiliary randomness: fresh unless given.
 */
export function makeAttestation(secret, { feed, value, time, info, nonce = new Uint8Array(32), aux }) {
  if (info.length !== 32 || nonce.length !== 32) throw new OracleError('info and nonce are 32 bytes each');
  const sig = sign(attestationDigest(feed, value, time, info, nonce), secret, aux);
  return { key: hex(xonly(secret)), feed, value: BigInt(value).toString(), time: Number(time),
           info: hex(info), nonce: hex(nonce), sig: hex(sig) };
}

/** Sign a certificate: `issuer` (a secret key) certifies `subject` (a public key). */
export function makeCertificate(issuer, { subject, role, feed, validFrom, validUntil, aux }) {
  if (subject.length !== 32) throw new OracleError('the subject is not a 32-byte public key');
  const sig = sign(certificateDigest(subject, role, feed, validFrom, validUntil), issuer, aux);
  return { issuer: hex(xonly(issuer)), subject: hex(subject), role: Number(role), feed: feed ?? null,
           valid_from: Number(validFrom), valid_until: Number(validUntil), sig: hex(sig) };
}

/** Verify an attestation's signature; returns its fields, parsed. */
export function checkAttestation(a) {
  const info = unhex(a.info, 32, 'info'), nonce = unhex(a.nonce ?? hex(new Uint8Array(32)), 32, 'nonce');
  const digest = attestationDigest(a.feed, a.value, a.time, info, nonce);
  if (!verify(digest, unhex(a.key, 32, 'the attestation\'s key'), unhex(a.sig, 64, 'the attestation\'s signature'))) {
    throw new OracleError('the attestation\'s signature doesn\'t verify');
  }
  return { value: BigInt(a.value), time: Number(a.time), info, nonce };
}

/** Verify one certificate of a chain against the attestation it has to cover; returns its subject. */
export function checkCertificate(c, issuer, role, feed, time) {
  const subject = unhex(c.subject, 32, 'a certificate\'s subject');
  const digest = certificateDigest(subject, role, c.feed, c.valid_from, c.valid_until);
  if (c.role !== role || !verify(digest, issuer, unhex(c.sig, 64, 'a certificate\'s signature'))) {
    throw new OracleError(`a certificate in the chain isn't a role ${role} certificate from ${hex(issuer)}`);
  }
  if (!(c.valid_from <= time && time <= c.valid_until)) {
    throw new OracleError(`a certificate covers ${c.valid_from} to ${c.valid_until}, not the attestation's time ${time}`);
  }
  if (c.feed !== null && c.feed !== feed) throw new OracleError(`a certificate is for ${c.feed}, not ${feed}`);
  return subject;
}

const ZERO_NONCE = new Uint8Array(32);

/**
 * The nonce of an attestation made for one UTXO: SHA256(txid || vout), with the txid in the
 * byte order of a serialized transaction, the reverse of the hex an explorer shows, which is
 * what `txid` takes.
 */
export function outpointNonce(txid, vout) {
  return sha256(concat(unhex(txid, 32, 'the txid').reverse(), uint(vout, 4, 'the output number')));
}

/** A UTXO written txid:vout, as its nonce. */
export function utxoNonce(text) {
  const m = /^([0-9a-fA-F]{64}):(\d+)$/.exec(String(text).trim());
  if (!m) throw new OracleError('a UTXO is written txid:vout, the txid as an explorer shows it: 64 hex digits');
  return outpointNonce(m[1], m[2]);
}

/**
 * Verify the signature of an attestation that must carry `nonce`: zero for a public one, or
 * the nonce of the UTXO it was made for. Returns its time.
 */
function checkNonce(a, nonce) {
  const { time, nonce: has } = checkAttestation(a);
  if (hex(has) !== hex(nonce)) {
    throw new OracleError(nonce.some(x => x)
      ? 'the attestation isn\'t made for that UTXO: its nonce is another'
      : 'the attestation\'s nonce ties it to one use: the standard check takes public attestations');
  }
  return time;
}

/**
 * Check an attestation as a contract that holds the oracle's own key does, with no
 * certificates: signed by `key`, and public unless `nonce` is given.
 */
export function checkDirect(a, key, nonce = ZERO_NONCE) {
  checkNonce(a, nonce);
  if (plain(a.key, 32, 'the attestation\'s key') !== hex(key)) {
    throw new OracleError('the attestation is signed by another key than the contract holds');
  }
}

/**
 * Check an attestation and its chain under `root`, as a contract's standard check does: an
 * attestation, public unless `nonce` is given, signed by a key that one certificate (root to
 * oracle) or two (root to delegate, delegate to oracle) certify for its feed and time.
 */
export function checkChain(a, chain, root, nonce = ZERO_NONCE) {
  chainLength(chain);
  const time = checkNonce(a, nonce);
  let issuer = root;
  if (chain.length === 2) issuer = checkCertificate(chain[0], issuer, ROLE_DELEGATE, a.feed, time);
  if (hex(checkCertificate(chain[chain.length - 1], issuer, ROLE_ORACLE, a.feed, time)) !== plain(a.key, 32, 'the attestation\'s key')) {
    throw new OracleError('the chain certifies another key than the attestation\'s');
  }
}

function chainLength(chain) {
  if (chain.length !== 1 && chain.length !== 2) {
    throw new OracleError('a chain is one certificate (root to oracle) or two (root to delegate, delegate to oracle)');
  }
}

const certWitness = c =>
  `(0x${plain(c.subject, 32, 'a certificate\'s subject')}, 0x${hex(feedId(c.feed))}, ${c.valid_from}, ${c.valid_until}, ` +
  `0x${plain(c.sig, 64, 'a certificate\'s signature')})`;

/**
 * An attestation and its chain as the ATTESTATION and CHAIN witness params a contract action
 * takes. A `chain` of null is for a contract that holds the oracle's own key: `root` is then
 * that key, and there is no CHAIN. `merge` is other
 * params to include; `prefix` names them P_ATTESTATION and P_CHAIN. `nonce` is the
 * nonce the contract hashes, if not zero. `check: false` skips verifying them under `root`, to
 * make params a contract should refuse.
 */
export function makeParams(a, chain, root, { merge = {}, prefix = '', check = true, nonce } = {}) {
  if (chain !== null) chainLength(chain);
  if (check) chain === null ? checkDirect(a, root, nonce) : checkChain(a, chain, root, nonce);
  const value = BigInt(a.value).toString(), time = Number(a.time);
  const name = n => (prefix ? `${prefix}_${n}` : n);
  const out = { ...merge };
  out[name('ATTESTATION')] = `(${value}, ${time}, 0x${plain(a.info, 32, 'info')}, 0x${plain(a.sig, 64, 'the attestation\'s signature')})`;
  if (chain !== null) {
    out[name('CHAIN')] = chain.length === 1
      ? `Left(${certWitness(chain[0])})`
      : `Right((${certWitness(chain[0])}, ${certWitness(chain[1])}))`;
  }
  return out;
}

const CERTIFICATE_TYPE = '(Pubkey, u256, u32, u32, Signature)';
const WITNESS_TYPES = {
  ATTESTATION: '(u64, u32, u256, Signature)',
  CHAIN: `Either<${CERTIFICATE_TYPE}, (${CERTIFICATE_TYPE}, ${CERTIFICATE_TYPE})>`,
};

/**
 * The same as makeParams, as a SimplicityHL witness file: each value with its type. It holds
 * the witness alone, so it takes no `merge`.
 */
export function makeWitness(a, chain, root, { prefix = '', check = true, nonce } = {}) {
  const params = makeParams(a, chain, root, { prefix, check, nonce });
  return Object.fromEntries(Object.entries(params).map(([name, value]) =>
    [name, { value, type: WITNESS_TYPES[prefix ? name.slice(prefix.length + 1) : name] }]));
}
