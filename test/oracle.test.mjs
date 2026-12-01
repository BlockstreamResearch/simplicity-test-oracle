// The specifications' test vectors, which are signed with 32 zero bytes of auxiliary
// randomness, and the page's own helpers. Run with: node --test

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  DEFAULT_FEED, DEFAULT_INFO_TEXT, OracleError, TEST_KEYS, attestationDigest, certificateDigest,
  checkChain, checkDirect, hex, makeAttestation, makeCertificate, makeParams, makeWitness, outpointNonce, priceText, scaled, sha256, sign,
  unhex, utf8, utxoNonce, verify, xonly,
} from '../oracle.js';

const ZERO = new Uint8Array(32);
const secret = name => unhex(TEST_KEYS[name].secret);
const pub = name => unhex(TEST_KEYS[name].public);
const info = sha256(utf8(DEFAULT_INFO_TEXT));

test('sha256', () => {
  assert.equal(hex(sha256(utf8(''))), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(hex(sha256(utf8('abc'))), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  // Longer than one block, and a padding that spills into a block of its own.
  assert.equal(hex(sha256(utf8('a'.repeat(119)))), '31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb');
});

test('the test keys', () => {
  assert.equal(TEST_KEYS.root.public, '02690003b8eb4acc4d85df482b63a0e84e065927f77b38043df17ef1561bfad4');
  assert.equal(TEST_KEYS.delegate.public, '24e0f8125220c0a1c279c20cf79d0f203698e6bc6863bfb8f8d54a128f36a09d');
  assert.equal(TEST_KEYS.oracle.public, 'de7664e3e108181916407ac3f53c69100b200428860aaa713a57ff2a40186262');
  assert.equal(TEST_KEYS.oracle.secret, 'de7d346f38348689456548c7c1ffbc82e59adb18f6b908c9cdcb930c82a36769');
});

test('the specifications\' signatures', () => {
  const vectors = [
    ['attestation vector 1', attestationDigest(DEFAULT_FEED, 8423150, 1792742400, info, ZERO), 'oracle',
     '913d23edb2648167f9ab19e934ca8751c4e59aa77c6ac875c71ed4d66ee7a614bec8e74a9c9fc8959e7f497844b814fb823834560e8a97b19669bba864766adf'],
    ['attestation vector 2', attestationDigest(DEFAULT_FEED, 8422975, 1792742437, info,
      unhex('faca044259bf125a9b2973782d6f8536da8fe71a86a2269c2c448630d4184403')), 'oracle',
     '6d65cc3a9d0eee7e0aecc1f732f5584386f053c8bd1110737b86b97d72aeba26a67f92373bde99a521e7caaf73fbaf74fa53c61ed5e9adc34ceee7472c6fb395'],
    ['certificate C1', certificateDigest(pub('oracle'), 1, DEFAULT_FEED, 1792108800, 1794700799), 'root',
     'ad841923df9f81a8c9516c99e78ba667ff95856589436f5ea1668e7af808b9c6f96c019994b8d25bfffaf71df4a5752a1742fdd09e6109470708bb03ea26e5cc'],
    ['certificate C2', certificateDigest(pub('delegate'), 2, null, 1767225600, 1798761599), 'root',
     '93bab39ee6955a2de27dfe04889a493622b46722e57d22c07a0f8b76cb4eeef6c7edb60df18d463c4ea67f2e46e518424d39f643345f44fd90f6da0a49b56acf'],
    ['certificate C3', certificateDigest(pub('oracle'), 1, DEFAULT_FEED, 1792108800, 1794700799), 'delegate',
     'e03ad8ccc3b2a4c90546a533c28167db8297b8cd2bd54cf2dbd90db3bcbb6d74d99cd6e3409b7a96963ef9b98674385d68b5959f64f4bde07aa02e712e3b6902'],
  ];
  for (const [name, digest, key, want] of vectors) {
    assert.equal(hex(sign(digest, secret(key), ZERO)), want, name);
    assert.ok(verify(digest, pub(key), unhex(want)), name);
  }
});

test('BIP-340\'s own first vector', () => {
  const key = unhex('00'.repeat(31) + '03'), sig =
    'e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0';
  assert.equal(hex(xonly(key)), 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9');
  assert.equal(hex(sign(ZERO, key, ZERO)), sig);
  assert.ok(verify(ZERO, xonly(key), unhex(sig)));
  assert.ok(!verify(sha256(ZERO), xonly(key), unhex(sig)));
});

test('prices', () => {
  assert.equal(scaled('84231.50', 'BTC/USD:2'), 8423150n);
  assert.equal(scaled('$84,231.5', 'BTC/USD:2'), 8423150n);
  assert.equal(scaled('84231.500', 'BTC/USD:2'), 8423150n);
  assert.equal(scaled('7', 'X/Y:0'), 7n);
  assert.equal(priceText(8423150n, 'BTC/USD:2'), '84,231.50');
  assert.equal(priceText(5n, 'BTC/USD:2'), '0.05');
  assert.equal(priceText(1234567n, 'X/Y:0'), '1,234,567');
  assert.throws(() => scaled('84231.505', 'BTC/USD:2'), OracleError);
  assert.throws(() => scaled('-1', 'BTC/USD:2'), OracleError);
  assert.throws(() => scaled('1', 'BTCUSD'), OracleError);
});

test('params from a direct and a delegated chain', () => {
  const window = { validFrom: 1792108800, validUntil: 1794700799, aux: ZERO };
  const a = makeAttestation(secret('oracle'), { feed: DEFAULT_FEED, value: 8423150n, time: 1792742400, info, aux: ZERO });
  const c1 = makeCertificate(secret('root'), { subject: pub('oracle'), role: 1, feed: DEFAULT_FEED, ...window });
  const c2 = makeCertificate(secret('root'), { subject: pub('delegate'), role: 2, feed: null, validFrom: 1767225600, validUntil: 1798761599, aux: ZERO });
  const c3 = makeCertificate(secret('delegate'), { subject: pub('oracle'), role: 1, feed: DEFAULT_FEED, ...window });

  const direct = makeParams(a, [c1], pub('root'), { merge: { fee_rate: '0.2' } });
  assert.deepEqual(Object.keys(direct), ['fee_rate', 'ATTESTATION', 'CHAIN']);
  assert.equal(direct.ATTESTATION, `(8423150, 1792742400, 0x${hex(info)}, 0x${a.sig})`);
  assert.equal(direct.CHAIN, `Left((0x${TEST_KEYS.oracle.public}, 0x${hex(utf8(DEFAULT_FEED))}${'00'.repeat(23)}, 1792108800, 1794700799, 0x${c1.sig}))`);

  const delegated = makeParams(a, [c2, c3], pub('root'), { prefix: 'P' });
  assert.ok(delegated.P_CHAIN.startsWith(`Right(((0x${TEST_KEYS.delegate.public}, 0x${'00'.repeat(32)}, `));
});

test('what the check refuses', () => {
  const now = 1792742400;
  const att = (over = {}) => makeAttestation(secret('oracle'), { feed: DEFAULT_FEED, value: 100n, time: now, info, ...over });
  const cert = (over = {}) => makeCertificate(secret('root'),
    { subject: pub('oracle'), role: 1, feed: DEFAULT_FEED, validFrom: now - 10, validUntil: now + 10, ...over });
  const root = pub('root');

  checkChain(att(), [cert()], root);
  checkChain(att(), [cert({ feed: null })], root);
  assert.throws(() => checkChain({ ...att(), value: '101' }, [cert()], root), /signature/);
  assert.throws(() => checkChain(att({ nonce: sha256(utf8('once')) }), [cert()], root), /nonce/);
  assert.throws(() => checkChain(att({ time: now + 11 }), [cert()], root), /covers/);
  assert.throws(() => checkChain(att(), [cert({ feed: 'ETH/USD:2' })], root), /ETH/);
  assert.throws(() => checkChain(att(), [cert({ role: 2 })], root), /role 1/);
  assert.throws(() => checkChain(att(), [cert()], pub('delegate')), /role 1/);
  assert.throws(() => checkChain(att(), [cert({ subject: pub('delegate') })], root), /another key/);
  // Unchecked, the same params come out, for a contract to refuse.
  assert.ok(makeParams({ ...att(), value: '101' }, [cert()], root, { check: false }).ATTESTATION.startsWith('(101, '));
});

test('chains of the wrong length, and hex written another way', () => {
  const now = 1792742400, root = pub('root');
  const a = makeAttestation(secret('oracle'), { feed: DEFAULT_FEED, value: 100n, time: now, info });
  const c = makeCertificate(secret('root'), { subject: pub('oracle'), role: 1, feed: DEFAULT_FEED, validFrom: now - 10, validUntil: now + 10 });
  assert.throws(() => checkChain(a, [], root), OracleError);
  assert.throws(() => checkChain(a, [{}, {}, c], root), /one certificate/);
  assert.throws(() => makeParams(a, [c, c, c], root, { check: false }), /one certificate/);

  const loud = x => '0x' + x.toUpperCase();
  const pasted = makeParams({ ...a, key: loud(a.key), info: loud(a.info), sig: loud(a.sig) },
    [{ ...c, subject: loud(c.subject), sig: loud(c.sig) }], root);
  assert.deepEqual(pasted, makeParams(a, [c], root));
});

test('no chain: the contract holds the oracle\'s key', () => {
  const a = makeAttestation(secret('oracle'), { feed: DEFAULT_FEED, value: 100n, time: 1792742400, info });
  const params = makeParams(a, null, pub('oracle'));
  assert.deepEqual(Object.keys(params), ['ATTESTATION']);
  assert.equal(params.ATTESTATION, `(100, 1792742400, 0x${hex(info)}, 0x${a.sig})`);
  assert.throws(() => checkDirect(a, pub('root')), /another key/);
  assert.throws(() => checkDirect({ ...a, value: '101' }, pub('oracle')), /signature/);
  assert.throws(() => checkDirect(makeAttestation(secret('oracle'), { feed: DEFAULT_FEED, value: 100n, time: 1, info, nonce: info }), pub('oracle')), /nonce/);
  assert.ok(makeParams({ ...a, value: '101' }, null, pub('oracle'), { check: false }).ATTESTATION.startsWith('(101, '));
});

test('a price made for one UTXO', () => {
  // The specification's attestation vector 2.
  const utxo = 'cb43967713f8b7d291333f4483f26b804a3e9447dd6a26d7c532f46c58a99fb1', nonce = outpointNonce(utxo, 1);
  assert.equal(hex(nonce), 'faca044259bf125a9b2973782d6f8536da8fe71a86a2269c2c448630d4184403');
  assert.equal(hex(utxoNonce(`${utxo}:1`)), hex(nonce));
  assert.throws(() => utxoNonce('abc:1'), OracleError);

  const a = makeAttestation(secret('oracle'), { feed: DEFAULT_FEED, value: 8422975n, time: 1792742437, info, nonce, aux: ZERO });
  assert.ok(a.sig.startsWith('6d65cc3a9d0eee7e'));
  checkDirect(a, pub('oracle'), nonce);
  assert.throws(() => checkDirect(a, pub('oracle')), /one use/);
  assert.throws(() => checkDirect(a, pub('oracle'), outpointNonce(utxo, 0)), /that UTXO/);
  assert.ok(makeParams(a, null, pub('oracle'), { nonce }).ATTESTATION.startsWith('(8422975, '));
});

test('a witness file', () => {
  const now = 1792742400;
  const a = makeAttestation(secret('oracle'), { feed: DEFAULT_FEED, value: 100n, time: now, info });
  const c = makeCertificate(secret('root'), { subject: pub('oracle'), role: 1, feed: DEFAULT_FEED, validFrom: now - 10, validUntil: now + 10 });
  const w = makeWitness(a, [c], pub('root')), params = makeParams(a, [c], pub('root'));
  assert.deepEqual(w.ATTESTATION, { value: params.ATTESTATION, type: '(u64, u32, u256, Signature)' });
  assert.equal(w.CHAIN.value, params.CHAIN);
  assert.ok(w.CHAIN.type.startsWith('Either<(Pubkey, u256, u32, u32, Signature), ('));
  assert.deepEqual(Object.keys(makeWitness(a, null, pub('oracle'))), ['ATTESTATION']);
  assert.equal(makeWitness(a, [c], pub('root'), { prefix: 'P' }).P_CHAIN.type, w.CHAIN.type);
});
