// The page: tabs of tasks over oracle.js. Everything is signed in the browser. Results are
// shown, to copy. Nothing is saved until the user presses a result's Download button, which
// writes into a folder they picked (where the browser lets a page do that) or downloads.

import {
  DEFAULT_FEED, DEFAULT_INFO_TEXT, OracleError, ROLE_DELEGATE, ROLE_ORACLE, TEST_KEYS, checkChain, checkDirect, decimals,
  feedId, hex, makeAttestation, makeCertificate, makeParams, makeWitness, priceText, randomBytes, randomSecret,
  scaled, sha256, unhex, utf8, utxoNonce, xonly,
} from './oracle.js';

const ROLES = ['root', 'delegate', 'oracle'];
const HOUR = 3600, DAY = 86400;
const $ = id => document.getElementById(id);
const val = id => $(id).value.trim();
const now = () => Math.floor(Date.now() / 1000);
const minutesAgo = text => now() - Math.round(Number(text) * 60);
const date = t => new Date(t * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
const pretty = doc => JSON.stringify(doc, null, 2) + '\n';

/** An element: h('p', {class: 'bad'}, 'text', child, ...). */
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) k.startsWith('on') ? el.addEventListener(k.slice(2), v) : el.setAttribute(k, v);
  el.append(...children);
  return el;
}

/** A button that copies what `text()` returns. */
function copyButton(text) {
  const b = h('button', { class: 'plain', onclick: () => navigator.clipboard.writeText(text())
    .then(() => { b.textContent = 'Copied'; }, () => { b.textContent = 'Couldn\'t copy'; }) }, 'Copy');
  return b;
}

// ---- Tabs -------------------------------------------------------------------------------
// One [data-tab] panel shows at a time: the one the address's #fragment names.

const panels = [...document.querySelectorAll('[data-tab]')];

function showTab() {
  // #refusal:cert-expired opens the refusal tab with that fault chosen.
  const [want, choice] = location.hash.slice(1).split(':');
  const tab = panels.some(p => p.dataset.tab === want) ? want : 'start';
  if (tab === 'refusal' && [...$('rFault').options].some(o => o.value === choice)) { $('rFault').value = choice; renderTrust(); }
  for (const p of panels) p.hidden = p.dataset.tab !== tab;
  for (const a of document.querySelectorAll('#tabs a')) {
    a.getAttribute('href') === `#${tab}` ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current');
  }
}
window.addEventListener('hashchange', () => { showTab(); window.scrollTo(0, 0); });

// ---- Keys -------------------------------------------------------------------------------
// The secrets, as hex, by role. Remembered in this browser so a contract locked to a key of
// your own keeps working across visits.

let folder = null;  // a FileSystemDirectoryHandle, once the user picks one
const keys = Object.fromEntries(ROLES.map(r => [r, TEST_KEYS[r].secret]));
try {
  const kept = JSON.parse(localStorage.getItem('test-oracle-keys') || '{}');
  for (const r of ROLES) { try { xonly(unhex(kept[r], 32)); keys[r] = hex(unhex(kept[r])); } catch {} }
} catch {}

const secret = role => unhex(keys[role], 32, `the ${role} key's secret`);
const pub = role => xonly(secret(role));

/** Keep a role's secret, if it is a usable key; throws otherwise. */
function storeKey(role, secretHex) {
  const bytes = unhex(secretHex, 32, `the ${role} key's secret`);
  xonly(bytes);
  keys[role] = hex(bytes);
  try { localStorage.setItem('test-oracle-keys', JSON.stringify(keys)); } catch {}
  renderStatus();
}

function renderKeys() {
  $('keys').replaceChildren(...ROLES.map(role => {
    const input = h('input', { class: 'key', value: keys[role], 'aria-label': `${role} secret key`, spellcheck: 'false' });
    const note = h('div', { class: 'muted' });
    const show = () => {
      try {
        storeKey(role, input.value);
        note.replaceChildren('public key ', h('code', {}, hex(pub(role))),
          keys[role] === TEST_KEYS[role].secret ? ' (the test key)' : '');
        note.className = 'muted';
      } catch (e) { note.textContent = e.message; note.className = 'bad'; }
    };
    const set = secretHex => { input.value = secretHex; show(); };
    input.addEventListener('change', show);
    const row = h('div', { class: 'row' }, h('label', { class: 'role' }, role), input,
      h('button', { class: 'plain', onclick: () => set(hex(randomSecret())) }, 'Random'),
      h('button', { class: 'plain', onclick: () => set(TEST_KEYS[role].secret) }, 'Test key'));
    show();
    return h('div', {}, row, note);
  }));
}

// How the contract trusts the oracle: 'direct' and 'delegated' through a root key, 'none' by
// holding the oracle's own key. One choice for every task, remembered.
let trust = 'direct';
try { if (['direct', 'delegated', 'none'].includes(localStorage.getItem('test-oracle-trust'))) trust = localStorage.getItem('test-oracle-trust'); } catch {}

/** The key the contract holds: the root key, or with no certificates the oracle's own. */
const contractKey = () => pub(trust === 'none' ? 'oracle' : 'root');

const TRUST_NOTES = {
  direct: 'A new or rotated oracle key needs only a new certificate from the root key, not a new contract.',
  delegated: 'The root key can stay offline: the delegate certifies oracle keys day to day.',
  none: 'The simplest check, with one signature and no CHAIN param. Changing the oracle\'s key means a new contract.',
};

/** What each task shows for the way its contract trusts the oracle. */
function renderTrust() {
  for (const p of ['q', 'r']) { $(`${p}Chain`).value = trust; $(`${p}ChainNote`).textContent = TRUST_NOTES[trust]; }
  $('qKeyTitle').textContent = trust === 'none' ? 'Build your contract with the oracle\'s key' : 'Build your contract with this root key';
  $('qRoot').textContent = `0x${hex(contractKey())}`;
  // Without certificates there is none to break.
  $('rCertFaults').disabled = trust === 'none';
  if (trust === 'none' && val('rFault').startsWith('cert-')) $('rFault').value = 'att-sig';
}
for (const id of ['qChain', 'rChain']) {
  $(id).addEventListener('change', () => {
    trust = val(id);
    try { localStorage.setItem('test-oracle-trust', trust); } catch {}
    renderStatus();
  });
}

/** The feed's 32-byte id as a program writes it, or why the feed has none. */
function feedIdText() {
  try { return `0x${hex(feedId(val('feed')))}`; } catch (e) { return e.message; }
}

/** The line under the tabs, and everywhere else the feed or the root key is shown. */
function renderStatus() {
  const key = hex(contractKey()), feed = val('feed');
  renderTrust();
  $('qFeedId').textContent = feedIdText();
  for (const el of document.querySelectorAll('.feedName')) el.textContent = feed;
  $('status').replaceChildren('Feed ', h('code', {}, feed), trust === 'none' ? ' · the contract holds the oracle\'s key ' : ' · the contract holds the root key ',
    h('code', { title: key }, `${key.slice(0, 8)}…${key.slice(-4)}`), ' ', copyButton(() => `0x${key}`), ROLES.every(r => keys[r] === TEST_KEYS[r].secret) ? ' · the public test keys' : ' · keys of your own',
    folder ? ` · saving into ${folder.name}/` : '', ' · ', h('a', { href: '#settings' }, 'Change'));
}
$('feed').addEventListener('change', renderStatus);
$('qRootCopy').append(copyButton(() => `0x${hex(contractKey())}`));
$('qFeedIdCopy').append(copyButton(feedIdText));

// ---- Files ------------------------------------------------------------------------------

function safePath(rel) {
  const parts = rel.split('/').filter(Boolean);
  if (!parts.length || parts.some(p => p === '.' || p === '..')) throw new OracleError(`${rel || 'an empty path'} is not a path inside the folder`);
  return parts;
}

/** Write `text` at `rel` inside the chosen folder, or download it; returns what happened. */
async function save(rel, text) {
  const parts = safePath(rel);
  if (!folder) {
    const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: 'application/json' })), download: parts[parts.length - 1] });
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);  // after the browser has read it
    return `Downloaded ${parts[parts.length - 1]}.`;
  }
  let dir = folder;
  for (const p of parts.slice(0, -1)) dir = await dir.getDirectoryHandle(p, { create: true });
  const w = await (await dir.getFileHandle(parts[parts.length - 1], { create: true })).createWritable();
  await w.write(text);
  await w.close();
  return `Wrote ${parts.join('/')} in ${folder.name}/.`;
}

function folderNote() {
  if (!window.showDirectoryPicker) {
    $('pickFolder').hidden = true;
    $('folderNote').textContent = 'This browser can\'t write into a folder, so a result\'s Download button downloads it. Chrome and Edge can.';
  } else {
    $('folderNote').textContent = folder
      ? `Each result's Save button writes into ${folder.name}/.`
      : 'Nothing is saved unless you ask: each result has a Download button, which saves into the folder instead once you choose one.';
  }
  renderStatus();
}

$('pickFolder').addEventListener('click', async () => {
  try { folder = await window.showDirectoryPicker({ mode: 'readwrite' }); } catch { return; }  // dismissed
  folderNote();
});

// ---- Showing results ----------------------------------------------------------------------

/** Run a form's action, showing what it throws in the form's result box. */
function action(button, box, fn) {
  $(button).addEventListener('click', async () => {
    try { await fn(); } catch (e) {
      if (!(e instanceof OracleError || e instanceof SyntaxError || e instanceof DOMException)) console.error(e);
      $(box).replaceChildren(h('p', { class: 'bad' }, e.message));
    }
  });
}

/** A button that saves `text` at the path `file()` gives, and says what happened beside it. */
function saveButton(file, text) {
  const said = h('span', { class: 'muted' });
  const b = h('button', { class: 'plain', onclick: async () => {
    try {
      said.textContent = await save(file(), text);
      said.className = 'muted';
    } catch (e) { said.textContent = e.message; said.className = 'bad'; }
  } }, folder ? `Save into ${folder.name}/` : 'Download');
  return [b, said];
}

/**
 * A result: what happened (a line, or elements), the document, its Copy and Download buttons,
 * and `more`: [title, text] pairs that open on a click, or [title, text, true] to show one
 * outright. `file` gives the path it saves at.
 * Nothing is saved until the button is pressed.
 */
function show(box, note, doc, file, more = []) {
  const text = typeof doc === 'string' ? doc : pretty(doc);
  $(box).replaceChildren(...(typeof note === 'string' ? [h('p', { class: 'good' }, note)] : note),
    h('pre', {}, text), h('div', { class: 'row' }, copyButton(() => text), ...saveButton(file, text)),
    ...more.map(([title, body, open]) => (open
      ? h('div', {}, h('h3', {}, title), h('pre', {}, body), h('div', { class: 'row' }, copyButton(() => body)))
      : h('details', {}, h('summary', { class: 'muted' }, title), h('pre', {}, body)))));
}

function describe(a) {
  let worth = a.value;
  try { worth = `${priceText(a.value, a.feed)} (${a.value})`; } catch {}
  return `${a.feed} at ${worth}, dated ${date(a.time)}`;
}

// ---- Signing ----------------------------------------------------------------------------
// `fault` breaks what is signed in one way, for a contract to refuse.

/** Flip one bit of a hex signature, so it no longer verifies. */
const corrupt = sigHex => sigHex.slice(0, -1) + (parseInt(sigHex.slice(-1), 16) ^ 1).toString(16);

/** A certificate by a role's key. Faults: 'sig' corrupts it, 'key' signs with another key. */
function signedCertificate(issuerRole, { fault = '', ...fields }) {
  const c = makeCertificate(fault === 'key' ? randomSecret() : secret(issuerRole), fields);
  if (fault === 'key') c.issuer = hex(pub(issuerRole));
  if (fault === 'sig') c.sig = corrupt(c.sig);
  return c;
}

/** An attestation by a role's key. Faults: as a certificate's, and 'value' raises it by one. */
function signedAttestation(signerRole, { fault = '', ...fields }) {
  const a = makeAttestation(fault === 'key' ? randomSecret() : secret(signerRole), fields);
  if (fault === 'key') a.key = hex(pub(signerRole));
  if (fault === 'sig') a.sig = corrupt(a.sig);
  if (fault === 'value') a.value = (BigInt(a.value) + 1n).toString();
  return a;
}

const decimalsOrNull = feed => { try { return decimals(feed); } catch { return null; } };

function whole(text) {
  if (!/^\d+$/.test(text)) throw new OracleError(`value ${JSON.stringify(text)} is not a whole number`);
  return BigInt(text);
}

/** A task's amount as the feed's integer value: a price, or the value itself for a feed with no :DECIMALS. */
const amount = (text, feed) => (decimalsOrNull(feed) === null ? whole(text) : scaled(text, feed));

// ---- The tasks: a price, a refusal -------------------------------------------------------
// Each signs with the oracle's key and certifies it for an hour before the price's time to
// thirty days after.

/**
 * The chain for an attestation at `time`: the root key certifies the oracle's, itself
 * ('direct') or through the delegate ('delegated'). None, null, for a contract that holds the
 * oracle's key ('none'). `over` changes the oracle's certificate.
 */
function chainFor(feed, time, shape, over = {}) {
  if (shape === 'none') return null;
  const delegated = shape === 'delegated';
  const span = { validFrom: time - HOUR, validUntil: time + 30 * DAY };
  const oracle = signedCertificate(delegated ? 'delegate' : 'root', { subject: pub('oracle'), role: ROLE_ORACLE, feed, ...span, ...over });
  return delegated ? [signedCertificate('root', { subject: pub('delegate'), role: ROLE_DELEGATE, feed: null, ...span }), oracle] : [oracle];
}

const otherFeed = feed => (feed === DEFAULT_FEED ? 'ETH/USD:2' : DEFAULT_FEED);

/**
 * What a refusal changes: in the attestation, and in the oracle's certificate. The last three
 * leave every signature valid, so they also say which check of the contract's own has to
 * refuse them.
 */
const refusals = (feed, time) => ({
  'att-sig': [{ fault: 'sig' }, {}],
  'att-key': [{ fault: 'key' }, {}],
  'att-value': [{ fault: 'value' }, {}],
  'att-nonce': [{ nonce: randomBytes(32) }, {}],
  'cert-expired': [{}, { validFrom: time - 30 * DAY, validUntil: time - 1 }],
  'cert-future': [{}, { validFrom: time + HOUR, validUntil: time + 30 * DAY }],
  'cert-feed': [{}, { feed: otherFeed(feed) }],
  'cert-role': [{}, { role: ROLE_DELEGATE }],
  'cert-sig': [{}, { fault: 'sig' }],
  'cert-key': [{}, { fault: 'key' }],
  'use-old': [{ time: time - 7 * DAY }, {},
    'every signature here is valid, and the price is a week old. Nothing in a signature says it is stale: only a contract that limits a price\'s age refuses it, with a challenge window or a nonce that ties the price to its UTXO'],
  'use-future': [{ time: time + HOUR }, {},
    'every signature here is valid, and the price is dated an hour ahead. Only a contract that checks the transaction\'s lock time against the price\'s time refuses it'],
  'use-feed': [{ feed: otherFeed(feed) }, { feed: otherFeed(feed) },
    `every signature here is valid, for ${otherFeed(feed)}. A contract refuses it because it hashes its own feed id, ${feed}, which no signature here covers`],
});

/** A task's form: its fields' ids start with `p`. */
function taskInputs(p) {
  const feed = val('feed');
  return { feed, value: amount(val(`${p}Amount`), feed), time: minutesAgo(val(`${p}Ago`)), info: sha256(utf8(DEFAULT_INFO_TEXT)) };
}

/** What makeParams adds to the documents, from the form whose fields' ids start with `p`. */
function paramOptions(p) {
  const merge = val(`${p}Merge`) ? JSON.parse(val(`${p}Merge`)) : {};
  if (merge === null || typeof merge !== 'object' || Array.isArray(merge)) throw new OracleError('the other params must be a JSON object');
  return { merge, prefix: val(`${p}Prefix`) };
}

/** A form's result in the format it asks for: params, or a witness file. */
const output = (p, a, chain, key, options) =>
  (val(`${p}Format`) === 'witness' ? makeWitness(a, chain, key, options) : makeParams(a, chain, key, options));

/** The path a form's result saves at: a witness file's ends .wit. */
const fileName = p => () => (val(`${p}Format`) === 'witness' ? val(`${p}Out`).replace(/\.json$/, '.wit') : val(`${p}Out`));

const chainDoc = chain => (chain.length === 1 ? chain[0] : chain);

/** What was signed, as a result's `more`: the attestation shown outright, the chain on a click. */
function signedDocuments(a, chain) {
  return [['The attestation', pretty(a), true], ...(chain ? [['The chain', pretty(chainDoc(chain))]] : [])];
}

const TRUSTED = {
  direct: 'which the root key certifies',
  delegated: 'which a delegate of the root key certifies',
  none: 'which the contract holds',
};

action('qSign', 'qResult', async () => {
  const fields = taskInputs('q'), nonce = val('qUtxo') ? utxoNonce(val('qUtxo')) : undefined;
  const a = signedAttestation('oracle', { ...fields, nonce }), chain = chainFor(fields.feed, fields.time, trust);
  const doc = output('q', a, chain, contractKey(), { ...paramOptions('q'), nonce });
  show('qResult', `${describe(a)}, signed by the oracle's key, ${TRUSTED[trust]}${nonce ? ', with the nonce of that UTXO' : ''}.`, doc, fileName('q'), signedDocuments(a, chain));
});

action('rSign', 'rResult', async () => {
  const fields = taskInputs('r');
  const [attestationChange, certificateChange, misuse] = refusals(fields.feed, fields.time)[val('rFault')];
  const a = signedAttestation('oracle', { ...fields, ...attestationChange });
  const chain = chainFor(fields.feed, a.time, trust, certificateChange);
  let broken = null;
  try { chain ? checkChain(a, chain, pub('root')) : checkDirect(a, pub('oracle')); } catch (e) {
    if (!(e instanceof OracleError)) throw e;
    broken = e.message;
  }
  // A fault breaks a signature or a certificate; a misuse leaves both valid.
  if ((broken === null) !== Boolean(misuse)) throw new OracleError(broken ?? 'what was signed verifies after all, so there is nothing for a contract to refuse');
  const doc = output('r', a, chain, contractKey(), { ...paramOptions('r'), check: false });
  show('rResult', [h('p', { class: 'good' }, 'A contract should refuse these: ', misuse ?? broken, '.')], doc, fileName('r'), signedDocuments(a, chain));
});

renderKeys();
folderNote();
showTab();
