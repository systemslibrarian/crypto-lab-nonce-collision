import './style.css';
import { mountCtrChallenge } from './student-challenge.ts';
import { readingSectionMarkup } from './reading.ts';
import {
  importCtrKey,
  importCbcKey,
  importGcmKey,
  aesCtrEncrypt,
  aesCtrDecrypt,
  aesCbcEncrypt,
  aesCbcDecrypt,
  cbcCompensatingBlock,
  aesGcmEncrypt,
  aesGcmVerify,
  sharedLeadingBlocks,
  toBlocks,
  runForbiddenAttack,
  randomBytes,
  bytesEqual,
  textToBytes,
  xorBytes,
} from './crypto/aes.ts';
import { combineCiphertexts, cribDrag, readsWell, toReadable } from './crypto/cribdrag.ts';
import {
  chachaPolyEncrypt,
  chachaPolyVerify,
  runOneTimeKeyRecovery,
} from './crypto/aead.ts';
import { gcmCancellation, polyCancellation } from './crypto/cancellation.ts';
import {
  collisionProbability,
  countForProbability,
  formatProbability,
} from './crypto/nonce.ts';

// ── small DOM + format helpers ──
const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const enc = new TextEncoder();

function hex(bytes: Uint8Array, maxBytes = 0): string {
  const arr = maxBytes > 0 && bytes.length > maxBytes ? bytes.slice(0, maxBytes) : bytes;
  const s = Array.from(arr)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join(' ');
  return maxBytes > 0 && bytes.length > maxBytes ? s + ' …' : s;
}

function renderByteLane(container: HTMLElement, bytes: Uint8Array, printableFlags?: boolean[]): void {
  container.textContent = '';
  bytes.forEach((b, i) => {
    const span = document.createElement('span');
    span.className = 'byte';
    if (printableFlags) span.classList.add(printableFlags[i] ? 'printable' : 'nonprint');
    span.textContent = b.toString(16).padStart(2, '0');
    container.appendChild(span);
  });
}

type Level = 'safe' | 'leak' | 'broken';
const ICON: Record<Level, string> = { safe: '✓', leak: '⚠', broken: '✗' };

interface ResultSpec {
  cryptoLabel: string;
  cryptoValue: string;
  level: Level;
  verdictTitle: string;
  verdictDetail: string;
  extraHTML?: string;
}

function renderResult(slot: HTMLElement, spec: ResultSpec): void {
  slot.textContent = '';
  const wrap = document.createElement('div');
  wrap.className = 'result';
  wrap.innerHTML = `
    <div class="crypto-result">
      <span class="cr-label">Cryptographic result</span>
      <span class="cr-value">${escapeHTML(spec.cryptoValue)}</span>
      <span class="cr-sub">${escapeHTML(spec.cryptoLabel)}</span>
    </div>
    <div class="verdict verdict-${spec.level}">
      <span class="v-label">Security verdict</span>
      <span class="v-title"><span class="v-icon" aria-hidden="true">${ICON[spec.level]}</span>${escapeHTML(spec.verdictTitle)}</span>
      <p class="v-detail">${spec.verdictDetail}</p>
    </div>
    ${spec.extraHTML ?? ''}`;
  slot.appendChild(wrap);
}

function escapeHTML(s: string): string {
  return s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c] as string);
}

// ════════════════════════════════════════════════════════════════════════
//  1. THE XOR REVEAL — crib-drag against real AES-CTR ciphertext
// ════════════════════════════════════════════════════════════════════════
let combined: Uint8Array = new Uint8Array(0);

async function encryptForReveal(): Promise<void> {
  const p1 = enc.encode(($('cd-msg1') as HTMLTextAreaElement).value);
  const p2 = enc.encode(($('cd-msg2') as HTMLTextAreaElement).value);
  const key = await importCtrKey(randomBytes(32));
  const counter = randomBytes(16); // ONE reused counter block — the mistake
  const c1 = await aesCtrEncrypt(key, counter, p1);
  const c2 = await aesCtrEncrypt(key, counter, p2);
  combined = combineCiphertexts(c1, c2);

  renderByteLane($('cd-combined'), combined);
  $('cd-panel').hidden = false;
  const off = $('cd-offset') as HTMLInputElement;
  const crib = ($('cd-crib') as HTMLInputElement).value;
  off.max = String(Math.max(0, combined.length - Math.max(1, enc.encode(crib).length)));
  ($('cd-status')).textContent =
    'Both messages encrypted under one key and one reused counter block. The combined lane is P1 XOR P2. Use the crib and offset to recover message 2.';
  updateCribDrag();
}

function updateCribDrag(): void {
  if (combined.length === 0) return;
  const cribBytes = enc.encode(($('cd-crib') as HTMLInputElement).value);
  const off = $('cd-offset') as HTMLInputElement;
  off.max = String(Math.max(0, combined.length - Math.max(1, cribBytes.length)));
  const offset = Math.min(Number(off.value), Number(off.max));
  off.value = String(offset);
  $('cd-offset-val').textContent = `offset ${offset}`;

  const { revealed, printable } = cribDrag(combined, cribBytes, offset);
  renderByteLane($('cd-reveal-lane'), revealed, printable);
  const text = toReadable(revealed);
  const well = readsWell(printable);
  const revealEl = $('cd-reveal-text');
  revealEl.textContent = cribBytes.length
    ? `Message 2 here reads: “${text}”${well ? ' — all printable, your crib fits.' : ''}`
    : 'Type a crib to begin.';
  revealEl.classList.toggle('reveal-hit', well && cribBytes.length > 0);
}

// ════════════════════════════════════════════════════════════════════════
//  2. FOUR OUTCOMES — one scenario, four constructions, verdicts separated
// ════════════════════════════════════════════════════════════════════════
const SCENARIO_P1 = 'Transfer $100 to Alice, confirm by noon.';
const SCENARIO_P2 = 'Transfer $9k to Mallory, confirm by noon.';
// Two messages sharing a two-block (32-byte) prefix, differing only after.
const CBC_P1 = 'ACCT 0009: standing order to ::: pay the landlord monthly';
const CBC_P2 = 'ACCT 0009: standing order to ::: pay an attacker one time';

function reused(id: string): boolean {
  return ($(id) as HTMLInputElement).checked;
}

// ── running scoreboard: the durable "what broke?" mental model ──
type Constr = 'ctr' | 'gcm' | 'chacha' | 'cbc';
type RunState = 'unrun' | 'safe' | 'broken';
type Prop = 'plaintext' | 'forgery' | 'key';
const CONSTR_LABEL: Record<Constr, string> = {
  ctr: 'AES-CTR',
  gcm: 'AES-GCM',
  chacha: 'ChaCha20-Poly1305',
  cbc: 'AES-CBC',
};
const PROP_LABEL: Record<Prop, string> = {
  plaintext: 'Plaintext exposure',
  forgery: 'Forgery possible',
  key: 'Encryption key recovered',
};
const runState: Record<Constr, RunState> = { ctr: 'unrun', gcm: 'unrun', chacha: 'unrun', cbc: 'unrun' };

type CellLevel = 'broken' | 'leak' | 'safe' | 'muted';
const CELL_ICON: Record<CellLevel, string> = { broken: '✗', leak: '⚠', safe: '✓', muted: '·' };

function cellFor(c: Constr, prop: Prop, state: RunState): { text: string; lvl: CellLevel } {
  if (state === 'unrun') return { text: 'not run', lvl: 'muted' };
  if (prop === 'key') return { text: 'No', lvl: 'safe' }; // stays No everywhere — the point
  const noInteg = c === 'ctr' || c === 'cbc';
  if (state === 'safe') {
    if (prop === 'forgery') return noInteg ? { text: 'n/a', lvl: 'muted' } : { text: 'None', lvl: 'safe' };
    return { text: 'None', lvl: 'safe' };
  }
  // broken (nonce reused)
  if (prop === 'plaintext') {
    if (c === 'cbc') return { text: 'Prefix equality', lvl: 'leak' };
    if (c === 'ctr') return { text: 'Overlap if P₁ known', lvl: 'broken' };
    return { text: 'XOR over overlap', lvl: 'broken' };
  }
  return noInteg ? { text: 'n/a', lvl: 'muted' } : { text: 'Yes', lvl: 'broken' };
}

function renderScoreboard(): void {
  const constrs: Constr[] = ['ctr', 'gcm', 'chacha', 'cbc'];
  const props: Prop[] = ['plaintext', 'forgery', 'key'];
  let html =
    '<table class="scoreboard-table"><caption class="sr-only">Running summary of what each construction loses under one reused nonce</caption><thead><tr><th scope="col">Property</th>';
  for (const c of constrs) html += `<th scope="col">${CONSTR_LABEL[c]}</th>`;
  html += '</tr></thead><tbody>';
  for (const p of props) {
    html += `<tr><th scope="row">${PROP_LABEL[p]}</th>`;
    for (const c of constrs) {
      const { text, lvl } = cellFor(c, p, runState[c]);
      html += `<td class="sc-${lvl}"><span class="sc-icon" aria-hidden="true">${CELL_ICON[lvl]}</span> ${text}</td>`;
    }
    html += '</tr>';
  }
  html += '</tbody></table>';
  $('scoreboard').innerHTML = html;
}

/* The scoreboard records what a run MEASURED. It used to be set from the toggle before
   the run started, which meant a card could report SAFE while its own verification had
   just failed — the reuse switch was answering a question only the computation can. */
function updateScore(c: Constr, level: 'safe' | 'broken'): void {
  runState[c] = level;
  renderScoreboard();
}

async function runCtr(): Promise<void> {
  const slot = $('out-ctr');
  const isReused = reused('reuse-ctr');
  const key = await importCtrKey(randomBytes(32));
  const p1 = textToBytes(SCENARIO_P1);
  const p2 = textToBytes(SCENARIO_P2);

  if (!isReused) {
    const counter1 = randomBytes(16);
    const counter2 = randomBytes(16);
    const c1 = await aesCtrEncrypt(key, counter1, p1);
    const c2 = await aesCtrEncrypt(key, counter2, p2);
    const [d1, d2] = await Promise.all([
      aesCtrDecrypt(key, counter1, c1),
      aesCtrDecrypt(key, counter2, c2),
    ]);
    const roundTrip = bytesEqual(d1, p1) && bytesEqual(d2, p2);
    const combo = combineCiphertexts(c1, c2);
    updateScore('ctr', roundTrip ? 'safe' : 'broken');
    renderResult(slot, {
      cryptoLabel: 'WebCrypto decrypted both ciphertexts; this result compares the returned bytes with both original plaintexts.',
      cryptoValue: roundTrip ? 'Decrypt + plaintext compare: MATCH' : 'Decrypt + plaintext compare: MISMATCH',
      level: roundTrip ? 'safe' : 'broken',
      verdictTitle: roundTrip ? 'EXPECTED — unique counter blocks' : 'UNEXPECTED — plaintext comparison failed',
      verdictDetail: roundTrip
        ? 'Different counter blocks mean different keystreams. C₁ ⊕ C₂ is not the plaintext XOR from the reuse experiment.'
        : 'The measured decrypt-and-compare failed. That is a fault in this page or its engine, not evidence about CTR security.',
      extraHTML: laneExtra('C₁ ⊕ C₂ (fresh nonces) — noise', combo, toReadable(combo)),
    });
    return;
  }

  const counter = randomBytes(16);
  const c1 = await aesCtrEncrypt(key, counter, p1);
  const c2 = await aesCtrEncrypt(key, counter, p2);
  const [d1, d2] = await Promise.all([
    aesCtrDecrypt(key, counter, c1),
    aesCtrDecrypt(key, counter, c2),
  ]);
  const roundTrip = bytesEqual(d1, p1) && bytesEqual(d2, p2);
  const combo = combineCiphertexts(c1, c2);
  // Prove the pad is gone over the overlap: known P₁ bytes recover P₂ bytes.
  const p2Recovered = xorBytes(combo, p1);
  updateScore('ctr', 'broken');
  renderResult(slot, {
    cryptoLabel: 'WebCrypto decrypted both ciphertexts and compared the returned bytes with the originals; CTR has no integrity check.',
    cryptoValue: roundTrip ? 'Decrypt + plaintext compare: MATCH' : 'Decrypt + plaintext compare: MISMATCH',
    level: 'broken',
    verdictTitle: 'CONFIDENTIALITY LOST',
    verdictDetail:
      'One counter block, two messages: the keystream cancels and <code>C₁ ⊕ C₂ = P₁ ⊕ P₂</code> over their overlapping bytes. XOR the known bytes of one message back in and the other overlap appears — no key needed.',
    extraHTML: laneExtra('(C₁ ⊕ C₂) ⊕ P₁ = P₂ — overlapping bytes of message 2 recovered', combo, toReadable(p2Recovered)),
  });
}

async function runGcm(): Promise<void> {
  const slot = $('out-gcm');
  const isReused = reused('reuse-gcm');
  const rawKey = randomBytes(32);
  const key = await importGcmKey(rawKey);

  if (!isReused) {
    /* One nonce, used to encrypt and to verify. This branch had drawn a SECOND random
       nonce for the verify, so the honest tag never verified and the card printed
       "(mismatched nonce) REJECT" — under a heading that said SAFE. The exhibit's
       point is that a unique nonce verifies; it has to actually verify. */
    const nonce = randomBytes(12);
    const { ciphertext, tag } = await aesGcmEncrypt(key, nonce, textToBytes(SCENARIO_P1));
    const ok = (await aesGcmVerify(key, nonce, ciphertext, tag)) !== null;
    updateScore('gcm', ok ? 'safe' : 'broken');
    renderResult(slot, {
      cryptoLabel: 'Honest tag under a unique nonce.',
      cryptoValue: ok ? 'WebCrypto verify: VALID' : 'WebCrypto verify: REJECT',
      level: ok ? 'safe' : 'broken',
      verdictTitle: ok ? 'HONEST TAG VERIFIED — unique nonce' : 'UNEXPECTED — an honest tag did not verify',
      verdictDetail: ok
        ? 'This honest tag verified, and this run did not create the repeated-IV equations illustrated below. GCM provides strong, not absolute, authentication assurance: forgeries remain possible in principle, with risk depending on tag length, protected data and verification attempts.'
        : 'This run encrypted and verified under one fresh nonce and the tag still failed. That is a fault in this page or its engine, not a property of GCM.',
    });
    return;
  }

  const res = await runForbiddenAttack(rawKey, randomBytes(12));
  const forged = res.forgedDecrypted ? toReadable(res.forgedDecrypted) : '(rejected)';
  updateScore('gcm', 'broken');
  renderResult(slot, {
    cryptoLabel: 'WebCrypto AES-GCM decrypt returned the attacker’s plaintext for a tag the key never produced.',
    cryptoValue: res.forgeryAccepted ? 'WebCrypto verify(forged): VALID' : 'WebCrypto verify(forged): REJECT',
    level: 'broken',
    verdictTitle: 'FORGERY ACCEPTED — AUTHENTICATION BROKEN',
    verdictDetail:
      'Two ciphertexts under one nonce recovered the GHASH subkey H via the forbidden attack; the forged tag is accepted by WebCrypto’s own verifier.',
    extraHTML: `
      <div class="key-detail" role="group" aria-label="What was and was not recovered">
        <p class="precision"><span class="pill pill-bad">Recovered</span> GHASH authentication subkey H = E<sub>K</sub>(0¹²⁸) — matches ground truth: <strong>${res.recovered ? 'yes' : 'no'}</strong>.</p>
        <p class="precision"><span class="pill pill-good">NOT recovered</span> the AES-256 key K, so nothing new can be decrypted. But H depends on K alone &mdash; SP 800-38D &sect;7.1 sets H = CIPH<sub>K</sub>(0¹²⁸) before the IV is touched &mdash; so forgery is <strong>not</strong> confined to this nonce. In this empty-AAD demo, a captured full-length tag yields that nonce&rsquo;s mask E<sub>K</sub>(J₀) = T &oplus; GHASH<sub>H</sub>(A, C, lengths); the ciphertext can then be altered and re-tagged with the same AAD and nonce.</p>
        <p class="mono-line"><span class="ml-label">recovered H</span> ${hex(res.recoveredH)}</p>
        <p class="mono-line"><span class="ml-label">forged&nbsp;msg</span> “${escapeHTML(forged)}”</p>
      </div>`,
  });
}

function runChacha(): void {
  const slot = $('out-chacha');
  const isReused = reused('reuse-chacha');
  const key = randomBytes(32);

  if (!isReused) {
    /* One nonce for encrypt and verify, for the reason given in runGcm. */
    const nonce = randomBytes(12);
    const { ciphertext, tag } = chachaPolyEncrypt(key, nonce, new Uint8Array(0), textToBytes(SCENARIO_P1));
    const ok = chachaPolyVerify(key, nonce, new Uint8Array(0), ciphertext, tag) !== null;
    updateScore('chacha', ok ? 'safe' : 'broken');
    renderResult(slot, {
      cryptoLabel: 'Honest tag under a unique nonce.',
      cryptoValue: ok ? 'Poly1305 verify: VALID' : 'Poly1305 verify: REJECT',
      level: ok ? 'safe' : 'broken',
      verdictTitle: ok ? 'SAFE — unique nonce' : 'UNEXPECTED — an honest tag did not verify',
      verdictDetail: ok
        ? 'A fresh nonce gives a fresh Poly1305 one-time key (r, s); with only one message under it, nothing leaks.'
        : 'This run encrypted and verified under one fresh nonce and the tag still failed. That is a fault in this page, not a property of ChaCha20-Poly1305.',
    });
    return;
  }

  const nonce = randomBytes(12);
  const res = runOneTimeKeyRecovery(key, nonce);
  // Also show the confidentiality side: keystream reuse under this nonce.
  const c1 = chachaPolyEncrypt(key, nonce, new Uint8Array(0), textToBytes(SCENARIO_P1)).ciphertext;
  const c2 = chachaPolyEncrypt(key, nonce, new Uint8Array(0), textToBytes(SCENARIO_P2)).ciphertext;
  const combo = combineCiphertexts(c1, c2);
  updateScore('chacha', 'broken');
  renderResult(slot, {
    cryptoLabel: 'The real Poly1305 verifier accepts a tag produced from the recovered one-time key.',
    cryptoValue: res.forgeryAccepted ? 'Poly1305 verify(forged): VALID' : 'Poly1305 verify(forged): REJECT',
    level: 'broken',
    verdictTitle: 'FORGERY ACCEPTED — ONE-TIME KEY RECOVERED',
    verdictDetail:
      'The nonce fixes the Poly1305 one-time key (r, s); messages authenticated under it reveal (r, s), and a forged tag verifies. Separately, the ChaCha keystream reuse exposes <code>P₁ ⊕ P₂</code> over the overlapping bytes.',
    extraHTML: `
      <div class="key-detail" role="group" aria-label="What was and was not recovered">
        <p class="precision"><span class="pill pill-bad">Recovered</span> Poly1305 one-time key (r, s) — matches ground truth: <strong>${res.recovered ? 'yes' : 'no'}</strong>.</p>
        <p class="precision"><span class="pill pill-good">NOT recovered</span> the ChaCha20 key. Forgery works only under this reused nonce.</p>
        <p class="mono-line"><span class="ml-label">recovered r</span> ${res.recoveredR.toString(16)}</p>
      </div>
      ${laneExtra('C₁ ⊕ C₂ = P₁ ⊕ P₂ over the overlapping bytes — keystream also gone', combo, toReadable(combo))}`,
  });
}

async function runCbc(): Promise<void> {
  const slot = $('out-cbc');
  const isReused = reused('reuse-cbc');
  const key = await importCbcKey(randomBytes(32));
  const p1 = textToBytes(CBC_P1);
  const p2 = textToBytes(CBC_P2);

  if (!isReused) {
    const iv1 = randomBytes(16);
    const iv2 = randomBytes(16);
    const c1 = await aesCbcEncrypt(key, iv1, p1);
    const c2 = await aesCbcEncrypt(key, iv2, p2);
    const [d1, d2] = await Promise.all([
      aesCbcDecrypt(key, iv1, c1),
      aesCbcDecrypt(key, iv2, c2),
    ]);
    const roundTrip = bytesEqual(d1, p1) && bytesEqual(d2, p2);
    updateScore('cbc', roundTrip ? 'safe' : 'broken');
    renderResult(slot, {
      cryptoLabel: 'WebCrypto decrypted both ciphertexts; this result compares the returned bytes with both original plaintexts.',
      cryptoValue: roundTrip ? 'Decrypt + plaintext compare: MATCH' : 'Decrypt + plaintext compare: MISMATCH',
      level: roundTrip ? 'safe' : 'broken',
      verdictTitle: roundTrip ? 'NO PREFIX MATCH — fresh unpredictable IVs' : 'UNEXPECTED — plaintext comparison failed',
      verdictDetail: roundTrip
        ? `In this run the random IVs hide the shared first block from a first-ciphertext-block comparison. Shared leading ciphertext blocks: <strong>${sharedLeadingBlocks(c1, c2)}</strong>. CBC alone still does not authenticate either message.`
        : 'The measured decrypt-and-compare failed. That is a fault in this page or its engine, not evidence about CBC security.',
    });
    return;
  }

  const iv = randomBytes(16);
  const c1 = await aesCbcEncrypt(key, iv, p1);
  const c2 = await aesCbcEncrypt(key, iv, p2);
  const [d1, d2] = await Promise.all([
    aesCbcDecrypt(key, iv, c1),
    aesCbcDecrypt(key, iv, c2),
  ]);
  const roundTrip = bytesEqual(d1, p1) && bytesEqual(d2, p2);
  const shared = sharedLeadingBlocks(c1, c2);
  const b1 = toBlocks(c1);
  updateScore('cbc', 'broken');
  renderResult(slot, {
    cryptoLabel: 'WebCrypto decrypted both ciphertexts and compared the returned bytes with the originals; this is a leak, not a decryption break.',
    cryptoValue: roundTrip ? 'Decrypt + plaintext compare: MATCH' : 'Decrypt + plaintext compare: MISMATCH',
    level: 'leak',
    verdictTitle: 'PREFIX EQUALITY LEAKED',
    verdictDetail: `Same key, same IV: the two messages share their first <strong>${shared}</strong> plaintext block${shared === 1 ? '' : 's'}, so their first ${shared} ciphertext block${shared === 1 ? '' : 's'} are byte-identical. That reveals the messages share a prefix — <em>not</em> the keystream, <em>not</em> the plaintext.`,
    extraHTML: blockCompareExtra(b1, toBlocks(c2), shared),
  });
}

/** An incrementing public counter is distinct from the previous IV but predictable. */
function nextCounterIv(iv: Uint8Array): Uint8Array {
  const next = iv.slice();
  for (let i = next.length - 1; i >= 0; i--) {
    next[i] = (next[i] + 1) & 0xff;
    if (next[i] !== 0) break;
  }
  return next;
}

/** Execute both cases with the same AES key and the same committed second block. */
async function runCbcPredictable(): Promise<void> {
  const slot = $('out-cbc-predictable');
  const key = await importCbcKey(randomBytes(32));
  const firstIv = randomBytes(16);
  const predictedIv = nextCounterIv(firstIv);
  const firstBlock = textToBytes('PAY ALICE $0100!'); // exactly one 16-byte first block
  const committedBlock = cbcCompensatingBlock(firstBlock, firstIv, predictedIv);

  // The second plaintext is fixed before this control IV is drawn. Exclude
  // accidental equality with either displayed IV so the contrast is exact.
  let freshIv: Uint8Array;
  do {
    freshIv = randomBytes(16);
  } while (bytesEqual(freshIv, firstIv) || bytesEqual(freshIv, predictedIv));

  const [original, predictable, control] = await Promise.all([
    aesCbcEncrypt(key, firstIv, firstBlock),
    aesCbcEncrypt(key, predictedIv, committedBlock),
    aesCbcEncrypt(key, freshIv, committedBlock),
  ]);
  const predictedMatches = bytesEqual(original.slice(0, 16), predictable.slice(0, 16));
  const controlMatches = bytesEqual(original.slice(0, 16), control.slice(0, 16));

  slot.innerHTML = `
    <div class="key-detail" role="group" aria-label="CBC first-block experiment from this run">
      <p class="precision"><strong>1. Known first encryption:</strong> P₁ = <code>${hex(firstBlock)}</code>; IV₁ = <code>${hex(firstIv)}</code>.</p>
      <p class="precision"><strong>2. Attacker predicts the next IV:</strong> IV₂ = <code>${hex(predictedIv)}</code> (counter + 1); chooses and commits to P₂ = <code>${hex(committedBlock)}</code>.</p>
      <p class="precision"><strong>3. Browser draws the control IV after that commitment:</strong> IV₃ = <code>${hex(freshIv)}</code>.</p>
      <p class="mono-line">C₁[0] = ${hex(original.slice(0, 16))}</p>
      <p class="mono-line">C₂[0] = ${hex(predictable.slice(0, 16))}</p>
      <p class="mono-line">C₃[0] = ${hex(control.slice(0, 16))}</p>
    </div>
    <div class="verdict verdict-${predictedMatches ? 'leak' : 'broken'}">
      <span class="v-title">Predictable, distinct IVs: ${predictedMatches ? 'FIRST BLOCKS MATCH' : 'unexpected mismatch'}</span>
      <p class="v-detail">IV₁ ≠ IV₂ and P₁ ≠ P₂, yet P₁ ⊕ IV₁ = P₂ ⊕ IV₂. WebCrypto's actual first AES-CBC ciphertext blocks ${predictedMatches ? 'match' : 'did not match'}.</p>
    </div>
    <div class="verdict verdict-${controlMatches ? 'broken' : 'safe'}">
      <span class="v-title">Random-IV control: ${controlMatches ? 'unexpected match' : 'NO FIRST-BLOCK MATCH'}</span>
      <p class="v-detail">The same already-committed P₂ cannot compensate for the newly drawn IV₃. This tests a first-block comparison only; CBC still needs integrity protection separately.</p>
    </div>`;
}

function laneExtra(label: string, bytes: Uint8Array, readable: string): string {
  const laneId = 'lane-' + Math.abs(hashStr(label)).toString(36);
  queueMicrotask(() => {
    const el = document.getElementById(laneId);
    if (el) renderByteLane(el, bytes.slice(0, 48));
  });
  return `
    <div class="lane-block">
      <p class="output-label">${escapeHTML(label)}</p>
      <div id="${laneId}" class="byte-lane" role="region" aria-label="${escapeHTML(label)} as hex bytes" tabindex="0"></div>
      <p class="reveal-text">as text: “${escapeHTML(readable.slice(0, 48))}”</p>
    </div>`;
}

function blockCompareExtra(b1: Uint8Array[], b2: Uint8Array[], shared: number): string {
  const rows = Math.max(b1.length, b2.length);
  let html = '<div class="block-compare" role="group" aria-label="Ciphertext blocks compared, matching leading blocks highlighted">';
  for (let i = 0; i < rows; i++) {
    const match = i < shared;
    const h1 = b1[i] ? hex(b1[i]) : '—';
    const h2 = b2[i] ? hex(b2[i]) : '—';
    html += `<div class="bc-row ${match ? 'bc-match' : ''}">
      <span class="bc-idx">blk ${i}</span>
      <span class="bc-hex">${h1}</span>
      <span class="bc-hex">${h2}</span>
      <span class="bc-flag">${match ? 'identical ✓' : 'differs'}</span>
    </div>`;
  }
  html += '</div>';
  return html;
}

function hashStr(s: string): number {
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (Math.imul(31, h) + s.charCodeAt(i)) | 0;
  return h;
}

// ════════════════════════════════════════════════════════════════════════
//  3. ALGEBRA — the cancellation, recomputed from a real run
// ════════════════════════════════════════════════════════════════════════
// The symbolic rows above each button show the SHAPE. The panel these handlers
// fill in shows the shape holding on bytes produced a moment ago: two probes
// encrypted/MACed under a fresh random key and one reused nonce, the shared pad
// re-derived from each tag independently, and the resulting identity checked by
// comparison. Every press generates new keys, so the numbers change.

function hexc(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function hexBig(v: bigint, digits = 32): string {
  return v.toString(16).padStart(digits, '0');
}

function runRow(label: string, value: string): string {
  return `<div class="cr-row"><span class="cr-key">${escapeHTML(label)}</span><span class="cr-val">${escapeHTML(value)}</span></div>`;
}

function checkRow(ok: boolean, text: string): string {
  return `<p class="cancel-check ${ok ? 'cc-ok' : 'cc-bad'}"><span class="cc-icon" aria-hidden="true">${ok ? '✓' : '✗'}</span>${escapeHTML(text)}</p>`;
}

function playCancelAnimation(btn: HTMLButtonElement): void {
  const viz = btn.closest('details')?.querySelector('.cancel-viz') ?? null;
  if (!viz) return;
  viz.classList.add('cancelled');
  viz.querySelectorAll('.cancel-fadeable').forEach((el) => el.classList.add('faded'));
  viz.querySelectorAll('.cancel-gone').forEach((el) => el.classList.add('show'));
}

async function runGcmCancellation(): Promise<void> {
  const btn = $('cancel-gcm-btn') as HTMLButtonElement;
  const cap = $('cancel-gcm-cap');
  const out = $('cancel-gcm-run');

  // A fresh key and ONE nonce, used twice — the mistake, performed.
  const rawKey = randomBytes(32);
  const res = await runForbiddenAttack(rawKey, randomBytes(12));
  const c = gcmCancellation(res.ct1, res.tag1, res.ct2, res.tag2, res.recoveredH);

  playCancelAnimation(btn);
  out.hidden = false;
  out.innerHTML = `
    <p class="cancel-run-title">This run’s bytes — every value below was just computed</p>
    <div class="cancel-run-grid" role="group" aria-label="AES-GCM cancellation, computed from this run">
      ${runRow('tag₁', hexc(c.tag1))}
      ${runRow('tag₂', hexc(c.tag2))}
      ${runRow('mask from tag₁: tag₁ ⊕ GHASH_H(C₁)', hexc(c.maskFrom1))}
      ${runRow('mask from tag₂: tag₂ ⊕ GHASH_H(C₂)', hexc(c.maskFrom2))}
      ${runRow('tag₁ ⊕ tag₂', hexc(c.tagXor))}
      ${runRow('C₁ ⊕ C₂', hexc(c.ctXor))}
      ${runRow('recovered H', hexc(c.H))}
      ${runRow('H² in GF(2¹²⁸)', hexc(c.hSquared))}
      ${runRow('(C₁ ⊕ C₂)·H² recomputed', hexc(c.rhs))}
    </div>
    ${checkRow(c.masksIdentical, 'The two masks, derived from each tag separately, are byte-identical — so XORing the tags removes them.')}
    ${checkRow(c.equationHolds, 'tag₁ ⊕ tag₂ equals (C₁ ⊕ C₂)·H² recomputed from the recovered H. That is the cancellation, on these bytes.')}
    ${checkRow(res.recovered, 'The recovered H matches the true E_K(0¹²⁸) byte for byte — the attacker never saw the AES key.')}`;
  cap.textContent = c.masksIdentical && c.equationHolds
    ? 'mask ⊕ mask = 0 — verified on this run: the remaining equation is (C₁ ⊕ C₂)·H², solved for H.'
    : 'Unexpected: the identity did not hold for this run. Please report it.';
  btn.textContent = 'Run it again with new keys ▶';
}

function runPolyCancellation(): void {
  const btn = $('cancel-poly-btn') as HTMLButtonElement;
  const cap = $('cancel-poly-cap');
  const out = $('cancel-poly-run');

  const res = runOneTimeKeyRecovery(randomBytes(32), randomBytes(12));
  const c = polyCancellation(
    res.probes[0],
    res.tags[0],
    res.probes[1],
    res.tags[1],
    res.recoveredR,
    res.recoveredS,
  );

  playCancelAnimation(btn);
  out.hidden = false;
  out.innerHTML = `
    <p class="cancel-run-title">This run’s numbers — every value below was just computed</p>
    <div class="cancel-run-grid" role="group" aria-label="Poly1305 cancellation, computed from this run">
      ${runRow('tag₁', hexBig(c.tag1))}
      ${runRow('tag₂', hexBig(c.tag2))}
      ${runRow('polyval₁ = n₁·r mod 2¹³⁰−5', hexBig(c.polyval1, 33))}
      ${runRow('polyval₂ = n₂·r mod 2¹³⁰−5', hexBig(c.polyval2, 33))}
      ${runRow('s from tag₁: (tag₁ − polyval₁) mod 2¹²⁸', hexBig(c.sFrom1))}
      ${runRow('s from tag₂: (tag₂ − polyval₂) mod 2¹²⁸', hexBig(c.sFrom2))}
      ${runRow('tag₁ − tag₂ mod 2¹²⁸', hexBig(c.tagDiff))}
      ${runRow('polyval₁ − polyval₂ mod 2¹²⁸', hexBig(c.polyDiff))}
      ${runRow('recovered r (clamped)', hexBig(c.r))}
    </div>
    ${checkRow(c.sIdentical, 'The s derived from each tag separately is the same number — so subtracting the tags removes it.')}
    ${checkRow(c.equationHolds, 'tag₁ − tag₂ equals polyval₁ − polyval₂ (mod 2¹²⁸): what is left depends only on r.')}
    ${checkRow(c.rClampValid && res.recovered, 'The recovered r satisfies the RFC 8439 clamp and (r, s) matches the true one-time key — the ChaCha20 key was never touched.')}`;
  cap.textContent = c.sIdentical && c.equationHolds
    ? 's − s = 0 — verified on this run: the remaining relation is (n₁ − n₂)·r, solved for r, then s.'
    : 'Unexpected: the identity did not hold for this run. Please report it.';
  btn.textContent = 'Run it again with new keys ▶';
}

// ════════════════════════════════════════════════════════════════════════
//  4. NONCE SOURCES — live birthday math
// ════════════════════════════════════════════════════════════════════════
let nonceBits = 96;

function updateNonce(): void {
  const exp = Number(($('nonce-count') as HTMLInputElement).value);
  const count = Math.pow(2, exp);
  $('nonce-count-val').textContent = `2^${exp} ≈ ${formatCount(count)} messages`;
  const p = collisionProbability(nonceBits, count);
  $('nonce-prob').textContent = count > 2 ** nonceBits
    ? '100% (more draws than possible values)'
    : formatProbability(p);
  const at50 = countForProbability(nonceBits, 0.5);
  $('nonce-5050').textContent = `2^${log2(at50).toFixed(1)} messages`;
}

function formatCount(n: number): string {
  if (n < 1e4) return n.toLocaleString('en-US');
  const units = [
    [1e18, 'quintillion'],
    [1e15, 'quadrillion'],
    [1e12, 'trillion'],
    [1e9, 'billion'],
    [1e6, 'million'],
    [1e3, 'thousand'],
  ] as const;
  for (const [v, name] of units) if (n >= v) return `${(n / v).toPrecision(3)} ${name}`;
  return n.toPrecision(3);
}
function log2(n: number): number {
  return Math.log(n) / Math.LN2;
}

function setBits(bits: number, activeId: string): void {
  nonceBits = bits;
  ['bits-32', 'bits-64', 'bits-96'].forEach((id) => {
    const el = $(id) as HTMLButtonElement;
    const on = id === activeId;
    el.classList.toggle('is-active', on);
    el.setAttribute('aria-checked', on ? 'true' : 'false');
  });
  updateNonce();
}

// One-click orchestration: break (or spare) all four at once.
async function runAll(reuse: boolean): Promise<void> {
  for (const id of ['reuse-ctr', 'reuse-gcm', 'reuse-chacha', 'reuse-cbc']) {
    ($(id) as HTMLInputElement).checked = reuse;
  }
  await runCtr();
  await runGcm();
  runChacha();
  await runCbc();
}

// Guided helper: pick a crib that genuinely occurs in Message 1 and place it.
function applyWorkingCrib(): void {
  if (combined.length === 0) return;
  const m1 = ($('cd-msg1') as HTMLTextAreaElement).value;
  const word = m1.match(/\S+/)?.[0] ?? 'the';
  const crib = m1.includes(word + ' ') ? word + ' ' : word;
  const idx = Math.max(0, m1.indexOf(crib));
  const byteOffset = enc.encode(m1.slice(0, idx)).length;
  ($('cd-crib') as HTMLInputElement).value = crib;
  ($('cd-offset') as HTMLInputElement).value = String(byteOffset);
  updateCribDrag();
}

// ════════════════════════════════════════════════════════════════════════
//  wire-up
// ════════════════════════════════════════════════════════════════════════
function init(): void {
  mountCtrChallenge();
  const reading = document.getElementById('lecture-reading');
  if (!reading) throw new Error('Missing Further reading section.');
  reading.innerHTML = readingSectionMarkup();

  const redirectLegacyChallengeHash = (): void => {
    if (location.hash !== '#attack-challenge' && location.hash !== '#student-adversary') return;
    history.replaceState(null, '', '#challenge');
    document.getElementById('challenge')?.scrollIntoView({ block: 'start' });
  };
  redirectLegacyChallengeHash();
  window.addEventListener('hashchange', redirectLegacyChallengeHash);
  $('cd-encrypt').addEventListener('click', () => void encryptForReveal());
  $('cd-crib').addEventListener('input', updateCribDrag);
  $('cd-offset').addEventListener('input', updateCribDrag);
  $('cd-show-crib').addEventListener('click', applyWorkingCrib);

  $('hero-cta').addEventListener('click', async () => {
    document.getElementById('reveal')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    await encryptForReveal();
    applyWorkingCrib();
  });

  $('run-ctr').addEventListener('click', () => void runCtr());
  $('run-gcm').addEventListener('click', () => void runGcm());
  $('run-chacha').addEventListener('click', () => runChacha());
  $('run-cbc').addEventListener('click', () => void runCbc());
  $('run-cbc-predictable').addEventListener('click', () => void runCbcPredictable());
  $('run-all-reuse').addEventListener('click', () => void runAll(true));
  $('run-all-fresh').addEventListener('click', () => void runAll(false));
  renderScoreboard();

  $('cancel-gcm-btn').addEventListener('click', () => void runGcmCancellation());
  $('cancel-poly-btn').addEventListener('click', () => runPolyCancellation());

  $('bits-32').addEventListener('click', () => setBits(32, 'bits-32'));
  $('bits-64').addEventListener('click', () => setBits(64, 'bits-64'));
  $('bits-96').addEventListener('click', () => setBits(96, 'bits-96'));
  $('nonce-count').addEventListener('input', updateNonce);
  updateNonce();
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
else init();
