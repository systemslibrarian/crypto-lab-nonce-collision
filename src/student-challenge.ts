import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createCtrChallenge } from './crypto/ctr-challenge.ts';
import { withReading } from './reading.ts';

export const XOR_ATTACK = `async function attack(oracle) {
  const first = new Uint8Array(16);
  const second = new Uint8Array(16).fill(0x41);
  const c1 = await oracle.encrypt(first);
  const c2 = await oracle.encrypt(second);
  for (let i = 0; i < first.length; i++) {
    if ((c1[i] ^ c2[i]) !== (first[i] ^ second[i])) return 0;
  }
  return 1;
}`;

export const SHORT_XOR_ATTACK = XOR_ATTACK.replaceAll('new Uint8Array(16)', 'new Uint8Array(1)');

export const PYTHON_XOR_ATTACK = `def adversary(oracle) -> int:
    first = bytes(16)
    second = bytes([0x41] * 16)
    c1 = oracle.encrypt(first)
    c2 = oracle.encrypt(second)
    expected = xor(first, second)
    observed = xor(c1, c2)
    return 1 if equal(observed, expected) else 0
`;

export const PYTHON_SHORT_XOR_ATTACK = PYTHON_XOR_ATTACK
  .replace('bytes(16)', 'bytes(1)')
  .replace('bytes([0x41] * 16)', 'bytes([0x41])');

const starter = `async function attack(oracle) {
  // Submit bytes with: await oracle.encrypt(message).
  // You have at most 8 queries; each message has 1–128 bytes.
  // Return 1 for real AES-CTR or 0 for independent random bytes.
  // Replace this independent coin flip with your own test.
  return crypto.getRandomValues(new Uint8Array(1))[0] & 1;
}`;

export const PYTHON_STARTER = `def adversary(oracle) -> int:
    # oracle.encrypt(message) accepts 1–128 bytes and returns bytes.
    # You have at most 8 queries. Return 1 for real AES-CTR or 0 for random.
    # TODO: replace this fixed guess with a test for repeated keystream.
    return 0
`;

export const ctrExercises: readonly StudentExercise<0 | 1>[] = [
  {
    id: 'ctr-restart-counter',
    label: 'AES-CTR: restart the counter',
    description: 'Each encryption restarts the same 16-byte counter block under one AES-256 key. Inside a message, WebCrypto increments its low 64 bits. This deliberately repeats the keystream between queries.',
    inputHint: 'Use 1–128 bytes per message and at most 8 queries. encrypt returns only ciphertext bytes of the same length; the key, counter, nonce and challenge bit are not provided. A new game samples a fresh key, counter block and fair challenge bit.',
    apiHint: 'async function attack(oracle) → 0 or 1. await oracle.encrypt(Uint8Array or byte array) → Uint8Array.',
    metric: { kind: 'distinguishing' },
    card: withReading('challenge', {
      construction: 'AES-256-CTR with a restarted counter versus independent uniform byte strings',
      game: 'A fair hidden bit selects real CTR or fresh random bytes of the requested length. Return that bit.',
      budget: 'At most 8 encryption queries per game; each message contains 1–128 bytes.',
      predict: 'Two 16-byte queries: success 1 − 2⁻¹²⁹; signed normalized advantage 1 − 2⁻¹²⁸.',
    }),
    starter,
    python: {
      starter: PYTHON_STARTER,
      apiHint: 'def adversary(oracle) -> int returns 1 for real AES-CTR or 0 for random bytes. oracle.encrypt(message) accepts 1–128 bytes and returns bytes; budget 8.',
    },
    worked: {
      source: XOR_ATTACK,
      pythonSource: PYTHON_XOR_ATTACK,
      title: 'Two queries test the plaintext XOR',
      prediction: 'For two fixed 16-byte messages: Pr[guess = 1 | real] = 1; Pr[guess = 1 | random] = 2⁻¹²⁸. Success = 1 − 2⁻¹²⁹. Signed advantage = 2 × success − 1 = 1 − 2⁻¹²⁸.',
      explanation: 'Reusing a keystream makes C₁ ⊕ C₂ equal P₁ ⊕ P₂. Two independent uniform 16-byte responses satisfy that exact relation with probability 2⁻¹²⁸. The attack identifies a confidentiality failure without recovering the AES key. Ordinary batches cannot resolve such a tiny false-positive probability.',
      extension: {
        source: SHORT_XOR_ATTACK,
        pythonSource: PYTHON_SHORT_XOR_ATTACK,
        title: 'One-byte queries make false positives visible',
        prediction: 'For one-byte queries: random-world false-positive probability = 1/256; success = 511/512; signed advantage = 255/256.',
        explanation: 'Run a preselected batch and inspect the random-world row. A false positive is possible but not guaranteed even in a large batch. Report every attempted batch instead of selecting one with an attractive result.',
      },
    },
    createGame: () => createCtrChallenge('restart-counter'),
  },
  {
    id: 'ctr-distinct-nonces',
    label: 'Control: separate nonce for every query',
    description: 'One AES-256 key is held fixed. Each query gets a different high 64-bit nonce, and its low 64-bit block counter starts at zero. At most eight blocks per query makes the counter ranges disjoint. The high nonce advances from a fresh random starting point.',
    inputHint: 'The API is unchanged: 1–128 bytes, at most 8 queries, ciphertext bytes only. You cannot choose or read the nonce. New games sample a fresh key, nonce starting point and challenge bit.',
    apiHint: 'async function attack(oracle) → 0 or 1. await oracle.encrypt(Uint8Array or byte array) → Uint8Array.',
    metric: { kind: 'distinguishing' },
    card: withReading('challenge', {
      construction: 'AES-256-CTR with disjoint counter ranges versus independent uniform byte strings',
      game: 'The same game and API use a distinct high nonce field for each real-world query.',
      budget: 'At most 8 encryption queries per game; each message contains 1–128 bytes.',
      predict: 'The named XOR-reuse strategy has success 1/2 − 2⁻¹²⁹ and signed advantage −2⁻¹²⁸.',
    }),
    starter,
    python: {
      starter: PYTHON_STARTER,
      apiHint: 'def adversary(oracle) -> int returns 1 for real AES-CTR or 0 for random bytes. oracle.encrypt(message) accepts 1–128 bytes and returns bytes; budget 8.',
    },
    worked: {
      source: XOR_ATTACK,
      pythonSource: PYTHON_XOR_ATTACK,
      title: 'Control: try the same two-query strategy',
      prediction: 'For this 16-byte strategy, exact success is 1/2 − 2⁻¹²⁹ and signed advantage is −2⁻¹²⁸: effectively chance at classroom scale. This is a failed-strategy control, not a proof of security.',
      explanation: 'Distinct counter blocks remove the shared keystream. For these complete 16-byte messages, the tested relation would require equal AES outputs at distinct inputs; AES is a permutation, so that relation cannot hold in the real world. It can still hold with probability 2⁻¹²⁸ for independent random replies. The resulting exact success is 1/2 − 2⁻¹²⁹ and signed advantage is −2⁻¹²⁸, far below the resolution of a classroom batch. This result concerns this attack only; the exercise is an encrypt-only game and makes no authentication claim.',
    },
    createGame: () => createCtrChallenge('distinct-nonces'),
  },
];

export function mountCtrChallenge(): void {
  const panel = document.getElementById('challenge');
  if (!panel) throw new Error('The Challenge section is missing.');
  mountStudentWorkspace(panel, {
    exercises: ctrExercises,
    kind: 'Distinguish',
    level: 'Intermediate',
    goal: 'Write a restarted-counter distinguisher in Python and measure how often it identifies the hidden world.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'Turn the repeated-keystream relation into a program, a prediction, and a measured security-game result. Your program chooses messages and commits to one of two hidden worlds. Comparing the vulnerable construction with its repaired control shows why counter uniqueness matters; it does not mean the AES block cipher itself is broken.',
    rules: 'Each game samples a fair bit b. If b = 1, encrypt returns real AES-CTR bytes under the selected counter policy. If b = 0, each valid query returns a fresh independent uniform byte string of exactly the same length. Return exactly one bit. An invalid query, ninth query, missing answer, exception or timeout aborts the batch; it is not counted as a loss or silently omitted.',
    worlds: [
      { label: 'b = 1', title: 'Real AES-CTR', description: 'A fresh key for each game, fixed across that game’s queries. The construction determines whether queries restart the counter or get separate nonces.' },
      { label: 'b = 0', title: 'Independent random bytes', description: 'Fresh uniform bytes on every valid query, including repeated messages. The response length always equals the message length.' },
    ],
    runtimeHint: 'Every game uses a fresh isolated execution context. Python runs in a dedicated worker with an external deadline; a timeout terminates that worker, and a later attempt starts clean. An invalid query, exception, wrong return type, timeout, or stop invalidates the preset batch.',
    traceHint: 'The hidden bit is revealed only after the program commits its guess. The next game has a fresh bit, key, counter state, and execution context.',
    languages: ['python', 'javascript'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Derive the two-query XOR test and write down both conditional probabilities before running it.',
        'Choose a trial count, commit your prediction, and run the restarted-counter construction. Explain the rare random-world false positives.',
        'Keep the same code and switch to separate nonces. Explain why adjacent low-counter starts would overlap for long messages and why this repair uses the high nonce field.',
        'Invert your answer deliberately, then compare the sign of the advantage. Record every batch, including failed and stopped attempts.',
      ],
      handIn: 'Submit your code, construction, prediction, exported JSON, batch history, conditional counts, Wilson interval and an explanation of the gap between an experiment and a security proof.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-nonce-collision/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 100,
    maxTrials: 1000,
    pythonKit: { href: 'nonce-collision-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'nonce-collision-attack-experiment.json',
  });
}
