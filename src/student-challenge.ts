import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createCtrChallenge } from './crypto/ctr-challenge.ts';
import { HINTS } from './challenge-hints.ts';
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

// The same text as python/solutions/restarted_counter.py (src/python-kit.test.ts checks this).
export const PYTHON_XOR_ATTACK = `def adversary(oracle) -> int:
    # Two different messages of the same length.
    first = bytes(16)
    second = bytes([0x41] * 16)
    c1 = oracle.encrypt(first)
    c2 = oracle.encrypt(second)
    # One keystream S for both messages means
    # c1 XOR c2 = first XOR second (S cancels).
    expected = xor(first, second)
    observed = xor(c1, c2)
    # Random replies pass only by chance.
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

// The same text as python/starters/adversary.py (src/python-kit.test.ts checks this).
export const PYTHON_STARTER = `def adversary(oracle) -> int:
    # oracle.encrypt(message) takes 1 to 128
    # bytes and returns as many bytes.
    # At most 8 queries in one game.
    # Return 1 for real AES-CTR, 0 for random bytes.
    reply = oracle.encrypt(bytes(16))
    print(reply.hex())
    # TODO: replace this fixed guess with your test.
    return 0
`;

export const ctrExercises: readonly StudentExercise<0 | 1>[] = [
  {
    id: 'ctr-restart-counter',
    label: 'AES-CTR: restart the counter',
    description: 'One AES-256 key is used for the whole game, and every query (one call to encrypt) starts from the same 16-byte counter block. Inside one message, the counter goes up by one for each 16-byte block. So every message is encrypted with the same keystream.',
    inputHint: 'Send 1 to 128 bytes per query, at most 8 queries per game. encrypt returns only the ciphertext, with the same length as your message. You never see the key, the counter or the hidden bit. Every game has a new key, counter and hidden bit.',
    apiHint: 'async function attack(oracle) → 0 or 1. await oracle.encrypt(Uint8Array or byte array) → Uint8Array.',
    metric: { kind: 'distinguishing' },
    card: withReading('challenge', {
      construction: 'AES-256-CTR that restarts the counter for every message, or random bytes',
      game: 'A fair hidden bit chooses real AES-CTR or new random bytes. Return that bit: 1 for real, 0 for random.',
      budget: 'At most 8 queries per game; each message has 1 to 128 bytes.',
      predict: 'You encrypt two different 16-byte messages. In the real world, what is c1 XOR c2? How often do two random replies pass the same test by chance?',
    }),
    starter,
    python: {
      starter: PYTHON_STARTER,
      apiHint: 'def adversary(oracle) -> int: return 1 for real AES-CTR or 0 for random bytes. oracle.encrypt(message) takes 1 to 128 bytes and returns bytes of the same length; at most 8 queries per game.',
    },
    worked: {
      source: XOR_ATTACK,
      pythonSource: PYTHON_XOR_ATTACK,
      title: 'Two messages: test the XOR of the plaintexts',
      prediction: 'For two fixed 16-byte messages: Pr[guess = 1 | real] = 1; Pr[guess = 1 | random] = 2⁻¹²⁸. Success = 1 − 2⁻¹²⁹. Signed advantage = 2 × success − 1 = 1 − 2⁻¹²⁸.',
      explanation: 'With the same keystream S, c1 = p1 ⊕ S and c2 = p2 ⊕ S, so c1 ⊕ c2 = p1 ⊕ p2: the keystream cancels out. Two random 16-byte replies pass this test only with probability 2⁻¹²⁸, far too small to see in any batch. The attack does not find the AES key; it shows that a repeated counter leaks how the two plaintexts differ. With separate nonces (the second construction), each message gets a different keystream, and the test no longer holds.',
      extension: {
        source: SHORT_XOR_ATTACK,
        pythonSource: PYTHON_SHORT_XOR_ATTACK,
        title: 'One-byte messages make lucky random replies visible',
        prediction: 'For one-byte messages: Pr[guess = 1 | real] = 1; Pr[guess = 1 | random] = 1/256. Success = 511/512. Signed advantage = 255/256.',
        explanation: 'With one-byte messages, two random replies pass the test with probability 1/256, so a large batch may show a few wrong guesses in the random world (bit 0), or none. Choose the batch size before you run, and report every batch you ran, not only the best one.',
      },
    },
    hints: HINTS['ctr-restart-counter'],
    createGame: () => createCtrChallenge('restart-counter'),
  },
  {
    id: 'ctr-distinct-nonces',
    label: 'Control: separate nonce for every query',
    description: 'One AES-256 key is used for the whole game. Every query gets a different high 64-bit nonce, and the low 64-bit block counter starts at zero. A message has at most 8 blocks, so no counter block is ever used twice. The first nonce of each game is random.',
    inputHint: 'The same rules as before: 1 to 128 bytes per query, at most 8 queries per game, ciphertext only. You cannot choose or see the nonce. Every game has a new key, first nonce and hidden bit.',
    apiHint: 'async function attack(oracle) → 0 or 1. await oracle.encrypt(Uint8Array or byte array) → Uint8Array.',
    metric: { kind: 'distinguishing' },
    card: withReading('challenge', {
      construction: 'AES-256-CTR with a separate nonce for every message, or random bytes',
      game: 'The same game as before, but in the real world every query uses its own high nonce.',
      budget: 'At most 8 queries per game; each message has 1 to 128 bytes.',
      predict: 'Run the same two-message program here. In the real world, can c1 XOR c2 still equal p1 XOR p2? What success rate do you expect?',
    }),
    starter,
    python: {
      starter: PYTHON_STARTER,
      apiHint: 'def adversary(oracle) -> int: return 1 for real AES-CTR or 0 for random bytes. oracle.encrypt(message) takes 1 to 128 bytes and returns bytes of the same length; at most 8 queries per game.',
    },
    worked: {
      source: XOR_ATTACK,
      pythonSource: PYTHON_XOR_ATTACK,
      title: 'Control: the same two-message program',
      prediction: 'For this 16-byte program: success = 1/2 − 2⁻¹²⁹ and signed advantage = −2⁻¹²⁸, which is chance in any batch you can run. This is a failed-strategy control: it shows that this one attack fails, not that every attack fails.',
      explanation: 'Different counter blocks give different keystreams. Now c1 ⊕ c2 = p1 ⊕ p2 would need AES to give the same output for two different inputs. AES is a permutation (it never maps two inputs to one output), so in the real world the test always fails and the program answers 0. Two random replies still pass with probability 2⁻¹²⁸. So success is 1/2 − 2⁻¹²⁹ and signed advantage is −2⁻¹²⁸. This is about this one attack only. CTR mode, even with separate nonces, still does not detect a changed ciphertext.',
    },
    hints: HINTS['ctr-distinct-nonces'],
    // About 50% is the right result here, so the panel gives no advice to fix the program.
    control: true,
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
    goal: 'Write a Python program that tells real AES-CTR output from random bytes when the counter restarts, and measure how often it is right.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'In each game, a hidden bit decides whether the oracle gives you real AES-CTR ciphertext or random bytes, and your program guesses that bit. When every message starts from the same counter, the same keystream is used again, and your program can notice it. The second construction gives every message its own nonce: run the same program there and compare. The problem is the repeated counter, not the AES block cipher.',
    rules: 'Each game draws a fair hidden bit b. If b = 1, encrypt returns real AES-CTR ciphertext from the chosen construction. If b = 0, every query (call to encrypt) returns new random bytes of the same length, even for a message you sent before. Return 1 for real or 0 for random. An invalid message, a ninth query, an error in your program, no answer, or a game longer than the time limit stops the whole batch; such a game is never counted as a loss.',
    worlds: [
      { label: 'b = 1', title: 'Real AES-CTR', description: 'A new AES-256 key in every game, kept for all queries in that game. The construction decides whether each query restarts the counter or gets its own nonce.' },
      { label: 'b = 0', title: 'Independent random bytes', description: 'New random bytes for every query, even when you send the same message again. The reply always has the same length as the message.' },
    ],
    runtimeHint: 'Python runs in a separate worker that never sees the key or the hidden bit. Each game runs your program again with fresh variables. One game may take at most 4 seconds in Python (2 seconds in JavaScript); after that the worker is stopped and starts again on your next run. An invalid query, an error, a wrong return type, a timeout or Stop ends the batch.',
    traceHint: 'The hidden bit is shown only after your program has returned its guess. The next game has a new hidden bit, key and counter.',
    languages: ['python', 'javascript'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before you run anything, write down the XOR test for two messages and both probabilities: Pr[guess = 1 | real] and Pr[guess = 1 | random].',
        'Choose the number of games, write down your prediction, and run the construction that restarts the counter. Explain why a random reply can pass the test by chance.',
        'Keep the same code and switch to separate nonces. Explain why this lab changes the high 64-bit nonce, and why adding only one to the counter for the next message would reuse counter blocks of a long message.',
        'Swap 0 and 1 in your answer and run again. Explain why the signed advantage changes sign. Keep a record of every batch, also failed and stopped ones.',
      ],
      handIn: 'Hand in your code, the construction, your prediction, the exported JSON, every batch you ran, the table of guesses in each world, the Wilson interval, and a few sentences on why a measured result is not a security proof.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-nonce-collision/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 100,
    maxTrials: 1000,
    pythonKit: { href: 'nonce-collision-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'nonce-collision-attack-experiment.json',
  });
}
