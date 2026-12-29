import type { StudentHints } from 'crypto-lab-hidden-bit/experiments';

/**
 * Three hints per Challenge exercise, by exercise id. The shared panel opens them
 * one at a time, above the worked solution, and only when the student asks.
 * `look` only points at something, `idea` names the property, and `outline` gives
 * the method in words. No hint is code.
 */
export const HINTS = {
  'ctr-restart-counter': {
    look: 'Every message starts from the same counter. What does that mean for the keystream that each message is XORed with?',
    idea: 'Two messages use the same keystream S, so c1 = p1 ⊕ S and c2 = p2 ⊕ S. XOR the two ciphertexts, and S cancels.',
    outline: 'Encrypt two different messages of the same length. XOR the two answers, and XOR the two messages. Return 1 if the results are equal, and 0 if they are not. The longer the messages, the rarer an accidental match.',
  },
  'ctr-distinct-nonces': {
    look: 'The nonce is different for every query now. Is any part of the keystream still used twice?',
    idea: 'Every message gets its own keystream, so nothing cancels when you XOR two ciphertexts. For that test, about 50% is the expected result here.',
    outline: 'Run your program from the first construction without changing it. See that it no longer does better than guessing, and say which step of its argument fails. This shows that one test fails, not that every test must fail.',
  },
} as const satisfies Readonly<Record<string, StudentHints>>;
