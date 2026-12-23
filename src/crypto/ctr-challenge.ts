import type { StudentGame, StudentQuery } from 'crypto-lab-hidden-bit/experiments';
import { aesCtrEncrypt, importCtrKey, randomBytes } from './aes.ts';

export type CtrChallengeMode = 'restart-counter' | 'distinct-nonces';
export const CTR_QUERY_LIMIT = 8;
export const CTR_MAX_MESSAGE_BYTES = 128;

/** Parent-side dependencies for independent verification; never given to student code. */
export interface CtrChallengePlatform {
  randomBytes(length: number): Uint8Array;
  importKey(raw: Uint8Array): Promise<CryptoKey>;
  encrypt(key: CryptoKey, counter: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array>;
}

const webCryptoPlatform: CtrChallengePlatform = {
  randomBytes,
  importKey: importCtrKey,
  encrypt: aesCtrEncrypt,
};

function messageBytes(raw: unknown): Uint8Array {
  if (!(raw instanceof Uint8Array) && !Array.isArray(raw)) {
    throw new TypeError('encrypt expects bytes (a Uint8Array in JavaScript) or a list of whole numbers from 0 to 255.');
  }
  if (raw.length < 1 || raw.length > CTR_MAX_MESSAGE_BYTES) {
    throw new RangeError('Each message must contain 1 through 128 bytes.');
  }
  const message = new Uint8Array(raw.length);
  for (let index = 0; index < raw.length; index++) {
    const byte: unknown = raw[index];
    if (!Object.hasOwn(raw, index) || typeof byte !== 'number' || !Number.isInteger(byte) || byte < 0 || byte > 255) {
      throw new TypeError('Every number in a message list must be a whole number from 0 to 255.');
    }
    message[index] = byte;
  }
  return message;
}

function counterForQuery(initial: Uint8Array, index: number, mode: CtrChallengeMode): Uint8Array {
  if (mode === 'restart-counter') return initial.slice();
  // Each query gets a different HIGH 64-bit nonce and starts the LOW counter
  // at zero. Incrementing the full initial counter by one would overlap the
  // keystream ranges for messages longer than one block.
  const counter = new Uint8Array(16);
  let nonce = 0n;
  for (let byte = 0; byte < 8; byte++) nonce = (nonce << 8n) | BigInt(initial[byte]);
  nonce = (nonce + BigInt(index)) & ((1n << 64n) - 1n);
  for (let byte = 7; byte >= 0; byte--) {
    counter[byte] = Number(nonce & 255n);
    nonce >>= 8n;
  }
  return counter;
}

const hex = (bytes: Uint8Array): string => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');

/** One independent real-or-random game; all secret state stays in this closure. */
export async function createCtrChallenge(
  mode: CtrChallengeMode,
  platform: CtrChallengePlatform = webCryptoPlatform,
): Promise<StudentGame<0 | 1>> {
  if (mode !== 'restart-counter' && mode !== 'distinct-nonces') throw new TypeError('Unknown CTR construction.');
  const freshBytes = (length: number): Uint8Array => {
    const bytes = platform.randomBytes(length);
    if (!(bytes instanceof Uint8Array) || bytes.length !== length) throw new Error('Random source returned an invalid byte string.');
    return bytes.slice();
  };
  const rawKey = freshBytes(32);
  let key: CryptoKey;
  try {
    key = await platform.importKey(rawKey);
  } finally {
    rawKey.fill(0);
  }
  const initialCounter = freshBytes(16);
  const bit = (freshBytes(1)[0] & 1) as 0 | 1;
  const transcript: StudentQuery[] = [];
  let queryCount = 0;
  let pending = 0;
  let closed = false;
  let failure: Error | undefined;

  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error('This game is already closed.');
  };
  const parseResult = (raw: unknown): 0 | 1 => {
    checkOpen();
    if (raw !== 0 && raw !== 1) return fail(new TypeError('Return exactly 0 (random bytes) or 1 (real AES-CTR). There is no third answer.'));
    return raw;
  };

  return {
    oracles: Object.freeze({
      encrypt: async (raw: unknown): Promise<Uint8Array> => {
        checkOpen();
        let message: Uint8Array;
        let counter: Uint8Array;
        try {
          message = messageBytes(raw);
          if (queryCount >= CTR_QUERY_LIMIT) throw new RangeError('This game allows at most 8 encryption queries.');
          counter = counterForQuery(initialCounter, queryCount, mode);
          queryCount += 1;
        } catch (error) {
          return fail(error);
        }
        pending += 1;
        try {
          // Identical primitive work in both worlds. Only the returned bytes
          // depend on b; an oracle error terminates the game in either world.
          const real = await platform.encrypt(key, counter, message);
          if (!(real instanceof Uint8Array) || real.length !== message.length) throw new Error('AES-CTR returned an invalid ciphertext length.');
          const random = freshBytes(message.length);
          checkOpen();
          const response = (bit === 1 ? real : random).slice();
          transcript.push({ method: 'encrypt', input: hex(message), output: hex(response) });
          return response;
        } catch (error) {
          return fail(error);
        } finally {
          pending -= 1;
        }
      },
    }),
    parseResult,
    finish: (answer: 0 | 1) => {
      const guess = parseResult(answer);
      if (pending !== 0) return fail(new Error('Await every oracle query before returning an answer.'));
      closed = true;
      initialCounter.fill(0);
      return {
        won: guess === bit,
        title: guess === bit ? 'Correct world guess' : 'Incorrect world guess',
        detail: `Your committed guess was ${guess}; the actual world was ${bit} (${bit === 1 ? 'real AES-CTR' : 'independent random bytes'}).`,
        queries: transcript.map(query => ({ ...query })),
        distinguishing: { bit, guess },
        record: { construction: mode, queryCount },
      };
    },
    dispose: () => {
      closed = true;
      initialCounter.fill(0);
    },
  };
}
