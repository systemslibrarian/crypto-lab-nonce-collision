import { createCipheriv } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { createCtrChallenge, type CtrChallengePlatform } from './ctr-challenge.ts';
import { aesCtrEncrypt, importCtrKey } from './aes.ts';
import { SHORT_XOR_ATTACK, XOR_ATTACK } from '../student-challenge.ts';
import messages from '../../python/fixtures/messages.json';

const fromHex = (value: string): Uint8Array => new Uint8Array(Buffer.from(value, 'hex'));
const toHex = (value: Uint8Array): string => Buffer.from(value).toString('hex');
const KEY = fromHex('603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4');
const COUNTER = fromHex('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff');

function platformFor(bit: 0 | 1, replies?: readonly Uint8Array[]) {
  let call = 0;
  let response = 0;
  const platform = {
    randomBytes: vi.fn((length: number): Uint8Array => {
      const setup = [KEY, COUNTER, new Uint8Array([bit])][call++];
      const value = setup ?? replies?.[response++] ?? new Uint8Array(length).fill(0xa0 + call);
      if (value.length !== length) throw new Error('Bad deterministic test input.');
      return value.slice();
    }),
    importKey: vi.fn(importCtrKey),
    encrypt: vi.fn(aesCtrEncrypt),
  } satisfies CtrChallengePlatform;
  return platform;
}

function nodeCtr(rawKey: Uint8Array, counter: Uint8Array, plaintext: Uint8Array): Uint8Array {
  const cipher = createCipheriv('aes-256-ctr', rawKey, counter);
  return new Uint8Array(Buffer.concat([cipher.update(plaintext), cipher.final()]));
}

type Attack = (oracle: Readonly<Record<string, (message: unknown) => Promise<unknown>>>) => Promise<0 | 1>;
// Evaluate only the checked-in worked example, so its actual source is tested.
const worked = (source: string): Attack => new Function(`return (${source});`)() as Attack;

describe('AES-CTR challenge primitive and game semantics', () => {
  it('matches NIST SP 800-38A F.5.5 across all four AES-256 CTR blocks', async () => {
    // https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf, F.5.5.
    const plaintext = fromHex('6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710');
    const expected = '601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c52b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6';
    const game = await createCtrChallenge('restart-counter', platformFor(1));
    expect(toHex(await game.oracles.encrypt(plaintext) as Uint8Array)).toBe(expected);
    expect(toHex(nodeCtr(KEY, COUNTER, plaintext))).toBe(expected);
  });

  it('matches independent Node AES with exact output lengths for partial and multiple blocks', async () => {
    const game = await createCtrChallenge('restart-counter', platformFor(1));
    for (const length of [1, 16, 17, 128]) {
      const plaintext = Uint8Array.from({ length }, (_, index) => index);
      const actual = await game.oracles.encrypt(plaintext) as Uint8Array;
      expect(actual).toHaveLength(length);
      expect(toHex(actual)).toBe(toHex(nodeCtr(KEY, COUNTER, plaintext)));
    }
  });

  it.each([0, 1] as const)('holds one key within world %i and performs both AES and random sampling on every query', async bit => {
    const platform = platformFor(bit);
    const game = await createCtrChallenge('restart-counter', platform);
    const first = await game.oracles.encrypt([2, 3, 4]) as Uint8Array;
    const second = await game.oracles.encrypt([2, 3, 4]) as Uint8Array;
    expect(platform.importKey).toHaveBeenCalledTimes(1);
    expect(platform.encrypt).toHaveBeenCalledTimes(2);
    expect(platform.encrypt.mock.calls[0][0]).toBe(platform.encrypt.mock.calls[1][0]);
    expect(platform.encrypt.mock.calls[0][0].extractable).toBe(false);
    expect(platform.randomBytes.mock.calls.map(([length]) => length)).toEqual([32, 16, 1, 3, 3]);
    expect(first).toHaveLength(3);
    expect(second).toHaveLength(3);
    if (bit === 1) expect(first).toEqual(second);
    else expect(first).not.toEqual(second); // The deterministic replies here are distinct.
  });

  it('samples a new key, counter and bit for each game and clears no state by reusing an old game', async () => {
    const nextKey = KEY.map(byte => byte ^ 255);
    const nextCounter = COUNTER.map(byte => byte ^ 255);
    const draws = [KEY, COUNTER, new Uint8Array([0]), new Uint8Array([71]), nextKey, nextCounter, new Uint8Array([1]), new Uint8Array([99])];
    const imported: Uint8Array[] = [];
    const platform: CtrChallengePlatform = {
      randomBytes: length => {
        const value = draws.shift();
        if (!value || value.length !== length) throw new Error('Unexpected randomness request.');
        return value.slice();
      },
      importKey: async raw => { imported.push(raw.slice()); return importCtrKey(raw); },
      encrypt: vi.fn(aesCtrEncrypt),
    };
    const first = await createCtrChallenge('restart-counter', platform);
    expect(await first.oracles.encrypt([0])).toEqual(new Uint8Array([71]));
    const firstOutcome = await first.finish(0);
    expect(firstOutcome.distinguishing).toEqual({ bit: 0, guess: 0 });
    const second = await createCtrChallenge('restart-counter', platform);
    expect(await second.oracles.encrypt([0])).toEqual(nodeCtr(nextKey, nextCounter, new Uint8Array([0])));
    expect((await second.finish(1)).distinguishing).toEqual({ bit: 1, guess: 1 });
    expect(imported).toEqual([KEY, nextKey]);
    expect(imported[0]).not.toEqual(imported[1]);
    expect(draws).toHaveLength(0);
    await expect(first.oracles.encrypt([0])).rejects.toThrow('closed');
  });

  it('uses eight disjoint high-nonce counter ranges in the repaired control', async () => {
    const platform = platformFor(1);
    const game = await createCtrChallenge('distinct-nonces', platform);
    const message = new Uint8Array(128);
    const blockInputs = new Set<string>();
    for (let query = 0; query < 8; query++) {
      const response = await game.oracles.encrypt(message) as Uint8Array;
      const expectedCounter = COUNTER.slice();
      expectedCounter.fill(0, 8);
      let high = BigInt(`0x${toHex(COUNTER.slice(0, 8))}`) + BigInt(query);
      for (let byte = 7; byte >= 0; byte--) { expectedCounter[byte] = Number(high & 255n); high >>= 8n; }
      expect(platform.encrypt.mock.calls[query][1]).toEqual(expectedCounter);
      expect(response).toEqual(nodeCtr(KEY, expectedCounter, message));
      for (let block = 0; block < 8; block++) {
        const input = expectedCounter.slice();
        input[15] = block;
        blockInputs.add(toHex(input));
      }
    }
    expect(blockInputs.size).toBe(64);
  });

  it('keeps repaired high nonces distinct even when the starting high field wraps', async () => {
    const platform = platformFor(1);
    const draws = [KEY, new Uint8Array(16).fill(255), new Uint8Array([1])];
    platform.randomBytes.mockImplementation(length => draws.shift()?.slice() ?? new Uint8Array(length));
    const game = await createCtrChallenge('distinct-nonces', platform);
    await game.oracles.encrypt([0]);
    await game.oracles.encrypt([0]);
    expect(toHex(platform.encrypt.mock.calls[0][1])).toBe('ffffffffffffffff0000000000000000');
    expect(toHex(platform.encrypt.mock.calls[1][1])).toBe('00000000000000000000000000000000');
  });

  it.each(['restart-counter', 'distinct-nonces'] as const)('returns fresh random-world replies of the requested length for %s', async mode => {
    const replies = [new Uint8Array([7]), new Uint8Array([9]), new Uint8Array(128).fill(18)];
    const game = await createCtrChallenge(mode, platformFor(0, replies));
    expect(await game.oracles.encrypt([0])).toEqual(replies[0]);
    expect(await game.oracles.encrypt([0])).toEqual(replies[1]);
    expect(await game.oracles.encrypt(new Uint8Array(128))).toEqual(replies[2]);
  });

  it('records the random-world reply, not the AES output, in the post-game transcript', async () => {
    const reply = new Uint8Array([0x5a, 0xc3]);
    const game = await createCtrChallenge('restart-counter', platformFor(0, [reply]));
    expect(await game.oracles.encrypt([1, 2])).toEqual(reply);
    expect((await game.finish(0)).queries).toEqual([{ method: 'encrypt', input: '0102', output: '5ac3' }]);
  });

  it('accepts exactly 1 and 128 bytes, as Uint8Array or as a list of numbers', async () => {
    const game = await createCtrChallenge('restart-counter', platformFor(1));
    const reference = await game.oracles.encrypt(new Uint8Array([0, 65, 255])) as Uint8Array;
    expect(await game.oracles.encrypt([0, 65, 255])).toEqual(reference);
    expect(await game.oracles.encrypt([7])).toHaveLength(1);
    expect(await game.oracles.encrypt(Array(128).fill(255))).toHaveLength(128);
  });

  it('copies submitted and returned bytes and reveals only the committed guess and transcript', async () => {
    const game = await createCtrChallenge('restart-counter', platformFor(1));
    expect(Object.keys(game.oracles)).toEqual(['encrypt']);
    expect(Object.keys(game).sort()).toEqual(['dispose', 'finish', 'oracles', 'parseResult']);
    const message = new Uint8Array([1, 2]);
    const answer = await game.oracles.encrypt(message) as Uint8Array;
    const expected = toHex(answer);
    message.fill(99);
    answer.fill(77);
    const outcome = await game.finish(1);
    expect(outcome.queries).toEqual([{ method: 'encrypt', input: '0102', output: expected }]);
    expect(outcome.record).toEqual({ construction: 'restart-counter', queryCount: 1 });
    expect(() => game.finish(1)).toThrow('closed');
  });
});

describe('worked attacks and actual success checks', () => {
  it.each([0, 1] as const)('accepts the actual worked attack and rejects its inverted answer in world %i', async bit => {
    for (const inverted of [false, true]) {
      const game = await createCtrChallenge('restart-counter', platformFor(bit));
      const guess = await worked(XOR_ATTACK)(game.oracles);
      expect(guess).toBe(bit);
      const committed = inverted ? (1 - guess) as 0 | 1 : guess;
      const outcome = await game.finish(game.parseResult(committed));
      expect(outcome.won).toBe(!inverted);
      expect(outcome.distinguishing).toEqual({ bit, guess: committed });
    }
  });

  it('shows the XOR strategy fails in the repaired real world', async () => {
    const game = await createCtrChallenge('distinct-nonces', platformFor(1));
    const guess = await worked(XOR_ATTACK)(game.oracles);
    expect(guess).toBe(0);
    expect((await game.finish(guess)).won).toBe(false);
  });

  it('enumerates exactly one random-world false positive among all 256 one-byte XOR differences', async () => {
    let falsePositives = 0;
    for (let difference = 0; difference < 256; difference++) {
      const platform = platformFor(0, [new Uint8Array([0]), new Uint8Array([difference])]);
      const game = await createCtrChallenge('restart-counter', platform);
      const guess = await worked(SHORT_XOR_ATTACK)(game.oracles);
      const outcome = await game.finish(guess);
      falsePositives += Number(!outcome.won);
      expect(outcome.won).toBe(difference !== 0x41);
    }
    expect(falsePositives).toBe(1);
  });
});

describe('query failures, abstention and closed games', () => {
  const invalidInputs: unknown[] = ['', [], new Uint8Array(129), [256], [-1], [0.5], [NaN], [undefined], new Array(2), [1, , 3]];
  for (const bit of [0, 1] as const) {
    it.each(invalidInputs.map((input, index) => ({ input, index })))('rejects invalid input $index before any primitive work in world ' + bit, async ({ input }) => {
      const platform = platformFor(bit);
      const game = await createCtrChallenge('restart-counter', platform);
      await expect(game.oracles.encrypt(input)).rejects.toThrow();
      expect(platform.encrypt).not.toHaveBeenCalled();
      expect(platform.randomBytes).toHaveBeenCalledTimes(3);
      await expect(game.oracles.encrypt([0])).rejects.toThrow();
      expect(() => game.finish(bit)).toThrow();
    });

    it('enforces exactly eight queries with a sticky ninth-query failure in world ' + bit, async () => {
      const platform = platformFor(bit);
      const game = await createCtrChallenge('restart-counter', platform);
      for (let index = 0; index < 8; index++) await game.oracles.encrypt([0]);
      const error = await game.oracles.encrypt([0]).then(() => null, cause => cause as unknown);
      expect(error).toBeInstanceOf(RangeError);
      expect((error as Error).message).toContain('at most 8');
      expect(platform.encrypt).toHaveBeenCalledTimes(8);
      expect(() => game.finish(bit)).toThrow('at most 8');
    });
  }

  it.each([undefined, null, true, '1', 2, -1, 0.5, NaN])('rejects missing or invalid result %s and never converts it into a loss', async value => {
    const game = await createCtrChallenge('restart-counter', platformFor(1));
    expect(() => game.parseResult(value)).toThrow(messages.answer);
    expect(() => game.finish(1)).toThrow(messages.answer);
  });

  it('rejects a result with an outstanding query, even if the student ignores the request', async () => {
    let complete!: (bytes: Uint8Array) => void;
    const platform = platformFor(1);
    platform.encrypt.mockImplementation(() => new Promise(resolve => { complete = resolve; }));
    const game = await createCtrChallenge('restart-counter', platform);
    const request = game.oracles.encrypt([0]);
    const rejection = expect(request).rejects.toThrow('Await every oracle query');
    expect(() => game.finish(1)).toThrow('Await every oracle query');
    complete(new Uint8Array([0]));
    await rejection;
  });

  it('does not admit a late oracle response after cancellation or disposal', async () => {
    let complete!: (bytes: Uint8Array) => void;
    const platform = platformFor(1);
    platform.encrypt.mockImplementation(() => new Promise(resolve => { complete = resolve; }));
    const game = await createCtrChallenge('restart-counter', platform);
    const request = game.oracles.encrypt([0]);
    const rejection = expect(request).rejects.toThrow('closed');
    game.dispose?.();
    complete(new Uint8Array([0]));
    await rejection;
    expect(() => game.finish(1)).toThrow('closed');
  });

  it.each([0, 1] as const)('keeps a primitive failure fatal in world %i', async bit => {
    const platform = platformFor(bit);
    platform.encrypt.mockRejectedValue(new Error('Synthetic AES failure'));
    const game = await createCtrChallenge('restart-counter', platform);
    await expect(game.oracles.encrypt([0])).rejects.toThrow('Synthetic AES failure');
    expect(() => game.finish(bit)).toThrow('Synthetic AES failure');
  });

  it('rejects a malformed primitive response before it can be scored', async () => {
    const platform = platformFor(1);
    platform.encrypt.mockResolvedValue(new Uint8Array(2));
    const game = await createCtrChallenge('restart-counter', platform);
    await expect(game.oracles.encrypt([0])).rejects.toThrow('invalid ciphertext length');
    expect(() => game.finish(1)).toThrow('invalid ciphertext length');
  });
});

describe('test-only null construction observation contract', () => {
  function nullPlatform(bit: 0 | 1) {
    let setupDraw = 0;
    const draws: { kind: 'entropy' | 'null-encryption'; length: number }[] = [];
    const uniform = (length: number): Uint8Array => crypto.getRandomValues(new Uint8Array(length));
    const platform: CtrChallengePlatform = {
      randomBytes: length => {
        draws.push({ kind: 'entropy', length });
        const bytes = uniform(length);
        // Condition on the chosen world only; all response bytes in both
        // branches follow the same fresh, independent uniform sampling law.
        if (setupDraw++ === 2) bytes[0] = bit;
        return bytes;
      },
      importKey: importCtrKey,
      encrypt: async (_key, _counter, message) => {
        draws.push({ kind: 'null-encryption', length: message.length });
        return uniform(message.length);
      },
    };
    return { platform, draws };
  }

  type ProbeOracle = Readonly<Record<string, (argument: unknown) => Promise<unknown>>>;

  // One probing program is used unchanged in both worlds. It records public
  // object/error observations and deliberately omits the random byte values.
  async function probe(oracle: ProbeOracle, messages: readonly unknown[]) {
    const observations = [];
    for (const message of messages) {
      try {
        const value = await oracle.encrypt(message);
        const response = (value !== null && typeof value === 'object' ? value : {}) as {
          constructor?: { name?: string };
          length?: number;
          byteLength?: number;
          byteOffset?: number;
          buffer?: { byteLength?: number };
        };
        observations.push({
          kind: 'response',
          constructor: response.constructor?.name ?? null,
          type: Object.prototype.toString.call(value),
          isUint8Array: value instanceof Uint8Array,
          isArray: Array.isArray(value),
          length: response.length ?? null,
          byteLength: response.byteLength ?? null,
          bufferByteLength: response.buffer?.byteLength ?? null,
          byteOffset: response.byteOffset ?? null,
          keys: Object.keys(response),
        });
      } catch (cause) {
        const error = cause as { constructor?: { name?: string }; name?: string; message?: string };
        observations.push({
          kind: 'error',
          constructor: error?.constructor?.name ?? null,
          type: Object.prototype.toString.call(cause),
          name: error?.name ?? null,
          message: error?.message ?? null,
        });
      }
    }
    return observations;
  }

  it('null construction exposes identical non-byte response observations in both worlds', async () => {
    const lengths = [1, 2, 16, 17, 32, 64, 127, 128];
    const messages = lengths.map((length, index) => index % 2 ? Array(length).fill(index) : new Uint8Array(length).fill(index));
    const expected = lengths.map(length => ({
      kind: 'response', constructor: 'Uint8Array', type: '[object Uint8Array]',
      isUint8Array: true, isArray: false, length, byteLength: length,
      bufferByteLength: length, byteOffset: 0,
      keys: Array.from({ length }, (_, index) => String(index)),
    }));
    for (const mode of ['restart-counter', 'distinct-nonces'] as const) {
      const worlds = [];
      const draws = [];
      for (const bit of [0, 1] as const) {
        const fixture = nullPlatform(bit);
        const game = await createCtrChallenge(mode, fixture.platform);
        const observed = await probe(game.oracles, messages);
        expect(observed, `${mode}, b=${bit}: exact public object contract`).toEqual(expected);
        worlds.push(observed);
        draws.push(fixture.draws);
        game.dispose?.();
      }
      expect(worlds[0]).toEqual(worlds[1]);
      expect(draws[0]).toEqual(draws[1]);
      expect(draws[0]).toEqual([
        { kind: 'entropy', length: 32 }, { kind: 'entropy', length: 16 }, { kind: 'entropy', length: 1 },
        ...lengths.flatMap(length => [{ kind: 'null-encryption', length }, { kind: 'entropy', length }]),
      ]);
    }
  });

  it('null construction exposes identical exact errors for every invalid input and ninth query', async () => {
    const typeMessage = messages.notBytes;
    const rangeMessage = messages.length;
    const byteMessage = messages.notByte;
    const invalid = [
      ...[null, undefined, '', {}, new Uint16Array([0]), new DataView(new ArrayBuffer(1))]
        .map(input => ({ input, constructor: 'TypeError', message: typeMessage })),
      ...[[], new Uint8Array(0), new Uint8Array(129), Array(129).fill(0)]
        .map(input => ({ input, constructor: 'RangeError', message: rangeMessage })),
      ...[[-1], [256], [0.5], [NaN], [Infinity], ['0'], [true], [undefined], [[0]], new Array(1), [1, , 3]]
        .map(input => ({ input, constructor: 'TypeError', message: byteMessage })),
    ];
    for (const mode of ['restart-counter', 'distinct-nonces'] as const) {
      for (const [index, entry] of invalid.entries()) {
        const expected = { kind: 'error', constructor: entry.constructor, type: '[object Error]', name: entry.constructor, message: entry.message };
        const worlds = [];
        for (const bit of [0, 1] as const) {
          const fixture = nullPlatform(bit);
          const game = await createCtrChallenge(mode, fixture.platform);
          // A valid follow-up still observes the same sticky failure.
          const observed = await probe(game.oracles, [entry.input, new Uint8Array([0])]);
          expect(observed, `${mode}, invalid input ${index}, b=${bit}`).toEqual([expected, expected]);
          expect(fixture.draws).toEqual([{ kind: 'entropy', length: 32 }, { kind: 'entropy', length: 16 }, { kind: 'entropy', length: 1 }]);
          worlds.push(observed);
          game.dispose?.();
        }
        expect(worlds[0]).toEqual(worlds[1]);
      }

      const limitError = {
        kind: 'error', constructor: 'RangeError', type: '[object Error]', name: 'RangeError',
        message: messages.queryLimit,
      };
      const worlds = [];
      const draws = [];
      for (const bit of [0, 1] as const) {
        const fixture = nullPlatform(bit);
        const game = await createCtrChallenge(mode, fixture.platform);
        const observed = await probe(game.oracles, Array.from({ length: 10 }, () => new Uint8Array([0])));
        expect(observed.slice(0, 8).every(value => value.kind === 'response')).toBe(true);
        expect(observed.slice(8), `${mode}, ninth query and later retry, b=${bit}`).toEqual([limitError, limitError]);
        expect(fixture.draws.filter(draw => draw.kind === 'null-encryption')).toHaveLength(8);
        expect(fixture.draws.filter(draw => draw.kind === 'entropy')).toHaveLength(11);
        worlds.push(observed);
        draws.push(fixture.draws);
        game.dispose?.();
      }
      expect(worlds[0]).toEqual(worlds[1]);
      expect(draws[0]).toEqual(draws[1]);
    }
  });
});
