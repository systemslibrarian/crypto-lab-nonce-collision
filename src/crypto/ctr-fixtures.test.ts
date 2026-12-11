import { createCipheriv } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import fixtures from '../../python/fixtures/vectors.json';
import { aesCtrEncrypt, importCtrKey } from './aes.ts';

const fromHex = (value: string): Uint8Array => new Uint8Array(Buffer.from(value, 'hex'));
const toHex = (value: Uint8Array): string => Buffer.from(value).toString('hex');

describe('shared AES-CTR oracle fixtures', () => {
  for (const fixture of fixtures) {
    it(fixture.name, async () => {
      const key = fromHex(fixture.key);
      const counter = fromHex(fixture.counter);
      const message = fromHex(fixture.message);
      const actual = await aesCtrEncrypt(await importCtrKey(key), counter, message);
      const independent = createCipheriv('aes-256-ctr', key, counter);
      const node = Buffer.concat([independent.update(message), independent.final()]);
      expect(toHex(actual)).toBe(fixture.ciphertext);
      expect(node.toString('hex')).toBe(fixture.ciphertext);
      expect(message.length).toBeGreaterThan(16);
    });
  }
});
