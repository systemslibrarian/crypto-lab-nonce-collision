import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { PYTHON_STARTER, PYTHON_XOR_ATTACK } from './student-challenge.ts';
import { CTR_MAX_MESSAGE_BYTES, CTR_QUERY_LIMIT } from './crypto/ctr-challenge.ts';

const kit = resolve('python');
const read = (path: string): string => readFileSync(resolve(kit, path), 'utf8');

// The kit's tests need Python 3.10+ with the `cryptography` package. Where that
// is missing, the test below is reported as skipped.
const python = spawnSync('python3', ['-c', 'import sys, cryptography; sys.exit(0 if sys.version_info >= (3, 10) else 1)'], { encoding: 'utf8' });
const pythonReady = !python.error && python.status === 0;

describe('take-home Python kit', () => {
  it('ships the same starter and worked solution as the page', () => {
    expect(read('starters/adversary.py')).toBe(PYTHON_STARTER);
    expect(read('solutions/restarted_counter.py')).toBe(PYTHON_XOR_ATTACK);
  });

  it('states the same limits as the page game', () => {
    const game = read('labkit/game.py');
    expect(game).toContain(`QUERY_LIMIT = ${CTR_QUERY_LIMIT}\n`);
    expect(game).toContain(`MAX_MESSAGE_BYTES = ${CTR_MAX_MESSAGE_BYTES}\n`);
  });

  it.skipIf(!pythonReady)('passes its own tests (python -m unittest)', () => {
    const run = spawnSync('python3', ['-m', 'unittest', 'discover', '-s', 'tests'], {
      cwd: kit, encoding: 'utf8', timeout: 120_000, env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' },
    });
    const summary = run.stderr.trim().split('\n').slice(-3).join(' | ');
    console.log(`python kit: ${summary}`);
    expect(run.status, run.stderr.slice(-3000)).toBe(0);
  }, 150_000);
});
