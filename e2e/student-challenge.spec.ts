import { expect, test, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { assertThisLab } from './identity';
import { HINTS } from '../src/challenge-hints';

async function bootRealWorld(page: Page): Promise<void> {
  // Test-only control of the parent's one-byte challenge-bit draw. Keys and
  // counters still use real random bytes; the student's worker is unmodified.
  await page.addInitScript(() => {
    const fill = crypto.getRandomValues.bind(crypto);
    Object.defineProperty(crypto, 'getRandomValues', {
      value: (bytes: Uint8Array<ArrayBuffer>) => { fill(bytes); if (bytes.length === 1) bytes[0] = 1; return bytes; },
    });
  });
  await page.goto('./');
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'ready');
  await page.locator('input[name="student-language"][value="javascript"]').check();
}

async function loadWorked(page: Page): Promise<void> {
  const disclosure = page.locator('#student-worked');
  if ((await disclosure.getAttribute('open')) === null) await disclosure.locator('summary').click();
  await page.locator('#student-load-worked').click();
}

test('worked and inverted programs reach the actual CTR success check; history and export retain the experiment', async ({ page }) => {
  const errors: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  await bootRealWorld(page);
  await expect(page.locator('nav[aria-label="Exhibits"]').getByRole('link', { name: 'Challenge', exact: true })).toHaveAttribute('href', '#challenge');
  await expect(page.locator('.result-slot')).toHaveCount(5);
  await loadWorked(page);
  await expect(page.locator('#student-reference-values')).toContainText('1 − 2⁻¹²⁹');
  await page.locator('#student-trials').fill('10');
  const source = await page.locator('#student-code').inputValue();
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
  await expect(page.locator('#student-completed')).toHaveText('10');
  await expect(page.locator('#student-wins')).toHaveText('10');
  await expect(page.locator('#student-advantage')).toHaveText('1.0000');
  await expect(page.locator('#student-bit1-guess1')).toHaveText('10');
  await expect(page.locator('#student-trace .student-query')).toHaveCount(2);
  await expect(page.locator('iframe[sandbox="allow-scripts"]')).toHaveCount(0);

  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
  await expect(page.locator('#student-batches-attempted')).toHaveText('2');
  await expect(page.locator('#student-batch-warning')).toHaveAttribute('data-repeated', 'true');
  const downloadPromise = page.waitForEvent('download');
  await page.locator('#student-export').click();
  const download = await downloadPromise;
  const path = await download.path();
  if (!path) throw new Error('Export did not create a local download.');
  const report = JSON.parse(await readFile(path, 'utf8'));
  expect(report.counts).toMatchObject({ attempted: 10, completed: 10, wins: 10, errors: 0, interrupted: 0 });
  expect(report.batchesWithSameCode).toMatchObject({ attempted: 2, completed: 2, failed: 0, stopped: 0 });
  expect(report.lastGame.queries).toHaveLength(2);
  expect(JSON.stringify(report)).not.toContain('initialCounter');

  await page.locator('#student-code').fill(source.replace(/return ([01]);/g, (_match, bit: string) => `return ${1 - Number(bit)};`));
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
  await expect(page.locator('#student-wins')).toHaveText('0');
  await expect(page.locator('#student-advantage')).toHaveText('-1.0000');
  expect(errors).toEqual([]);
});

test('Challenge defaults to Python and exposes the standard identity, order, redirects, and kit', async ({ page }) => {
  await assertThisLab(page, './#challenge');
  await expect(page.locator('#challenge .challenge-title-row h2')).toHaveText('Challenge');
  await expect(page.locator('#challenge .challenge-kind')).toHaveText('Distinguish');
  await expect(page.locator('#challenge .challenge-level')).toHaveText('Intermediate');
  await expect(page.locator('input[name="student-language"][value="python"]')).toBeChecked();
  await expect(page.locator('#student-code')).toHaveValue(/def adversary\(oracle\) -> int:/);
  await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'nonce-collision-python-kit.zip');
  await expect(page.locator('.challenge-callout a')).toHaveAttribute('href', '#challenge');
  await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.29.1');
  await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
  expect(await page.locator('[data-challenge-part]').evaluateAll(nodes =>
    nodes.map(node => (node as HTMLElement).dataset.challengePart),
  )).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);
  expect(await page.locator('nav[aria-label="Exhibits"] a').last().getAttribute('href')).toBe('#challenge');

  for (const legacy of ['#attack-challenge', '#student-adversary']) {
    await page.goto(legacy);
    await expect(page.locator('#challenge')).toBeVisible();
    expect(new URL(page.url()).hash).toBe('#challenge');
  }
});

test('Python oracle bridge runs the checked-in XOR solution against real browser AES-CTR', async ({ page }) => {
  test.setTimeout(180_000);
  await page.addInitScript(() => {
    const fill = crypto.getRandomValues.bind(crypto);
    Object.defineProperty(crypto, 'getRandomValues', {
      value: (bytes: Uint8Array<ArrayBuffer>) => { fill(bytes); if (bytes.length === 1) bytes[0] = 1; return bytes; },
    });
  });
  await assertThisLab(page, './#challenge');
  await loadWorked(page);
  await expect(page.locator('#student-code')).toHaveValue(/c1 = oracle\.encrypt\(first\)/);
  await page.locator('#student-trials').fill('10');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 120_000 });
  await expect(page.locator('#student-wins')).toHaveText('10');
  await expect(page.locator('#student-advantage')).toHaveAttribute('data-value', '1');
  await expect(page.locator('#student-trace .student-query')).toHaveCount(2);
});

// The take-home kit decides these exactly as the page does (python/tests/test_kit.py checks the kit side).
const kitMessages = JSON.parse(readFileSync(new URL('../python/fixtures/messages.json', import.meta.url), 'utf8')) as Record<string, string>;

test('Python lists, tuples and True count as on the kit; a list with True in it is refused with the shared text', async ({ page }) => {
  test.setTimeout(180_000);
  await page.addInitScript(() => {
    const fill = crypto.getRandomValues.bind(crypto);
    Object.defineProperty(crypto, 'getRandomValues', {
      value: (bytes: Uint8Array<ArrayBuffer>) => { fill(bytes); if (bytes.length === 1) bytes[0] = 1; return bytes; },
    });
  });
  await assertThisLab(page, './#challenge');
  await page.locator('#student-code').fill([
    'def adversary(oracle) -> int:',
    '    c1 = oracle.encrypt([0] * 16)',
    '    c2 = oracle.encrypt((0x41,) * 16)',
    '    return xor(c1, c2) == bytes([0x41] * 16)',
  ].join('\n'));
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
  await expect(page.locator('#student-wins')).toHaveText('1');
  await expect(page.locator('#student-trial')).toContainText('Your committed guess was 1; the actual world was 1');

  await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    try:\n        oracle.encrypt([True])\n    except Exception:\n        pass\n    return 1\n');
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
  await expect(page.locator('#student-state')).toContainText(kitMessages.notByte);
});

test('result lifecycle preserves no-op events, retires edits, reruns freshly, and ignores an active duplicate', async ({ page }) => {
  test.setTimeout(180_000);
  await assertThisLab(page, './#challenge');
  await page.locator('input[name="student-language"][value="javascript"]').check();
  await page.locator('#student-code').fill('async function attack() { return 0; }');
  await page.locator('#student-trials').fill('10');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
  const first = await page.locator('#student-state').getAttribute('data-run-id');
  for (const id of ['student-code', 'student-trials', 'student-prediction']) await page.locator(`#${id}`).dispatchEvent('input');
  await page.locator('#student-exercise').dispatchEvent('change');
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
  await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);
  await page.locator('#student-trials').fill('11');
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
  await expect(page.locator('#student-state')).toContainText('Run again');
  await page.locator('#student-trials').fill('10');
  await page.locator('#student-run').click();
  const second = await page.locator('#student-state').getAttribute('data-run-id');
  expect(second).not.toBe(first);
  await page.locator('#student-run').dispatchEvent('click');
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
  await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', second!);
  await expect(page.locator('#student-batches-attempted')).toHaveText('2');
});

test('FAIL-CLOSED: Python exceptions and wrong return types name their actual cause', async ({ page }) => {
  test.setTimeout(180_000);
  await assertThisLab(page, './#challenge');
  for (const [source, message] of [
    ['def adversary(oracle) -> int:\n    raise ValueError("student test failure")\n', 'ValueError: student test failure'],
    ['def adversary(oracle) -> int:\n    return "real"\n', 'must return the number 0 or 1'],
  ]) {
    await page.locator('#student-code').fill(source!);
    await page.locator('#student-step').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
    await expect(page.locator('#student-state')).toContainText(message!);
    await expect(page.locator('#student-completed')).toHaveText('0');
  }
});

test('FAIL-CLOSED: Python timeout terminates its worker and a later run recovers', async ({ page }) => {
  test.setTimeout(180_000);
  await assertThisLab(page, './#challenge');
  await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    while True:\n        pass\n');
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
  await expect(page.locator('#student-state')).toContainText(/exceeded its \d+ ms time limit/);
  await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 0\n');
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
  await expect(page.locator('#student-completed')).toHaveText('1');
});

test('FAIL-CLOSED: Python runtime-load failure explains the kit fallback and retries', async ({ page }) => {
  test.setTimeout(180_000);
  await page.route('**/pyodide/pyodide.asm.wasm', route => route.abort());
  await assertThisLab(page, './#challenge');
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
  await expect(page.locator('#student-state')).toContainText(/Python could not be loaded|Python could not start/);
  await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'nonce-collision-python-kit.zip');
  await page.unroute('**/pyodide/pyodide.asm.wasm');
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
});

test('FAIL-CLOSED: oversized share code names the cap and creates no link', async ({ page }) => {
  await assertThisLab(page, './#challenge');
  await page.locator('#student-code').fill(`# ${'x'.repeat(9_000)}\ndef adversary(oracle) -> int:\n    return 0\n`);
  await page.locator('#student-share').click();
  await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
  await expect(page.locator('#student-share-status')).toContainText('limit is 8,000');
  await expect(page.locator('#student-share-link')).toHaveValue('');
});

test('repaired counter policy defeats this strategy while invalid queries and missing answers abort whole batches', async ({ page }) => {
  await bootRealWorld(page);
  await page.locator('#student-exercise').selectOption('ctr-distinct-nonces');
  await loadWorked(page);
  await expect(page.locator('#student-description')).toContainText('high 64-bit nonce');
  await expect(page.locator('#student-reference-values')).toContainText('failed-strategy control');
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step');
  await expect(page.locator('#student-wins')).toHaveText('0');
  await expect(page.locator('#student-trial')).toContainText('actual world was 1');

  for (const code of [
    'async function attack(oracle) { try { for (let i = 0; i < 9; i++) await oracle.encrypt([0]); } catch {} return 1; }',
    'async function attack(oracle) { try { await oracle.encrypt([]); } catch {} return 1; }',
    'async function attack(oracle) { await oracle.encrypt([0]); }',
  ]) {
    await page.locator('#student-code').fill(code);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error');
    await expect(page.locator('#student-attempted')).toHaveText('1');
    await expect(page.locator('#student-completed')).toHaveText('0');
    await expect(page.locator('#student-errors')).toHaveText('1');
    await expect(page.locator('#student-success')).toHaveText('—');
    await expect(page.locator('#student-export')).toBeDisabled();
    await expect(page.locator('#student-batches-failed')).toHaveText('1');
    await expect(page.locator('iframe[sandbox="allow-scripts"]')).toHaveCount(0);
  }
});

test('stopping a nonreturning program records an interruption and a later valid trial starts fresh', async ({ page }) => {
  await bootRealWorld(page);
  await page.locator('#student-code').fill('async function attack(oracle) { while (true) {} }');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'running');
  await page.locator('#student-stop').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'stopped');
  await expect(page.locator('#student-interrupted')).toHaveText('1');
  await expect(page.locator('#student-completed')).toHaveText('0');
  await expect(page.locator('#student-batches-stopped')).toHaveText('1');
  await expect(page.locator('iframe[sandbox="allow-scripts"]')).toHaveCount(0);
  await loadWorked(page);
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step');
  await expect(page.locator('#student-wins')).toHaveText('1');
  await expect(page.locator('#student-errors')).toHaveText('0');
});

test('every exercise has its own three hints, opened one at a time above the solution', async ({ page }) => {
  await page.goto('./#challenge');
  const exercise = page.locator('#student-exercise');
  await expect(exercise).toBeVisible();
  const items = page.locator('#student-hint-list > li');
  const next = page.locator('#student-hint-next');
  const ids = await exercise.locator('option').evaluateAll((all) => all.map((option) => (option as HTMLOptionElement).value));
  expect([...ids].sort()).toEqual(Object.keys(HINTS).sort());
  for (const [id, hints] of Object.entries(HINTS)) {
    await exercise.selectOption(id);
    await expect(items).toHaveCount(0);
    for (const [index, text] of [hints.look, hints.idea, hints.outline].entries()) {
      await next.click();
      await expect(items).toHaveCount(index + 1);
      await expect(items.last().locator('p')).toHaveText(text);
    }
    await expect(next).toBeHidden();
  }
  expect(await page.locator('#student-hints').evaluate((hints) => hints.nextElementSibling?.id)).toBe('student-worked');
});

test('a program that only guesses gets advice, except in the control, where 50% is the right result', async ({ page }) => {
  test.setTimeout(300_000);
  await page.goto('./#challenge');
  const nudge = page.locator('#student-nudge');
  await page.locator('#student-trials').fill('100');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
  await expect(nudge).toContainText('returned 0 in every game');
  await page.locator('#student-exercise').selectOption('ctr-distinct-nonces');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
  await expect(nudge).toBeHidden();
});
