import { expect, test, type Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';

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
  await expect(page.locator('nav[aria-label="Page sections"] a[href="#attack-challenge"]')).toHaveText('Attack Challenge');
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
