import { expect, test, type Page } from '@playwright/test';
import { assertThisLab } from './identity';

async function scheduleBits(page: Page, bits: readonly number[]): Promise<void> {
  await page.addInitScript(values => {
    const fill = crypto.getRandomValues.bind(crypto);
    let index = 0;
    Object.defineProperty(crypto, 'getRandomValues', {
      value: (bytes: Uint8Array<ArrayBuffer>) => {
        fill(bytes);
        if (bytes.length === 1) bytes[0] = values[index++ % values.length]!;
        return bytes;
      },
    });
  }, bits);
}

async function enterJavascript(page: Page): Promise<void> {
  await assertThisLab(page, './#challenge');
  await page.locator('input[name="student-language"][value="javascript"]').check();
}

async function run(page: Page, count = 10): Promise<void> {
  await page.locator('#student-trials').fill(String(count));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
}

test('known restarted-counter solution realizes the independently derived outcome in both worlds', async ({ page }) => {
  for (const bit of [0, 1]) {
    await page.goto('about:blank');
    await scheduleBits(page, [bit]);
    await enterJavascript(page);
    await page.locator('#student-worked > summary').click();
    await page.locator('#student-load-worked').click();
    await run(page);
    await expect(page.locator('#student-wins')).toHaveText('10');
    await expect(page.locator('#student-advantage')).toHaveAttribute('data-value', '1');
    await expect(page.locator('#student-reference-values')).toContainText('1 − 2⁻¹²⁹');
  }
});

test('constant-guess negative control measures the fair-bit chance baseline', async ({ page }) => {
  await scheduleBits(page, [0, 1]);
  await enterJavascript(page);
  await page.locator('#student-code').fill('async function attack() { return 1; }');
  await run(page, 20);
  await expect(page.locator('#student-wins')).toHaveText('10');
  await expect(page.locator('#student-bit0-total')).toHaveText('10');
  await expect(page.locator('#student-bit1-total')).toHaveText('10');
  await expect(page.locator('#student-advantage')).toHaveAttribute('data-value', '0');
});

test('repaired construction makes the named two-query strategy fail in the real world', async ({ page }) => {
  await scheduleBits(page, [1]);
  await enterJavascript(page);
  await page.locator('#student-exercise').selectOption('ctr-distinct-nonces');
  await page.locator('#student-worked > summary').click();
  await page.locator('#student-load-worked').click();
  await run(page);
  await expect(page.locator('#student-wins')).toHaveText('0');
  await expect(page.locator('#student-advantage')).toHaveAttribute('data-value', '-1');
  await expect(page.locator('#student-reference-values')).toContainText('1/2 − 2⁻¹²⁹');
});
