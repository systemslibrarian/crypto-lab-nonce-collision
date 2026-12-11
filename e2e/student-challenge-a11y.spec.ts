import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

async function scan(page: Page, label: string): Promise<void> {
  const result = await new AxeBuilder({ page }).include('#challenge').withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations, label).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth), `${label}: no horizontal document overflow`).toBe(true);
}

// The product remains dark-only, but both maintained theme token sets must
// render the shared Challenge accessibly.
for (const theme of ['dark', 'light'] as const) {
  for (const width of [1280, 380]) {
    test(`student challenge accessible states: ${theme}, ${width}px`, async ({ page }, testInfo) => {
      test.setTimeout(180_000);
      await page.setViewportSize({ width, height: 900 });
      await page.emulateMedia({ reducedMotion: 'reduce' });
      const errors: string[] = [];
      page.on('pageerror', error => errors.push(error.message));
      await page.goto('./');
      await page.evaluate(value => document.documentElement.setAttribute('data-theme', value), theme);
      await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'ready');
      await scan(page, 'ready');
      await page.locator('#student-worked > summary').click();
      await page.locator('#student-load-worked').click();
      await page.locator('#student-step').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step');
      await scan(page, 'worked attack and committed result');
      await page.locator('#challenge').screenshot({ path: testInfo.outputPath(`challenge-${theme}-${width}.png`) });
      await page.locator('input[name="student-language"][value="javascript"]').check();
      await page.locator('#student-code').fill('async function attack(oracle) { await oracle.encrypt([]); return 1; }');
      await scan(page, 'retired result');
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error');
      await scan(page, 'query error');
      await page.locator('#student-code').fill('async function attack(oracle) { while (true) {} }');
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'running');
      await page.locator('#student-stop').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'stopped');
      await scan(page, 'stopped');
      await expect(page.locator('.result-slot')).toHaveCount(5);
      expect(errors).toEqual([]);
    });
  }
}
