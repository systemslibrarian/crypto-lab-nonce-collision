import { expect, test } from '@playwright/test';

test('the estimate and the pigeonhole guarantee have distinct labels', async ({ page }) => {
  await page.goto('.');
  await page.locator('#bits-32').click();
  const slider = page.locator('#nonce-count');
  for (const [exponent, label] of [[0, '0%'], [18, '>99.9%'], [32, '>99.9%'], [33, '100% (more draws than possible values)']] as const) {
    await slider.fill(String(exponent));
    await expect(page.locator('#nonce-prob')).toHaveText(label);
  }
});
