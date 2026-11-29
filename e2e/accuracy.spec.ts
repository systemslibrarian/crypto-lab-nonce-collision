import { expect, test } from '@playwright/test';

test('CTR and CBC only report a round trip after a measured decrypt-and-compare', async ({ page }) => {
  await page.goto('.');
  await page.locator('#run-all-fresh').click();

  for (const slot of ['#out-ctr', '#out-cbc']) {
    await expect(page.locator(slot)).toContainText('Decrypt + plaintext compare: MATCH');
    await expect(page.locator(slot)).toContainText('compares the returned bytes with both original plaintexts');
  }
});

test('fresh GCM reports honest verification without absolute forgery language', async ({ page }) => {
  await page.goto('.');
  await page.locator('#run-gcm').click();
  const result = page.locator('#out-gcm');
  await expect(result).toContainText('WebCrypto verify: VALID');
  await expect(result).toContainText('strong, not absolute, authentication assurance');
  await expect(result).not.toContainText('no tag can be forged');
});

test('the public explanations preserve the GCM, Poly1305 and GCM-SIV boundaries', async ({ page }) => {
  await page.goto('.');
  await expect(page.locator('#algebra')).toContainText('GCM XORs its repeated mask');
  await expect(page.locator('#algebra')).toContainText('subtraction modulo 2¹²⁸');
  await expect(page.locator('#algebra')).toContainText('empty associated data, equal-length single-block ciphertexts, and full 128-bit tags');
  await expect(page.locator('#mitigations')).toContainText('synthetic tag from the padded associated data and plaintext plus their lengths');
  await expect(page.locator('#mitigations')).toContainText('With key, nonce and associated data fixed');
});
