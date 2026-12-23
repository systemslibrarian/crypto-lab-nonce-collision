import { expect, test } from '@playwright/test';
import { assertThisLab } from './identity';

const dois = [
  '10.6028/nist.sp.800-38a',
  '10.1145/1180405.1180435',
  '10.6028/nist.sp.800-38d',
  '10.17487/rfc8439',
  '10.1145/3460120.3484814',
  '10.1109/SFCS.1997.646128',
  '10.5220/0002104100990109',
  '10.1007/978-3-540-30556-9_27',
  '10.1007/978-3-319-31517-1_7',
  '10.1145/3133956.3134027',
  '10.17487/rfc8452',
];

test('Further reading is initially visible outside main with pinned DOI text and order', async ({ page }) => {
  await assertThisLab(page, '.');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  expect(await section.evaluate(node => node.closest('main'))).toBeNull();
  const links = section.locator('a[href^="https://doi.org/"]');
  await expect(links).toHaveCount(dois.length);
  expect(await links.evaluateAll(nodes => nodes.map(node => ({ text: node.textContent, href: (node as HTMLAnchorElement).href })))).toEqual(
    dois.map(doi => ({ text: `doi:${doi}`, href: `https://doi.org/${doi}` })),
  );
});
