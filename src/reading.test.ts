import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { readingEntries, renderReadingSection } from 'crypto-lab-hidden-bit/experiments';
import { READING_DATA } from './reading.ts';

const html = readFileSync(resolve('index.html'), 'utf8');
const readme = readFileSync(resolve('README.md'), 'utf8');
const worksheet = readFileSync(resolve('docs/attack-challenge.md'), 'utf8');
const expectedDois = [
  '10.6028/nist.sp.800-38a',
  '10.6028/nist.sp.800-38d',
  '10.17487/rfc8439',
  '10.1145/3460120.3484814',
  '10.1109/SFCS.1997.646128',
  '10.1007/978-3-319-31517-1_7',
  '10.17487/rfc8452',
];

describe('Further reading data', () => {
  it('pins the reviewed DOI set and renders every source in data order', () => {
    const papers = readingEntries(READING_DATA).map(entry => entry.paper);
    expect(papers.flatMap(paper => paper.doi ? [paper.doi] : [])).toEqual(expectedDois);
    expect(papers.flatMap(paper => paper.url ? [paper.url] : [])).toEqual([
      'https://www.usenix.org/conference/woot16/workshop-program/presentation/bock',
      'https://eprint.iacr.org/2024/1111',
    ]);
    const markup = renderReadingSection(READING_DATA);
    let previous = -1;
    for (const paper of papers) {
      const marker = paper.doi ? `doi:${paper.doi}` : paper.url!;
      const at = markup.indexOf(marker);
      expect(at).toBeGreaterThan(previous);
      previous = at;
    }
  });

  it('names real exhibit ids and keeps Challenge card notes free of decimal fractions', () => {
    for (const id of Object.keys(READING_DATA.exhibits)) expect(html).toContain(`id="${id}"`);
    for (const entry of READING_DATA.exhibits.challenge) expect(entry.why).not.toMatch(/\b\d+\.\d+\b/);
  });

  it('keeps the README and worksheet on the same pinned source list', () => {
    for (const entry of readingEntries(READING_DATA)) {
      const marker = entry.paper.doi ? `doi:${entry.paper.doi}` : entry.paper.url!;
      expect(readme).toContain(marker);
      expect(worksheet).toContain(marker);
    }
    expect(worksheet.trimEnd().endsWith('[doi:10.17487/rfc8452](https://doi.org/10.17487/rfc8452).')).toBe(true);
  });
});
