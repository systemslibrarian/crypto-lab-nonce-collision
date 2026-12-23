import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { EXHIBIT_NOTES, READING_LIST } from './reading.ts';

const html = readFileSync(resolve('index.html'), 'utf8');
const readme = readFileSync(resolve('README.md'), 'utf8');
const worksheet = readFileSync(resolve('docs/attack-challenge.md'), 'utf8');
const expectedDois = [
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

/** The exhibits the notes name, with the element id of each on the page. */
const exhibitIds: Readonly<Record<string, string>> = {
  'The XOR reveal': 'reveal',
  'Four construction outcomes': 'outcomes',
  'Forgery algebra': 'algebra',
  'Nonce collision sources': 'sources',
  Mitigations: 'mitigations',
  Challenge: 'challenge',
};

const between = (text: string, start: string, end: string): string => {
  const from = text.indexOf(start);
  const to = text.indexOf(end);
  if (from < 0 || to < from) throw new Error(`Missing ${start} or ${end}`);
  return text.slice(from, to);
};
const section = (text: string): string =>
  between(text, '<!-- BEGIN GENERATED FURTHER READING -->', '<!-- END GENERATED FURTHER READING -->');

describe('Further reading data', () => {
  it('pins the reviewed DOI set and renders every source in data order', () => {
    expect(READING_LIST.flatMap(record => record.doi ? [record.doi] : [])).toEqual(expectedDois);
    expect(READING_LIST.flatMap(record => record.officialSource ? [record.officialSource] : [])).toEqual([
      'https://www.usenix.org/conference/woot16/workshop-program/presentation/bock',
      'https://eprint.iacr.org/2024/1111',
    ]);
    const markup = section(html);
    let previous = -1;
    for (const record of READING_LIST) {
      const marker = record.doi ? `doi:${record.doi}` : record.officialSource!;
      const at = markup.indexOf(marker);
      expect(at).toBeGreaterThan(previous);
      previous = at;
    }
  });

  it('names real exhibit ids and keeps Challenge card notes free of decimal fractions', () => {
    const named = new Set<string>();
    for (const record of READING_LIST) {
      for (const label of record.label.split(', ')) {
        named.add(label);
        expect(record.note).toContain(`${label}: `);
        expect(html).toContain(`id="${exhibitIds[label]}"`);
      }
    }
    expect([...named].sort()).toEqual(Object.keys(exhibitIds).sort());
    expect(EXHIBIT_NOTES.challenge).toHaveLength(2);
    for (const entry of EXHIBIT_NOTES.challenge) {
      expect(entry.why).not.toMatch(/\b\d+\.\d+\b/);
      // The Challenge card's sentence is the one that closes that source's Further reading note.
      const record = READING_LIST.find(item => item.doi === entry.paper);
      expect(record?.note.endsWith(`Challenge: ${entry.why}`)).toBe(true);
    }
  });

  it('keeps the README and worksheet on the same pinned source list', () => {
    for (const record of READING_LIST) {
      const marker = record.doi ? `doi:${record.doi}` : record.officialSource!;
      expect(section(readme)).toContain(marker);
      expect(worksheet).toContain(marker);
    }
    expect(worksheet.trimEnd().endsWith('[doi:10.17487/rfc8452](https://doi.org/10.17487/rfc8452).')).toBe(true);
  });
});
