import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). The named sections
 * of these saved library sources were read for the mapped exhibits. DOI metadata was checked
 * against Crossref on 11 December 2026; official-source entries have no verified DOI for the
 * cited version. */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Challenge cards also point at two sources from inside their own panel: the Further reading
 * entries with these keys, under the short names the cards' links show. */
const CTR = '10.6028/nist.sp.800-38a';
const CONCRETE = '10.1109/SFCS.1997.646128';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [CTR]: 'NIST SP 800-38A',
  [CONCRETE]: 'Bellare, Desai, Jokipii and Rogaway (FOCS 1997)',
};

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => (entry.doi ?? entry.officialSource) === key);
  if (!record) throw new Error(`The Challenge cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short: SHORT_NAMES[key]!,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Panel id (an element id on the page) to the Further reading entries its cards cite, with the
 * cards' own sentence. The same sentences close those entries' notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  challenge: [
    { paper: CTR, why: 'Appendix B supplies the repeated-counter relation tested by the distinguisher.' },
    { paper: CONCRETE, why: 'The real-or-random definition provides a framework to compare with this lab’s separately defined uniform-byte world.' },
  ],
} as const;

const CARD_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: {},
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(CARD_READING, id, card);
}
