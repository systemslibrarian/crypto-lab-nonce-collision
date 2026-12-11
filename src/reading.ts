import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** The named sections of these saved library sources were read for the mapped
 * exhibits. DOI metadata was checked against Crossref on 11 December 2026;
 * official-source entries have no verified DOI for the cited version. */
export const READING_DATA = {
  papers: {
    ctr: {
      doi: '10.6028/nist.sp.800-38a',
      cite: 'M J Dworkin, “Recommendation for Block Cipher Modes of Operation: Methods and Techniques,” NIST Special Publication 800-38A, 2001',
      short: 'NIST SP 800-38A', library: 'CL11473', checkedUtc: '2026-12-11T00:00:00Z',
    },
    gcm: {
      doi: '10.6028/nist.sp.800-38d',
      cite: 'M J Dworkin, “Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC,” NIST Special Publication 800-38D, 2007',
      short: 'NIST SP 800-38D', library: 'CL11469', checkedUtc: '2026-12-11T00:00:00Z',
    },
    nonceDisrespect: {
      url: 'https://www.usenix.org/conference/woot16/workshop-program/presentation/bock',
      cite: 'Hanno Böck, Aaron Zauner, Sean Devlin, Juraj Somorovsky and Philipp Jovanovic, “Nonce-Disrespecting Adversaries: Practical Forgery Attacks on GCM in TLS,” 10th USENIX Workshop on Offensive Technologies (WOOT 16), 2016',
      short: 'Böck et al. (WOOT 2016)', library: 'CL230', checkedUtc: '2026-12-11T00:00:00Z',
    },
    chacha: {
      doi: '10.17487/rfc8439',
      cite: 'Y. Nir and A. Langley, “ChaCha20 and Poly1305 for IETF Protocols,” RFC 8439, 2018',
      short: 'Nir and Langley (RFC 8439)', library: 'CL18605', checkedUtc: '2026-12-11T00:00:00Z',
    },
    chachaSecurity: {
      doi: '10.1145/3460120.3484814',
      cite: 'Jean Paul Degabriele, Jérôme Govinden, Felix Günther and Kenneth G. Paterson, “The Security of ChaCha20-Poly1305 in the Multi-User Setting,” Proceedings of the 2021 ACM SIGSAC Conference on Computer and Communications Security, 2021, pp. 1981–2003',
      short: 'Degabriele et al. (CCS 2021)', library: 'CL2837', checkedUtc: '2026-12-11T00:00:00Z',
    },
    concrete: {
      doi: '10.1109/SFCS.1997.646128',
      cite: 'M. Bellare, A. Desai, E. Jokipii and P. Rogaway, “A Concrete Security Treatment of Symmetric Encryption,” Proceedings 38th Annual Symposium on Foundations of Computer Science, 1997, pp. 394–403',
      short: 'Bellare, Desai, Jokipii and Rogaway (FOCS 1997)', library: 'CL18215', checkedUtc: '2026-12-11T00:00:00Z',
    },
    gcmRecovery: {
      doi: '10.1007/978-3-319-31517-1_7',
      cite: 'John Mattsson and Magnus Westerlund, “Authentication Key Recovery on Galois/Counter Mode (GCM),” Progress in Cryptology – AFRICACRYPT 2016, 2016, pp. 127–143',
      short: 'Mattsson and Westerlund (AFRICACRYPT 2016)', library: 'EP2015-0477', checkedUtc: '2026-12-11T00:00:00Z',
    },
    collisions: {
      url: 'https://eprint.iacr.org/2024/1111',
      cite: 'John Preuß Mattsson, “Collision-Based Attacks on Block Cipher Modes — Exploiting Collisions and Their Absence,” Cryptology ePrint Archive, Paper 2024/1111, 2024',
      short: 'Mattsson (ePrint 2024/1111)', library: 'CL2850', checkedUtc: '2026-12-11T00:00:00Z',
    },
    gcmsiv: {
      doi: '10.17487/rfc8452',
      cite: 'S. Gueron, A. Langley and Y. Lindell, “AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption,” RFC 8452, 2019',
      short: 'Gueron, Langley and Lindell (RFC 8452)', library: 'CL18990', checkedUtc: '2026-12-11T00:00:00Z',
    },
  },
  exhibits: {
    reveal: [{ paper: 'ctr', why: 'Appendix B explains why repeating a complete counter block repeats keystream and exposes corresponding plaintext bytes when the other plaintext is known.' }],
    outcomes: [
      { paper: 'gcm', why: 'Sections 7–8 and Appendices A–B separate GCM authentication-subkey recovery from recovery of the AES key.' },
      { paper: 'nonceDisrespect', why: 'Section 3 derives the repeated-mask polynomial and discusses authentication-key candidates in general captures.' },
      { paper: 'chacha', why: 'Sections 2.5–2.8 define Poly1305 key derivation and the complete ChaCha20-Poly1305 authenticated input.' },
      { paper: 'chachaSecurity', why: 'Section 4 states the corrected nonce-respecting security bound and its dependence on verification attempts and message size.' },
      { paper: 'concrete', why: 'Section 4.3 shows how knowledge of the next CBC IV enables chosen-plaintext compensation.' },
    ],
    algebra: [
      { paper: 'gcmRecovery', why: 'Sections 2–3 connect complete authenticated input and forgery feedback with recovery of the GCM authentication key.' },
      { paper: 'chacha', why: 'Sections 2.5–2.6 distinguish the Poly1305 prime-field reduction from addition of the secret pad modulo two to the power of 128.' },
    ],
    sources: [
      { paper: 'gcm', why: 'Section 8 gives the IV-construction requirements and aggregate invocation limits.' },
      { paper: 'collisions', why: 'Section 2.1 discusses random-IV collision approximations and distinguishes the author’s recommendations from normative limits.' },
    ],
    mitigations: [{ paper: 'gcmsiv', why: 'Sections 4 and 9 bind plaintext and associated data into a synthetic tag and explain the equality leakage and usage limits that remain under nonce reuse.' }],
    challenge: [
      { paper: 'ctr', why: 'Appendix B supplies the repeated-counter relation tested by the distinguisher.' },
      { paper: 'concrete', why: 'The real-or-random definition provides a framework to compare with this lab’s separately defined uniform-byte world.' },
    ],
  },
  labels: {
    reveal: 'The XOR reveal', outcomes: 'Four construction outcomes', algebra: 'Forgery algebra',
    sources: 'Nonce collision sources', mitigations: 'Mitigations', challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}
