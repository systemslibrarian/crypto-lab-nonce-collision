# Nonce Collision

**Mode-specific IV/nonce requirements · NIST SP 800-38A/38D · RFC 8439**

Reuse one nonce under one key across AES-CTR, AES-GCM, ChaCha20-Poly1305, and AES-CBC, and watch each construction break in its own way — recovering plaintext, forging tags, or leaking prefixes against the *real* primitives. The point of the lab is the precision: the consequence is construction-specific, and none of them fails gracefully.

> **Not production crypto — a teaching demo.** Every operation is real (AES via WebCrypto; ChaCha20 and Poly1305 hand-rolled to the RFC 8439 vectors), but keys live only in memory for the session and nothing here is hardened for production.

---

## What It Is

A nonce ("number used once") or initialization vector (IV) is a public input whose security requirement depends on the mode. AES-CTR must not repeat a counter block under one key; AES-GCM and ChaCha20-Poly1305 require nonce uniqueness under one key. AES-CBC requires an IV that an attacker cannot predict before choosing the plaintext. CBC IV reuse leaks shared-prefix equality, and a *different but predictable* IV can also enable a chosen-plaintext first-block comparison. The lab runs each construction against real encryption and reports the primitive's result separately from the security verdict.

The **Challenge** lets students write the restarted-counter distinguisher in Python, run it against the same browser AES-CTR oracle, and compare its measured success with a repaired distinct-nonce control. JavaScript remains as this lab’s permitted legacy toggle, with Python selected by default.

- **AES-CTR / AES-CBC** — NIST SP 800-38A, run in your browser's WebCrypto engine.
- **AES-GCM** — NIST SP 800-38D, including the IV-uniqueness requirement.
- **ChaCha20-Poly1305** — RFC 8439, hand-rolled (the keystream and the Poly1305 polynomial MAC are the teaching subject, so they are inspectable, not hidden in a library).
- **GHASH & Poly1305** — the two polynomial MACs whose one-time secrets collapse under nonce reuse.

**Security model.** Attacks recover keys from *public* data only — ciphertexts and tags, never the key. The GHASH forbidden attack recovers the **authentication** subkey; the Poly1305 attack recovers the **one-time MAC key**. Neither recovers the AES/ChaCha **encryption** key — and the lab is built to keep that distinction exact.

## Exhibits

1. **The XOR reveal (crib-drag).** Encrypt two messages under one AES-CTR key and one nonce. Because a stream cipher XORs plaintext with a keystream fixed by (key, nonce), the overlapping ciphertext bytes XOR to `P₁ ⊕ P₂` — the keystream cancels over that overlap. Drag a guessed run of one message across it and the corresponding bytes of the other message fall out, live, against real ciphertext. A hero "break a reused nonce now" button and a "show me a working crib" helper give the first payoff in one click.
2. **Reuse, four outcomes — one click.** Flip each construction from a fresh IV/nonce to a *reused* one (or hit **Run all**) and read **two independent indicators** per card — the cryptographic result and the security verdict. Colour tracks the verdict, so a forgery the verifier *accepts* renders as an ALARM, never a green success. Fresh CBC uses random, unpredictable IVs; a distinct CBC IV alone is insufficient.
3. **CBC predictable-IV experiment.** The first AES-CBC encryption reveals its IV and first ciphertext block. The page predicts a distinct counter IV for the next encryption and chooses a second first plaintext block `P₂ = P₁ ⊕ IV₁ ⊕ IV₂`. The real first ciphertext blocks match because AES receives the same input. In the control, the same second plaintext is committed *before* a fresh random IV is drawn, and its first ciphertext block differs. This illustrates a chosen-plaintext confidentiality failure under a predictable IV; it does not recover an unknown plaintext or key and does not test authentication.
4. **The "what broke?" scoreboard + consequence table.** A running tally updates as you run cards — Plaintext exposure, Forgery possible, Encryption key recovered — the last row staying *No* everywhere. The consequence table summarizes the reuse experiments separately from CBC's predictable-IV exhibit.
5. **Why the forgeries work.** Step through two construction-specific cancellations: GCM XORs two same-nonce tags to remove its repeated mask; Poly1305 subtracts tags modulo 2¹²⁸ to remove its additive `s`. The GCM exhibit explicitly uses empty associated data, equal-length single-block ciphertexts and full 128-bit tags, so its shared padded-AAD and length terms cancel too. The panel is **computed, not drawn**: pressing it encrypts (or MACs) two probes under a fresh key and one reused nonce, derives the shared term from *each* tag independently, prints both, and checks the appropriate equation. Press again and every number changes, because every number came from that run.
6. **Where nonces repeat.** Live birthday-bound math for random nonces (32/64/96-bit), the SP 800-38D 2³² random-IV ceiling, and the counter-rewind failure (VM snapshot / fork).
7. **The mitigation, in-frame.** A compact AES-GCM vs AES-GCM-SIV contrast (described from RFC 8452 — SIV is deliberately *not* implemented here) explains that the synthetic tag binds plaintext and associated data. Equality is compared with key, nonce and associated data held fixed, before linking to [Nonce Guard](https://systemslibrarian.github.io/crypto-lab-nonce-guard/) for the live side-by-side.
8. **Challenge.** Write an encrypt-only AES-CTR real-or-random distinguisher in Python and run it in a deadline-enforced worker against the browser oracle. The first construction restarts the same counter on every query; the repaired control uses distinct high 64-bit nonces and a zero low counter, so long messages cannot overlap across queries. Each game has a fresh key, counter starting point and challenge bit, with eight queries of 1–128 bytes. The shared workspace reports conditional counts, signed advantage, a Wilson interval, complete batch history, and exportable evidence. Public 16-byte and one-byte worked attacks connect the XOR relation with an exact probability calculation. A downloadable home-practice kit independently mirrors the game with Python’s `cryptography` package. See the [student and instructor worksheet](docs/attack-challenge.md).
9. **Further reading.** A visible source list after the exhibits maps each construction, attack, mitigation, and Challenge claim to the selected library paper or standard and its verified DOI or official stable URL.

## When to Use It

- **Use** to see how each mode's IV or nonce requirement changes the result: CTR/AEAD reuse, CBC reused-IV prefix leakage, and the separate CBC predictable-IV chosen-plaintext comparison.
- **Use** to see a real forbidden-attack GHASH-key recovery and a real Poly1305 one-time-key recovery end in a forgery the genuine verifier accepts.
- **Do NOT** use this code as a crypto library or take a passing encryption/decryption as a complete security guarantee. CTR and CBC provide no authentication here. The exhibits establish only their stated conditions; in particular, the new CBC exhibit requires the attacker to know the next IV before choosing the plaintext.

## Live Demo

**https://systemslibrarian.github.io/crypto-lab-nonce-collision/**

Type two messages and crib-drag a secret out of the XOR; toggle reuse and watch AES-GCM and ChaCha20-Poly1305 accept forged tags while CBC reveals shared-prefix equality. Then run the separate CBC experiment to compare distinct predictable IVs with a random IV chosen only after plaintext commitment.

## What Can Go Wrong

The failures this lab *causes on purpose*:

- **Keystream reuse (CTR, ChaCha20).** `C₁ ⊕ C₂ = P₁ ⊕ P₂` over the overlapping bytes; knowing or guessing bytes of one plaintext recovers the corresponding bytes of the other. No integrity claim exists to lose.
- **GHASH authentication-key recovery (GCM).** Two ciphertexts under one nonce → the forbidden attack solves for `H = E_K(0¹²⁸)` → existential forgery. **Authentication-key recovery, not AES-key recovery.**
- **Poly1305 one-time-key recovery (ChaCha20-Poly1305).** The reused nonce fixes `(r, s)`; messages under it reveal `(r, s)` → forgery for that nonce. **The ChaCha20 key is not recovered.**
- **CBC IV reuse.** Reusing an IV makes CBC deterministic on shared prefixes: equal leading plaintext blocks produce equal leading ciphertext blocks. It is a pattern leak, not keystream collapse.
- **CBC predictable but distinct IVs.** If an attacker can choose a plaintext after seeing the next IV, the first plaintext block can compensate for the IV difference and yield the same first ciphertext block as a known encryption. This controlled chosen-plaintext result is not unknown-plaintext recovery or a padding-oracle attack. A new random IV drawn after plaintext commitment prevents this specific compensation, but CBC by itself does not authenticate messages.

NIST [SP 800-38A §5.3 and Appendix C](https://csrc.nist.gov/pubs/sp/800/38/a/final) specify CBC IV unpredictability and `C₁ = Eₖ(P₁ ⊕ IV)`. [NIST IR 8459 §4.1 (September 2024)](https://csrc.nist.gov/pubs/ir/8459/final) discusses predictable CBC IVs, including the historical BEAST attack context. The CBC review also draws on Khan and Cox, *Hacking Cryptography* (2025), §10.1.3; the linked NIST publications provide the public primary references.

## Real-World Usage

Nonce reuse is not hypothetical. A 2016 survey (Böck, Zauner, Devlin, et al.) found production HTTPS servers reusing AES-GCM nonces, exposed to exactly the forbidden attack. Counter-based nonces have rewound after VM snapshots and process forks, re-emitting values under a long-lived key. This is why SP 800-38D caps a single key at **2³² invocations** when 96-bit IVs are random, and why misuse-resistant designs such as **AES-GCM-SIV** (RFC 8452) exist — see the [Nonce Guard](https://systemslibrarian.github.io/crypto-lab-nonce-guard/) lab.

## How to Run Locally

```bash
npm install
npm run dev        # Vite dev server
npm run build      # type-check + production build to dist/
npm test           # Vitest unit + KAT suite
npm run test:student-mutations # actual student-game scorer and policy mutations
npm run test:a11y  # axe-core WCAG gate against the built site (needs: npx playwright install chromium)
cd python && python -m pip install cryptography
python run_game.py solutions/restarted_counter.py --trials 200
```

The downloadable `python/` kit contains `oracle.py`, `run_game.py`, starters,
solutions, fixtures, tests, and a README. Its AES-256-CTR fixture is the same
four-block NIST SP 800-38A F.5.5 vector independently reproduced by the browser
implementation, Node/OpenSSL, and Python `cryptography`. `run_game.py` runs the
student's program in a separate Python process with a 4-second limit per game,
so the program never holds the key, the counter or the hidden bit, as on the
page. The kit's tests check that it decides every answer as the page does,
including malformed ones; `src/python-kit.test.ts` runs them inside `npm test`
when `python3` with `cryptography` is installed, and otherwise reports them as
skipped.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **The XOR reveal, Challenge.** M J Dworkin, “Recommendation for Block Cipher Modes of Operation: Methods and Techniques,” NIST Special Publication 800-38A, 2001. [doi:10.6028/nist.sp.800-38a](https://doi.org/10.6028/nist.sp.800-38a). The XOR reveal: Appendix B explains why repeating a complete counter block repeats keystream and exposes corresponding plaintext bytes when the other plaintext is known. Challenge: Appendix B supplies the repeated-counter relation tested by the distinguisher.
- **The XOR reveal.** Joshua Mason, Kathryn Watkins, Jason M. Eisner and Adam Stubblefield, “A Natural Language Approach to Automated Cryptanalysis of Two-time Pads,” Proceedings of the 13th ACM Conference on Computer and Communications Security, 2006, pp. 235–244. [doi:10.1145/1180405.1180435](https://doi.org/10.1145/1180405.1180435). The XOR reveal: Shows that messages encrypted under the same keystream can be recovered automatically when only the type of each message is known, such as an English HTML page, using a statistical language model in place of the guessed words and phrases that crib-dragging in this exhibit relies on.
- **Four construction outcomes, Nonce collision sources.** M J Dworkin, “Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC,” NIST Special Publication 800-38D, 2007. [doi:10.6028/nist.sp.800-38d](https://doi.org/10.6028/nist.sp.800-38d). Four construction outcomes: Sections 7–8 and Appendices A–B separate GCM authentication-subkey recovery from recovery of the AES key. Nonce collision sources: Section 8 gives the IV-construction requirements and aggregate invocation limits.
- **Four construction outcomes.** Hanno Böck, Aaron Zauner, Sean Devlin, Juraj Somorovsky and Philipp Jovanovic, “Nonce-Disrespecting Adversaries: Practical Forgery Attacks on GCM in TLS,” 10th USENIX Workshop on Offensive Technologies (WOOT 16), 2016. [Official source (no DOI)](https://www.usenix.org/conference/woot16/workshop-program/presentation/bock). Four construction outcomes: Section 3 derives the repeated-mask polynomial and discusses authentication-key candidates in general captures.
- **Four construction outcomes, Forgery algebra.** Y. Nir and A. Langley, “ChaCha20 and Poly1305 for IETF Protocols,” RFC 8439, 2018. [doi:10.17487/rfc8439](https://doi.org/10.17487/rfc8439). Four construction outcomes: Sections 2.5–2.8 define Poly1305 key derivation and the complete ChaCha20-Poly1305 authenticated input. Forgery algebra: Sections 2.5–2.6 distinguish the Poly1305 prime-field reduction from addition of the secret pad modulo two to the power of 128.
- **Four construction outcomes.** Jean Paul Degabriele, Jérôme Govinden, Felix Günther and Kenneth G. Paterson, “The Security of ChaCha20-Poly1305 in the Multi-User Setting,” Proceedings of the 2021 ACM SIGSAC Conference on Computer and Communications Security, 2021, pp. 1981–2003. [doi:10.1145/3460120.3484814](https://doi.org/10.1145/3460120.3484814). Four construction outcomes: Section 4 states the corrected nonce-respecting security bound and its dependence on verification attempts and message size.
- **Four construction outcomes, Challenge.** M. Bellare, A. Desai, E. Jokipii and P. Rogaway, “A Concrete Security Treatment of Symmetric Encryption,” Proceedings 38th Annual Symposium on Foundations of Computer Science, 1997, pp. 394–403. [doi:10.1109/SFCS.1997.646128](https://doi.org/10.1109/SFCS.1997.646128). Four construction outcomes: Section 4.3 shows how knowledge of the next CBC IV enables chosen-plaintext compensation. Challenge: The real-or-random definition provides a framework to compare with this lab’s separately defined uniform-byte world.
- **Four construction outcomes.** Gregory V. Bard, “A Challenging but Feasible Blockwise-Adaptive Chosen-Plaintext Attack on SSL,” Proceedings of the International Conference on Security and Cryptography (SECRYPT 2006), 2006, pp. 99–109. [doi:10.5220/0002104100990109](https://doi.org/10.5220/0002104100990109). Four construction outcomes: Shows that SSL and TLS 1.0 took each CBC IV after the first from the last ciphertext block of the previous message, so the adversary knew it in advance, and builds a blockwise-adaptive chosen-plaintext attack that recovers low-entropy secret strings; the CBC predictable-IV experiment tests a chosen-plaintext first-block comparison under the same kind of known next IV.
- **Forgery algebra.** David A. McGrew and John Viega, “The Security and Performance of the Galois/Counter Mode (GCM) of Operation,” Progress in Cryptology – INDOCRYPT 2004, 2004, pp. 343–355. [doi:10.1007/978-3-540-30556-9_27](https://doi.org/10.1007/978-3-540-30556-9_27). Forgery algebra: McGrew and Viega’s analysis of the security and performance of GCM, the mode whose tag combines GHASH under the authentication subkey H with a per-nonce mask; when a nonce repeats, this exhibit cancels that mask and solves for H.
- **Forgery algebra.** John Mattsson and Magnus Westerlund, “Authentication Key Recovery on Galois/Counter Mode (GCM),” Progress in Cryptology – AFRICACRYPT 2016, 2016, pp. 127–143. [doi:10.1007/978-3-319-31517-1_7](https://doi.org/10.1007/978-3-319-31517-1_7). Forgery algebra: Sections 2–3 connect complete authenticated input and forgery feedback with recovery of the GCM authentication key.
- **Nonce collision sources.** John Preuß Mattsson, “Collision-Based Attacks on Block Cipher Modes — Exploiting Collisions and Their Absence,” Cryptology ePrint Archive, Paper 2024/1111, 2024. [Official source (no DOI)](https://eprint.iacr.org/2024/1111). Nonce collision sources: Section 2.1 discusses random-IV collision approximations and distinguishes the author’s recommendations from normative limits.
- **Nonce collision sources.** Mathy Vanhoef and Frank Piessens, “Key Reinstallation Attacks: Forcing Nonce Reuse in WPA2,” Proceedings of the 2017 ACM SIGSAC Conference on Computer and Communications Security, 2017, pp. 1313–1328. [doi:10.1145/3133956.3134027](https://doi.org/10.1145/3133956.3134027). Nonce collision sources: Shows how replayed Wi-Fi handshake messages trick a device into reinstalling a key already in use, which resets its transmit nonce and forces nonce reuse; against GCMP, packets can then be replayed, decrypted and forged, a protocol case of the counters that rewind in this exhibit.
- **Mitigations.** S. Gueron, A. Langley and Y. Lindell, “AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption,” RFC 8452, 2019. [doi:10.17487/rfc8452](https://doi.org/10.17487/rfc8452). Mitigations: Sections 4 and 9 bind plaintext and associated data into a synthetic tag and explain the equality leakage and usage limits that remain under nonce reuse.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Nonce Guard](https://systemslibrarian.github.io/crypto-lab-nonce-guard/)
- [ChaCha20 Stream](https://systemslibrarian.github.io/crypto-lab-chacha20-stream/)
- [AES Modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/)
- [Padding Oracle](https://systemslibrarian.github.io/crypto-lab-padding-oracle/)
- [MAC Race](https://systemslibrarian.github.io/crypto-lab-mac-race/)
- [Entropy Collapse](https://systemslibrarian.github.io/crypto-lab-entropy-collapse/)

<!-- END GENERATED RELATED DEMOS -->

## Build & Verify

The Vitest suite currently runs **111 tests in 13 files** (`npm test`; the one that runs the Python kit's own tests is skipped where `python3` with `cryptography` is missing) and includes these spec known-answer tests:

| Vector | Source | File |
| --- | --- | --- |
| ChaCha20 block function | RFC 8439 §2.3.2 | `src/crypto/chacha20.test.ts` |
| ChaCha20 encryption ("sunscreen") | RFC 8439 §2.4.2 | `src/crypto/chacha20.test.ts` |
| Poly1305 MAC | RFC 8439 §2.5.2 | `src/crypto/poly1305.test.ts` |
| Poly1305 key generation | RFC 8439 §2.6.2 | `src/crypto/poly1305.test.ts` |
| ChaCha20-Poly1305 AEAD | RFC 8439 §2.8.2 | `src/crypto/aead.test.ts` |
| GHASH field math | cross-checked vs an independent GHASH reference | `src/crypto/gf128.test.ts` |
| AES-256 `E_K(0¹²⁸)` (GHASH subkey `H`) | GCM spec (McGrew & Viega) Appendix B, Test Case 13 | `src/crypto/aes.test.ts` |
| AES-256 CTR, all four blocks | NIST SP 800-38A F.5.5; also checked against Node AES | `src/crypto/ctr-challenge.test.ts` |

Beyond the KATs, the suite proves the attacks are real: the forbidden attack recovers `H` byte-for-byte over random keys and the forged blob is accepted by **WebCrypto's own** AES-GCM verifier; the Poly1305 recovery reproduces the true `(r, s)` and the forged tag is accepted by the real verifier; unique nonces provably do **not** recover either key.

The CBC predictable-IV test independently cross-checks the WebCrypto demonstration against Node's AES-CBC for the known `P₁ ⊕ IV₁ = P₂ ⊕ IV₂` relation, checks distinct IVs and plaintexts, and compares a third IV drawn after plaintext commitment. The browser regression test checks the rendered distinct-IV and random-control outcomes and public source links.

The student CTR Challenge tests the actual checked-in Python and JavaScript attacks and their inverted answers, all 256 one-byte random-world differences, fresh per-game state, eight disjoint nonce ranges, sticky query failures, missing answers and cancellation. Named fail-closed browser checks cover Python runtime-load failure, student exceptions, wrong return types, external timeout and recovery, and oversized share code. Browser checks also cover complete, failed, stopped and retired states, deliberate reruns, duplicate submissions, legacy deep links, JSON export, and desktop/mobile accessibility against both maintained palettes. The editor, worker isolation, and statistics come from the exact commit-pinned **root** `crypto-lab-hidden-bit` package release `2026.12.10.1`; Pyodide is pinned at `314.0.8` and self-hosted under this lab’s Vite base path.

A test-only null construction makes the real encryption branch return the same fresh, independent uniform byte distribution as the random branch. One unchanged probing program runs in both worlds and checks the exact public response representation, buffer size and offset, enumerable keys, and the type and message of every invalid-input and ninth-query error. The production construction remains AES-CTR. Two source mutations deliberately leak the world through a plain Array response or an error message; the gate requires the corresponding named assertion to reject each fault.

**Accessibility is gated in CI.** `@axe-core/playwright` scans the production build for zero WCAG 2.1 A/AA violations in **both** themes — driving the demo into its ALARM/LEAK states first — and the GitHub Pages deploy is blocked if it fails.

## Reviewing shared runner updates

The shared student runner advances only through an explicit, reviewed full-commit-SHA update. Its dependency is the **root** Git package at `git+https://github.com/systemslibrarian/crypto-lab-hidden-bit.git#<40-character-SHA>`. The manifest, root lock declaration and resolved lock URL must agree, and the lock must retain the package's SHA-512 integrity. Each build bundles the reviewed package; the browser does not load a moving hosted runner script.

Dependabot's npm configuration explicitly ignores `crypto-lab-hidden-bit` without a version or update-type filter. This is a deliberate maintenance policy. The [current npm update checker](https://github.com/dependabot/dependabot-core/blob/main/npm_and_yarn/lib/dependabot/npm_and_yarn/update_checker.rb) and its [commit-reference test](https://github.com/dependabot/dependabot-core/blob/main/npm_and_yarn/spec/dependabot/npm_and_yarn/update_checker_spec.rb) preserve a literal commit pin; branch references and version-like Git tags have different update behavior. We do not rely on that behavior alone. GitHub documents dependency-name exclusions in its [Dependabot options reference](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference#ignore).

The auto-merge workflow also compares this dependency's URL, full SHA and integrity between the PR's immutable base and head commits. It executes the comparison helper from the trusted base tree and fails closed if either revision cannot be read or validated. A runner change in an existing or grouped Dependabot PR therefore requires manual review even if its metadata omits the runner name. The merge command uses [`--match-head-commit`](https://cli.github.com/manual/gh_pr_merge) so a later PR push cannot replace the head that was checked. Unrelated dependency updates remain eligible for the existing ordinary gates.

For a deliberate update, review the upstream diff, select a public full SHA, install that exact Git HTTPS revision, inspect the matching manifest and lock entries, run a clean `npm ci`, and run the ordinary unit, mutation, build and browser gates. Do not replace the pin with `main`, a moving branch or an unreviewed tag. `node --test tests/runner-pin.node.mjs` exercises the policy, and `node scripts/check-runner-pin.mjs` validates the current checkout.

## Performance

Everything runs client-side with no backend. The GF(2¹²⁸) and Poly1305 solvers use native `BigInt`; each attack completes in well under a frame. AES uses hardware-accelerated WebCrypto.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Wider-block proposal

The live demo now distinguishes the [1 June 2026 wGCM consultation](https://csrc.nist.gov/pubs/sp/800/38/d/r1/2prd) from finalized GCM and AES key-size selection. It does not implement wGCM.
