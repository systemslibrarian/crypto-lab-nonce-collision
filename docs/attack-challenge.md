# Challenge: detecting a restarted AES-CTR counter

This worksheet turns the lab's XOR reveal into a student-written real-or-random distinguisher. It is a practice workspace with public solutions and post-game outcomes. It is not a private assessment system.

## The game you are attacking

Each independent game samples a fair challenge bit `b`, a fresh AES-256 key, and a fresh 16-byte counter starting point. The bit and key remain fixed during that game. Your program receives one method:

```python
def adversary(oracle) -> int:
    ciphertext = oracle.encrypt(bytes([1, 2, 3]))
    # Inspect responses, then return exactly 0 or 1.
    return 0
```

`encrypt` accepts `bytes` or a list of whole numbers from 0 to 255. Each message must contain **1 through 128 bytes**. You may make **at most eight queries**, which may be adaptive. One game may take at most 4 seconds in Python (2 seconds in JavaScript). Every response is `bytes` of exactly the message's length. The retained JavaScript mode uses the same game with an asynchronous `oracle.encrypt` call.

- When `b = 1`, responses are actual AES-CTR ciphertexts under the selected counter policy.
- When `b = 0`, every valid query returns fresh independent uniform bytes. Repeating a message does not ask a persistent random function for the same value.

Return `1` to guess real encryption or `0` to guess independent random bytes. The oracle does not provide a key, nonce, counter, challenge bit, verification method, or debug method. In particular, this encrypt-only exercise returns ciphertext bytes without a counter prefix; it does not model a complete packet encoding. The counter is not a secret relied on by the worked attack.

An invalid query, ninth query, exception, missing or non-bit result, unawaited request, or timeout fails the game and aborts the batch. Catching an oracle error in the student program does not make the game valid again. Stopped games are recorded separately. A partial batch is not used to publish a success estimate.

## Two counter policies

| Construction | Counter behavior inside one game | What to investigate |
| --- | --- | --- |
| Restart the counter | Every encryption starts from the same full 16-byte counter block. WebCrypto increments the low 64 bits within a message. | The same keystream is reused across queries. |
| Separate nonce for every query | Each query uses a distinct high 64-bit nonce, starting from a fresh random value; the low 64-bit block counter starts at zero. | Test whether the same XOR strategy still distinguishes the worlds. |

The control deliberately changes the **high nonce field**, not merely the initial low counter by one. A 128-byte message consumes eight AES blocks. Starting the next message one low-counter step later would overlap seven of those blocks. Distinct high fields and at most eight low-counter values per query make the exercised counter ranges disjoint, including when the high field wraps modulo `2^64` between queries.

The lab uses its existing `importCtrKey` and `aesCtrEncrypt` WebCrypto functions. The implementation computes an AES ciphertext and fresh random bytes for each valid query in either world, then selects the returned byte string. Invalid inputs are rejected before that work.

## Derive the attack before running it

Choose two equal-length messages of `n` bytes, for example all zeros and all `0x41`. In the restarted-counter real world, both use the same keystream `S`:

```text
C1 = P1 XOR S
C2 = P2 XOR S
C1 XOR C2 = P1 XOR P2
```

Guess real if the last relation holds byte for byte, and random otherwise. For two fixed messages, the two conditional probabilities are:

\[
\Pr[\hat b=1\mid b=1]=1,
\qquad
\Pr[\hat b=1\mid b=0]=2^{-8n}.
\]

The second probability follows because, after fixing one uniform response, exactly one of the `2^(8n)` possible second responses has the required XOR. With a fair challenge bit:

\[
\Pr[\hat b=b]=1-2^{-(8n+1)},
\qquad
2\Pr[\hat b=b]-1=1-2^{-8n}.
\]

For the public 16-byte worked attack, success is `1 − 2^-129`, and signed advantage is `1 − 2^-128`. A normal classroom batch cannot resolve the tiny difference from one. The one-byte extension instead has a random-world false-positive probability of `1/256`, success `511/512`, and signed advantage `255/256`. A finite batch can still contain no false positives; do not keep rerunning until one particular outcome appears and then report only that run.

### Interpret the repaired control precisely

Keep the original **16-byte** attack unchanged and switch to separate nonces. Its equality test would now require equal AES outputs at two distinct counter inputs. AES is a permutation, so that equality cannot hold in the real world. It can occur with probability `2^-128` for independent uniform random responses. For this particular test, the exact success is therefore `1/2 − 2^-129`, and its signed advantage is `−2^-128`—indistinguishable from zero at classroom sample sizes.

This is a failed-strategy control. It does not establish a security proof for all adversaries, and CTR still provides no authentication. The exact full-block argument above should not be transferred to the one-byte extension, which observes only truncated AES outputs.

## Experiment and hand-in

1. State your two query messages and derive both conditional probabilities. Predict success and signed advantage before running the program.
2. Implement your own test. Use **Step one** to inspect a committed answer and the oracle transcript; one game is not a batch estimate.
3. Choose a batch size in advance and run the restarted-counter construction. Inspect successes, failures, both world denominators, and the Wilson interval.
4. Keep the same program and switch to the repaired construction. Explain the counter layout and why the original mechanism fails.
5. Invert every returned guess. Explain why the signed advantage changes sign instead of being made absolute.
6. Try the one-byte extension if time permits. Account for random-world false positives and sampling variation.

Submit your code, chosen construction, predicted probabilities, exported experiment JSON, every attempted batch count, the confusion table, and an interpretation of the interval. The signed conditional difference uses each world's own denominator; it need not equal `2 × measured success − 1` exactly when a finite batch has unequal world counts. A Wilson interval for one preselected batch does not correct for selecting a favorable result from repeated attempts.

## Implementation and verification notes

The shared Hidden Bit root package supplies the editor, results, history, export, and isolated runtimes. Python executes in a dedicated worker whose external deadline can terminate an infinite loop; a later attempt starts a clean worker. The parent-side adapter retains the private game state. The final verifier compares the committed bit with the actual bit. A new game also samples fresh cryptographic state; fresh worker state alone would not be enough.

Tests exercise the checked-in worked program and its deliberately inverted answer against that actual verifier in both worlds. Other checks cover the [NIST SP 800-38A F.5.5 AES-256 CTR vector](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf), independent Node AES outputs, fresh keys and counters, same-key behavior within a game, exact output lengths, all 256 one-byte XOR differences, the eighth/ninth-query boundary, rejected inputs, pending requests, and disposal. NIST's counter uniqueness requirement and counter generation discussion are in §6.5 and Appendix B of the same publication.

The null-construction checks use the existing test injection seam: the real encryption branch also returns fresh independent uniform bytes, without changing the production AES-CTR construction. The same probing program runs in each world and each counter policy. It checks `Uint8Array` identity and constructor/type, length, byte length, backing-buffer length, byte offset and enumerable keys for all eight legal queries, plus identical entropy-call schedules. It then checks the exact error type and message for each of 21 invalid inputs, a valid retry after each sticky failure, and the ninth-query error and its retry. Byte values are intentionally excluded from this representation comparison; both branches use the same fresh uniform sampling law. These checks target accidental non-byte world leaks in the oracle adapter, not a general timing-security proof.

`npm run test:student-mutations` checks deliberate changes to the actual world selector, success comparison, key, counter and bit generation, repaired counter policy, query limit, message length and byte checks, answer parsing, closed games, the post-game transcript, sticky failures, random responses, and pending-request rule. Two further mutations return a plain Array only in the random world or add the world to an oracle error message. It runs in an isolated temporary source copy and requires executed tests to reject every mutation. The ordinary deployment workflow runs this gate in addition to its existing unit, build, and browser checks.

The mutation gate requires every changed program to typecheck and build, then fail a named owning assertion; an import failure or unrelated runtime error does not qualify. After each fault it restores the original source, rebuilds, reruns all challenge tests, and records source hashes and actual assertion messages. [The recorded twenty-one-mutation run](evidence/student-challenge-mutations.json) passed all twenty-one checks, with 53 challenge tests passing before and after each restoration. The representation fault fails `null construction exposes identical non-byte response observations in both worlds`; the message fault fails `null construction exposes identical exact errors for every invalid input and ninth query`. Each CI run also retains its own evidence artifact.

## Further reading

- M J Dworkin, “Recommendation for Block Cipher Modes of Operation: Methods and Techniques,” NIST Special Publication 800-38A, 2001. [doi:10.6028/nist.sp.800-38a](https://doi.org/10.6028/nist.sp.800-38a).
- Joshua Mason, Kathryn Watkins, Jason M. Eisner and Adam Stubblefield, “A Natural Language Approach to Automated Cryptanalysis of Two-time Pads,” Proceedings of the 13th ACM Conference on Computer and Communications Security, 2006, pp. 235–244. [doi:10.1145/1180405.1180435](https://doi.org/10.1145/1180405.1180435).
- M J Dworkin, “Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC,” NIST Special Publication 800-38D, 2007. [doi:10.6028/nist.sp.800-38d](https://doi.org/10.6028/nist.sp.800-38d).
- Hanno Böck, Aaron Zauner, Sean Devlin, Juraj Somorovsky and Philipp Jovanovic, “Nonce-Disrespecting Adversaries: Practical Forgery Attacks on GCM in TLS,” 10th USENIX Workshop on Offensive Technologies (WOOT 16), 2016. [Official source (no DOI)](https://www.usenix.org/conference/woot16/workshop-program/presentation/bock).
- Y. Nir and A. Langley, “ChaCha20 and Poly1305 for IETF Protocols,” RFC 8439, 2018. [doi:10.17487/rfc8439](https://doi.org/10.17487/rfc8439).
- Jean Paul Degabriele, Jérôme Govinden, Felix Günther and Kenneth G. Paterson, “The Security of ChaCha20-Poly1305 in the Multi-User Setting,” Proceedings of the 2021 ACM SIGSAC Conference on Computer and Communications Security, 2021, pp. 1981–2003. [doi:10.1145/3460120.3484814](https://doi.org/10.1145/3460120.3484814).
- M. Bellare, A. Desai, E. Jokipii and P. Rogaway, “A Concrete Security Treatment of Symmetric Encryption,” Proceedings 38th Annual Symposium on Foundations of Computer Science, 1997, pp. 394–403. [doi:10.1109/SFCS.1997.646128](https://doi.org/10.1109/SFCS.1997.646128).
- Gregory V. Bard, “A Challenging but Feasible Blockwise-Adaptive Chosen-Plaintext Attack on SSL,” Proceedings of the International Conference on Security and Cryptography (SECRYPT 2006), 2006, pp. 99–109. [doi:10.5220/0002104100990109](https://doi.org/10.5220/0002104100990109).
- David A. McGrew and John Viega, “The Security and Performance of the Galois/Counter Mode (GCM) of Operation,” Progress in Cryptology – INDOCRYPT 2004, 2004, pp. 343–355. [doi:10.1007/978-3-540-30556-9_27](https://doi.org/10.1007/978-3-540-30556-9_27).
- John Mattsson and Magnus Westerlund, “Authentication Key Recovery on Galois/Counter Mode (GCM),” Progress in Cryptology – AFRICACRYPT 2016, 2016, pp. 127–143. [doi:10.1007/978-3-319-31517-1_7](https://doi.org/10.1007/978-3-319-31517-1_7).
- John Preuß Mattsson, “Collision-Based Attacks on Block Cipher Modes — Exploiting Collisions and Their Absence,” Cryptology ePrint Archive, Paper 2024/1111, 2024. [Official source (no DOI)](https://eprint.iacr.org/2024/1111).
- Mathy Vanhoef and Frank Piessens, “Key Reinstallation Attacks: Forcing Nonce Reuse in WPA2,” Proceedings of the 2017 ACM SIGSAC Conference on Computer and Communications Security, 2017, pp. 1313–1328. [doi:10.1145/3133956.3134027](https://doi.org/10.1145/3133956.3134027).
- S. Gueron, A. Langley and Y. Lindell, “AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption,” RFC 8452, 2019. [doi:10.17487/rfc8452](https://doi.org/10.17487/rfc8452).
