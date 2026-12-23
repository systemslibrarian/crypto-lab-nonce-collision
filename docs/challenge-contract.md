# Challenge contract: restarted AES-CTR counter

This contract defines the experiment independently of the browser panel. It is
the authority for the browser challenger, the Python kit, and the claim tests.

## Objective and accepted answer

The student distinguishes real AES-256-CTR ciphertext from independent uniform
byte strings. Python defines `def adversary(oracle) -> int:` and must return the
exact integer `0` or `1`; Python's `True` and `False` count as `1` and `0`, on the
page (the shared Python runner converts them) and in the kit alike. Return
`1` for the real AES-CTR world and `0` for the random-byte world. The checker
wins exactly when that returned bit equals the hidden fair challenge bit.

## Oracle

`oracle.encrypt(message) -> bytes` accepts a bytes-like value of 1 through 128
bytes and returns exactly that many bytes. A game permits at most eight calls.
The key, counter, nonce, challenge bit, random state, and post-game answer are
not available through the oracle. Empty, oversized, non-byte, ninth, unawaited
JavaScript, or otherwise invalid calls fail the game. A caught oracle error
does not repair it: the first failure is sticky and invalidates the preset
batch.

The JavaScript compatibility mode exposes the same game through
`async function attack(oracle)` and an awaited `oracle.encrypt(message)` call.
Python calls the synchronous bridge shown above. The browser uses the existing
WebCrypto AES-CTR wrapper; the Python kit uses `cryptography`. Neither rewrites
AES.

The page and the kit decide every answer alike, also malformed ones: the same
checks in the same order (type, then length, then every number of a list) and
the same refusal texts, kept once in `python/fixtures/messages.json` and read by
both test suites. A list of whole numbers from 0 to 255 is a message on both,
because the page receives a Python list as a JavaScript array. The kit runs the
program in a separate Python process with the same 4-second limit per game; the
game object stays in the process of `run_game.py`, as the page keeps it outside
the Python worker.

## Fresh state and the two constructions

Every independent trial samples a fresh fair challenge bit, AES-256 key, and
16-byte counter starting point. Those values remain fixed only for that trial.
Every deliberate batch rerun creates new trials and a new run identifier.

- **Restart the counter.** Every query begins from the same complete 16-byte
  counter. WebCrypto increments the low 64-bit counter within a message. The
  repeated starting point therefore repeats the keystream between queries.
- **Separate nonce for every query.** The high 64-bit nonce starts from a fresh
  random value and advances once per query modulo `2^64`; the low 64-bit block
  counter starts at zero. Each message consumes at most eight blocks, so the
  exercised counter ranges are disjoint for all eight permitted queries.

In the real world, the selected policy supplies counters to AES-256-CTR. In the
random world, every valid query receives fresh independent uniform bytes of
the same length. The implementation computes both a real ciphertext and a
random candidate before the hidden bit selects the returned value.

## Metric, baseline, and interval

Chance success is `1/2`. The batch reports successes, trials, success rate, a
two-sided 95% Wilson score interval for that rate, and signed normalized
distinguishing advantage

`Pr[guess = 1 | bit = 1] - Pr[guess = 1 | bit = 0]`.

The conditional estimate uses each observed world's own denominator, so it
need not equal `2 * measured_success - 1` in a finite unbalanced batch. A
failed, stopped, or incomplete batch is diagnostic and publishes no success
estimate or interval.

## Independent predictions and controls

For two fixed 16-byte messages and the XOR-reuse test:

- restarted-counter real world: `Pr[guess = 1 | bit = 1] = 1`;
- random world: `Pr[guess = 1 | bit = 0] = 2^-128`;
- restarted-counter success: `1 - 2^-129`;
- restarted-counter signed advantage: `1 - 2^-128`.

With separate nonces, the same full-block test would require equal AES outputs
at two distinct counter inputs. AES is a permutation, so that event is
impossible in the real world and still has probability `2^-128` in the random
world. This named strategy therefore has success `1/2 - 2^-129` and signed
advantage `-2^-128`: near chance, not near zero success. It is a failed-strategy
control, not a proof about every adversary or an authentication claim.

The one-byte restarted-counter extension has a random-world false-positive
probability of `1/256`, success `511/512`, and signed advantage `255/256`.
Those exact control values do not transfer to the separate-nonce one-byte case,
because truncated outputs at distinct AES inputs can collide. A constant or
independent random guess is the negative control: expected success `1/2` and
expected signed advantage `0`.

## Sources used to derive the contract

- Catalog CL11473, NIST SP 800-38A, section 6.5 and Appendix B: CTR counter
  uniqueness and the known-plaintext consequence of a repeated counter block.
- Catalog CL18215, Bellare, Desai, Jokipii, and Rogaway, section 2.2: the
  concrete real-or-random framework. Its random world encrypts random
  plaintext; this lab separately and explicitly defines independent uniform
  ciphertext strings.
- Catalog CL2850, section 2.1: collision-probability approximations and random
  IV limits, read alongside the normative NIST requirements.

