# Nonce Collision Challenge kit

This kit mirrors the browser’s AES-256-CTR real-versus-random game. It requires
Python 3.11+ and the maintained `cryptography` package; AES is not reimplemented.

```bash
python -m pip install cryptography
python run_game.py starters/adversary.py --trials 200
python run_game.py solutions/restarted_counter.py --trials 200
python run_game.py solutions/restarted_counter.py --construction distinct-nonces --trials 200
python -m unittest discover -s tests
```

Write `def adversary(oracle) -> int:`. Call `oracle.encrypt(message)` with
1–128 bytes and return `1` for real AES-CTR or `0` for independent uniform
bytes. Each game permits eight queries and samples a fresh fair bit, AES-256
key, and counter state. The default construction restarts one counter for every
query. The repaired control assigns disjoint counter ranges. The two-query,
16-byte solution predicts success `1 − 2^-129` under restart and essentially
chance under the repaired control.

The helpers `hex`, `bytes`, `xor`, `blocks`, `concat`, `equal`, `complement`,
and `fill` are in scope (`bytes` is Python’s built-in constructor). The kit
never writes keys, hidden bits, randomness, or results into a share link or
persistent storage.
