# Nonce Collision Challenge: take-home Python kit

This kit plays the same games as the Challenge on the page, on your own
computer. You need Python 3.10 or newer and the `cryptography` package, which
does the AES. The kit does not write AES itself.

## Start here

```bash
python -m pip install cryptography
python run_game.py starters/adversary.py
python run_game.py solutions/restarted_counter.py
python run_game.py solutions/restarted_counter.py --construction distinct-nonces
python -m unittest discover -s tests
```

`run_game.py` plays 100 fresh games (choose another number with `--trials`,
from 1 to 10,000). With 20 games or fewer it prints every game.

## The game

In each game, a fair hidden bit `b` is drawn, with a new AES-256 key and a new
16-byte starting counter block.

- If `b = 1`, `oracle.encrypt(message)` returns real AES-CTR ciphertext.
- If `b = 0`, every query returns new random bytes of the same length, even when
  you send the same message again.

Write one function:

```python
def adversary(oracle) -> int:
    ...
    return 1  # 1 = real AES-CTR, 0 = random bytes
```

You win a game when your answer equals the hidden bit. A program that only
guesses wins half of the games.

## The two constructions

| On the page | In the kit | What the real world does |
| --- | --- | --- |
| AES-CTR: restart the counter | `--construction restart-counter` (the default) | Every query starts from the same counter block, so every message is encrypted with the same keystream. |
| Control: separate nonce for every query | `--construction distinct-nonces` | Every query gets a different high 64-bit nonce, and the low 64-bit block counter starts at zero. No counter block is used twice. |

Inside one message the counter goes up by one for each 16-byte block.

## Rules

- `oracle.encrypt(message)` takes `bytes` (or a list of whole numbers from 0
  to 255) with 1 to 128 bytes, and returns `bytes` of the same length.
- At most 8 queries (calls to `encrypt`) in one game.
- One game may take at most 4 seconds.
- Return exactly `1` or `0`. `True` and `False` count as `1` and `0`, as on the page.
- The oracle has no other method. You never see the key, the counter or the bit.
- The first broken rule (a wrong message, a ninth query, an error, a wrong
  answer, a timeout) ends the game and the whole batch, even when your program
  catches the error. Such a game is never counted as a loss.

These helpers are already in scope, as on the page: `hex`, `xor`, `blocks`,
`concat`, `equal`, `complement`, `fill`. Python's own `bytes(16)`,
`bytes.fromhex(...)` and `.hex()` work too. `print(...)` writes to your
terminal.

## What `run_game.py` reports

The same numbers as the page: wins, the success rate, the signed advantage
`2 × success − 1` with its Wilson 95% interval, how often you guessed 0 and 1
in each world, and the signed conditional gap
`P(guess 1 | bit 1) − P(guess 1 | bit 0)`.

## What is in the kit

- `starters/adversary.py`: the starter from the page. It only guesses 0.
- `solutions/restarted_counter.py`: the worked solution from the page.
- `run_game.py`: plays the games. Your program runs in a separate Python
  process, as on the page, where it runs in a separate worker. The key, the
  counter and the hidden bit stay in the process of `run_game.py`.
- `oracle.py` and `labkit/game.py`: the game. `labkit/helpers.py`: the helpers.
- `fixtures/vectors.json`: the AES-256-CTR test vector of NIST SP 800-38A,
  F.5.5. `fixtures/messages.json`: the error messages that the page and the
  kit both use.
- `tests/test_kit.py`: tests that the kit decides every answer as the page does.

The kit is for practice on your own computer. The results that count are the
ones on the page.
