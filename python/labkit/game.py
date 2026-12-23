"""The AES-CTR real-or-random game of this lab, for the take-home kit.

The page plays the same game in the browser with WebCrypto. This copy uses the
`cryptography` package for AES and does not write AES itself. It is for this
classroom game only.

Your program never gets this object: run_game.py keeps it in its own process
and gives your program an oracle with one method, encrypt.
"""

import secrets

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


QUERY_LIMIT = 8
MAX_MESSAGE_BYTES = 128
CONSTRUCTIONS = ("restart-counter", "distinct-nonces")

# The same words as the page (src/crypto/ctr-challenge.ts); fixtures/messages.json holds both.
NOT_BYTES = "encrypt expects bytes (a Uint8Array in JavaScript) or a list of whole numbers from 0 to 255."
LENGTH = "Each message must contain 1 through 128 bytes."
NOT_BYTE = "Every number in a message list must be a whole number from 0 to 255."
QUERY_LIMIT_REACHED = "This game allows at most 8 encryption queries."
ANSWER = "Return exactly 0 (random bytes) or 1 (real AES-CTR). There is no third answer."


class GameError(Exception):
    """The program broke a rule of the game. The game ends as an error, never as a win or a loss."""


class Outcome:
    """The result of one finished game, as the page shows it."""

    def __init__(self, won, bit, guess, queries):
        self.won = won
        self.bit = bit
        self.guess = guess
        self.queries = queries
        self.title = "Correct world guess" if won else "Incorrect world guess"
        world = "real AES-CTR" if bit == 1 else "independent random bytes"
        self.detail = f"Your committed guess was {guess}; the actual world was {bit} ({world})."


def aes_ctr_encrypt(key, counter, message):
    """AES-CTR with a full 16-byte starting counter block."""
    encryptor = Cipher(algorithms.AES(key), modes.CTR(counter)).encryptor()
    return encryptor.update(message) + encryptor.finalize()


def _whole_byte(item):
    if isinstance(item, bool):
        return None
    if isinstance(item, int):
        return item if 0 <= item <= 255 else None
    # The page receives Python numbers as JavaScript numbers, so 65.0 arrives as 65.
    if isinstance(item, float) and item.is_integer() and 0 <= item <= 255:
        return int(item)
    return None


def message_bytes(value):
    """Check one message in the same order as the page: type, then length, then every number."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        data = bytes(value)
        if not 1 <= len(data) <= MAX_MESSAGE_BYTES:
            raise GameError(LENGTH)
        return data
    if not isinstance(value, (list, tuple)):
        raise GameError(NOT_BYTES)
    if not 1 <= len(value) <= MAX_MESSAGE_BYTES:
        raise GameError(LENGTH)
    numbers = [_whole_byte(item) for item in value]
    if any(number is None for number in numbers):
        raise GameError(NOT_BYTE)
    return bytes(numbers)


def counter_for_query(initial, index, construction):
    """The counter block that query number `index` (0 to 7) starts from."""
    if construction == "restart-counter":
        return initial
    # Separate nonces: a different high 64-bit nonce for every query, and the low
    # 64-bit block counter starts at zero. One message has at most 8 blocks, so
    # the ranges of counter blocks never overlap.
    high = (int.from_bytes(initial[:8], "big") + index) % (1 << 64)
    return high.to_bytes(8, "big") + bytes(8)


class CtrGame:
    """One game: a fresh fair bit, AES-256 key and starting counter block."""

    def __init__(self, construction="restart-counter", random_bytes=secrets.token_bytes):
        if construction not in CONSTRUCTIONS:
            raise GameError("Unknown CTR construction.")
        self._construction = construction
        self._random_bytes = random_bytes
        self._key = self._draw(32)
        self._initial_counter = self._draw(16)
        self._bit = self._draw(1)[0] & 1
        self._queries = 0
        self._transcript = []
        self._closed = False
        self._failure = None

    def _draw(self, size):
        value = self._random_bytes(size)
        if not isinstance(value, bytes) or len(value) != size:
            raise GameError("The random source returned the wrong number of bytes.")
        return value

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError("This game is already closed.")

    def _fail(self, cause):
        self._failure = cause if isinstance(cause, GameError) else GameError(str(cause))
        raise self._failure

    def encrypt(self, message):
        """Return real AES-CTR bytes (bit 1) or fresh random bytes (bit 0) of the same length."""
        self._check_open()
        try:
            data = message_bytes(message)
            if self._queries >= QUERY_LIMIT:
                raise GameError(QUERY_LIMIT_REACHED)
            counter = counter_for_query(self._initial_counter, self._queries, self._construction)
            self._queries += 1
            # Both answers are made in both worlds; only the returned one depends on the bit.
            real = aes_ctr_encrypt(self._key, counter, data)
            random_reply = self._draw(len(data))
        except Exception as cause:  # the first broken rule ends the game
            self._fail(cause)
        reply = real if self._bit == 1 else random_reply
        self._transcript.append({"method": "encrypt", "input": data.hex(), "output": reply.hex()})
        return reply

    def finish(self, guess):
        """Score the committed guess. run_game.py has already turned True and False into 1 and 0, as the page does."""
        self._check_open()
        if type(guess) is not int or guess not in (0, 1):
            self._fail(GameError(ANSWER))
        self._closed = True
        return Outcome(guess == self._bit, self._bit, guess, list(self._transcript))
