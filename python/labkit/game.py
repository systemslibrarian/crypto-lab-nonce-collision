"""Native AES-CTR challenger matching the browser experiment semantics."""

import secrets

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


QUERY_LIMIT = 8
MAX_MESSAGE_BYTES = 128


class GameError(Exception):
    """Fail-closed game or student-program error."""


def aes_ctr_encrypt(key, counter, message):
    encryptor = Cipher(algorithms.AES(key), modes.CTR(counter)).encryptor()
    return encryptor.update(message) + encryptor.finalize()


def _message_bytes(value):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise GameError("oracle.encrypt expects bytes.")
    message = bytes(value)
    if not 1 <= len(message) <= MAX_MESSAGE_BYTES:
        raise GameError("Send 1–128 bytes.")
    return message


def _counter_for_query(initial, index, construction):
    if construction == "restart-counter":
        return initial
    high = (int.from_bytes(initial[:8], "big") + index) % (1 << 64)
    return high.to_bytes(8, "big") + bytes(8)


class CtrGame:
    """One fresh fair-bit game. Both candidate responses are always computed."""

    def __init__(self, construction="restart-counter", random_bytes=secrets.token_bytes):
        if construction not in ("restart-counter", "distinct-nonces"):
            raise GameError("Unknown CTR construction.")
        self._construction = construction
        self._random_bytes = random_bytes
        self._key = random_bytes(32)
        self._initial_counter = random_bytes(16)
        self._bit = random_bytes(1)[0] & 1
        self._queries = 0
        self._closed = False
        self._failure = None

    def _available(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError("This game has already ended.")

    def encrypt(self, value):
        try:
            self._available()
            message = _message_bytes(value)
            if self._queries >= QUERY_LIMIT:
                raise GameError("This game permits at most 8 oracle queries.")
            counter = _counter_for_query(self._initial_counter, self._queries, self._construction)
            self._queries += 1
            real = aes_ctr_encrypt(self._key, counter, message)
            random_reply = self._random_bytes(len(message))
            if len(random_reply) != len(message):
                raise GameError("The entropy source returned the wrong number of bytes.")
            return real if self._bit == 1 else random_reply
        except Exception as cause:
            self._failure = cause if isinstance(cause, GameError) else GameError(str(cause))
            raise self._failure

    def finish(self, guess):
        self._available()
        if type(guess) is not int or guess not in (0, 1):
            self._failure = GameError("adversary(oracle) must return the number 0 or 1.")
            raise self._failure
        self._closed = True
        return guess == self._bit
