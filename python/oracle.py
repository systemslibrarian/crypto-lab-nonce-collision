"""The game of this kit: create_game() makes one fresh game, as the page does for every game.

run_game.py calls create_game() and keeps the game in its own process. Your
program only gets an oracle with one method, encrypt.
"""

from labkit.game import CONSTRUCTIONS, CtrGame, GameError, aes_ctr_encrypt

EXERCISES = CONSTRUCTIONS


def create_game(construction="restart-counter"):
    """Create a fresh game: new fair bit, new AES-256 key, new starting counter block."""
    return CtrGame(construction)


def fixture_output(case):
    """Encrypt one public fixture with the `cryptography` package."""
    return aes_ctr_encrypt(
        bytes.fromhex(case["key"]),
        bytes.fromhex(case["counter"]),
        bytes.fromhex(case["message"]),
    )


__all__ = ["EXERCISES", "CtrGame", "GameError", "create_game", "fixture_output"]
