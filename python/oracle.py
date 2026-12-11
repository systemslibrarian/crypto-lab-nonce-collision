"""Public imports and deterministic fixture adapter for the Nonce Collision kit."""

from labkit.game import CtrGame, aes_ctr_encrypt


def create_game(construction="restart-counter"):
    """Create a fresh private real-versus-random AES-CTR game."""
    return CtrGame(construction)


def fixture_output(case):
    """Compute a public AES-CTR fixture independently with cryptography."""
    return aes_ctr_encrypt(
        bytes.fromhex(case["key"]),
        bytes.fromhex(case["counter"]),
        bytes.fromhex(case["message"]),
    )
