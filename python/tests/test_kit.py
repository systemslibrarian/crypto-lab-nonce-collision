import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from labkit.game import CtrGame, GameError  # noqa: E402
from labkit.helpers import xor  # noqa: E402
from oracle import fixture_output  # noqa: E402

KEY = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
COUNTER = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")


def attack(oracle):
    first = bytes(16)
    second = bytes([0x41] * 16)
    return 1 if xor(oracle.encrypt(first), oracle.encrypt(second)) == xor(first, second) else 0


class Entropy:
    def __init__(self, bit, replies):
        self.draws = iter([KEY, COUNTER, bytes([bit]), *replies])

    def __call__(self, size):
        value = next(self.draws)
        if len(value) != size:
            raise AssertionError(f"expected {size} entropy bytes, got {len(value)}")
        return value


class KitTests(unittest.TestCase):
    def test_fixture(self):
        cases = json.loads((ROOT / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
        for case in cases:
            self.assertEqual(fixture_output(case).hex(), case["ciphertext"], case["name"])

    def test_known_attack_in_both_worlds(self):
        real = CtrGame("restart-counter", Entropy(1, [bytes(16), bytes(16)]))
        self.assertTrue(real.finish(attack(real)))
        random_game = CtrGame("restart-counter", Entropy(0, [bytes(16), bytes(16)]))
        self.assertTrue(random_game.finish(attack(random_game)))

    def test_repaired_control_defeats_named_strategy(self):
        repaired = CtrGame("distinct-nonces", Entropy(1, [bytes(16), bytes(16)]))
        self.assertFalse(repaired.finish(attack(repaired)))

    def test_wrong_type_and_query_limit_fail_closed(self):
        game = CtrGame()
        for _ in range(8):
            self.assertEqual(len(game.encrypt(bytes(1))), 1)
        with self.assertRaisesRegex(GameError, "at most 8"):
            game.encrypt(bytes(1))
        with self.assertRaisesRegex(GameError, "at most 8"):
            game.finish(0)


if __name__ == "__main__":
    unittest.main()
