"""Tests of the take-home kit: the same game, rules, refusals and results as the page.

Run them with:  python -m unittest discover -s tests
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402

import run_game  # noqa: E402
from labkit import game as kit  # noqa: E402
from labkit.game import CtrGame, GameError  # noqa: E402
from labkit.helpers import xor  # noqa: E402
from oracle import EXERCISES, create_game, fixture_output  # noqa: E402

KEY = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
COUNTER = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
MESSAGES = json.loads((ROOT / "fixtures" / "messages.json").read_text(encoding="utf-8"))
SOLUTION = (ROOT / "solutions" / "restarted_counter.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "adversary.py").read_text(encoding="utf-8")


def attack(oracle):
    first = bytes(16)
    second = bytes([0x41] * 16)
    return 1 if xor(oracle.encrypt(first), oracle.encrypt(second)) == xor(first, second) else 0


class Entropy:
    """Fixed draws in the order the game makes them: key, counter, bit, then one reply per query."""

    def __init__(self, bit, replies=(), counter=COUNTER):
        self.draws = iter([KEY, counter, bytes([bit]), *replies])

    def __call__(self, size):
        value = next(self.draws, None)
        if value is None:
            value = bytes([0xA5]) * size
        if len(value) != size:
            raise AssertionError(f"expected {size} entropy bytes, got {len(value)}")
        return value


def keystream_block(counter):
    """AES applied to one counter block, made with ECB so that it does not use the kit's CTR code."""
    encryptor = Cipher(algorithms.AES(KEY), modes.ECB()).encryptor()
    return encryptor.update(counter) + encryptor.finalize()


def play(source, game, time_limit=run_game.TIME_LIMIT):
    with run_game.Runner(source, time_limit) as runner:
        return runner.play(game)


def stopped(source, game, time_limit=run_game.TIME_LIMIT):
    try:
        play(source, game, time_limit)
    except run_game.GameStopped as stop:
        return str(stop)
    raise AssertionError("the game should have stopped")


def program(body):
    return "def adversary(oracle) -> int:\n" + "".join(f"    {line}\n" for line in body.splitlines())


class GameRules(unittest.TestCase):
    def test_constants_and_messages_match_the_page(self):
        self.assertEqual(EXERCISES, ("restart-counter", "distinct-nonces"))
        self.assertEqual(kit.QUERY_LIMIT, 8)
        self.assertEqual(kit.MAX_MESSAGE_BYTES, 128)
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        self.assertEqual(kit.NOT_BYTES, MESSAGES["notBytes"])
        self.assertEqual(kit.LENGTH, MESSAGES["length"])
        self.assertEqual(kit.NOT_BYTE, MESSAGES["notByte"])
        self.assertEqual(kit.QUERY_LIMIT_REACHED, MESSAGES["queryLimit"])
        self.assertEqual(kit.ANSWER, MESSAGES["answer"])

    def test_fixture(self):
        cases = json.loads((ROOT / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
        for case in cases:
            self.assertEqual(fixture_output(case).hex(), case["ciphertext"], case["name"])

    def test_restarted_counter_repeats_the_keystream_in_the_real_world(self):
        game = CtrGame("restart-counter", Entropy(1))
        first = game.encrypt(bytes(32))
        second = game.encrypt(bytes(32))
        self.assertEqual(first, second)
        self.assertEqual(first[:16], keystream_block(COUNTER))

    def test_separate_nonces_use_eight_disjoint_counter_ranges(self):
        game = CtrGame("distinct-nonces", Entropy(1))
        high = int.from_bytes(COUNTER[:8], "big")
        seen = set()
        for query in range(8):
            reply = game.encrypt(bytes(128))
            nonce = ((high + query) % (1 << 64)).to_bytes(8, "big")
            stream = b"".join(keystream_block(nonce + block.to_bytes(8, "big")) for block in range(8))
            self.assertEqual(reply, stream)
            seen.update(nonce + block.to_bytes(8, "big") for block in range(8))
        self.assertEqual(len(seen), 64)

    def test_separate_nonces_wrap_around(self):
        game = CtrGame("distinct-nonces", Entropy(1, counter=bytes([255]) * 16))
        self.assertEqual(game.encrypt(bytes(16)), keystream_block(bytes([255]) * 8 + bytes(8)))
        self.assertEqual(game.encrypt(bytes(16)), keystream_block(bytes(16)))

    def test_random_world_returns_the_fresh_random_replies(self):
        replies = [bytes([7]), bytes([9]), bytes([18]) * 128]
        for construction in EXERCISES:
            game = CtrGame(construction, Entropy(0, replies))
            self.assertEqual(game.encrypt(b"\x00"), replies[0])
            self.assertEqual(game.encrypt(b"\x00"), replies[1])
            self.assertEqual(game.encrypt(bytes(128)), replies[2])

    def test_fresh_key_counter_and_bit_in_every_game(self):
        games = [create_game() for _ in range(40)]
        self.assertEqual(len({game._key for game in games}), 40)
        self.assertEqual(len({game._initial_counter for game in games}), 40)
        self.assertEqual({game._bit for game in games}, {0, 1})  # fails with chance 2^-39

    def test_worked_attack_wins_both_worlds_and_its_inverse_loses(self):
        for bit in (0, 1):
            game = CtrGame("restart-counter", Entropy(bit, [bytes(16), bytes(16)]))
            guess = attack(game)
            self.assertEqual(guess, bit)
            outcome = game.finish(guess)
            self.assertTrue(outcome.won)
            self.assertEqual((outcome.bit, outcome.guess), (bit, guess))
            inverted = CtrGame("restart-counter", Entropy(bit, [bytes(16), bytes(16)]))
            self.assertFalse(inverted.finish(1 - attack(inverted)).won)

    def test_worked_attack_fails_against_separate_nonces(self):
        repaired = CtrGame("distinct-nonces", Entropy(1))
        self.assertEqual(attack(repaired), 0)
        self.assertFalse(repaired.finish(0).won)

    def test_outcome_words_match_the_page(self):
        game = CtrGame("restart-counter", Entropy(1))
        game.encrypt(b"\x01\x02")
        outcome = game.finish(1)
        self.assertEqual(outcome.title, "Correct world guess")
        self.assertEqual(outcome.detail, "Your committed guess was 1; the actual world was 1 (real AES-CTR).")
        self.assertEqual(outcome.queries, [{"method": "encrypt", "input": "0102", "output": outcome.queries[0]["output"]}])
        lost = CtrGame("restart-counter", Entropy(0)).finish(1)
        self.assertEqual(lost.title, "Incorrect world guess")
        self.assertEqual(lost.detail, "Your committed guess was 1; the actual world was 0 (independent random bytes).")

    def test_message_rules_in_the_page_order(self):
        cases = [
            ("abc", kit.NOT_BYTES), (None, kit.NOT_BYTES), ({}, kit.NOT_BYTES), (7, kit.NOT_BYTES),
            (b"", kit.LENGTH), ([], kit.LENGTH), (bytes(129), kit.LENGTH), ([0] * 129, kit.LENGTH),
            ([256], kit.NOT_BYTE), ([-1], kit.NOT_BYTE), ([0.5], kit.NOT_BYTE), ([True], kit.NOT_BYTE),
            (["0"], kit.NOT_BYTE), ([b"\x00"], kit.NOT_BYTE), ([float("nan")], kit.NOT_BYTE),
        ]
        for value, message in cases:
            game = CtrGame("restart-counter", Entropy(1))
            with self.assertRaises(GameError) as caught:
                game.encrypt(value)
            self.assertEqual(str(caught.exception), message, repr(value))
            with self.assertRaises(GameError):  # the first broken rule ends the game
                game.encrypt(b"\x00")
            with self.assertRaises(GameError):
                game.finish(1)

    def test_lists_tuples_and_whole_floats_are_bytes_as_on_the_page(self):
        game = CtrGame("restart-counter", Entropy(1))
        reference = game.encrypt(bytes([0, 65, 255]))
        self.assertEqual(game.encrypt([0, 65, 255]), reference)
        self.assertEqual(game.encrypt((0, 65, 255)), reference)
        self.assertEqual(game.encrypt([0.0, 65.0, 255.0]), reference)
        self.assertEqual(len(game.encrypt(bytes(128))), 128)
        self.assertEqual(len(game.encrypt([1])), 1)

    def test_eight_queries_then_a_sticky_refusal(self):
        game = CtrGame()
        for _ in range(8):
            self.assertEqual(len(game.encrypt(bytes(1))), 1)
        with self.assertRaisesRegex(GameError, "at most 8"):
            game.encrypt(bytes(1))
        with self.assertRaisesRegex(GameError, "at most 8"):
            game.finish(0)

    def test_invalid_query_does_not_count_and_changes_nothing_in_either_world(self):
        for bit in (0, 1):
            game = CtrGame("restart-counter", Entropy(bit))
            with self.assertRaises(GameError):
                game.encrypt(b"")
            self.assertEqual(game._queries, 0)

    def test_answers(self):
        for answer in (True, False, 2, -1, "1", None, 1.0, [1]):
            game = CtrGame("restart-counter", Entropy(1))
            with self.assertRaises(GameError) as caught:
                game.finish(answer)
            self.assertEqual(str(caught.exception), kit.ANSWER)
        game = CtrGame("restart-counter", Entropy(1))
        game.finish(1)
        with self.assertRaisesRegex(GameError, "already closed"):
            game.finish(1)
        with self.assertRaisesRegex(GameError, "already closed"):
            game.encrypt(b"\x00")


class Runner(unittest.TestCase):
    def test_solution_and_starter_files(self):
        for bit in (0, 1):
            outcome = play(SOLUTION, CtrGame("restart-counter", Entropy(bit, [bytes(16), bytes(16)])))
            self.assertTrue(outcome.won)
            self.assertFalse(play(SOLUTION, CtrGame("distinct-nonces", Entropy(1))).won)
        self.assertIn("# TODO", STARTER)
        self.assertEqual(play(STARTER, CtrGame("restart-counter", Entropy(1))).guess, 0)

    def test_the_program_gets_only_encrypt(self):
        for body, message in [
            ("return oracle._bit", "The oracle has no method '_bit'. This game offers: encrypt."),
            ("return oracle.finish(1)", "The oracle has no method 'finish'. This game offers: encrypt."),
            ("oracle._construction = 'restart-counter'\nreturn 1", "The oracle is read-only."),
        ]:
            self.assertTrue(stopped(program(body), CtrGame("distinct-nonces", Entropy(1))).endswith(message))

    def test_the_game_is_not_in_the_program_process(self):
        search = program(
            "import gc, sys\n"
            "for value in gc.get_objects():\n"
            "    if type(value).__name__ == 'CtrGame' or (isinstance(value, dict) and isinstance(value.get('_bit'), int) and isinstance(value.get('_key'), (bytes, bytearray))):\n"
            "        raise RuntimeError('found the game')\n"
            "frame = sys._getframe()\n"
            "while frame is not None:\n"
            "    if any(type(v).__name__ == 'CtrGame' for v in frame.f_locals.values()):\n"
            "        raise RuntimeError('found the game')\n"
            "    frame = frame.f_back\n"
            "return 1"
        )
        self.assertTrue(play(search, CtrGame("restart-counter", Entropy(1))).won)

    def test_page_conversions(self):
        reply_check = "c = oracle.encrypt({})\nreturn 1 if len(c) == 3 else 0"
        for argument in ("[0, 65, 255]", "(0, 65, 255)", "bytearray(3)", "memoryview(bytes(3))", "[0.0, 1.0, 2.0]"):
            self.assertTrue(play(program(reply_check.format(argument)), CtrGame("restart-counter", Entropy(1))).won, argument)
        self.assertTrue(play(program("return True"), CtrGame("restart-counter", Entropy(1))).won)
        self.assertTrue(play(program("return False"), CtrGame("restart-counter", Entropy(0))).won)

    def test_refusals_end_the_game_even_when_caught(self):
        cases = [
            ("try:\n    oracle.encrypt(b'')\nexcept Exception:\n    pass\nreturn 1", MESSAGES["length"]),
            ("for _ in range(9):\n    try:\n        oracle.encrypt(b'1')\n    except Exception:\n        pass\nreturn 1", MESSAGES["queryLimit"]),
            ("oracle.encrypt(bytes(16), bytes(16))\nreturn 1", MESSAGES["notByte"]),
            ("oracle.encrypt()\nreturn 1", MESSAGES["length"]),
            ("oracle.encrypt('abc')\nreturn 1", MESSAGES["notBytes"]),
            ("oracle.encrypt([True])\nreturn 1", MESSAGES["notByte"]),
            ("try:\n    oracle.encrypt([2 ** 60])\nexcept Exception:\n    pass\nreturn 1", "is too large to send"),
            ("return 1.0", "adversary(oracle) must return the number 0 or 1."),
            ("return 2", "adversary(oracle) must return the number 0 or 1."),
            ("return '1'", "adversary(oracle) must return the number 0 or 1."),
            ("pass", "finished without returning anything"),
            ("raise ValueError('student test failure')", "Line 2: ValueError: student test failure"),
            ("raise SystemExit(0)", "SystemExit"),
        ]
        for bit in (0, 1):
            for body, message in cases:
                self.assertIn(message, stopped(program(body), CtrGame("restart-counter", Entropy(bit))), body)

    def test_async_programs_must_await(self):
        awaited = "async def adversary(oracle) -> int:\n    c = await oracle.encrypt(b'1')\n    return 1\n"
        self.assertTrue(play(awaited, CtrGame("restart-counter", Entropy(1))).won)
        forgot = "async def adversary(oracle) -> int:\n    oracle.encrypt(b'1')\n    return 1\n"
        self.assertIn("Await every oracle.encrypt call", stopped(forgot, CtrGame("restart-counter", Entropy(1))))

    def test_time_limit(self):
        self.assertIn("took longer than 0.5 seconds", stopped(program("while True:\n    pass"), CtrGame(), time_limit=0.5))

    def test_summary_counts_both_worlds(self):
        def outcome(bit, guess):
            game = CtrGame("restart-counter", Entropy(bit))
            return game.finish(guess)

        lines = run_game.summary("restart-counter", [outcome(1, 1), outcome(1, 1), outcome(0, 0), outcome(0, 1)])
        self.assertEqual(lines[0], "restart-counter: 3/4 wins, success rate 75.00%")
        self.assertTrue(lines[1].startswith("signed advantage 2 x success - 1 = +0.5000"))
        self.assertIn("bit 1: 2 games, guess 0 in 0, guess 1 in 2", lines)
        self.assertIn("bit 0: 2 games, guess 0 in 1, guess 1 in 1", lines)
        self.assertIn("signed conditional gap P(guess 1 | bit 1) - P(guess 1 | bit 0) = +0.5000", lines)

    def test_run_game_as_a_command(self):
        def command(*arguments):
            return subprocess.run(
                [sys.executable, str(ROOT / "run_game.py"), *arguments],
                capture_output=True, text=True, cwd=tempfile.gettempdir(), timeout=120,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            )

        solution = str(ROOT / "solutions" / "restarted_counter.py")
        result = command(solution, "--trials", "12")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("restart-counter: 12/12 wins, success rate 100.00%", result.stdout)
        self.assertEqual(result.stdout.count("WIN "), 12)
        repaired = command(solution, "--construction", "distinct-nonces", "--trials", "30")
        self.assertEqual(repaired.returncode, 0, repaired.stderr)
        self.assertIn("signed conditional gap P(guess 1 | bit 1) - P(guess 1 | bit 0) = +0.0000", repaired.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text(program("return oracle._bit"), encoding="utf-8")
            refused = command(str(cheat), "--trials", "3")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1 stopped: Line 2: AttributeError: The oracle has no method '_bit'", refused.stdout)
        self.assertIn("never counted as a loss", refused.stdout)
        self.assertNotEqual(command(solution, "--trials", "0").returncode, 0)


if __name__ == "__main__":
    unittest.main()
