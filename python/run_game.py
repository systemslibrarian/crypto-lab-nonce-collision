#!/usr/bin/env python3
"""Run a Python adversary against the Nonce Collision Challenge."""

import argparse
import math
import sys
from pathlib import Path

from labkit import helpers
from oracle import create_game


def load_program(path):
    source = Path(path).read_text(encoding="utf-8")
    code = compile(source, str(path), "exec")

    def instantiate():
        namespace = {"__name__": "__student__"}
        namespace.update({name: getattr(helpers, name) for name in helpers.__all__})
        exec(code, namespace)
        adversary = namespace.get("adversary")
        if not callable(adversary):
            raise SystemExit(f"{path}: define def adversary(oracle) -> int:")
        return adversary

    return instantiate


def wilson(successes, trials):
    z = 1.959963984540054
    rate = successes / trials
    scale = 1 + z * z / trials
    center = (rate + z * z / (2 * trials)) / scale
    radius = z * math.sqrt(rate * (1 - rate) / trials + z * z / (4 * trials * trials)) / scale
    return center - radius, center + radius


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program", help="Python file defining adversary(oracle)")
    parser.add_argument("--construction", choices=("restart-counter", "distinct-nonces"), default="restart-counter")
    parser.add_argument("--trials", type=int, default=200)
    args = parser.parse_args(argv)
    if not 1 <= args.trials <= 10_000:
        raise SystemExit("--trials must be between 1 and 10000")
    instantiate = load_program(args.program)
    wins = 0
    for _ in range(args.trials):
        game = create_game(args.construction)
        wins += int(game.finish(instantiate()(game)))
    low, high = wilson(wins, args.trials)
    rate = wins / args.trials
    print(f"{wins}/{args.trials} wins; success {rate:.4f}; Wilson 95% interval {low:.4f} to {high:.4f}")
    print(f"signed normalized advantage 2p - 1 = {2 * rate - 1:+.4f}")
    print("A sample is not a proof. The restarted-counter solution predicts success 1 - 2^-129.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
