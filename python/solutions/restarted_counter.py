def adversary(oracle) -> int:
    # Two different messages of the same length.
    first = bytes(16)
    second = bytes([0x41] * 16)
    c1 = oracle.encrypt(first)
    c2 = oracle.encrypt(second)
    # One keystream S for both messages means
    # c1 XOR c2 = first XOR second (S cancels).
    expected = xor(first, second)
    observed = xor(c1, c2)
    # Random replies pass only by chance.
    return 1 if equal(observed, expected) else 0
