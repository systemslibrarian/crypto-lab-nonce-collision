def adversary(oracle) -> int:
    first = bytes(16)
    second = bytes([0x41] * 16)
    c1 = oracle.encrypt(first)
    c2 = oracle.encrypt(second)
    return 1 if xor(c1, c2) == xor(first, second) else 0
