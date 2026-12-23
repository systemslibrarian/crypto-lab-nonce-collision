def adversary(oracle) -> int:
    # oracle.encrypt(message) takes 1 to 128
    # bytes and returns as many bytes.
    # At most 8 queries in one game.
    # Return 1 for real AES-CTR, 0 for random bytes.
    reply = oracle.encrypt(bytes(16))
    print(reply.hex())
    # TODO: replace this fixed guess with your test.
    return 0
