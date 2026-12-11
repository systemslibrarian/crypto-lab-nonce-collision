"""Byte helpers shared with the browser Python editor."""

__all__ = ["hex", "xor", "blocks", "concat", "equal", "complement", "fill"]


def hex(text):
    """Parse hexadecimal text into bytes; data.hex() performs the reverse."""
    if not isinstance(text, str):
        raise TypeError("hex: pass hexadecimal text, for example hex('00ff').")
    return bytes.fromhex(text)


def _as_bytes(value, name, helper):
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, (list, tuple)) and all(type(item) is int and 0 <= item <= 255 for item in value):
        return bytes(value)
    raise TypeError(f"{helper}: {name} must be bytes or a list of numbers from 0 to 255.")


def xor(*parts):
    """XOR two or more equal-length byte strings."""
    if len(parts) < 2:
        raise TypeError("xor: give at least two byte strings.")
    arrays = [_as_bytes(part, f"argument {index + 1}", "xor") for index, part in enumerate(parts)]
    if any(len(part) != len(arrays[0]) for part in arrays[1:]):
        raise ValueError("xor: every input must have the same length.")
    out = bytearray(len(arrays[0]))
    for part in arrays:
        for index, value in enumerate(part):
            out[index] ^= value
    return bytes(out)


def blocks(data, size=16):
    """Split data into whole blocks of `size` bytes."""
    data = _as_bytes(data, "its first argument", "blocks")
    if type(size) is not int or size < 1:
        raise ValueError("blocks: the block size must be a positive whole number.")
    if len(data) % size:
        raise ValueError(f"blocks: {len(data)} bytes do not split into whole {size}-byte blocks.")
    return [data[index:index + size] for index in range(0, len(data), size)]


def concat(*parts):
    """Join byte strings in order."""
    return b"".join(_as_bytes(part, f"argument {index + 1}", "concat") for index, part in enumerate(parts))


def equal(left, right):
    """Return true when two byte strings have the same contents."""
    return _as_bytes(left, "the first argument", "equal") == _as_bytes(right, "the second argument", "equal")


def complement(data):
    """Flip every bit."""
    return bytes(byte ^ 0xFF for byte in _as_bytes(data, "its argument", "complement"))


def fill(length, value=0):
    """Return `length` copies of one byte value."""
    if type(length) is not int or not 0 <= length <= 4096:
        raise ValueError("fill: length must be a whole number from 0 to 4096.")
    if type(value) is not int or not 0 <= value <= 255:
        raise ValueError("fill: value must be a whole number from 0 to 255.")
    return bytes([value]) * length
