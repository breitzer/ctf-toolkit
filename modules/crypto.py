"""
Classical cipher utilities for CTF challenges.
"""

import string


def caesar(text: str, shift: int, decrypt: bool = False) -> str:
    if decrypt:
        shift = -shift
    result = []
    for c in text:
        if c.isupper():
            result.append(chr((ord(c) - ord('A') + shift) % 26 + ord('A')))
        elif c.islower():
            result.append(chr((ord(c) - ord('a') + shift) % 26 + ord('a')))
        else:
            result.append(c)
    return "".join(result)


def caesar_bruteforce(text: str) -> list[tuple[int, str]]:
    """Return all 25 Caesar shifts."""
    return [(shift, caesar(text, shift)) for shift in range(1, 26)]


def rot13(text: str) -> str:
    return caesar(text, 13)


def atbash(text: str) -> str:
    result = []
    for c in text:
        if c.isupper():
            result.append(chr(ord('Z') - (ord(c) - ord('A'))))
        elif c.islower():
            result.append(chr(ord('z') - (ord(c) - ord('a'))))
        else:
            result.append(c)
    return "".join(result)


def vigenere_encrypt(text: str, key: str) -> str:
    key = key.upper()
    result = []
    ki = 0
    for c in text:
        if c.isalpha():
            shift = ord(key[ki % len(key)]) - ord('A')
            if c.isupper():
                result.append(chr((ord(c) - ord('A') + shift) % 26 + ord('A')))
            else:
                result.append(chr((ord(c) - ord('a') + shift) % 26 + ord('a')))
            ki += 1
        else:
            result.append(c)
    return "".join(result)


def vigenere_decrypt(text: str, key: str) -> str:
    key = key.upper()
    result = []
    ki = 0
    for c in text:
        if c.isalpha():
            shift = ord(key[ki % len(key)]) - ord('A')
            if c.isupper():
                result.append(chr((ord(c) - ord('A') - shift) % 26 + ord('A')))
            else:
                result.append(chr((ord(c) - ord('a') - shift) % 26 + ord('a')))
            ki += 1
        else:
            result.append(c)
    return "".join(result)


def xor_bytes(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def xor_hex(hex_a: str, hex_b: str) -> str:
    a = bytes.fromhex(hex_a.replace(" ", ""))
    b = bytes.fromhex(hex_b.replace(" ", ""))
    result = xor_bytes(a, b)
    return result.hex()


def xor_bruteforce_single(data: bytes) -> list[tuple[int, float, str]]:
    """Try all single-byte XOR keys, rank by English letter frequency."""
    english_freq = "etaoinshrdlcumwfgypbvkjxqz"
    results = []
    for key in range(256):
        decoded = xor_bytes(data, bytes([key]))
        try:
            text = decoded.decode("ascii", errors="replace")
        except Exception:
            continue
        score = sum(1 for c in text.lower() if c in english_freq)
        results.append((key, score, text))
    return sorted(results, key=lambda x: -x[1])


def rail_fence_encrypt(text: str, rails: int) -> str:
    fence = [[] for _ in range(rails)]
    rail, direction = 0, 1
    for char in text:
        fence[rail].append(char)
        if rail == 0:
            direction = 1
        elif rail == rails - 1:
            direction = -1
        rail += direction
    return "".join("".join(r) for r in fence)


def affine_encrypt(text: str, a: int, b: int) -> str:
    result = []
    for c in text:
        if c.isalpha():
            base = ord('A') if c.isupper() else ord('a')
            result.append(chr((a * (ord(c) - base) + b) % 26 + base))
        else:
            result.append(c)
    return "".join(result)


def affine_decrypt(text: str, a: int, b: int) -> str:
    # Modular inverse of a mod 26
    a_inv = None
    for i in range(26):
        if (a * i) % 26 == 1:
            a_inv = i
            break
    if a_inv is None:
        raise ValueError(f"No modular inverse for a={a} mod 26")
    result = []
    for c in text:
        if c.isalpha():
            base = ord('A') if c.isupper() else ord('a')
            result.append(chr((a_inv * (ord(c) - base - b)) % 26 + base))
        else:
            result.append(c)
    return "".join(result)
