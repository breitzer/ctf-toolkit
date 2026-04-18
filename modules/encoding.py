"""
Encoding/decoding utilities for CTF challenges.
"""

import base64
import binascii
import urllib.parse
import html


def b64_encode(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode()
    return base64.b64encode(data).decode()


def b64_decode(data: str) -> bytes:
    # Handle URL-safe and standard, with or without padding
    data = data.strip()
    pad = 4 - len(data) % 4
    if pad != 4:
        data += "=" * pad
    try:
        return base64.b64decode(data)
    except Exception:
        return base64.urlsafe_b64decode(data)


def b32_encode(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode()
    return base64.b32encode(data).decode()


def b32_decode(data: str) -> bytes:
    data = data.upper().strip()
    pad = 8 - len(data) % 8
    if pad != 8:
        data += "=" * pad
    return base64.b32decode(data)


def b16_encode(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode()
    return data.hex().upper()


def b16_decode(data: str) -> bytes:
    return bytes.fromhex(data.replace(" ", "").strip())


def b58_encode(data: str | bytes) -> str:
    """Base58 encoding (Bitcoin alphabet)."""
    if isinstance(data, str):
        data = data.encode()
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    num = int.from_bytes(data, "big")
    result = ""
    while num > 0:
        num, rem = divmod(num, 58)
        result = alphabet[rem] + result
    leading_zeros = len(data) - len(data.lstrip(b"\x00"))
    return "1" * leading_zeros + result


def b58_decode(data: str) -> bytes:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    num = 0
    for char in data.strip():
        num = num * 58 + alphabet.index(char)
    result = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    leading_zeros = len(data) - len(data.lstrip("1"))
    return b"\x00" * leading_zeros + result


def url_encode(data: str) -> str:
    return urllib.parse.quote(data, safe="")


def url_decode(data: str) -> str:
    return urllib.parse.unquote(data)


def html_encode(data: str) -> str:
    return html.escape(data)


def html_decode(data: str) -> str:
    return html.unescape(data)


def from_binary(data: str) -> str:
    chunks = data.strip().split()
    return "".join(chr(int(b, 2)) for b in chunks)


def to_binary(data: str) -> str:
    return " ".join(f"{ord(c):08b}" for c in data)


def from_octal(data: str) -> str:
    chunks = data.strip().split()
    return "".join(chr(int(o, 8)) for o in chunks)


def to_octal(data: str) -> str:
    return " ".join(f"{ord(c):03o}" for c in data)


def morse_encode(text: str) -> str:
    table = {
        'A': '.-', 'B': '-...', 'C': '-.-.', 'D': '-..', 'E': '.',
        'F': '..-.', 'G': '--.', 'H': '....', 'I': '..', 'J': '.---',
        'K': '-.-', 'L': '.-..', 'M': '--', 'N': '-.', 'O': '---',
        'P': '.--.', 'Q': '--.-', 'R': '.-.', 'S': '...', 'T': '-',
        'U': '..-', 'V': '...-', 'W': '.--', 'X': '-..-', 'Y': '-.--',
        'Z': '--..', '0': '-----', '1': '.----', '2': '..---', '3': '...--',
        '4': '....-', '5': '.....', '6': '-....', '7': '--...', '8': '---..',
        '9': '----.', ' ': '/',
    }
    return " ".join(table.get(c.upper(), "?") for c in text)


def morse_decode(code: str) -> str:
    table = {
        '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E',
        '..-.': 'F', '--.': 'G', '....': 'H', '..': 'I', '.---': 'J',
        '-.-': 'K', '.-..': 'L', '--': 'M', '-.': 'N', '---': 'O',
        '.--.': 'P', '--.-': 'Q', '.-.': 'R', '...': 'S', '-': 'T',
        '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X', '-.--': 'Y',
        '--..': 'Z', '-----': '0', '.----': '1', '..---': '2', '...--': '3',
        '....-': '4', '.....': '5', '-....': '6', '--...': '7', '---..' : '8',
        '----.': '9', '/': ' ',
    }
    return "".join(table.get(t, "?") for t in code.split())
