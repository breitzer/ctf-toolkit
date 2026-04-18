"""
Hash identification and cracking utilities.
"""

import hashlib
import re


HASH_PATTERNS = [
    (r'^[a-f0-9]{32}$', 'MD5'),
    (r'^[a-f0-9]{40}$', 'SHA1'),
    (r'^[a-f0-9]{56}$', 'SHA224'),
    (r'^[a-f0-9]{64}$', 'SHA256'),
    (r'^[a-f0-9]{96}$', 'SHA384'),
    (r'^[a-f0-9]{128}$', 'SHA512'),
    (r'^\$2[ayb]\$.{56}$', 'bcrypt'),
    (r'^\$argon2', 'Argon2'),
    (r'^\$1\$', 'MD5-crypt'),
    (r'^\$5\$', 'SHA256-crypt'),
    (r'^\$6\$', 'SHA512-crypt'),
    (r'^[a-f0-9]{8}$', 'CRC32 or partial'),
    (r'^[a-zA-Z0-9+/]{43}=$', 'SHA256-base64'),
    (r'^[a-zA-Z0-9+/]{86}==$', 'SHA512-base64'),
]


def identify(hash_str: str) -> list[str]:
    hash_str = hash_str.strip()
    matches = []
    for pattern, name in HASH_PATTERNS:
        if re.match(pattern, hash_str, re.IGNORECASE):
            matches.append(name)
    return matches if matches else ["Unknown"]


def crack_wordlist(hash_str: str, wordlist_path: str, algorithms: list[str] | None = None) -> str | None:
    """Try to crack a hash using a wordlist file."""
    hash_str = hash_str.strip().lower()

    if algorithms is None:
        identified = identify(hash_str)
        algo_map = {
            'MD5': ['md5'],
            'SHA1': ['sha1'],
            'SHA224': ['sha224'],
            'SHA256': ['sha256'],
            'SHA384': ['sha384'],
            'SHA512': ['sha512'],
        }
        algorithms = []
        for name in identified:
            algorithms.extend(algo_map.get(name, []))
        if not algorithms:
            algorithms = ['md5', 'sha1', 'sha256']

    try:
        with open(wordlist_path, errors="replace") as f:
            for line in f:
                word = line.rstrip("\n")
                for algo in algorithms:
                    h = hashlib.new(algo, word.encode()).hexdigest()
                    if h == hash_str:
                        return word
    except FileNotFoundError:
        raise FileNotFoundError(f"Wordlist not found: {wordlist_path}")

    return None


def hash_string(text: str, algorithm: str = "md5") -> str:
    return hashlib.new(algorithm, text.encode()).hexdigest()


def hash_file(path: str, algorithm: str = "sha256") -> str:
    h = hashlib.new(algorithm)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
