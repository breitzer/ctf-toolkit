#!/usr/bin/env python3
"""
ctf-toolkit — CLI utility belt for CTF competitions.
"""

import argparse
import sys
from modules import encoding, crypto, hash_tools, forensics


def cmd_encode(args):
    data = args.input or sys.stdin.read().strip()
    fmt = args.format.lower()
    ops = {
        'b64':    lambda: encoding.b64_encode(data),
        'b32':    lambda: encoding.b32_encode(data),
        'b16':    lambda: encoding.b16_encode(data),
        'hex':    lambda: encoding.b16_encode(data),
        'b58':    lambda: encoding.b58_encode(data),
        'url':    lambda: encoding.url_encode(data),
        'html':   lambda: encoding.html_encode(data),
        'bin':    lambda: encoding.to_binary(data),
        'oct':    lambda: encoding.to_octal(data),
        'morse':  lambda: encoding.morse_encode(data),
    }
    if fmt not in ops:
        print(f"Unknown format: {fmt}. Available: {', '.join(ops)}", file=sys.stderr)
        sys.exit(1)
    print(ops[fmt]())


def cmd_decode(args):
    data = args.input or sys.stdin.read().strip()
    fmt = args.format.lower()
    try:
        ops = {
            'b64':    lambda: encoding.b64_decode(data),
            'b32':    lambda: encoding.b32_decode(data),
            'b16':    lambda: encoding.b16_decode(data),
            'hex':    lambda: encoding.b16_decode(data),
            'b58':    lambda: encoding.b58_decode(data),
            'url':    lambda: encoding.url_decode(data).encode(),
            'html':   lambda: encoding.html_decode(data).encode(),
            'bin':    lambda: encoding.from_binary(data).encode(),
            'oct':    lambda: encoding.from_octal(data).encode(),
            'morse':  lambda: encoding.morse_decode(data).encode(),
        }
        if fmt not in ops:
            print(f"Unknown format: {fmt}. Available: {', '.join(ops)}", file=sys.stderr)
            sys.exit(1)
        result = ops[fmt]()
        if isinstance(result, bytes):
            sys.stdout.buffer.write(result)
            sys.stdout.buffer.write(b'\n')
        else:
            print(result)
    except Exception as e:
        print(f"Decode error: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_caesar(args):
    text = args.input or sys.stdin.read().strip()
    if args.bruteforce:
        for shift, result in crypto.caesar_bruteforce(text):
            print(f"[+{shift:02d}] {result}")
    else:
        print(crypto.caesar(text, args.shift, decrypt=args.decrypt))


def cmd_vigenere(args):
    text = args.input or sys.stdin.read().strip()
    if args.decrypt:
        print(crypto.vigenere_decrypt(text, args.key))
    else:
        print(crypto.vigenere_encrypt(text, args.key))


def cmd_xor(args):
    if args.hex:
        data = bytes.fromhex(args.input.replace(" ", ""))
    else:
        data = (args.input or sys.stdin.read().strip()).encode()

    key = bytes.fromhex(args.key) if args.key_hex else args.key.encode()
    result = crypto.xor_bytes(data, key)

    if args.output_hex:
        print(result.hex())
    else:
        print(result.decode("utf-8", errors="replace"))


def cmd_xor_brute(args):
    data = bytes.fromhex(args.input.replace(" ", ""))
    results = crypto.xor_bruteforce_single(data)
    top = min(args.top, len(results))
    print(f"Top {top} single-byte XOR candidates:\n")
    for key, score, text in results[:top]:
        print(f"  Key 0x{key:02x} ({key:3d}) score={score:.0f}: {text[:80]}")


def cmd_hash(args):
    data = args.input or sys.stdin.read().strip()
    print(hash_tools.hash_string(data, args.algorithm))


def cmd_hash_id(args):
    h = args.hash
    matches = hash_tools.identify(h)
    print(f"Hash: {h}")
    print(f"Possible types: {', '.join(matches)}")


def cmd_hash_crack(args):
    result = hash_tools.crack_wordlist(args.hash, args.wordlist)
    if result:
        print(f"[FOUND] {result}")
    else:
        print("Not found in wordlist.")
        sys.exit(1)


def cmd_strings(args):
    results = forensics.strings_extract(args.file, min_length=args.min_length)
    for s in results:
        print(s)


def cmd_filetype(args):
    ft = forensics.detect_filetype(args.file)
    print(f"{args.file}: {ft}")


def cmd_entropy(args):
    with open(args.file, "rb") as f:
        data = f.read()
    e = forensics.entropy(data)
    label = "High (encrypted/compressed?)" if e > 7.5 else "Normal"
    print(f"Entropy: {e:.4f}  [{label}]")


def cmd_png_chunks(args):
    chunks = forensics.png_chunks(args.file)
    for chunk in chunks:
        print(f"  [{chunk['type']}] {chunk['length']} bytes  crc={chunk['crc']}", end="")
        if "text" in chunk:
            print(f"  → {chunk['text']}")
        else:
            print()


def main():
    parser = argparse.ArgumentParser(
        prog="ctf",
        description="CTF Toolkit — encoding, crypto, hash, forensics",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # encode
    p = sub.add_parser("encode", help="Encode data")
    p.add_argument("format", help="b64 b32 b16 hex b58 url html bin oct morse")
    p.add_argument("input", nargs="?", help="Input string (or stdin)")
    p.set_defaults(func=cmd_encode)

    # decode
    p = sub.add_parser("decode", help="Decode data")
    p.add_argument("format", help="b64 b32 b16 hex b58 url html bin oct morse")
    p.add_argument("input", nargs="?", help="Input string (or stdin)")
    p.set_defaults(func=cmd_decode)

    # caesar
    p = sub.add_parser("caesar", help="Caesar cipher")
    p.add_argument("input", nargs="?", help="Ciphertext")
    p.add_argument("--shift", "-s", type=int, default=13)
    p.add_argument("--decrypt", "-d", action="store_true")
    p.add_argument("--bruteforce", "-b", action="store_true", help="Try all 25 shifts")
    p.set_defaults(func=cmd_caesar)

    # vigenere
    p = sub.add_parser("vigenere", help="Vigenere cipher")
    p.add_argument("input", nargs="?")
    p.add_argument("--key", "-k", required=True)
    p.add_argument("--decrypt", "-d", action="store_true")
    p.set_defaults(func=cmd_vigenere)

    # xor
    p = sub.add_parser("xor", help="XOR data with key")
    p.add_argument("input", nargs="?")
    p.add_argument("--key", "-k", required=True, help="XOR key (string)")
    p.add_argument("--key-hex", action="store_true", help="Key is hex encoded")
    p.add_argument("--hex", action="store_true", help="Input is hex encoded")
    p.add_argument("--output-hex", action="store_true", help="Output as hex")
    p.set_defaults(func=cmd_xor)

    # xor-brute
    p = sub.add_parser("xor-brute", help="Single-byte XOR brute force")
    p.add_argument("input", help="Hex-encoded ciphertext")
    p.add_argument("--top", type=int, default=10, help="Show top N candidates")
    p.set_defaults(func=cmd_xor_brute)

    # hash
    p = sub.add_parser("hash", help="Hash a string")
    p.add_argument("input", nargs="?")
    p.add_argument("--algorithm", "-a", default="md5", help="md5 sha1 sha256 sha512 ...")
    p.set_defaults(func=cmd_hash)

    # hash-id
    p = sub.add_parser("hash-id", help="Identify hash type")
    p.add_argument("hash")
    p.set_defaults(func=cmd_hash_id)

    # hash-crack
    p = sub.add_parser("hash-crack", help="Crack hash with wordlist")
    p.add_argument("hash")
    p.add_argument("wordlist")
    p.set_defaults(func=cmd_hash_crack)

    # strings
    p = sub.add_parser("strings", help="Extract strings from binary file")
    p.add_argument("file")
    p.add_argument("--min-length", type=int, default=4)
    p.set_defaults(func=cmd_strings)

    # filetype
    p = sub.add_parser("filetype", help="Detect file type from magic bytes")
    p.add_argument("file")
    p.set_defaults(func=cmd_filetype)

    # entropy
    p = sub.add_parser("entropy", help="Calculate Shannon entropy of a file")
    p.add_argument("file")
    p.set_defaults(func=cmd_entropy)

    # png-chunks
    p = sub.add_parser("png-chunks", help="List PNG chunks (find hidden data)")
    p.add_argument("file")
    p.set_defaults(func=cmd_png_chunks)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
