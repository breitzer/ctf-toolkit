# ctf-toolkit

CLI utility belt for CTF competitions. Covers encoding/decoding, classical ciphers, XOR analysis, hash tools, and binary forensics — all in one command.

## Install

```bash
git clone https://github.com/breitzer/ctf-toolkit.git
cd ctf-toolkit
chmod +x ctf.py
# Optional: add to PATH
ln -s $(pwd)/ctf.py /usr/local/bin/ctf
```

## Commands

### Encoding / Decoding

```bash
ctf encode b64 "Hello, CTF!"
ctf decode b64 "SGVsbG8sIENURiE="

ctf encode hex "flag{secret}"
ctf decode hex "666c61677b73656372657d"

ctf encode morse "SOS"            # ... --- ...
ctf decode morse "... --- ..."    # SOS

# Supported: b64, b32, b16, hex, b58, url, html, bin, oct, morse
```

### Caesar / ROT

```bash
ctf caesar "Uryyb" --shift 13 --decrypt
ctf caesar "Khoor zruog" --shift 3 --decrypt

# Try all 25 shifts
ctf caesar "Lbh whfg jba n PGS!" --bruteforce
```

### Vigenere

```bash
ctf vigenere --key "secret" "Zmcjoh"
ctf vigenere --key "secret" --decrypt "Audit"
```

### XOR

```bash
# String XOR
ctf xor "secret" --key "key"

# Hex XOR
ctf xor --hex "1a2b3c" --key "AB" --key-hex --output-hex

# Single-byte brute force
ctf xor-brute "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736"
```

### Hash

```bash
ctf hash "password123"                       # MD5 by default
ctf hash "password123" --algorithm sha256

ctf hash-id "5f4dcc3b5aa765d61d8327deb882cf99"  # → MD5
ctf hash-crack "5f4dcc3b..." /usr/share/wordlists/rockyou.txt
```

### Forensics

```bash
ctf filetype suspicious.bin        # Detect from magic bytes
ctf strings binary.exe             # Extract printable strings
ctf entropy firmware.bin           # High entropy = likely encrypted

ctf png-chunks image.png           # List chunks, find hidden tEXt/zTXt
```

## Examples from real CTFs

```bash
# CryptoPals Challenge 3 — Single-byte XOR
ctf xor-brute "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736"

# Find flag hidden in PNG metadata
ctf png-chunks challenge.png

# Decode chained encoding
echo "flag" | ctf encode b64 | ctf encode url | ctf decode url | ctf decode b64
```

## Requirements

- Python 3.10+
- No external dependencies for core features
- `Pillow` for LSB steganography: `pip install Pillow`

## License

MIT
