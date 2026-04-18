"""
Forensics and steganography helpers.
"""

import struct
import zlib


MAGIC_BYTES = {
    b'\x89PNG\r\n\x1a\n': 'PNG',
    b'\xff\xd8\xff': 'JPEG',
    b'GIF87a': 'GIF87',
    b'GIF89a': 'GIF89',
    b'%PDF': 'PDF',
    b'PK\x03\x04': 'ZIP',
    b'PK\x05\x06': 'ZIP (empty)',
    b'\x1f\x8b': 'GZIP',
    b'BZh': 'BZIP2',
    b'\xfd7zXZ\x00': 'XZ',
    b'7z\xbc\xaf\'\x1c': '7-ZIP',
    b'Rar!\x1a\x07': 'RAR',
    b'\x7fELF': 'ELF',
    b'MZ': 'PE/EXE',
    b'RIFF': 'RIFF (WAV/AVI)',
    b'\x00\x00\x00\x18ftypmp4': 'MP4',
    b'ID3': 'MP3',
    b'OggS': 'OGG',
    b'fLaC': 'FLAC',
    b'SQLite format 3': 'SQLite',
}


def detect_filetype(path: str) -> str:
    with open(path, "rb") as f:
        header = f.read(16)
    for magic, name in MAGIC_BYTES.items():
        if header.startswith(magic):
            return name
    return "Unknown"


def strings_extract(path: str, min_length: int = 4) -> list[str]:
    """Extract printable strings from a binary file (like `strings` command)."""
    with open(path, "rb") as f:
        data = f.read()
    result = []
    current = []
    for byte in data:
        char = chr(byte)
        if char.isprintable() and char not in ('\r', '\n'):
            current.append(char)
        else:
            if len(current) >= min_length:
                result.append("".join(current))
            current = []
    if len(current) >= min_length:
        result.append("".join(current))
    return result


def png_chunks(path: str) -> list[dict]:
    """Parse PNG chunks — useful for finding hidden data in tEXt/zTXt/extra chunks."""
    chunks = []
    with open(path, "rb") as f:
        sig = f.read(8)
        if sig != b'\x89PNG\r\n\x1a\n':
            raise ValueError("Not a PNG file")
        while True:
            length_bytes = f.read(4)
            if len(length_bytes) < 4:
                break
            length = struct.unpack(">I", length_bytes)[0]
            chunk_type = f.read(4).decode("ascii", errors="replace")
            data = f.read(length)
            crc = f.read(4)
            chunk = {
                "type": chunk_type,
                "length": length,
                "crc": crc.hex(),
            }
            if chunk_type == "tEXt":
                try:
                    key, value = data.split(b'\x00', 1)
                    chunk["text"] = {"key": key.decode(), "value": value.decode()}
                except Exception:
                    chunk["raw"] = data[:64].hex()
            elif chunk_type == "zTXt":
                try:
                    key, rest = data.split(b'\x00', 1)
                    value = zlib.decompress(rest[1:])
                    chunk["text"] = {"key": key.decode(), "value": value.decode()}
                except Exception:
                    chunk["raw"] = data[:64].hex()
            chunks.append(chunk)
    return chunks


def lsb_extract_png(path: str, bits: int = 1) -> bytes:
    """Extract LSB steganography from PNG (requires Pillow)."""
    try:
        from PIL import Image
    except ImportError:
        raise ImportError("Pillow required: pip install Pillow")

    img = Image.open(path).convert("RGB")
    pixels = list(img.getdata())

    extracted_bits = []
    for pixel in pixels:
        for channel in pixel:
            for bit in range(bits):
                extracted_bits.append((channel >> bit) & 1)

    # Pack bits into bytes
    result = bytearray()
    for i in range(0, len(extracted_bits) - 7, 8):
        byte = 0
        for bit_idx in range(8):
            byte |= extracted_bits[i + bit_idx] << bit_idx
        result.append(byte)

    return bytes(result)


def xor_find_key(ciphertext: bytes, known_plaintext: bytes) -> bytes:
    """Recover XOR key given ciphertext and known plaintext."""
    return bytes(c ^ p for c, p in zip(ciphertext, known_plaintext))


def entropy(data: bytes) -> float:
    """Shannon entropy — high entropy (>7.5) suggests encryption or compression."""
    import math
    if not data:
        return 0.0
    freq = [0] * 256
    for byte in data:
        freq[byte] += 1
    n = len(data)
    return -sum((f / n) * math.log2(f / n) for f in freq if f > 0)
