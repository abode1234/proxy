import asyncio
import hashlib
import struct
from dataclasses import dataclass

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HANDSHAKE_LEN = 64
CHUNK_SIZE = 16 * 1024

INVALID_PREFIXES = [
    b"GET ",
    b"POST",
    b"HEAD",
    b"PUT ",
    b"DELE",
    b"\x16\x03",
    b"SSH-",
]

VALID_PROTOCOL_TAGS = {
    b"\xef\xef\xef\xef",
    b"\xee\xee\xee\xee",
    b"\xdd\xdd\xdd\xdd",
}


@dataclass
class HandshakeResult:
    dc_id: int
    payload_to_dc: bytes


def is_valid_handshake(data: bytes) -> bool:
    if len(data) < 8:
        return False
    for prefix in INVALID_PREFIXES:
        if data.startswith(prefix):
            return False
    if len(set(data)) == 1:
        return False
    return True


def _make_cipher(key: bytes, iv: bytes):
    return Cipher(algorithms.AES(key), modes.CTR(iv), backend=default_backend())


def derive_keys(hello: bytes, secret: bytes):
    enc_key_raw = hello[8:40]
    enc_iv = hello[40:56]
    dec_key_raw = bytes(reversed(hello[8:40]))
    dec_iv = bytes(reversed(hello[40:56]))

    encrypt_key = hashlib.sha256(enc_key_raw + secret).digest()
    decrypt_key = hashlib.sha256(dec_key_raw + secret).digest()

    return encrypt_key, enc_iv, decrypt_key, dec_iv


def make_encryptor(key: bytes, iv: bytes):
    return _make_cipher(key, iv).encryptor()


def make_decryptor(key: bytes, iv: bytes):
    return _make_cipher(key, iv).decryptor()


def parse_dc_from_decrypted(decrypted: bytes) -> int:
    dc_raw = decrypted[60:62]
    dc_id = struct.unpack("<h", dc_raw)[0]
    return abs(dc_id)


async def perform_handshake(
    reader: asyncio.StreamReader,
    secrets: list,
    timeout: float = 10.0,
) -> HandshakeResult | None:
    try:
        hello = await asyncio.wait_for(reader.readexactly(HANDSHAKE_LEN), timeout=timeout)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError):
        return None

    if not is_valid_handshake(hello):
        return None

    for secret in secrets:
        enc_key, enc_iv, dec_key, dec_iv = derive_keys(hello, secret)
        decryptor = make_decryptor(dec_key, dec_iv)
        decrypted = decryptor.update(hello)

        protocol_tag = decrypted[56:60]
        if protocol_tag not in VALID_PROTOCOL_TAGS:
            continue

        dc_id = parse_dc_from_decrypted(decrypted)
        if dc_id < 1 or dc_id > 5:
            continue

        return HandshakeResult(dc_id=dc_id, payload_to_dc=hello)

    return None
