import os
from rc2 import expand_key, encrypt_block, decrypt_block

BLOCK_SIZE = 8


def pad(data: bytes) -> bytes:
    n = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([n]) * n


def unpad(data: bytes) -> bytes:
    if not data or len(data) % BLOCK_SIZE != 0:
        raise ValueError("некорректная длина данных для снятия padding")
    n = data[-1]
    if not 1 <= n <= BLOCK_SIZE or data[-n:] != bytes([n]) * n:
        raise ValueError("неверный padding PKCS#7")
    return data[:-n]


def encrypt_cbc(data: bytes, key: bytes, effective_bits: int = 128, iv: bytes = None) -> bytes:
    if iv is None:
        iv = os.urandom(BLOCK_SIZE)
    if len(iv) != BLOCK_SIZE:
        raise ValueError("IV должен быть длиной 8 байт")

    K = expand_key(key, effective_bits)
    prev = iv
    out = bytearray(iv)
    padded = pad(data)

    for i in range(0, len(padded), BLOCK_SIZE):
        chunk = padded[i:i + BLOCK_SIZE]
        xored = bytes(a ^ b for a, b in zip(chunk, prev))
        prev = encrypt_block(xored, K)
        out += prev

    return bytes(out)


def decrypt_cbc(data: bytes, key: bytes, effective_bits: int = 128) -> bytes:
    if len(data) < 2 * BLOCK_SIZE or len(data) % BLOCK_SIZE != 0:
        raise ValueError("некорректная длина данных (нужно >= 16 и кратно 8)")

    K = expand_key(key, effective_bits)
    prev = data[:BLOCK_SIZE]
    out = bytearray()

    for i in range(BLOCK_SIZE, len(data), BLOCK_SIZE):
        block = data[i:i + BLOCK_SIZE]
        plain_xored = decrypt_block(block, K)
        out += bytes(a ^ b for a, b in zip(plain_xored, prev))
        prev = block

    return unpad(bytes(out))