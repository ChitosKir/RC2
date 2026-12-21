from rc2 import expand_key, encrypt_block
from modes import encrypt_cbc, decrypt_cbc

EFFECTIVE_BITS = 128
DM_BLOCK_SIZE = 16
HASH_SIZE = 8
MAC_SIZE = 8

H0 = bytes.fromhex("0123456789abcdef")


def md_pad(data: bytes) -> bytes:
    bit_len = len(data) * 8
    out = bytearray(data)
    out.append(0x80)
    while len(out) % DM_BLOCK_SIZE != 8:
        out.append(0x00)
    out += bit_len.to_bytes(8, "big")
    return bytes(out)


def dm_hash(data: bytes) -> bytes:
    padded = md_pad(data)
    h = H0
    for i in range(0, len(padded), DM_BLOCK_SIZE):
        m_i = padded[i:i + DM_BLOCK_SIZE]
        K = expand_key(m_i, effective_bits=EFFECTIVE_BITS)
        enc = encrypt_block(h, K)
        h = bytes(a ^ b for a, b in zip(enc, h))
    return h


def hmac_dm(key: bytes, message: bytes) -> bytes:
    if len(key) > DM_BLOCK_SIZE:
        key = dm_hash(key)
    if len(key) < DM_BLOCK_SIZE:
        key = key + b"\x00" * (DM_BLOCK_SIZE - len(key))

    ipad_key = bytes(b ^ 0x36 for b in key)
    opad_key = bytes(b ^ 0x5C for b in key)
    inner = dm_hash(ipad_key + message)
    return dm_hash(opad_key + inner)


def constant_time_equal(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def derive_keys(master_key: bytes) -> tuple:
    if not master_key:
        raise ValueError("ключ не должен быть пустым")
    enc_key = dm_hash(b"RC2-ENC-1|" + master_key) + dm_hash(b"RC2-ENC-2|" + master_key)
    mac_key = dm_hash(b"RC2-MAC-1|" + master_key) + dm_hash(b"RC2-MAC-2|" + master_key)
    return enc_key, mac_key


def encrypt_etm(data: bytes, master_key: bytes, iv: bytes = None) -> bytes:
    enc_key, mac_key = derive_keys(master_key)
    iv_and_ct = encrypt_cbc(data, enc_key, effective_bits=EFFECTIVE_BITS, iv=iv)
    tag = hmac_dm(mac_key, iv_and_ct)
    return iv_and_ct + tag


def decrypt_etm(packet: bytes, master_key: bytes) -> bytes:
    if len(packet) < 24 or len(packet) % 8 != 0:
        raise ValueError("ОШИБКА ЦЕЛОСТНОСТИ: повреждён размер зашифрованного файла")

    iv_and_ct = packet[:-MAC_SIZE]
    received_tag = packet[-MAC_SIZE:]

    enc_key, mac_key = derive_keys(master_key)
    expected_tag = hmac_dm(mac_key, iv_and_ct)

    if not constant_time_equal(received_tag, expected_tag):
        raise ValueError(
            "ОШИБКА ЦЕЛОСТНОСТИ: HMAC не совпадает — файл повреждён, изменён или указан неверный ключ!"
        )

    return decrypt_cbc(iv_and_ct, enc_key, effective_bits=EFFECTIVE_BITS)


def encrypt_file(src_path: str, dst_path: str, master_key: bytes) -> None:
    with open(src_path, "rb") as f:
        data = f.read()
    packet = encrypt_etm(data, master_key)
    with open(dst_path, "wb") as f:
        f.write(packet)


def decrypt_file(src_path: str, dst_path: str, master_key: bytes) -> None:
    with open(src_path, "rb") as f:
        packet = f.read()
    data = decrypt_etm(packet, master_key)
    with open(dst_path, "wb") as f:
        f.write(data)